package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/internal/epvp"
	"github.com/bonjoski/aegisbox/internal/policy"
	"github.com/bonjoski/aegisbox/internal/ux"
)

type stringSliceFlag []string

func (f *stringSliceFlag) String() string {
	return strings.Join(*f, ",")
}

func (f *stringSliceFlag) Set(value string) error {
	*f = append(*f, value)
	return nil
}

// IsDangerousEnvVar checks for dangerous dynamic linker or interpreter hijacking variables.
func IsDangerousEnvVar(name string) bool {
	return policy.IsDangerousEnvVar(name)
}

func shellQuoteArgv(argv []string) string {
	quoted := make([]string, 0, len(argv))
	for _, a := range argv {
		if a == "" {
			quoted = append(quoted, "''")
			continue
		}
		needsQuote := false
		for _, r := range a {
			if !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') ||
				r == '_' || r == '-' || r == '.' || r == '/' || r == ':' || r == '@' || r == '=') {
				needsQuote = true
				break
			}
		}
		if !needsQuote {
			quoted = append(quoted, a)
		} else {
			quoted = append(quoted, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
		}
	}
	return strings.Join(quoted, " ")
}

type execOptions struct {
	apply              bool
	skipVet            bool
	maskPatterns       string
	engine             string
	allowDegradedLocal bool
	profile            string
	mountCache         bool
	airgap             bool
	forceUnvetted      bool
	allowEnv           string
	proxyCreds         bool
	interactive        bool
	memMB              int
	cpus               int
	timeoutSec         int
	dryRun             bool
	asJSON             bool
	injectFlags        stringSliceFlag
	proxyEnvFlags      stringSliceFlag
	proxyRouteFlags    stringSliceFlag
	proxyHeaderFlags   stringSliceFlag
	cmdArgs            []string
	execArgv           []string
	auditCmdStr        string
}

func runExec(ctx context.Context, args []string) error {
	activePolicy, policyActive, err := epvp.LoadFromEnv()
	if err != nil {
		code := renderInvalidPolicyError(args, os.Stderr, err)
		return exitWithCode(code, "", true)
	}
	return runExecWithPolicyIO(ctx, args, activePolicy, policyActive, os.Stdout, os.Stderr)
}

func parseExecOptions(args []string, stdoutWriter, stderrWriter io.Writer) (*execOptions, error) {
	opts := &execOptions{}
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.BoolVar(&opts.apply, "apply", false, "Apply workspace changes back to host workspace on success")
	fs.BoolVar(&opts.skipVet, "skip-vet", false, "Skip pre-flight Argus AST inspection")
	fs.StringVar(&opts.maskPatterns, "mask", ".git/**,.env*,.github/workflows/**", "Comma-separated path patterns to mask")
	fs.StringVar(&opts.engine, "engine", "microvm", "Execution engine: 'microvm' (hardware-isolated microVM, default), 'airlock' (Tier-1 kernel sandbox), or 'local' (requires --allow-degraded-local)")
	fs.BoolVar(&opts.allowDegradedLocal, "allow-degraded-local", false, "Explicitly permit degraded host-OS sandbox fallback when hardware microVM isolation is unavailable")
	fs.StringVar(&opts.profile, "profile", "", "Security & registry profile: 'standard', 'permissive', 'microvm-hardened', 'go', 'rust', 'node', 'python', 'strict', or 'airgap'")
	fs.BoolVar(&opts.mountCache, "mount-cache", false, "Mount host language caches read-only with ephemeral write-staging overlay (Go, Rust, Node, Python)")
	fs.BoolVar(&opts.airgap, "airgap", false, "Sever all outbound network egress and sinkhole DNS")
	fs.BoolVar(&opts.forceUnvetted, "force-unvetted", false, "Force apply workspace changes even if diff audit detects security traps")
	fs.StringVar(&opts.allowEnv, "allow-env", "", "Comma-separated list of host environment variable names to pass into sandbox (e.g. ANTHROPIC_API_KEY,OPENAI_API_KEY)")
	fs.BoolVar(&opts.proxyCreds, "proxy-credentials", true, "Shield live LLM API keys via an ephemeral loopback credential proxy")
	fs.BoolVar(&opts.interactive, "interactive", false, "Run in interactive terminal mode (attaches host stdin/stdout/stderr for agents like Claude Code)")
	fs.BoolVar(&opts.interactive, "i", false, "Short alias for -interactive")
	fs.IntVar(&opts.memMB, "mem", 0, "MicroVM memory allocation in MiB (capped by policy max_memory_mb)")
	fs.IntVar(&opts.cpus, "cpus", 0, "MicroVM vCPU count (capped by policy max_vcpus)")
	fs.IntVar(&opts.timeoutSec, "timeout", 0, "Execution timeout in seconds (capped by policy timeout_seconds)")
	fs.BoolVar(&opts.dryRun, "dry-run", false, "Preview resolved execution & EPVP policy constraints without spawning a VM")
	fs.BoolVar(&opts.asJSON, "json", false, "Emit structured JSON output")
	fs.Var(&opts.injectFlags, "inject", "Inject host file into shadow workspace: --inject <target>=<source> or --inject <source> (can be repeated or comma-separated)")
	fs.Var(&opts.proxyEnvFlags, "proxy-env", "Explicitly shield environment variable name via loopback proxy: --proxy-env <ENV_VAR> (can be repeated or comma-separated)")
	fs.Var(&opts.proxyRouteFlags, "proxy-route", "Define custom upstream proxy route: --proxy-route <ENV_KEY>=<TARGET_URL> (e.g. CORP_KEY=https://llm.corp.example.com/v1)")
	fs.Var(&opts.proxyHeaderFlags, "proxy-header", "Set custom upstream authentication header: --proxy-header <ENV_KEY>=<HEADER>[:bearer|raw] (e.g. CORP_KEY=X-Custom-Bearer:bearer)")

	const usage = "Usage: aegisbox exec [flags] [--] \"<command>\"\n\nExecute a command inside an ephemeral shadowed CoW workspace isolated by MicroVM (or --engine airlock)."
	if code, ok := parsePOSIXFlags(fs, args, stdoutWriter, stderrWriter, usage, "AEGISBOX_EXEC_FLAGS", "aegisbox exec --help"); !ok {
		if code != 0 {
			return nil, exitWithCode(code, "", true)
		}
		return nil, exitHelp()
	}

	if err := validateAndPopulateCommand(opts, fs.Args(), args, stderrWriter); err != nil {
		return nil, err
	}
	return opts, nil
}

func validateAndPopulateCommand(opts *execOptions, cmdArgs, rawArgs []string, stderrWriter io.Writer) error {
	switch opts.engine {
	case "local", "microvm", "airlock":
	default:
		return fmt.Errorf("unknown execution engine %q (expected 'microvm', 'airlock', or 'local')", opts.engine)
	}
	if len(cmdArgs) > 0 && cmdArgs[0] == "--" {
		cmdArgs = cmdArgs[1:]
	}
	if len(cmdArgs) < 1 {
		ffe := ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_EXEC_MISSING_COMMAND",
			Summary:        "No command provided to execute",
			RemediationCmd: `aegisbox exec -- "go test ./..."`,
			WhyOneLiner:    "Supply a quoted command or positional argv after '--'.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderrWriter, opts.asJSON || wantsJSONOutput(rawArgs, os.Getenv), false)
		return exitWithCode(2, "", true)
	}
	opts.cmdArgs = cmdArgs
	if len(cmdArgs) == 1 {
		opts.auditCmdStr = cmdArgs[0]
		opts.execArgv = []string{"/bin/sh", "-c", cmdArgs[0]}
	} else {
		opts.execArgv = append([]string(nil), cmdArgs...)
		opts.auditCmdStr = shellQuoteArgv(cmdArgs)
	}
	if opts.engine == "local" && !opts.allowDegradedLocal {
		return fmt.Errorf("security violation: --engine=local requires explicit --allow-degraded-local flag (hardware microVM isolation is required by default)")
	}
	if opts.memMB < 0 || opts.cpus < 0 || opts.timeoutSec < 0 {
		return fmt.Errorf("resource limit flags (--mem, --cpus, --timeout) must be non-negative")
	}
	return nil
}

func runExecWithPolicyIO(ctx context.Context, args []string, activePolicy epvp.Policy, policyActive bool, stdoutWriter, stderrWriter io.Writer) error {
	opts, err := parseExecOptions(args, stdoutWriter, stderrWriter)
	if err != nil {
		return err
	}

	profileAllowedDomains, err := resolveExecProfile(opts)
	if err != nil {
		return err
	}

	envCfg, err := resolveExecEnvAndProxy(opts)
	if err != nil {
		return err
	}

	effMemMB, effVCPUs, effTimeoutSec, profileAllowedDomains, err := enforceExecPolicy(
		opts, args, activePolicy, policyActive, profileAllowedDomains, envCfg, stderrWriter,
	)
	if err != nil {
		return err
	}

	if opts.dryRun {
		renderExecDryRun(opts, args, activePolicy, policyActive, effMemMB, effVCPUs, effTimeoutSec, profileAllowedDomains, stdoutWriter)
		return nil
	}

	injectedFiles, err := collectInjectedFiles(opts)
	if err != nil {
		return err
	}
	announceForwardedAndInjected(envCfg.forwardedEnv, injectedFiles)

	return executeWithShadowSession(ctx, opts, envCfg, injectedFiles, profileAllowedDomains, effMemMB, effVCPUs, effTimeoutSec)
}
