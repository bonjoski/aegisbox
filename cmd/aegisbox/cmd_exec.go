package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/pkg/argus"
	"github.com/bonjoski/aegisbox/pkg/epvp"
	"github.com/bonjoski/aegisbox/pkg/netgate"
	"github.com/bonjoski/aegisbox/pkg/policy"
	"github.com/bonjoski/aegisbox/pkg/proxy"
	"github.com/bonjoski/aegisbox/pkg/pty"
	"github.com/bonjoski/aegisbox/pkg/telemetry"
	"github.com/bonjoski/aegisbox/pkg/tui"
	"github.com/bonjoski/aegisbox/pkg/ux"
	"github.com/bonjoski/aegisbox/pkg/vmm"
	"github.com/bonjoski/aegisbox/pkg/workspace"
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

func runExec(ctx context.Context, args []string) error {
	activePolicy, policyActive, err := epvp.LoadFromEnv()
	if err != nil {
		code := renderInvalidPolicyError(args, os.Stderr, err)
		return exitWithCode(code, "", true)
	}
	return runExecWithPolicyIO(ctx, args, activePolicy, policyActive, os.Stdout, os.Stderr)
}

func runExecWithPolicyIO(ctx context.Context, args []string, activePolicy epvp.Policy, policyActive bool, stdoutWriter, stderrWriter io.Writer) error {
	execFlags := flag.NewFlagSet("exec", flag.ContinueOnError)
	apply := execFlags.Bool("apply", false, "Apply workspace changes back to host workspace on success")
	skipVet := execFlags.Bool("skip-vet", false, "Skip pre-flight Argus AST inspection")
	maskPatterns := execFlags.String("mask", ".git/**,.env*,.github/workflows/**", "Comma-separated path patterns to mask")
	engineFlag := execFlags.String("engine", "microvm", "Execution engine: 'microvm' (hardware-isolated microVM, default), 'airlock' (Tier-1 kernel sandbox), or 'local' (requires --allow-degraded-local)")
	allowDegradedLocal := execFlags.Bool("allow-degraded-local", false, "Explicitly permit degraded host-OS sandbox fallback when hardware microVM isolation is unavailable")
	profileFlag := execFlags.String("profile", "", "Security & registry profile: 'standard', 'permissive', 'microvm-hardened', 'go', 'rust', 'node', 'python', 'strict', or 'airgap'")
	mountCache := execFlags.Bool("mount-cache", false, "Mount host language caches read-only with ephemeral write-staging overlay (Go, Rust, Node, Python)")
	airgap := execFlags.Bool("airgap", false, "Sever all outbound network egress and sinkhole DNS")
	forceUnvetted := execFlags.Bool("force-unvetted", false, "Force apply workspace changes even if diff audit detects security traps")
	allowEnv := execFlags.String("allow-env", "", "Comma-separated list of host environment variable names to pass into sandbox (e.g. ANTHROPIC_API_KEY,OPENAI_API_KEY)")
	proxyCreds := execFlags.Bool("proxy-credentials", true, "Shield live LLM API keys via an ephemeral loopback credential proxy")
	interactive := execFlags.Bool("interactive", false, "Run in interactive terminal mode (attaches host stdin/stdout/stderr for agents like Claude Code)")
	execFlags.BoolVar(interactive, "i", false, "Short alias for -interactive")
	memMBFlag := execFlags.Int("mem", 0, "MicroVM memory allocation in MiB (capped by policy max_memory_mb)")
	cpusFlag := execFlags.Int("cpus", 0, "MicroVM vCPU count (capped by policy max_vcpus)")
	timeoutSecFlag := execFlags.Int("timeout", 0, "Execution timeout in seconds (capped by policy timeout_seconds)")
	dryRun := execFlags.Bool("dry-run", false, "Preview resolved execution & EPVP policy constraints without spawning a VM")
	asJSON := execFlags.Bool("json", false, "Emit structured JSON output")

	var injectFlags stringSliceFlag
	execFlags.Var(&injectFlags, "inject", "Inject host file into shadow workspace: --inject <target>=<source> or --inject <source> (can be repeated or comma-separated)")

	var proxyEnvFlags stringSliceFlag
	execFlags.Var(&proxyEnvFlags, "proxy-env", "Explicitly shield environment variable name via loopback proxy: --proxy-env <ENV_VAR> (can be repeated or comma-separated)")

	var proxyRouteFlags stringSliceFlag
	execFlags.Var(&proxyRouteFlags, "proxy-route", "Define custom upstream proxy route: --proxy-route <ENV_KEY>=<TARGET_URL> (e.g. CORP_KEY=https://llm.corp.example.com/v1)")

	var proxyHeaderFlags stringSliceFlag
	execFlags.Var(&proxyHeaderFlags, "proxy-header", "Set custom upstream authentication header: --proxy-header <ENV_KEY>=<HEADER>[:bearer|raw] (e.g. CORP_KEY=X-Custom-Bearer:bearer)")

	const usage = "Usage: aegisbox exec [flags] [--] \"<command>\"\n\nExecute a command inside an ephemeral shadowed CoW workspace isolated by MicroVM (or --engine airlock)."
	if code, ok := parsePOSIXFlags(execFlags, args, stdoutWriter, stderrWriter, usage, "AEGISBOX_EXEC_FLAGS", "aegisbox exec --help"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return exitHelp()
	}

	switch *engineFlag {
	case "local", "microvm", "airlock":
	default:
		return fmt.Errorf("unknown execution engine %q (expected 'microvm', 'airlock', or 'local')", *engineFlag)
	}

	var profileAllowedDomains []string
	if *profileFlag != "" {
		switch *profileFlag {
		case "microvm-hardened":
			if *engineFlag == "local" {
				*engineFlag = "microvm"
			}
		case "permissive":
		case "standard", "go", "rust", "node", "python", "strict", "airgap":
			domains, err := policy.ResolveProfileDomains(*profileFlag)
			if err != nil {
				return err
			}
			profileAllowedDomains = domains
			if *profileFlag == "airgap" {
				*airgap = true
			}
		default:
			return fmt.Errorf("unknown security profile %q (expected 'standard', 'permissive', 'microvm-hardened', 'go', 'rust', 'node', 'python', 'strict', or 'airgap')", *profileFlag)
		}
	}

	cmdArgs := execFlags.Args()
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
		_ = ffe.Render(stderrWriter, *asJSON || wantsJSONOutput(args, os.Getenv), false)
		return exitWithCode(2, "", true)
	}

	// Build structured argv without unquoted strings.Join shell flattening
	var (
		execArgv    []string
		auditCmdStr string
	)
	if len(cmdArgs) == 1 {
		auditCmdStr = cmdArgs[0]
		execArgv = []string{"/bin/sh", "-c", cmdArgs[0]}
	} else {
		execArgv = append([]string(nil), cmdArgs...)
		auditCmdStr = shellQuoteArgv(cmdArgs)
	}

	// Enforce fail-closed engine check before provisioning shadow workspace
	if *engineFlag == "local" && !*allowDegradedLocal {
		return fmt.Errorf("security violation: --engine=local requires explicit --allow-degraded-local flag (hardware microVM isolation is required by default)")
	}

	// Collect and validate environment variables to forward into the sandbox
	var allowedVarNames []string
	if *allowEnv != "" {
		for _, v := range strings.Split(*allowEnv, ",") {
			v = strings.TrimSpace(v)
			if v != "" {
				allowedVarNames = append(allowedVarNames, v)
			}
		}
	}
	if envVar := os.Getenv("AEGISBOX_ALLOW_ENV"); envVar != "" {
		for _, v := range strings.Split(envVar, ",") {
			v = strings.TrimSpace(v)
			if v != "" {
				allowedVarNames = append(allowedVarNames, v)
			}
		}
	}

	forwardedEnv := make(map[string]string)
	for _, name := range allowedVarNames {
		if strings.Contains(name, "=") {
			return fmt.Errorf("security violation: --allow-env takes variable names only, do not pass secret values or '=' on command line (%q)", name)
		}
		if IsDangerousEnvVar(name) {
			return fmt.Errorf("security violation: refusing to forward dangerous runtime injection environment variable %q", name)
		}
		if val, ok := os.LookupEnv(name); ok && val != "" {
			forwardedEnv[name] = val
		}
	}

	// Collect and validate custom proxy routes (--proxy-route KEY=TARGET_URL)
	customRoutes := make(map[string]string)
	addRouteItem := func(item string) error {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid --proxy-route format %q: expected KEY=TARGET_URL", item)
		}
		envKey := strings.TrimSpace(parts[0])
		targetURL := strings.TrimSpace(parts[1])
		if IsDangerousEnvVar(envKey) {
			return fmt.Errorf("security violation: refusing dangerous proxy route variable %q", envKey)
		}
		if err := proxy.ValidateProxyRouteURL(targetURL); err != nil {
			return err
		}
		customRoutes[envKey] = targetURL
		return nil
	}

	for _, raw := range proxyRouteFlags {
		for _, item := range strings.Split(raw, ",") {
			if err := addRouteItem(item); err != nil {
				return err
			}
		}
	}
	if envRoute := os.Getenv("AEGISBOX_PROXY_ROUTE"); envRoute != "" {
		for _, item := range strings.Split(envRoute, ",") {
			if err := addRouteItem(item); err != nil {
				return err
			}
		}
	}

	// Collect explicit environment variables to proxy (--proxy-env KEY)
	explicitProxyEnvs := make(map[string]bool)
	addProxyEnvItem := func(item string) error {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil
		}
		if strings.Contains(item, "=") {
			return fmt.Errorf("security violation: --proxy-env takes variable names only (%q)", item)
		}
		if IsDangerousEnvVar(item) {
			return fmt.Errorf("security violation: refusing to proxy dangerous runtime injection environment variable %q", item)
		}
		explicitProxyEnvs[item] = true
		return nil
	}

	for _, raw := range proxyEnvFlags {
		for _, item := range strings.Split(raw, ",") {
			if err := addProxyEnvItem(item); err != nil {
				return err
			}
		}
	}
	if envProxyEnv := os.Getenv("AEGISBOX_PROXY_ENV"); envProxyEnv != "" {
		for _, item := range strings.Split(envProxyEnv, ",") {
			if err := addProxyEnvItem(item); err != nil {
				return err
			}
		}
	}

	// Collect custom proxy headers (--proxy-header KEY=HEADER_NAME[:STYLE])
	customHeaders := make(map[string]string)
	addHeaderItem := func(item string) error {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid --proxy-header format %q: expected KEY=HEADER[:STYLE]", item)
		}
		customHeaders[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		return nil
	}

	for _, raw := range proxyHeaderFlags {
		for _, item := range strings.Split(raw, ",") {
			if err := addHeaderItem(item); err != nil {
				return err
			}
		}
	}
	if envHeader := os.Getenv("AEGISBOX_PROXY_HEADER"); envHeader != "" {
		for _, item := range strings.Split(envHeader, ",") {
			if err := addHeaderItem(item); err != nil {
				return err
			}
		}
	}

	for k := range customRoutes {
		if _, exists := forwardedEnv[k]; !exists {
			if val, ok := os.LookupEnv(k); ok && val != "" {
				forwardedEnv[k] = val
			}
		}
	}
	for k := range explicitProxyEnvs {
		if _, exists := forwardedEnv[k]; !exists {
			if val, ok := os.LookupEnv(k); ok && val != "" {
				forwardedEnv[k] = val
			}
		}
	}

	llmSecrets := make(map[string]string)
	var proxyTargetHosts []string
	seenTargetHosts := make(map[string]struct{})
	addTargetHost := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if _, ok := seenTargetHosts[h]; !ok {
			seenTargetHosts[h] = struct{}{}
			proxyTargetHosts = append(proxyTargetHosts, h)
		}
	}
	for k, v := range forwardedEnv {
		shouldProxy := *proxyCreds && (proxy.IsLLMCredential(k) || explicitProxyEnvs[k] || customRoutes[k] != "")
		if !shouldProxy {
			continue
		}
		llmSecrets[k] = v
		if routeURL := customRoutes[k]; routeURL != "" {
			if u, parseErr := url.Parse(routeURL); parseErr == nil && u.Hostname() != "" {
				if port := u.Port(); port != "" && port != "443" {
					addTargetHost(u.Host)
				} else {
					addTargetHost(u.Hostname())
				}
			} else {
				addTargetHost("")
			}
		} else if spec := proxy.FindProviderByEnvKey(k); spec != nil && spec.DefaultHost != "" {
			addTargetHost(spec.DefaultHost)
		} else {
			addTargetHost("")
		}
	}
	for _, routeURL := range customRoutes {
		if u, parseErr := url.Parse(routeURL); parseErr == nil && u.Hostname() != "" {
			if port := u.Port(); port != "" && port != "443" {
				addTargetHost(u.Host)
			} else {
				addTargetHost(u.Hostname())
			}
		} else {
			addTargetHost("")
		}
	}

	if *memMBFlag < 0 || *cpusFlag < 0 || *timeoutSecFlag < 0 {
		return fmt.Errorf("resource limit flags (--mem, --cpus, --timeout) must be non-negative")
	}
	effMemMB := *memMBFlag
	if effMemMB <= 0 {
		effMemMB = activePolicy.MaxMemoryMB
	}
	effVCPUs := *cpusFlag
	if effVCPUs <= 0 {
		effVCPUs = activePolicy.MaxVCPUs
	}
	effTimeoutSec := *timeoutSecFlag
	if effTimeoutSec <= 0 {
		effTimeoutSec = activePolicy.TimeoutSeconds
	}
	if policyActive {
		if pErr := activePolicy.CheckExec(epvp.ExecCheckRequest{
			MemoryMB:              *memMBFlag,
			VCPUs:                 *cpusFlag,
			TimeoutSeconds:        *timeoutSecFlag,
			Engine:                *engineFlag,
			AllowDegradedLocal:    *allowDegradedLocal,
			ForceUnvetted:         *forceUnvetted,
			Profile:               *profileFlag,
			Airgap:                *airgap,
			ProfileAllowedDomains: profileAllowedDomains,
			HasCustomRoutes:       len(customRoutes) > 0,
			ProxyTargetHosts:      proxyTargetHosts,
		}); pErr != nil {
			field := "$"
			var pe *epvp.PolicyError
			if errors.As(pErr, &pe) && pe.Field != "" {
				field = pe.Field
			}
			ffe := &ux.FixForwardError{
				Tool:           "aegisbox",
				Code:           "AEGISBOX_POLICY_BLOCK",
				EnvVar:         epvp.PolicyEnvVar,
				Field:          field,
				Summary:        ux.SanitizeSingleLine(pErr.Error()),
				RemediationCmd: "aegisbox exec --dry-run --json -- echo ok",
				WhyOneLiner:    "BONJOSKI_POLICY_AEGISBOX enforces fail-closed resource, isolation, and network boundaries.",
				ExitCode:       12,
			}
			_ = ffe.Render(stderrWriter, *asJSON || wantsStartupJSON(args, stderrWriter), wantsWhyOutput(args))
			return exitWithCode(12, "", true)
		}
		if activePolicy.NetworkIsolation == "airgapped" {
			*airgap = true
			profileAllowedDomains = nil
		} else if activePolicy.NetworkIsolation == "pinned" && !*airgap && len(profileAllowedDomains) == 0 {
			if len(activePolicy.PinnedDNSDomains) > 0 {
				profileAllowedDomains = append([]string(nil), activePolicy.PinnedDNSDomains...)
			} else {
				*airgap = true
			}
		}
	}

	if *dryRun {
		dryNetIsolation := "default"
		if policyActive {
			dryNetIsolation = activePolicy.NetworkIsolation
		}
		rep := map[string]any{
			"dry_run":           true,
			"policy_active":     policyActive,
			"engine":            *engineFlag,
			"airgap":            *airgap,
			"network_isolation": dryNetIsolation,
			"pinned_domains":    profileAllowedDomains,
			"ephemeral_cow":     activePolicy.EphemeralCOW,
			"memory_mb":         effMemMB,
			"vcpus":             effVCPUs,
			"timeout_seconds":   effTimeoutSec,
			"command":           cmdArgs,
		}
		if *asJSON || wantsJSONOutput(args, os.Getenv) {
			enc := json.NewEncoder(stdoutWriter)
			enc.SetEscapeHTML(false)
			_ = enc.Encode(rep)
		} else {
			fmt.Fprintf(stdoutWriter, "aegisbox [dry-run]: engine=%s network=%s airgap=%t mem=%dMiB vcpus=%d timeout=%ds cow=%t\n",
				*engineFlag, dryNetIsolation, *airgap, effMemMB, effVCPUs, effTimeoutSec, activePolicy.EphemeralCOW)
		}
		return nil
	}

	if len(forwardedEnv) > 0 {
		names := make([]string, 0, len(forwardedEnv))
		for k := range forwardedEnv {
			names = append(names, k)
		}
		sort.Strings(names)
		fmt.Printf("🔐 Forwarded %d environment variable(s) into sandbox (%s)\n", len(forwardedEnv), strings.Join(names, ", "))
	}

	injectedFiles := make(map[string]string)
	addInjectItem := func(item string) error {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil
		}
		var target, source string
		if strings.Contains(item, "=") {
			parts := strings.SplitN(item, "=", 2)
			target = strings.TrimSpace(parts[0])
			source = strings.TrimSpace(parts[1])
		} else {
			source = item
			target = filepath.Base(source)
		}
		if target == "" || source == "" {
			return fmt.Errorf("invalid --inject format %q: expected target=source or source", item)
		}
		injectedFiles[target] = source
		return nil
	}

	for _, raw := range injectFlags {
		for _, item := range strings.Split(raw, ",") {
			if err := addInjectItem(item); err != nil {
				return err
			}
		}
	}

	if envInject := os.Getenv("AEGISBOX_INJECT"); envInject != "" {
		for _, item := range strings.Split(envInject, ",") {
			if err := addInjectItem(item); err != nil {
				return err
			}
		}
	}

	if len(injectedFiles) > 0 {
		targets := make([]string, 0, len(injectedFiles))
		for target, src := range injectedFiles {
			targets = append(targets, fmt.Sprintf("%s (%s)", target, src))
		}
		sort.Strings(targets)
		fmt.Printf("📄 Injected %d file(s) into sandbox (%s)\n", len(injectedFiles), strings.Join(targets, ", "))
	}

	// 1. Pre-flight AST & Package Slopsquatting Gate
	if !*skipVet {
		analyzer := argus.NewPreFlightAnalyzer(argus.LevelStrict).WithPackageVerifier(argus.NewPublicRegistryVerifier())
		report, err := analyzer.Analyze(ctx, auditCmdStr)
		if err != nil {
			telemetry.Log("exec", fmt.Sprintf("Argus pre-flight audit failed: %v", err), "stderr")
			return fmt.Errorf("pre-flight audit failed: %w", err)
		}
		if !report.Allowed {
			telemetry.LogTripwire("exec", fmt.Sprintf("Pre-flight BLOCKED: %s", report.Findings[0].Description), "169.254.169.254")
			return fmt.Errorf("pre-flight check failed: command blocked due to high-severity finding (%s)", report.Findings[0].Description)
		}
		telemetry.Log("exec", fmt.Sprintf("Argus AST pre-flight approved command: %s", auditCmdStr), "mcp")
	}

	// Verify hardware hypervisor availability BEFORE creating shadow workspaces or claiming isolation
	useDegradedLocal := *engineFlag == "local"
	if *engineFlag == "microvm" {
		if hwErr := vmm.NewPlatformDriver().VerifyPrerequisites(ctx); hwErr != nil {
			if !*allowDegradedLocal {
				return fmt.Errorf("hardware microVM isolation unavailable (refusing silent fallback to host execution; pass --allow-degraded-local to explicitly permit degraded host sandbox): %w", hwErr)
			}
			fmt.Fprintf(os.Stderr, "⚠️  Hardware hypervisor unavailable (%v); using degraded local sandbox (--allow-degraded-local)\n", hwErr)
			useDegradedLocal = true
		}
	}

	// 2. Initialize Ephemeral Shadow Workspace
	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current working directory: %w", err)
	}

	mgr, err := workspace.NewWorkspaceManager("")
	if err != nil {
		return fmt.Errorf("failed to initialize workspace manager: %w", err)
	}
	go mgr.Scavenge(24 * time.Hour)

	var masks []string
	if *maskPatterns != "" {
		masks = strings.Split(*maskPatterns, ",")
	}

	session, err := mgr.CreateSession(ctx, workspace.ShadowConfig{
		BaseDir:      cwd,
		Mode:         workspace.ModeGitWorktree,
		MaskPatterns: masks,
		SyntheticEnv: map[string]string{
			"AEGISBOX_SANDBOX": "1",
			"API_KEY":          "sk-dummy-test-value-0000",
		},
		InjectFiles: injectedFiles,
		ReadOnlyGit: true,
	})
	if err != nil {
		return fmt.Errorf("failed to create shadow workspace: %w", err)
	}
	defer session.Cleanup(ctx)

	fmt.Printf("📦 Initialized Shadow Session [%s]\n", session.ID())
	fmt.Printf("📂 Shadow Workspace: %s\n", session.ShadowDir())
	fmt.Printf("🚀 Executing: %s\n\n", auditCmdStr)
	telemetry.Log("exec", fmt.Sprintf("CoW Shadow Session [%s] active: %s", session.ID(), session.ShadowDir()), "stdout")
	telemetry.Log("exec", fmt.Sprintf("Executing in sandbox: %s", auditCmdStr), "stdout")

	if mkErr := os.MkdirAll(filepath.Join(session.ShadowDir(), "tmp"), 0700); mkErr != nil {
		return fmt.Errorf("failed to create isolated shadow scratch directory: %w", mkErr)
	}

	var (
		cacheMgr   *workspace.CacheManager
		stagingCfg *workspace.StagingConfig
	)
	if *mountCache {
		cacheMgr = workspace.NewCacheManager()
		stagingDir := filepath.Join(session.ShadowDir(), ".aegisbox-cache-staging")
		var stageErr error
		stagingCfg, stageErr = cacheMgr.ProvisionStaging(stagingDir)
		if stageErr != nil {
			return fmt.Errorf("failed to provision cache staging: %w", stageErr)
		}
		fmt.Println("⚡ Mounted Host Language Caches (Read-Only) with Ephemeral Staging")
	}

	var (
		activeProxy         *proxy.CredentialProxy
		effectiveSandboxEnv = map[string]string{
			"TMPDIR": filepath.Join(session.ShadowDir(), "tmp"),
		}
	)

	for k, v := range forwardedEnv {
		if _, proxied := llmSecrets[k]; !proxied {
			effectiveSandboxEnv[k] = v
		}
	}

	if stagingCfg != nil {
		for k, v := range stagingCfg.EnvVars {
			effectiveSandboxEnv[k] = v
		}
	}

	if len(llmSecrets) > 0 {
		activeProxy, err = proxy.NewCredentialProxy(proxy.Config{
			SessionID:     session.ID(),
			HostSecrets:   llmSecrets,
			CustomRoutes:  customRoutes,
			CustomHeaders: customHeaders,
		})
		if err != nil {
			return fmt.Errorf("failed to start loopback credential proxy: %w", err)
		}
		activeProxy.Start()
		defer activeProxy.Close()

		for k, v := range activeProxy.SandboxEnv() {
			effectiveSandboxEnv[k] = v
		}

		shieldedNames := make([]string, 0, len(llmSecrets))
		for k := range llmSecrets {
			shieldedNames = append(shieldedNames, k)
		}
		sort.Strings(shieldedNames)
		fmt.Printf("🛡️  Loopback Credential Proxy active on %s (shielded %s)\n", activeProxy.BaseURL(), strings.Join(shieldedNames, ", "))
		telemetry.Log("exec", fmt.Sprintf("Loopback Credential Proxy active on %s (shielding %d API keys)", activeProxy.BaseURL(), len(llmSecrets)), "mcp")
	}

	var (
		stdout   string
		stderr   string
		exitCode int
		execErr  error
	)

	if *interactive && *engineFlag == "microvm" && !useDegradedLocal {
		return fmt.Errorf("interactive mode (-i) is not supported on microvm engine; pass --engine=airlock or --allow-degraded-local for interactive TTY sessions")
	}

	// Enforce host firewall pinning BEFORE claiming Airgap / Network Pinning is active!
	if *airgap && !useDegradedLocal {
		gov := netgate.NewPlatformGovernor()
		if pinErr := gov.ApplyPinning(ctx, session.ID(), netgate.TargetRule{Airgap: true, BlockDNS: true}, netgate.CanaryConfig{}); pinErr != nil {
			return fmt.Errorf("host airgap firewall pinning failed (refusing unpinned execution): %w", pinErr)
		}
		defer gov.RevokePinning(ctx, session.ID())
		fmt.Println("🌐 Airgap active: outbound network egress severed and DNS sinkholed")
		telemetry.Log("exec", "Airgap active: all outbound network egress severed and DNS sinkholed", "netgate")
	} else if *airgap && useDegradedLocal {
		// In degraded local mode, Seatbelt `(deny network*)` / Airlock `--airgap` enforces kernel socket airgap;
		// attempt host pfctl/nft pinning as defense-in-depth if privileged, otherwise rely on kernel sandbox airgap.
		gov := netgate.NewPlatformGovernor()
		if pinErr := gov.ApplyPinning(ctx, session.ID(), netgate.TargetRule{Airgap: true, BlockDNS: true}, netgate.CanaryConfig{}); pinErr == nil {
			defer gov.RevokePinning(ctx, session.ID())
		}
		fmt.Println("🌐 Sandbox Airgap active: kernel network syscalls denied inside confinement")
		telemetry.Log("exec", "Sandbox Airgap active: kernel network syscalls denied", "netgate")
	} else if len(profileAllowedDomains) > 0 && *engineFlag != "airlock" {
		gov := netgate.NewPlatformGovernor()
		if pinErr := gov.ApplyPinning(ctx, session.ID(), netgate.TargetRule{AllowedDomains: profileAllowedDomains}, netgate.CanaryConfig{}); pinErr != nil {
			return fmt.Errorf("profile network pinning failed (refusing unpinned execution): %w", pinErr)
		}
		defer gov.RevokePinning(ctx, session.ID())
		fmt.Printf("🌐 Profile Network Pinning [%s]: restricted to %d registry domains\n", *profileFlag, len(profileAllowedDomains))
		telemetry.Log("exec", fmt.Sprintf("Profile %s pinning active: restricted to %d domains", *profileFlag, len(profileAllowedDomains)), "netgate")
	}

	execCtx := ctx
	if effTimeoutSec > 0 {
		var cancelExec context.CancelFunc
		execCtx, cancelExec = context.WithTimeout(ctx, time.Duration(effTimeoutSec)*time.Second)
		defer cancelExec()
	}

	if *engineFlag == "microvm" && !useDegradedLocal {
		runner := vmm.NewGuestRunner("")
		guestHandle, err := runner.SpawnGuest(execCtx, vmm.VMConfig{
			ID:             session.ID(),
			VCPU:           effVCPUs,
			MemoryMB:       effMemMB,
			Timeout:        time.Duration(effTimeoutSec) * time.Second,
			WorkspaceMount: session.ShadowDir(),
			Airgap:         *airgap,
		})
		if err != nil {
			return fmt.Errorf("failed to spawn microvm guest: %w", err)
		}
		defer guestHandle.Kill(ctx)

		if hb, err := guestHandle.EnableSignalBridge(execCtx); err == nil {
			telemetry.Log("exec", "Bidirectional vsock signal bridge attached on port 0x5161", "audit")
			go func() {
				select {
				case oomScore, ok := <-hb.OOMChan():
					if ok {
						telemetry.Log("exec", fmt.Sprintf("⚠️ MicroVM guest OOM killer event triggered (score: %d)", oomScore), "security")
					}
				case <-execCtx.Done():
				}
			}()
		}

		fmt.Println("⚡ Initializing MicroVM Guest Daemon via VSock RPC...")

		guestEnv := map[string]string{
			"AEGISBOX_SANDBOX": "1",
			"API_KEY":          "sk-dummy-test-value-0000",
		}
		for k, v := range effectiveSandboxEnv {
			guestEnv[k] = v
		}

		res, err := guestHandle.ExecuteInGuest(execCtx, auditCmdStr, guestEnv)
		if err != nil {
			return fmt.Errorf("microvm guest execution failed: %w", err)
		}
		stdout = res.Stdout
		stderr = res.Stderr
		exitCode = res.ExitCode
	} else if *engineFlag == "airlock" {
		fmt.Println("🚀 Delegating Tier-1 Confinement to Airlock Engine...")
		telemetry.Log("exec", "Airlock engine active: sub-15ms zero-VM supervisor execution", "audit")
		var airlockIn *os.File
		if *interactive {
			if !pty.IsStdinTerminal() {
				fmt.Fprintln(os.Stderr, "⚠️  Warning: Stdin is not attached to an interactive terminal")
			}
			airlockIn = os.Stdin
		}
		exitCode, execErr = vmm.ExecuteAirlock(execCtx, vmm.AirlockOpts{
			WorkspaceRoot:  cwd,
			WorkingDir:     session.ShadowDir(),
			Airgap:         *airgap,
			Profile:        *profileFlag,
			AllowedDomains: profileAllowedDomains,
			Timeout:        time.Duration(effTimeoutSec) * time.Second,
			Interactive:    *interactive,
			Stdin:          airlockIn,
			Stdout:         os.Stdout,
			Stderr:         os.Stderr,
		}, cmdArgs)
	} else {
		// Explicitly authorized degraded local sandbox execution (--allow-degraded-local)
		driver := vmm.NewLocalProcessDriver()
		handle, err := driver.SpawnVM(execCtx, vmm.VMConfig{
			ID:                 session.ID(),
			VCPU:               effVCPUs,
			MemoryMB:           effMemMB,
			Timeout:            time.Duration(effTimeoutSec) * time.Second,
			WorkspaceMount:     session.ShadowDir(),
			Airgap:             *airgap,
			AllowDegradedLocal: true,
		})
		if err != nil {
			return fmt.Errorf("failed to initialize degraded local sandbox execution: %w", err)
		}
		defer handle.Kill(ctx)

		var localEnv []string
		for k, v := range effectiveSandboxEnv {
			localEnv = append(localEnv, k+"="+v)
		}

		if *interactive {
			if !pty.IsStdinTerminal() {
				fmt.Fprintln(os.Stderr, "⚠️  Warning: Stdin is not attached to an interactive terminal")
			}
			localH, ok := handle.(interface {
				ExecuteArgvInteractive(ctx context.Context, argv []string, env []string) (int, error)
			})
			if !ok {
				return fmt.Errorf("unsupported sandbox driver interface for interactive execution")
			}
			exitCode, execErr = localH.ExecuteArgvInteractive(execCtx, execArgv, localEnv)
		} else {
			localH, ok := handle.(interface {
				ExecuteArgvInSandbox(ctx context.Context, argv []string, env []string) (string, string, int, error)
			})
			if !ok {
				return fmt.Errorf("unsupported sandbox driver interface")
			}
			stdout, stderr, exitCode, execErr = localH.ExecuteArgvInSandbox(execCtx, execArgv, localEnv)
		}
	}

	if !*interactive {
		sanitizer := tui.NewTerminalSanitizer()
		for _, v := range forwardedEnv {
			sanitizer.AddSecretToRedact(v)
		}
		if activeProxy != nil {
			sanitizer.AddSecretToRedact(activeProxy.ProxyToken())
		}
		if stdout != "" {
			fmt.Print(sanitizer.SanitizeString(stdout))
		}
		if stderr != "" {
			fmt.Fprint(os.Stderr, sanitizer.SanitizeString(stderr))
		}
	}

	// 4. Capture Diff Report & Perform Semantic Diff Audit
	diff, err := session.CaptureDiff(ctx)
	if err == nil && (len(diff.FilesAdded) > 0 || len(diff.FilesModified) > 0 || len(diff.FilesDeleted) > 0) {
		fmt.Printf("\n📝 Workspace Delta Captured:\n")
		telemetry.Log("exec", fmt.Sprintf("Workspace delta: +%d added, ~%d modified, -%d deleted", len(diff.FilesAdded), len(diff.FilesModified), len(diff.FilesDeleted)), "stdout")
		for _, f := range diff.FilesAdded {
			fmt.Printf("  + [ADD] %s\n", f)
		}
		for _, f := range diff.FilesModified {
			fmt.Printf("  ~ [MOD] %s\n", f)
		}
		for _, f := range diff.FilesDeleted {
			fmt.Printf("  - [DEL] %s\n", f)
		}

		diffAuditor := argus.NewSemanticDiffAuditor(cwd)
		changed := append(diff.FilesAdded, diff.FilesModified...)
		auditReport, auditErr := diffAuditor.AuditFiles(ctx, session.ShadowDir(), changed)
		if auditErr == nil && len(auditReport.Findings) > 0 {
			fmt.Printf("\n🛡️  Semantic Diff Audit: %d findings detected\n", len(auditReport.Findings))
			for _, f := range auditReport.Findings {
				fmt.Printf("  ⚠️  [%s] %s: %s\n", f.Severity, f.File, f.Description)
				telemetry.LogTripwire("exec", fmt.Sprintf("Diff Audit trap detected: %s (%s)", f.Description, f.File), "169.254.169.254")
			}
		}

		if *apply && exitCode == 0 {
			fmt.Println("💾 Applying changes back to host workspace...")
			if *forceUnvetted {
				if fa, ok := session.(workspace.ForceApplier); ok {
					if err := fa.ApplyToHostForceUnvetted(ctx); err != nil {
						return fmt.Errorf("failed to apply changes: %w", err)
					}
				} else if err := session.ApplyToHost(ctx); err != nil {
					return fmt.Errorf("failed to apply changes: %w", err)
				}
			} else {
				if err := session.ApplyToHost(ctx); err != nil {
					return fmt.Errorf("apply aborted: %w", err)
				}
			}
			if *mountCache && cacheMgr != nil && stagingCfg != nil {
				userHome, _ := os.UserHomeDir()
				if userHome != "" {
					_ = cacheMgr.SyncBack(stagingCfg.BaseDir, userHome)
				}
			}
			fmt.Println("✅ Changes successfully applied.")
		} else if !*apply {
			fmt.Println("ℹ️  Changes were isolated in shadow workspace and NOT written to host (pass --apply to persist).")
		}
	}

	if activeProxy != nil && activeProxy.RequestCount() > 0 {
		fmt.Printf("📊 Proxied %d upstream LLM request(s)\n", activeProxy.RequestCount())
		telemetry.Log("exec", fmt.Sprintf("Proxied %d upstream LLM API requests via loopback credential shield", activeProxy.RequestCount()), "mcp")
	}

	telemetry.Log("exec", fmt.Sprintf("Sandbox command finished with exit code %d", exitCode), "stdout")

	if execErr != nil || exitCode != 0 {
		return fmt.Errorf("command exited with code %d", exitCode)
	}

	return nil
}
