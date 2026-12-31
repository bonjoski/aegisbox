package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/argus"
	"github.com/bonjoski/aegisbox/internal/netgate"
	"github.com/bonjoski/aegisbox/internal/telemetry"
	"github.com/bonjoski/aegisbox/internal/tui"
	"github.com/bonjoski/aegisbox/internal/vmm"
	"github.com/bonjoski/aegisbox/pkg/proxy"
	"github.com/bonjoski/aegisbox/pkg/pty"
	"github.com/bonjoski/aegisbox/pkg/workspace"
)

func executeWithShadowSession(
	ctx context.Context,
	opts *execOptions,
	envCfg *execEnvConfig,
	injectedFiles map[string]string,
	profileAllowedDomains []string,
	effMemMB, effVCPUs, effTimeoutSec int,
) error {
	if !opts.skipVet {
		if err := runExecPreflight(ctx, opts.auditCmdStr); err != nil {
			return err
		}
	}

	useDegradedLocal, err := verifyExecHypervisor(ctx, opts)
	if err != nil {
		return err
	}

	cwd, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("failed to get current working directory: %w", err)
	}
	mgr, err := workspace.NewWorkspaceManager("")
	if err != nil {
		return fmt.Errorf("failed to initialize workspace manager: %w", err)
	}
	go func() { _, _ = mgr.Scavenge(24 * time.Hour) }()

	var masks []string
	if opts.maskPatterns != "" {
		masks = strings.Split(opts.maskPatterns, ",")
	}
	session, err := mgr.CreateSession(ctx, workspace.ShadowConfig{
		BaseDir:      cwd,
		Mode:         workspace.ModeGitWorktree,
		MaskPatterns: masks,
		SyntheticEnv: map[string]string{
			"AEGISBOX_SANDBOX": "1",
			"API_KEY":          "sk-" + "dummy-test-value-0000",
		},
		InjectFiles: injectedFiles,
		ReadOnlyGit: true,
	})
	if err != nil {
		return fmt.Errorf("failed to create shadow workspace: %w", err)
	}
	defer func() { _ = session.Cleanup(ctx) }()

	announceShadowSession(session, opts.auditCmdStr)
	if mkErr := os.MkdirAll(filepath.Join(session.ShadowDir(), "tmp"), 0700); mkErr != nil {
		return fmt.Errorf("failed to create isolated shadow scratch directory: %w", mkErr)
	}

	cacheMgr, stagingCfg, effectiveSandboxEnv, activeProxy, err := prepareSandboxEnvAndProxy(ctx, opts, envCfg, session)
	if err != nil {
		return err
	}
	if activeProxy != nil {
		defer func() { _ = activeProxy.CloseContext(ctx) }()
	}

	if opts.interactive && opts.engine == "microvm" && !useDegradedLocal {
		return fmt.Errorf("interactive mode (-i) is not supported on microvm engine; pass --engine=airlock or --allow-degraded-local for interactive TTY sessions")
	}

	revokePinning, err := applyExecNetworkPinning(ctx, opts, session.ID(), useDegradedLocal, profileAllowedDomains)
	if err != nil {
		return err
	}
	defer revokePinning()

	stdout, stderr, exitCode, execErr := dispatchSandboxExec(
		ctx, opts, cwd, session, effectiveSandboxEnv, profileAllowedDomains, useDegradedLocal, effMemMB, effVCPUs, effTimeoutSec,
	)
	if execErr != nil && stdout == "" && stderr == "" && exitCode == 0 {
		return execErr
	}

	if !opts.interactive {
		renderSanitizedOutput(stdout, stderr, envCfg.forwardedEnv, activeProxy)
	}

	if err := captureAndApplyDiff(ctx, opts, cwd, session, cacheMgr, stagingCfg, exitCode); err != nil {
		return err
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

func runExecPreflight(ctx context.Context, auditCmdStr string) error {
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
	return nil
}

func verifyExecHypervisor(ctx context.Context, opts *execOptions) (bool, error) {
	useDegradedLocal := opts.engine == "local"
	if opts.engine == "microvm" {
		if hwErr := vmm.NewPlatformDriver().VerifyPrerequisites(ctx); hwErr != nil {
			if !opts.allowDegradedLocal {
				return false, fmt.Errorf("hardware microVM isolation unavailable (refusing silent fallback to host execution; pass --allow-degraded-local to explicitly permit degraded host sandbox): %w", hwErr)
			}
			fmt.Fprintf(os.Stderr, "⚠️  Hardware hypervisor unavailable (%v); using degraded local sandbox (--allow-degraded-local)\n", hwErr)
			useDegradedLocal = true
		}
	}
	return useDegradedLocal, nil
}

func announceShadowSession(session workspace.SessionWorkspace, auditCmdStr string) {
	fmt.Printf("📦 Initialized Shadow Session [%s]\n", session.ID())
	fmt.Printf("📂 Shadow Workspace: %s\n", session.ShadowDir())
	fmt.Printf("🚀 Executing: %s\n\n", auditCmdStr)
	telemetry.Log("exec", fmt.Sprintf("CoW Shadow Session [%s] active: %s", session.ID(), session.ShadowDir()), "stdout")
	telemetry.Log("exec", fmt.Sprintf("Executing in sandbox: %s", auditCmdStr), "stdout")
}

func prepareSandboxEnvAndProxy(ctx context.Context, opts *execOptions, envCfg *execEnvConfig, session workspace.SessionWorkspace) (*workspace.CacheManager, *workspace.StagingConfig, map[string]string, *proxy.CredentialProxy, error) {
	var (
		cacheMgr   *workspace.CacheManager
		stagingCfg *workspace.StagingConfig
	)
	if opts.mountCache {
		cacheMgr = workspace.NewCacheManager()
		stagingDir := filepath.Join(session.ShadowDir(), ".aegisbox-cache-staging")
		var err error
		stagingCfg, err = cacheMgr.ProvisionStaging(stagingDir)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to provision cache staging: %w", err)
		}
		fmt.Println("⚡ Mounted Host Language Caches (Read-Only) with Ephemeral Staging")
	}

	effectiveSandboxEnv := map[string]string{
		"TMPDIR": filepath.Join(session.ShadowDir(), "tmp"),
	}
	for k, v := range envCfg.forwardedEnv {
		if _, proxied := envCfg.llmSecrets[k]; !proxied {
			effectiveSandboxEnv[k] = v
		}
	}
	if stagingCfg != nil {
		for k, v := range stagingCfg.EnvVars {
			effectiveSandboxEnv[k] = v
		}
	}

	var activeProxy *proxy.CredentialProxy
	if len(envCfg.llmSecrets) > 0 {
		var err error
		activeProxy, err = proxy.NewCredentialProxyContext(ctx, proxy.Config{
			SessionID:     session.ID(),
			HostSecrets:   envCfg.llmSecrets,
			CustomRoutes:  envCfg.customRoutes,
			CustomHeaders: envCfg.customHeaders,
		})
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("failed to start loopback credential proxy: %w", err)
		}
		activeProxy.Start()
		for k, v := range activeProxy.SandboxEnv() {
			effectiveSandboxEnv[k] = v
		}
		shieldedNames := make([]string, 0, len(envCfg.llmSecrets))
		for k := range envCfg.llmSecrets {
			shieldedNames = append(shieldedNames, k)
		}
		sort.Strings(shieldedNames)
		fmt.Printf("🛡️  Loopback Credential Proxy active on %s (shielded %s)\n", activeProxy.BaseURL(), strings.Join(shieldedNames, ", "))
		telemetry.Log("exec", fmt.Sprintf("Loopback Credential Proxy active on %s (shielding %d API keys)", activeProxy.BaseURL(), len(envCfg.llmSecrets)), "mcp")
	}
	return cacheMgr, stagingCfg, effectiveSandboxEnv, activeProxy, nil
}

func applyExecNetworkPinning(ctx context.Context, opts *execOptions, sessionID string, useDegradedLocal bool, profileAllowedDomains []string) (func(), error) {
	noop := func() {}
	if opts.airgap && !useDegradedLocal {
		gov := netgate.NewPlatformGovernor()
		if pinErr := gov.ApplyPinning(ctx, sessionID, netgate.TargetRule{Airgap: true, BlockDNS: true}, netgate.CanaryConfig{}); pinErr != nil {
			return noop, fmt.Errorf("host airgap firewall pinning failed (refusing unpinned execution): %w", pinErr)
		}
		fmt.Println("🌐 Airgap active: outbound network egress severed and DNS sinkholed")
		telemetry.Log("exec", "Airgap active: all outbound network egress severed and DNS sinkholed", "netgate")
		return func() { _ = gov.RevokePinning(ctx, sessionID) }, nil
	}
	if opts.airgap && useDegradedLocal {
		gov := netgate.NewPlatformGovernor()
		var revoke func()
		if pinErr := gov.ApplyPinning(ctx, sessionID, netgate.TargetRule{Airgap: true, BlockDNS: true}, netgate.CanaryConfig{}); pinErr == nil {
			revoke = func() { _ = gov.RevokePinning(ctx, sessionID) }
		} else {
			revoke = noop
		}
		fmt.Println("🌐 Sandbox Airgap active: kernel network syscalls denied inside confinement")
		telemetry.Log("exec", "Sandbox Airgap active: kernel network syscalls denied", "netgate")
		return revoke, nil
	}
	if len(profileAllowedDomains) > 0 && opts.engine != "airlock" {
		gov := netgate.NewPlatformGovernor()
		if pinErr := gov.ApplyPinning(ctx, sessionID, netgate.TargetRule{AllowedDomains: profileAllowedDomains}, netgate.CanaryConfig{}); pinErr != nil {
			return noop, fmt.Errorf("profile network pinning failed (refusing unpinned execution): %w", pinErr)
		}
		fmt.Printf("🌐 Profile Network Pinning [%s]: restricted to %d registry domains\n", opts.profile, len(profileAllowedDomains))
		telemetry.Log("exec", fmt.Sprintf("Profile %s pinning active: restricted to %d domains", opts.profile, len(profileAllowedDomains)), "netgate")
		return func() { _ = gov.RevokePinning(ctx, sessionID) }, nil
	}
	return noop, nil
}

func dispatchSandboxExec(
	ctx context.Context,
	opts *execOptions,
	cwd string,
	session workspace.SessionWorkspace,
	effectiveSandboxEnv map[string]string,
	profileAllowedDomains []string,
	useDegradedLocal bool,
	effMemMB, effVCPUs, effTimeoutSec int,
) (string, string, int, error) {
	execCtx := ctx
	if effTimeoutSec > 0 {
		var cancel context.CancelFunc
		execCtx, cancel = context.WithTimeout(ctx, time.Duration(effTimeoutSec)*time.Second)
		defer cancel()
	}

	if opts.engine == "microvm" && !useDegradedLocal {
		return executeInMicroVM(ctx, execCtx, opts, session, effectiveSandboxEnv, effMemMB, effVCPUs, effTimeoutSec)
	}
	if opts.engine == "airlock" {
		fmt.Println("🚀 Delegating Tier-1 Confinement to Airlock Engine...")
		telemetry.Log("exec", "Airlock engine active: sub-15ms zero-VM supervisor execution", "audit")
		var airlockIn *os.File
		if opts.interactive {
			if !pty.IsStdinTerminal() {
				fmt.Fprintln(os.Stderr, "⚠️  Warning: Stdin is not attached to an interactive terminal")
			}
			airlockIn = os.Stdin
		}
		code, err := vmm.ExecuteAirlock(execCtx, vmm.AirlockOpts{
			WorkspaceRoot:  cwd,
			WorkingDir:     session.ShadowDir(),
			Airgap:         opts.airgap,
			Profile:        opts.profile,
			AllowedDomains: profileAllowedDomains,
			Timeout:        time.Duration(effTimeoutSec) * time.Second,
			Interactive:    opts.interactive,
			Stdin:          airlockIn,
			Stdout:         os.Stdout,
			Stderr:         os.Stderr,
		}, opts.cmdArgs)
		return "", "", code, err
	}
	return executeInLocalSandbox(ctx, execCtx, opts, session, effectiveSandboxEnv, effMemMB, effVCPUs, effTimeoutSec)
}

func executeInMicroVM(ctx, execCtx context.Context, opts *execOptions, session workspace.SessionWorkspace, effectiveSandboxEnv map[string]string, effMemMB, effVCPUs, effTimeoutSec int) (string, string, int, error) {
	runner := vmm.NewGuestRunner("")
	guestHandle, err := runner.SpawnGuest(execCtx, vmm.VMConfig{
		ID:             session.ID(),
		VCPU:           effVCPUs,
		MemoryMB:       effMemMB,
		Timeout:        time.Duration(effTimeoutSec) * time.Second,
		WorkspaceMount: session.ShadowDir(),
		Airgap:         opts.airgap,
	})
	if err != nil {
		return "", "", 0, fmt.Errorf("failed to spawn microvm guest: %w", err)
	}
	defer func() { _ = guestHandle.Kill(ctx) }()

	if hb, sbErr := guestHandle.EnableSignalBridge(execCtx); sbErr == nil {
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
		"API_KEY":          "sk-" + "dummy-test-value-0000",
	}
	for k, v := range effectiveSandboxEnv {
		guestEnv[k] = v
	}
	res, err := guestHandle.ExecuteInGuest(execCtx, opts.auditCmdStr, guestEnv)
	if err != nil {
		return "", "", 0, fmt.Errorf("microvm guest execution failed: %w", err)
	}
	return res.Stdout, res.Stderr, res.ExitCode, nil
}

func executeInLocalSandbox(ctx, execCtx context.Context, opts *execOptions, session workspace.SessionWorkspace, effectiveSandboxEnv map[string]string, effMemMB, effVCPUs, effTimeoutSec int) (string, string, int, error) {
	driver := vmm.NewLocalProcessDriver()
	handle, err := driver.SpawnVM(execCtx, vmm.VMConfig{
		ID:                 session.ID(),
		VCPU:               effVCPUs,
		MemoryMB:           effMemMB,
		Timeout:            time.Duration(effTimeoutSec) * time.Second,
		WorkspaceMount:     session.ShadowDir(),
		Airgap:             opts.airgap,
		AllowDegradedLocal: true,
	})
	if err != nil {
		return "", "", 0, fmt.Errorf("failed to initialize degraded local sandbox execution: %w", err)
	}
	defer func() { _ = handle.Kill(ctx) }()

	localEnv := make([]string, 0, len(effectiveSandboxEnv))
	for k, v := range effectiveSandboxEnv {
		localEnv = append(localEnv, k+"="+v)
	}
	if opts.interactive {
		if !pty.IsStdinTerminal() {
			fmt.Fprintln(os.Stderr, "⚠️  Warning: Stdin is not attached to an interactive terminal")
		}
		localH, ok := handle.(interface {
			ExecuteArgvInteractive(ctx context.Context, argv []string, env []string) (int, error)
		})
		if !ok {
			return "", "", 0, fmt.Errorf("unsupported sandbox driver interface for interactive execution")
		}
		code, err := localH.ExecuteArgvInteractive(execCtx, opts.execArgv, localEnv)
		return "", "", code, err
	}
	localH, ok := handle.(interface {
		ExecuteArgvInSandbox(ctx context.Context, argv []string, env []string) (string, string, int, error)
	})
	if !ok {
		return "", "", 0, fmt.Errorf("unsupported sandbox driver interface")
	}
	return localH.ExecuteArgvInSandbox(execCtx, opts.execArgv, localEnv)
}

func renderSanitizedOutput(stdout, stderr string, forwardedEnv map[string]string, activeProxy *proxy.CredentialProxy) {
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

func captureAndApplyDiff(ctx context.Context, opts *execOptions, cwd string, session workspace.SessionWorkspace, cacheMgr *workspace.CacheManager, stagingCfg *workspace.StagingConfig, exitCode int) error {
	diff, err := session.CaptureDiff(ctx)
	if err != nil || (len(diff.FilesAdded) == 0 && len(diff.FilesModified) == 0 && len(diff.FilesDeleted) == 0) {
		return nil
	}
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
	if auditReport, auditErr := diffAuditor.AuditFiles(ctx, session.ShadowDir(), changed); auditErr == nil && len(auditReport.Findings) > 0 {
		fmt.Printf("\n🛡️  Semantic Diff Audit: %d findings detected\n", len(auditReport.Findings))
		for _, f := range auditReport.Findings {
			fmt.Printf("  ⚠️  [%s] %s: %s\n", f.Severity, f.File, f.Description)
			telemetry.LogTripwire("exec", fmt.Sprintf("Diff Audit trap detected: %s (%s)", f.Description, f.File), "169.254.169.254")
		}
	}

	if opts.apply && exitCode == 0 {
		fmt.Println("💾 Applying changes back to host workspace...")
		if opts.forceUnvetted {
			if fa, ok := session.(workspace.ForceApplier); ok {
				if err := fa.ApplyToHostForceUnvetted(ctx); err != nil {
					return fmt.Errorf("failed to apply changes: %w", err)
				}
			} else if err := session.ApplyToHost(ctx); err != nil {
				return fmt.Errorf("failed to apply changes: %w", err)
			}
		} else if err := session.ApplyToHost(ctx); err != nil {
			return fmt.Errorf("apply aborted: %w", err)
		}
		if opts.mountCache && cacheMgr != nil && stagingCfg != nil {
			if userHome, _ := os.UserHomeDir(); userHome != "" {
				_ = cacheMgr.SyncBack(stagingCfg.BaseDir, userHome)
			}
		}
		fmt.Println("✅ Changes successfully applied.")
	} else if !opts.apply {
		fmt.Println("ℹ️  Changes were isolated in shadow workspace and NOT written to host (pass --apply to persist).")
	}
	return nil
}
