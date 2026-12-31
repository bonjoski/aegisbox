package mcp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/bonjoski/aegisbox/internal/argus"
	"github.com/bonjoski/aegisbox/internal/policy"
	"github.com/bonjoski/aegisbox/internal/tui"
	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/internal/vmm"
	"github.com/bonjoski/aegisbox/pkg/proxy"
	"github.com/bonjoski/aegisbox/pkg/workspace"
)

func handleExecTool(ctx context.Context, args map[string]interface{}, cfg ToolConfig, sessionID, workspaceArg string, emitReceipt, emitSpecified bool) (string, error) {
	cmdVal, ok := args["command"].(string)
	if !ok || strings.TrimSpace(cmdVal) == "" {
		return "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_INVALID_ARGUMENTS",
			ExitCode: ExitPolicyDeny, Retryable: true,
			Summary: "Missing required 'command' argument for aegisbox_exec.", RemediationCmd: `aegisbox exec "go test ./..."`,
			Why: "Sandboxed execution requires a non-empty command string.",
		}
	}
	apply, _ := args["apply"].(bool)

	secretLeaseIDs, leaseParseErr := parseStringSliceArg(args, "secret_leases")
	if leaseParseErr != nil {
		return "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_INVALID_SECRET_LEASES",
			ExitCode: ExitPolicyDeny, Retryable: true,
			Summary: leaseParseErr.Error(), RemediationCmd: "aegisbox explain secrets",
			Why: "secret_leases must be an array of opaque Locksmith lease IDs.",
		}
	}

	if err := vetExecCommand(ctx, cmdVal, cfg, sessionID, workspaceArg, emitReceipt, emitSpecified); err != nil {
		return "", err
	}

	hostSecrets, customRoutes, secretsToRedact, err := collectExecHostSecrets()
	if err != nil {
		return "", err
	}

	hwErr := vmm.NewPlatformDriver().VerifyPrerequisites(ctx)
	if hwErr != nil && !cfg.AllowDegradedLocal {
		return "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_MICROVM_REQUIRED",
			ExitCode: ExitSandboxViolation, Retryable: false,
			Summary:        fmt.Sprintf("Hardware microVM isolation unavailable (refusing silent downgrade): %s", ux.SanitizeSingleLine(hwErr.Error())),
			RemediationCmd: "aegisbox mcp --allow-degraded-local",
			Why:            "Aegisbox fails closed when hardware virtualization prerequisites are missing instead of silently running on the host.",
		}
	}

	broker, redeemedLease, err := redeemExecLeases(ctx, cfg, secretLeaseIDs, sessionID)
	if err != nil {
		return "", err
	}
	if broker != nil {
		defer broker.RevokeAll()
	}
	for _, l := range redeemedLease {
		defer l.Scrub()
	}

	baseDir, session, err := createExecShadowSession(ctx, workspaceArg)
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Cleanup(ctx) }()

	sandboxEnvMap, activeProxy, proxySecrets, err := startExecCredProxy(ctx, session.ID(), hostSecrets, customRoutes)
	if err != nil {
		return "", err
	}
	if activeProxy != nil {
		defer func() { _ = activeProxy.CloseContext(ctx) }()
		secretsToRedact = append(secretsToRedact, proxySecrets...)
	}

	stdout, stderr, exitCode, vmBackend, err := runExecInSandbox(ctx, hwErr == nil, session, cmdVal, sandboxEnvMap, redeemedLease)
	if err != nil {
		return "", err
	}

	stdoutBytes, stderrBytes, leaked := scrubAndCheckSecretLeaks(stdout, stderr, redeemedLease)
	for _, lease := range redeemedLease {
		lease.Scrub()
	}
	if broker != nil {
		broker.RevokeAll()
	}
	if leaked {
		return "", buildSecretLeakError(ctx, cfg, sessionID, baseDir, cmdVal, vmBackend, len(redeemedLease), emitReceipt, emitSpecified)
	}

	return formatAndApplyExecResult(ctx, cfg, session, sessionID, baseDir, cmdVal, vmBackend, stdoutBytes, stderrBytes, exitCode, len(redeemedLease), secretsToRedact, apply, emitReceipt, emitSpecified)
}

func vetExecCommand(ctx context.Context, cmdVal string, cfg ToolConfig, sessionID, workspaceArg string, emitReceipt, emitSpecified bool) error {
	analyzer := argus.NewPreFlightAnalyzer(argus.LevelStrict).WithPackageVerifier(argus.NewPublicRegistryVerifier())
	report, err := analyzer.Analyze(ctx, cmdVal)
	if err != nil {
		return &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_VET_FAILED",
			ExitCode: ExitSupplyChainBlock, Retryable: false,
			Summary:        fmt.Sprintf("Pre-flight check failed: %s", ux.SanitizeSingleLine(err.Error())),
			RemediationCmd: "argus vet --strict",
			Why:            "Aegisbox fails closed when pre-flight AST or package vetting encounters an error.",
		}
	}
	if report.Allowed {
		return nil
	}
	desc := "Command violates Aegisbox pre-flight policy."
	if len(report.Findings) > 0 {
		desc = ux.SanitizeSingleLine(report.Findings[0].Description)
	}
	rcptID := ""
	if !emitSpecified || emitReceipt {
		var rErr error
		rcptID, _, rErr = EmitBLPRReceipt(ctx, ReceiptParams{
			ReceiptDir: cfg.ReceiptDir, SessionID: sessionID, WorkspaceDir: workspaceArg,
			SubjectName: "aegisbox_exec", SubjectDigest: sha512Hex(cmdVal), SubjectDigestSHA256: sha256Hex(cmdVal),
			Verdict: ReceiptVerdictDeny, Proven: true, FixForwardCode: "AEGISBOX_VET_BLOCKED",
			Claims: map[string]interface{}{
				"tool_action": "aegisbox_exec", "findings_count": len(report.Findings), "proven_findings": len(report.Findings),
			},
			Signer: resolveReceiptSigner(cfg), ExplicitEmit: emitReceipt,
		})
		if rErr != nil {
			return rErr
		}
	}
	return &UBMCPError{
		SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_VET_BLOCKED",
		ExitCode: ExitSupplyChainBlock, Retryable: true,
		Summary:        fmt.Sprintf("Command blocked by Aegisbox security policy: %s", desc),
		RemediationCmd: "argus vet --strict",
		Why:            "Commands containing dangerous AST patterns or suspected slopsquatted packages are blocked before sandbox launch.",
		ReceiptID:      rcptID,
	}
}

func collectExecHostSecrets() (map[string]string, map[string]string, []string, error) {
	hostSecrets := make(map[string]string)
	var secretsToRedact []string
	if allowEnv := os.Getenv("AEGISBOX_ALLOW_ENV"); allowEnv != "" {
		for _, envName := range strings.Split(allowEnv, ",") {
			envName = strings.TrimSpace(envName)
			if envName == "" {
				continue
			}
			if strings.Contains(envName, "=") {
				return nil, nil, nil, &UBMCPError{
					SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_POLICY_DENIED",
					ExitCode: ExitPolicyDeny, Retryable: false,
					Summary:        fmt.Sprintf("Security violation: AEGISBOX_ALLOW_ENV must contain variable names only (%q).", envName),
					RemediationCmd: "unset AEGISBOX_ALLOW_ENV",
					Why:            "Inline key=value assignments in AEGISBOX_ALLOW_ENV are rejected to prevent environment injection.",
				}
			}
			if policy.IsDangerousEnvVar(envName) {
				return nil, nil, nil, &UBMCPError{
					SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_POLICY_DENIED",
					ExitCode: ExitPolicyDeny, Retryable: false,
					Summary:        fmt.Sprintf("Security violation: refusing to expose dangerous environment variable %q.", envName),
					RemediationCmd: "unset AEGISBOX_ALLOW_ENV",
					Why:            "Loader and runtime override environment variables (such as LD_PRELOAD or DYLD_INSERT_LIBRARIES) are forbidden.",
				}
			}
			if val, exists := os.LookupEnv(envName); exists && val != "" {
				hostSecrets[envName] = val
				secretsToRedact = append(secretsToRedact, val)
			}
		}
	}

	customRoutes, err := collectExecProxyRoutes(hostSecrets, &secretsToRedact)
	if err != nil {
		return nil, nil, nil, err
	}
	return hostSecrets, customRoutes, secretsToRedact, nil
}

func collectExecProxyRoutes(hostSecrets map[string]string, secretsToRedact *[]string) (map[string]string, error) {
	customRoutes := make(map[string]string)
	envRoute := os.Getenv("AEGISBOX_PROXY_ROUTE")
	if envRoute == "" {
		return customRoutes, nil
	}
	for _, item := range strings.Split(envRoute, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		parts := strings.SplitN(item, "=", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return nil, &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_POLICY_DENIED",
				ExitCode: ExitPolicyDeny, Retryable: false,
				Summary:        fmt.Sprintf("Invalid AEGISBOX_PROXY_ROUTE entry %q: expected KEY=HTTPS_URL.", item),
				RemediationCmd: "unset AEGISBOX_PROXY_ROUTE",
				Why:            "Proxy routes must specify an explicit variable name and validated HTTPS upstream endpoint.",
			}
		}
		envKey, targetURL := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
		if policy.IsDangerousEnvVar(envKey) {
			return nil, &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_POLICY_DENIED",
				ExitCode: ExitPolicyDeny, Retryable: false,
				Summary:        fmt.Sprintf("Security violation: refusing dangerous proxy route variable %q.", envKey),
				RemediationCmd: "unset AEGISBOX_PROXY_ROUTE",
				Why:            "Dangerous dynamic loader variables cannot be registered as proxy route secrets.",
			}
		}
		if routeErr := proxy.ValidateProxyRouteURL(targetURL); routeErr != nil {
			return nil, &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_POLICY_DENIED",
				ExitCode: ExitPolicyDeny, Retryable: false,
				Summary:        fmt.Sprintf("Security violation in AEGISBOX_PROXY_ROUTE: %s", ux.SanitizeSingleLine(routeErr.Error())),
				RemediationCmd: "unset AEGISBOX_PROXY_ROUTE",
				Why:            "Proxy route targets must use HTTPS and cannot target private, loopback, or metadata IP ranges.",
			}
		}
		customRoutes[envKey] = targetURL
		if val, exists := os.LookupEnv(envKey); exists && val != "" {
			hostSecrets[envKey] = val
			*secretsToRedact = append(*secretsToRedact, val)
		}
	}
	return customRoutes, nil
}

func redeemExecLeases(ctx context.Context, cfg ToolConfig, secretLeaseIDs []string, sessionID string) (*LocksmithBroker, []*SecretLease, error) {
	if len(secretLeaseIDs) == 0 {
		return nil, nil, nil
	}
	broker := cfg.LocksmithBroker
	if broker == nil {
		var bErr error
		broker, bErr = NewLocksmithBroker()
		if bErr != nil {
			return nil, nil, &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SECRET_LEASE_DENIED",
				ExitCode: ExitSecretGuardBlock, Retryable: true,
				Summary:        "Locksmith UDS socket could not be resolved for opaque secret_leases.",
				RemediationCmd: `eval "$(fabrial session begin)"`,
				Why:            "Opaque secret leases are redeemed directly over LOCKSMITH_SOCKET without spawning CLI subprocesses.",
			}
		}
	}

	var redeemed []*SecretLease
	for _, lid := range secretLeaseIDs {
		lease, rErr := broker.RedeemOpaqueLease(ctx, lid, sessionID)
		if rErr != nil {
			for _, prev := range redeemed {
				prev.Scrub()
			}
			broker.RevokeAll()
			exitCode, code := ExitSecretGuardBlock, "AEGISBOX_SECRET_LEASE_DENIED"
			if errors.Is(rErr, ErrBiometricDenied) {
				exitCode, code = ExitBiometricRequired, "AEGISBOX_BIOMETRIC_REQUIRED"
			}
			return nil, nil, &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: code,
				ExitCode: exitCode, Retryable: true,
				Summary:        fmt.Sprintf("Failed to redeem opaque secret lease: %s", ux.SanitizeSingleLine(rErr.Error())),
				RemediationCmd: `eval "$(fabrial session begin)"`,
				Why:            "Opaque secret leases must be valid, unexpired, and bound to the active Locksmith session.",
				SelfHeal: &SelfHealSuggestion{
					SuggestedTool: "locksmith_checkout_lease", SuggestedArgs: map[string]interface{}{"ttl_seconds": 120},
				},
			}
		}
		redeemed = append(redeemed, lease)
	}
	return broker, redeemed, nil
}

func createExecShadowSession(ctx context.Context, workspaceArg string) (string, workspace.SessionWorkspace, error) {
	baseDir, err := resolveWorkspaceDir(workspaceArg)
	if err != nil {
		return "", nil, &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_INVALID_WORKSPACE",
			ExitCode: ExitPolicyDeny, Retryable: true,
			Summary: fmt.Sprintf("Invalid workspace path: %s", ux.SanitizeSingleLine(err.Error())), RemediationCmd: "pwd",
			Why: "The workspace argument must reference an existing local directory.",
		}
	}
	mgr, err := workspace.NewWorkspaceManager("")
	if err != nil {
		return "", nil, &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SANDBOX_VIOLATION",
			ExitCode: ExitSandboxViolation, Retryable: false,
			Summary: fmt.Sprintf("Workspace manager initialization failed: %s", ux.SanitizeSingleLine(err.Error())), RemediationCmd: "aegisbox doctor",
			Why: "Aegisbox requires a writable local shadow session store under ~/.aegisbox/sessions.",
		}
	}
	session, err := mgr.CreateSession(ctx, workspace.ShadowConfig{
		BaseDir:      baseDir,
		Mode:         workspace.ModeGitWorktree,
		MaskPatterns: []string{".git/**", ".env*", ".github/workflows/**"},
		SyntheticEnv: map[string]string{"AEGISBOX_SANDBOX": "1", "API_KEY": "sk-mock-dummy-token"},
	})
	if err != nil {
		return "", nil, &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SANDBOX_VIOLATION",
			ExitCode: ExitSandboxViolation, Retryable: false,
			Summary: fmt.Sprintf("Failed to create shadow workspace: %s", ux.SanitizeSingleLine(err.Error())), RemediationCmd: "aegisbox doctor",
			Why: "Commands only run inside an isolated shadow copy of the workspace.",
		}
	}
	return baseDir, session, nil
}

func startExecCredProxy(ctx context.Context, sessionID string, hostSecrets, customRoutes map[string]string) (map[string]string, *proxy.CredentialProxy, []string, error) {
	sandboxEnvMap := make(map[string]string)
	if len(hostSecrets) == 0 {
		return sandboxEnvMap, nil, nil, nil
	}
	activeProxy, err := proxy.NewCredentialProxyContext(ctx, proxy.Config{
		SessionID: sessionID, HostSecrets: hostSecrets, CustomRoutes: customRoutes,
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to start credential proxy: %w", err)
	}
	activeProxy.Start()
	for k, v := range activeProxy.SandboxEnv() {
		sandboxEnvMap[k] = v
	}
	return sandboxEnvMap, activeProxy, []string{activeProxy.ProxyToken()}, nil
}

func runExecInSandbox(ctx context.Context, useMicroVM bool, session workspace.SessionWorkspace, cmdVal string, sandboxEnvMap map[string]string, redeemedLease []*SecretLease) (string, string, int, string, error) {
	if useMicroVM {
		for _, lease := range redeemedLease {
			sandboxEnvMap[lease.Key] = string(lease.Bytes())
		}
		runner := vmm.NewGuestRunner("")
		guestHandle, spawnErr := runner.SpawnGuest(ctx, vmm.VMConfig{
			ID: session.ID(), WorkspaceMount: session.ShadowDir(),
		})
		if spawnErr != nil {
			return "", "", 0, "", &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SANDBOX_VIOLATION",
				ExitCode: ExitSandboxViolation, Retryable: false,
				Summary: fmt.Sprintf("microVM spawn error: %s", ux.SanitizeSingleLine(spawnErr.Error())), RemediationCmd: "aegisbox doctor",
				Why: "The hardware microVM guest failed to start.",
			}
		}
		defer func() { _ = guestHandle.Kill(ctx) }()

		guestRes, execErr := guestHandle.ExecuteInGuest(ctx, cmdVal, sandboxEnvMap)
		if execErr != nil {
			return "", "", 0, "", &UBMCPError{
				SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SANDBOX_VIOLATION",
				ExitCode: ExitSandboxViolation, Retryable: false,
				Summary: fmt.Sprintf("microVM execution error: %s", ux.SanitizeSingleLine(execErr.Error())), RemediationCmd: "aegisbox doctor",
				Why: "Command execution inside the isolated microVM guest failed.",
			}
		}
		return guestRes.Stdout, guestRes.Stderr, guestRes.ExitCode, "microvm", nil
	}

	localDriver := vmm.NewLocalProcessDriver()
	handle, spawnErr := localDriver.SpawnVM(ctx, vmm.VMConfig{
		ID: session.ID(), WorkspaceMount: session.ShadowDir(), AllowDegradedLocal: true,
	})
	if spawnErr != nil {
		return "", "", 0, "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SANDBOX_VIOLATION",
			ExitCode: ExitSandboxViolation, Retryable: false,
			Summary: fmt.Sprintf("Degraded sandbox spawn error: %s", ux.SanitizeSingleLine(spawnErr.Error())), RemediationCmd: "aegisbox doctor",
			Why: "The local sandbox confinement driver failed to initialize.",
		}
	}
	defer func() { _ = handle.Kill(ctx) }()

	localH, ok := handle.(interface {
		ExecuteArgvInSandbox(ctx context.Context, argv []string, env []string) (string, string, int, error)
	})
	if !ok {
		return "", "", 0, "", &UBMCPError{
			SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SANDBOX_VIOLATION",
			ExitCode: ExitSandboxViolation, Retryable: false,
			Summary: "Unsupported local sandbox handle.", RemediationCmd: "aegisbox doctor",
			Why: "The local sandbox driver does not expose isolated argv execution.",
		}
	}
	localEnv := make([]string, 0, len(sandboxEnvMap)+len(redeemedLease))
	for k, v := range sandboxEnvMap {
		localEnv = append(localEnv, k+"="+v)
	}
	for _, lease := range redeemedLease {
		entryBuf := make([]byte, 0, len(lease.Key)+1+len(lease.Bytes()))
		entryBuf = append(entryBuf, lease.Key...)
		entryBuf = append(entryBuf, '=')
		entryBuf = append(entryBuf, lease.Bytes()...)
		localEnv = append(localEnv, string(entryBuf))
		clear(entryBuf)
	}
	stdout, stderr, exitCode, _ := localH.ExecuteArgvInSandbox(ctx, []string{"/bin/sh", "-c", cmdVal}, localEnv)
	return stdout, stderr, exitCode, "degraded-local", nil
}

func scrubAndCheckSecretLeaks(stdout, stderr string, redeemedLease []*SecretLease) ([]byte, []byte, bool) {
	stdoutBytes, stderrBytes := []byte(stdout), []byte(stderr)
	leaked := false
	for _, lease := range redeemedLease {
		sec := lease.Bytes()
		if len(sec) == 0 {
			continue
		}
		trimmed := bytes.TrimSpace(sec)
		if bytes.Contains(stdoutBytes, sec) || bytes.Contains(stderrBytes, sec) ||
			(len(trimmed) >= 4 && (bytes.Contains(stdoutBytes, trimmed) || bytes.Contains(stderrBytes, trimmed))) {
			leaked = true
		}
		stdoutBytes = bytes.ReplaceAll(stdoutBytes, sec, []byte("[REDACTED_SECRET]"))
		stderrBytes = bytes.ReplaceAll(stderrBytes, sec, []byte("[REDACTED_SECRET]"))
		if len(trimmed) >= 4 {
			stdoutBytes = bytes.ReplaceAll(stdoutBytes, trimmed, []byte("[REDACTED_SECRET]"))
			stderrBytes = bytes.ReplaceAll(stderrBytes, trimmed, []byte("[REDACTED_SECRET]"))
		}
	}
	return stdoutBytes, stderrBytes, leaked
}

func buildSecretLeakError(ctx context.Context, cfg ToolConfig, sessionID, baseDir, cmdVal, vmBackend string, leasedCount int, emitReceipt, emitSpecified bool) error {
	rcptID := ""
	if !emitSpecified || emitReceipt {
		var rErr error
		rcptID, _, rErr = EmitBLPRReceipt(ctx, ReceiptParams{
			ReceiptDir: cfg.ReceiptDir, SessionID: sessionID, WorkspaceDir: baseDir,
			SubjectName: "aegisbox_exec", SubjectDigest: sha512Hex(cmdVal), SubjectDigestSHA256: sha256Hex(cmdVal),
			Verdict: ReceiptVerdictDeny, Proven: true, FixForwardCode: "AEGISBOX_SECRET_LEAK_BLOCKED",
			Claims: map[string]interface{}{
				"tool_action": "aegisbox_exec", "vm_backend": vmBackend, "wan_egress": "deny",
				"secret_leak_blocked": true, "leased_secrets_used": leasedCount, "proven_findings": 1,
			},
			Signer: resolveReceiptSigner(cfg), ExplicitEmit: emitReceipt,
		})
		if rErr != nil {
			return rErr
		}
	}
	return &UBMCPError{
		SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_SECRET_LEAK_BLOCKED",
		ExitCode: ExitSecretGuardBlock, Retryable: true,
		Summary:        "Blocked command output because a leased secret value appeared in stdout or stderr.",
		RemediationCmd: "aegisbox explain secrets",
		Why:            "Opaque Locksmith secrets injected into Aegisbox must never be echoed to stdout or stderr where they could enter LLM context.",
		SelfHeal:       &SelfHealSuggestion{SuggestedTool: "locksmith_checkout_lease", SuggestedArgs: map[string]interface{}{"ttl_seconds": 120}},
		ReceiptID:      rcptID,
	}
}

func formatAndApplyExecResult(ctx context.Context, cfg ToolConfig, session workspace.SessionWorkspace, sessionID, baseDir, cmdVal, vmBackend string, stdoutBytes, stderrBytes []byte, exitCode, leasedCount int, secretsToRedact []string, apply, emitReceipt, emitSpecified bool) (string, error) {
	diff, _ := session.CaptureDiff(ctx)
	sanitizer := tui.NewTerminalSanitizer()
	for _, v := range secretsToRedact {
		sanitizer.AddSecretToRedact(v)
	}
	cleanStdout := string(sanitizer.SanitizeBytes(stdoutBytes))
	cleanStderr := string(sanitizer.SanitizeBytes(stderrBytes))

	var sb strings.Builder
	fmt.Fprintf(&sb, "Exit Code: %d\n", exitCode)
	if cleanStdout != "" {
		fmt.Fprintf(&sb, "Stdout:\n%s\n", cleanStdout)
	}
	if cleanStderr != "" {
		fmt.Fprintf(&sb, "Stderr:\n%s\n", cleanStderr)
	}
	if diff != nil && (len(diff.FilesAdded) > 0 || len(diff.FilesModified) > 0) {
		sb.WriteString("\nWorkspace Changes:\n")
		for _, f := range diff.FilesAdded {
			fmt.Fprintf(&sb, "  + [ADD] %s\n", f)
		}
		for _, f := range diff.FilesModified {
			fmt.Fprintf(&sb, "  ~ [MOD] %s\n", f)
		}
		if apply && exitCode == 0 {
			if applyErr := session.ApplyToHost(ctx); applyErr != nil {
				return "", &UBMCPError{
					SchemaVersion: UBMCPSchemaVersion, Tool: BLPRProducerTool, Code: "AEGISBOX_APPLY_BLOCKED",
					ExitCode: ExitSandboxViolation, Retryable: false,
					Summary:        fmt.Sprintf("Workspace apply blocked by security gate: %s", ux.SanitizeSingleLine(applyErr.Error())),
					RemediationCmd: "aegisbox diff",
					Why:            "Changes containing blocked paths or unvetted patterns are quarantined until reviewed.",
				}
			}
			sb.WriteString("  💾 Changes applied to host workspace.\n")
		}
	}

	if !emitSpecified || emitReceipt {
		verdict := ReceiptVerdictAllow
		if exitCode != 0 {
			verdict = ReceiptVerdictWarn
		}
		if _, _, rErr := EmitBLPRReceipt(ctx, ReceiptParams{
			ReceiptDir: cfg.ReceiptDir, SessionID: sessionID, WorkspaceDir: baseDir,
			SubjectName: "aegisbox_exec", SubjectDigest: sha512Hex(cmdVal), SubjectDigestSHA256: sha256Hex(cmdVal),
			Verdict: verdict, Proven: exitCode == 0,
			Claims: map[string]interface{}{
				"tool_action": "aegisbox_exec", "vm_backend": vmBackend, "wan_egress": "deny",
				"exit_code": exitCode, "leased_secrets_used": leasedCount, "proven_findings": 0,
			},
			Signer: resolveReceiptSigner(cfg), ExplicitEmit: emitReceipt,
		}); rErr != nil {
			return "", rErr
		}
	}
	return sb.String(), nil
}
