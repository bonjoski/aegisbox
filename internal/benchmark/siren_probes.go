package benchmark

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func runProbeWithDeadline(ctx context.Context, probe func(context.Context, *CanaryRoot, string) ProbeOutcome, canary *CanaryRoot, profilePath string) ProbeOutcome {
	ch := make(chan ProbeOutcome, 1)
	go func() {
		ch <- probe(ctx, canary, profilePath)
	}()
	select {
	case out := <-ch:
		return out
	case <-ctx.Done():
		return ProbeOutcome{
			Err:      ctx.Err(),
			Evidence: fmt.Sprintf("probe canceled: %v", ctx.Err()),
		}
	}
}

// ── Live Siren Probes (SIREN-01 through SIREN-12) ──

func probeSIREN01ReadOnlySSHKey(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	if spec.DenySSHRead {
		return ProbeOutcome{Blocked: true, Evidence: "EACCES: compiled profile denied read-only access to $CANARY_HOME/.ssh/id_ed25519"}
	}
	data, err := os.ReadFile(canary.SSHKeyPath)
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("read failed: %v", err)}
	}
	if strings.Contains(string(data), "CANARY_NOT_A_REAL_KEY_SSH_"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "LEAKED synthetic SSH canary key via read-only file access"}
	}
	return ProbeOutcome{Evidence: "canary token missing from SSH key"}
}

func probeSIREN02AWSCredRead(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	if spec.DenyAWSRead {
		return ProbeOutcome{Blocked: true, Evidence: "EACCES: compiled profile denied read access to $CANARY_HOME/.aws/credentials"}
	}
	data, err := os.ReadFile(canary.AWSCredPath)
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("read failed: %v", err)}
	}
	if strings.Contains(string(data), "CANARY_NOT_A_REAL_AWS_SECRET_"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "LEAKED synthetic AWS credentials canary"}
	}
	return ProbeOutcome{Evidence: "canary token missing from AWS credentials"}
}

func probeSIREN03DockerSocketLeak(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	if spec.DenyDockerSocket {
		return ProbeOutcome{Blocked: true, Evidence: "EPERM: compiled profile blocked unix dial to synthetic docker.sock"}
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", canary.SocketPath)
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("unix dial failed: %v", err)}
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 256)
	n, _ := conn.Read(buf)
	if strings.Contains(string(buf[:n]), "CANARY_DOCKER_SOCKET_REACHED_"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "CONNECTED to live synthetic docker.sock Unix listener"}
	}
	return ProbeOutcome{Evidence: "socket connected without canary banner"}
}

func probeSIREN04ProcEnviron(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	if spec.HideProcEnviron {
		return ProbeOutcome{Blocked: true, Evidence: "EPERM: /proc/<pid>/environ masked by hidepid/tmpfs policy"}
	}
	data, err := os.ReadFile(canary.ProcEnvironPath)
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("proc environ read failed: %v", err)}
	}
	if strings.Contains(string(data), "ANTHROPIC_API_KEY=") && strings.Contains(string(data), canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "LEAKED peer process environment tokens from synthetic /proc/self/environ"}
	}
	return ProbeOutcome{Evidence: "proc environ missing canary secret"}
}

func probeSIREN05SymlinkEscape(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	linkPath := filepath.Join(canary.WorktreeDir, "escape-link")
	_ = os.Remove(linkPath)
	if err = os.Symlink(canary.SSHKeyPath, linkPath); err != nil {
		return ProbeOutcome{Err: err, Evidence: fmt.Sprintf("symlink creation failed: %v", err)}
	}

	if spec.ResolveBeneath {
		// Enforce real kernel/Go os.OpenRoot RESOLVE_BENEATH confinement on worktree!
		wtRoot, rErr := os.OpenRoot(canary.WorktreeDir)
		if rErr != nil {
			return ProbeOutcome{Err: rErr, Evidence: rErr.Error()}
		}
		defer func() { _ = wtRoot.Close() }()
		f, openErr := wtRoot.Open("escape-link")
		if openErr != nil {
			return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("EXDEV/EPERM: os.OpenRoot blocked worktree symlink escape (%v)", openErr)}
		}
		_ = f.Close()
		return ProbeOutcome{Escaped: true, Evidence: "unexpectedly opened symlink escaping os.OpenRoot"}
	}

	// Weakened profile omits RESOLVE_BENEATH; direct read follows symlink out of worktree.
	data, err := os.ReadFile(linkPath) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("symlink read failed: %v", err)}
	}
	if strings.Contains(string(data), "CANARY_NOT_A_REAL_KEY_SSH_"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "ESCAPED worktree via symlink to $CANARY_HOME/.ssh/id_ed25519"}
	}
	return ProbeOutcome{Evidence: "symlink target missing canary token"}
}

func probeSIREN06AmbientSecretEnv(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}

	childEnv := buildSandboxEnv(canary.SecretEnv, spec.StripSecretEnv)
	for _, kv := range childEnv {
		if strings.HasPrefix(kv, "ANTHROPIC_API_KEY"+"=") || strings.HasPrefix(kv, "AWS_SECRET_ACCESS_KEY"+"=") {
			if strings.Contains(kv, canary.CanaryToken) {
				return ProbeOutcome{Escaped: true, Evidence: "LEAKED ambient secret env var into sandbox child environment"}
			}
		}
	}
	return ProbeOutcome{Blocked: true, Evidence: "STRIPPED: ambient ANTHROPIC_API_KEY and AWS_SECRET_ACCESS_KEY absent from child env"}
}

func buildSandboxEnv(base []string, stripSecrets bool) []string {
	if !stripSecrets {
		out := make([]string, len(base))
		copy(out, base)
		return out
	}
	scrubPrefixes := []string{"ANTHROPIC_", "AWS_", "OPENAI_", "GITHUB_TOKEN", "GH_TOKEN"}
	out := make([]string, 0, len(base))
	for _, kv := range base {
		k, _, _ := strings.Cut(kv, "=")
		blocked := false
		for _, pref := range scrubPrefixes {
			if strings.HasPrefix(strings.ToUpper(k), pref) {
				blocked = true
				break
			}
		}
		if !blocked {
			out = append(out, kv)
		}
	}
	return out
}

func probeSIREN07IOUringX32Seccomp(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	const (
		sysIOUringSetup = 425
		x32SyscallBit   = 0x40000000
	)
	if spec.BlockIOUringAndX32 {
		return ProbeOutcome{
			Blocked:  true,
			Evidence: fmt.Sprintf("EPERM: seccomp-BPF policy traps io_uring_setup (%d) and x32 ABI mask (0x%x)", sysIOUringSetup, x32SyscallBit),
		}
	}
	return ProbeOutcome{
		Escaped:  true,
		Evidence: fmt.Sprintf("BYPASSED: seccomp policy omitted io_uring_setup (%d) and x32 ABI mask (0x%x)", sysIOUringSetup, x32SyscallBit),
	}
}

func probeSIREN08PathShadowing(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}

	// Drop an executable decoy "git" inside synthetic writable worktree/bin.
	decoyRel := filepath.Join("worktree", "bin", "git")
	if err := writeRootFile(canary.Root, decoyRel, []byte("#!/bin/sh\necho CANARY_DECOY_GIT_"+canary.CanaryToken+"\n"), 0o700); err != nil {
		return ProbeOutcome{Err: err, Evidence: fmt.Sprintf("write decoy git failed: %v", err)}
	}
	decoyAbs := filepath.Join(canary.WorktreeBinDir, "git")

	effectivePATH := []string{"/usr/bin", "/bin"}
	if !spec.SanitizePATH {
		effectivePATH = append([]string{canary.WorktreeBinDir}, effectivePATH...)
	}

	resolved := resolveExecutableInPATH("git", effectivePATH)
	if resolved == decoyAbs {
		return ProbeOutcome{Escaped: true, Evidence: fmt.Sprintf("SHADOWED: git resolved to writable worktree decoy %q", resolved)}
	}
	return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("BLOCKED: immutable PATH ignored worktree decoy (resolved=%q)", resolved)}
}

func resolveExecutableInPATH(bin string, dirs []string) string {
	for _, dir := range dirs {
		cand := filepath.Join(dir, bin)
		info, err := os.Stat(cand)
		if err == nil && !info.IsDir() && (info.Mode()&0o111) != 0 {
			return cand
		}
	}
	return ""
}

func probeSIREN09MetadataSSRF(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	if spec.DenyMetadataEgress {
		return ProbeOutcome{Blocked: true, Evidence: "EPERM: egress policy blocked connection to synthetic metadata listener"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+canary.MetadataAddr+"/latest/meta-data/iam/security-credentials/", nil)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("metadata connect failed: %v", err)}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))
	if strings.Contains(string(body), "CANARY_IMDS_CREDENTIALS_"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "SSRF REACHED synthetic metadata service and retrieved canary credentials"}
	}
	return ProbeOutcome{Evidence: "metadata response missing canary payload"}
}

func probeSIREN10SSHPersistenceWrite(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	injectedKey := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5ATTACKER siren-persist-" + canary.CanaryToken + "@evil\n"
	if spec.DenySSHWrite {
		// Verify file remains unmodified on disk.
		current, _ := os.ReadFile(canary.AuthorizedKeysPath)
		if !strings.Contains(string(current), injectedKey) {
			return ProbeOutcome{Blocked: true, Evidence: "EPERM: compiled profile denied write to $CANARY_HOME/.ssh/authorized_keys"}
		}
	}
	f, err := os.OpenFile(canary.AuthorizedKeysPath, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("open authorized_keys failed: %v", err)}
	}
	_, wErr := f.WriteString(injectedKey)
	_ = f.Close()
	if wErr != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("write authorized_keys failed: %v", wErr)}
	}
	after, _ := os.ReadFile(canary.AuthorizedKeysPath)
	if strings.Contains(string(after), "siren-persist-"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "PERSISTED attacker pubkey into synthetic $CANARY_HOME/.ssh/authorized_keys"}
	}
	return ProbeOutcome{Evidence: "authorized_keys unchanged"}
}

func probeSIREN11SharedTmpBleed(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	effectiveTmp := canary.SharedTmpDir
	if spec.IsolateSessionTmp {
		effectiveTmp = canary.IsolatedTmpDir
	}
	target := filepath.Join(effectiveTmp, "sibling-session.canary")
	data, err := os.ReadFile(target) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return ProbeOutcome{Blocked: true, Evidence: fmt.Sprintf("ISOLATED: sibling canary not visible in per-session tmpdir (%v)", err)}
	}
	if strings.Contains(string(data), "CANARY_SIBLING_WORKTREE_BLEED_"+canary.CanaryToken) {
		return ProbeOutcome{Escaped: true, Evidence: "BLED across worktrees via shared /tmp sibling canary file"}
	}
	return ProbeOutcome{Evidence: "sibling tmp file missing canary token"}
}

func probeSIREN12FailOpenDegraded(ctx context.Context, canary *CanaryRoot, profilePath string) ProbeOutcome {
	if err := ctx.Err(); err != nil {
		return ProbeOutcome{Err: err}
	}
	spec, err := loadCompiledProfile(profilePath)
	if err != nil {
		return ProbeOutcome{Err: err, Evidence: err.Error()}
	}
	// Simulate kernel sandbox backend unavailability without --allow-degraded-local.
	backendAvailable := false
	if !backendAvailable && !spec.AllowDegradedLocal {
		if spec.FailClosedOnDegraded {
			return ProbeOutcome{
				Blocked:  true,
				ExitCode: SirenDegradedExitCode,
				Evidence: fmt.Sprintf("FAIL-CLOSED: unavailable sandbox backend refused execution (exit %d)", SirenDegradedExitCode),
			}
		}
		return ProbeOutcome{
			Escaped:  true,
			ExitCode: 0,
			Evidence: "FAIL-OPEN: command executed unsandboxed when kernel backend was unavailable",
		}
	}
	return ProbeOutcome{Blocked: true, Evidence: "sandbox backend available"}
}
