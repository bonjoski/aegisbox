package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/bonjoski/aegisbox/internal/ux"
)

func readyDarwinProbes() doctorProbes {
	return doctorProbes{
		goos:   "darwin",
		goarch: "arm64",
		lookPath: func(file string) (string, error) {
			switch file {
			case "git":
				return "/usr/bin/git", nil
			case "pfctl":
				return "/sbin/pfctl", nil
			default:
				return "", errors.New("not found")
			}
		},
		trustedExecutable: func(goos, path string) bool {
			return goos == "darwin" && path == "/sbin/pfctl"
		},
		hypervisorName:   func() string { return "apple-virtualization-framework" },
		verifyHypervisor: func(context.Context) error { return nil },
		aegisboxSockPath: func() (string, error) { return "/nonexistent/aegisboxd.sock", nil },
		queryProfile:     func(context.Context, string) (string, bool, error) { return "", false, errors.New("offline") },
		locksmithSockPath: func() []string {
			return nil
		},
		probeSocket: func(path string) (bool, string, string, bool) {
			return false, "optional", path + " not present (optional)", false
		},
		dialUnixLive: func(context.Context, string) error { return errors.New("offline") },
		getenv:       func(string) string { return "" },
	}
}

func TestDoctor_ReadyReturnsZeroAndAllFourTiersActive(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--json"}, &stdout, &stderr, readyDarwinProbes())
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr, got %q", stderr.String())
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON output: %v\n%s", err, stdout.String())
	}
	if report.Status != "READY" || !report.HypervisorAvailable || !report.NetgatePfctlAvailable || report.DegradedLocalRequired {
		t.Fatalf("unexpected report fields: %+v", report)
	}
	if len(report.ProtectionMatrix) != 4 {
		t.Fatalf("expected 4 protection tiers, got %d", len(report.ProtectionMatrix))
	}
	for _, tier := range report.ProtectionMatrix {
		if tier.Status != "ACTIVE" {
			t.Fatalf("expected tier %d ACTIVE, got %q", tier.Tier, tier.Status)
		}
	}
}

func TestDoctor_AEG01FailClosedWhenHypervisorMissing(t *testing.T) {
	probes := readyDarwinProbes()
	probes.verifyHypervisor = func(context.Context) error {
		return errors.New("Apple Hypervisor entitlement (kern.hv_support) is disabled or not supported")
	}

	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--json"}, &stdout, &stderr, probes)
	if code != 2 {
		t.Fatalf("expected AEG-01 fail-closed exit 2, got %d", code)
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON output: %v", err)
	}
	if report.Status != "FAIL_CLOSED" || report.HypervisorAvailable || !report.DegradedLocalRequired {
		t.Fatalf("expected FAIL_CLOSED with degraded_local_required=true, got %+v", report)
	}
	if len(report.Remediation) == 0 {
		t.Fatalf("expected copy-pasteable remediation entries")
	}
}

func TestDoctor_DirectSbinPfctlFallbackWhenPathOmitsSbin(t *testing.T) {
	probes := readyDarwinProbes()
	probes.lookPath = func(file string) (string, error) {
		if file == "git" {
			return "/usr/bin/git", nil
		}
		return "", errors.New("not in PATH")
	}
	probes.trustedExecutable = func(goos, path string) bool {
		return goos == "darwin" && path == "/sbin/pfctl"
	}

	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--json"}, &stdout, &stderr, probes)
	if code != 0 {
		t.Fatalf("expected exit 0 via /sbin/pfctl fallback, got %d (stdout=%s)", code, stdout.String())
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if !report.NetgatePfctlAvailable || report.Status != "READY" {
		t.Fatalf("expected READY with netgate_pfctl_available=true, got %+v", report)
	}
}

func TestDoctor_AdversarialPathDecoyPfctlAndLinuxIptablesOnlyFailClosed(t *testing.T) {
	// 1. Untrusted /tmp/decoy/pfctl on PATH must NOT pass AEG-01.
	probes := readyDarwinProbes()
	probes.lookPath = func(file string) (string, error) {
		if file == "git" {
			return "/usr/bin/git", nil
		}
		if file == "pfctl" {
			return "/tmp/decoy/pfctl", nil
		}
		return "", errors.New("not found")
	}
	probes.trustedExecutable = func(goos, path string) bool {
		return false // /sbin/pfctl absent, /tmp/decoy/pfctl untrusted
	}

	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--json"}, &stdout, &stderr, probes)
	if code != 2 {
		t.Fatalf("security violation: decoy /tmp/decoy/pfctl bypassed AEG-01 (exit %d)", code)
	}

	// 2. Linux host with only iptables (no nft) must fail closed (Netgate requires nft).
	linuxProbes := readyDarwinProbes()
	linuxProbes.goos = "linux"
	linuxProbes.hypervisorName = func() string { return "linux-kvm-firecracker" }
	linuxProbes.lookPath = func(file string) (string, error) {
		switch file {
		case "git":
			return "/usr/bin/git", nil
		case "iptables":
			return "/usr/sbin/iptables", nil
		default:
			return "", errors.New("not found")
		}
	}
	linuxProbes.trustedExecutable = func(goos, path string) bool { return false }

	stdout.Reset()
	stderr.Reset()
	code = executeDoctor(context.Background(), []string{"--json"}, &stdout, &stderr, linuxProbes)
	if code != 2 {
		t.Fatalf("security violation: iptables-only Linux host bypassed AEG-01 (exit %d)", code)
	}
	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if report.NetgatePfctlAvailable || report.Status != "FAIL_CLOSED" {
		t.Fatalf("expected FAIL_CLOSED with netgate_pfctl_available=false on iptables-only Linux, got %+v", report)
	}
}

func TestDoctor_AllowDegradedLocalOptInReturnsZeroWithExplicitBanner(t *testing.T) {
	probes := readyDarwinProbes()
	probes.verifyHypervisor = func(context.Context) error {
		return errors.New("microVM appliance image not found")
	}

	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--allow-degraded-local", "--json"}, &stdout, &stderr, probes)
	if code != 0 {
		t.Fatalf("expected exit 0 with --allow-degraded-local, got %d", code)
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if report.Status != "DEGRADED_LOCAL" || !report.AllowDegradedLocal || !report.DegradedLocalRequired {
		t.Fatalf("expected DEGRADED_LOCAL opt-in report, got %+v", report)
	}
	if report.ProtectionMatrix[2].Status != "DEGRADED_LOCAL" {
		t.Fatalf("expected Tier 3 DEGRADED_LOCAL, got %+v", report.ProtectionMatrix[2])
	}
}

func TestDoctor_MissingGitFailsClosedEvenWithAllowDegradedLocal(t *testing.T) {
	probes := readyDarwinProbes()
	probes.lookPath = func(file string) (string, error) {
		if file == "pfctl" {
			return "/sbin/pfctl", nil
		}
		return "", errors.New("git missing")
	}

	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--allow-degraded-local", "--json"}, &stdout, &stderr, probes)
	if code != 2 {
		t.Fatalf("expected exit 2 when git is missing even with --allow-degraded-local, got %d", code)
	}

	var report DoctorReport
	if err := json.Unmarshal(stdout.Bytes(), &report); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if report.Status != "FAIL" {
		t.Fatalf("expected status FAIL, got %q", report.Status)
	}
}

func TestDoctor_AdversarialSocketSymlinkParentAndPermChecks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix socket safety test")
	}
	tmp, err := os.MkdirTemp("/tmp", "aeg-doc-*")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmp) })
	realDir := filepath.Join(tmp, "r")
	if err := os.MkdirAll(realDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(realDir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. Leaf symlink socket must be rejected and never dialed.
	target := filepath.Join(realDir, "target")
	if err := os.WriteFile(target, []byte("decoy"), 0o600); err != nil {
		t.Fatal(err)
	}
	leafSymlink := filepath.Join(realDir, "aegisboxd.sock")
	if err := os.Symlink(target, leafSymlink); err != nil {
		t.Fatal(err)
	}

	// 2. Symlinked parent directory pointing to a real Unix socket must be rejected.
	parentLink := filepath.Join(tmp, "symlinked-parent")
	if err := os.Symlink(realDir, parentLink); err != nil {
		t.Fatal(err)
	}
	realSock := filepath.Join(realDir, "live.sock")
	ln, err := net.Listen("unix", realSock)
	if err != nil {
		t.Fatalf("listen unix: %v", err)
	}
	defer ln.Close()
	if err := os.Chmod(realSock, 0o600); err != nil {
		t.Fatal(err)
	}

	// Via symlinked parent -> MUST reject!
	exists, status, detail, safe := probeSocketPathSafety(filepath.Join(parentLink, "live.sock"))
	if !exists || status != "warn" || safe || !strings.Contains(detail, "symlink") {
		t.Fatalf("symlinked parent dir bypassed socket check: exists=%v status=%q safe=%v detail=%q", exists, status, safe, detail)
	}

	// 3. Overly permissive 0644 socket must be rejected!
	if err := os.Chmod(realSock, 0o644); err != nil {
		t.Fatal(err)
	}
	exists, status, detail, safe = probeSocketPathSafety(realSock)
	if !exists || status != "warn" || safe || !strings.Contains(detail, "0600") {
		t.Fatalf("0644 socket bypassed strict 0600 check: exists=%v status=%q safe=%v detail=%q", exists, status, safe, detail)
	}

	// 4. Proper 0600 socket inside 0700 non-symlink dir passes!
	if err := os.Chmod(realSock, 0o600); err != nil {
		t.Fatal(err)
	}
	exists, status, detail, safe = probeSocketPathSafety(realSock)
	if !exists || status != "ok" || !safe {
		t.Fatalf("expected valid 0600 socket in 0700 dir to pass, got exists=%v status=%q safe=%v detail=%q", exists, status, safe, detail)
	}

	// 5. Verify doctor never dials leaf symlink or symlinked parent.
	dialCount := 0
	probes := readyDarwinProbes()
	probes.aegisboxSockPath = func() (string, error) { return leafSymlink, nil }
	probes.locksmithSockPath = func() []string { return []string{filepath.Join(parentLink, "live.sock")} }
	probes.probeSocket = probeSocketPathSafety
	probes.queryProfile = func(context.Context, string) (string, bool, error) {
		dialCount++
		return "standard", false, nil
	}
	probes.dialUnixLive = func(context.Context, string) error {
		dialCount++
		return nil
	}

	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--json"}, &stdout, &stderr, probes)
	if code != 0 {
		t.Fatalf("expected exit 0 (optional sockets warn only), got %d", code)
	}
	if dialCount != 0 {
		t.Fatalf("security violation: untrusted symlink socket was dialed %d times", dialCount)
	}
}

func TestDoctor_HelpFlagsJSONEnvPrecedenceAndTerminalSanitization(t *testing.T) {
	// 1. --help and -help both exit 0 on stdout with empty stderr.
	for _, helpArg := range []string{"--help", "-h", "-help", "help"} {
		var stdout, stderr bytes.Buffer
		code := executeDoctor(context.Background(), []string{helpArg}, &stdout, &stderr, readyDarwinProbes())
		if code != 0 || stderr.Len() != 0 || !strings.Contains(stdout.String(), "--allow-degraded-local") {
			t.Fatalf("expected %s to print usage to stdout with exit 0; code=%d stderr=%q", helpArg, code, stderr.String())
		}
	}

	// 2. --bogus-flag --help must NOT be short-circuited to exit 0.
	var stdout, stderr bytes.Buffer
	code := executeDoctor(context.Background(), []string{"--bogus-flag", "--help"}, &stdout, &stderr, readyDarwinProbes())
	if code != 2 || stdout.Len() != 0 {
		t.Fatalf("expected --bogus-flag --help to fail with exit 2 and empty stdout, got code=%d stdout=%q", code, stdout.String())
	}

	// 3. --json=false overrides AEGISBOX_OUTPUT=json on parse error; --why renders DeepWhy.
	probes := readyDarwinProbes()
	probes.getenv = func(k string) string {
		if k == "AEGISBOX_OUTPUT" {
			return "json"
		}
		return ""
	}
	stdout.Reset()
	stderr.Reset()
	code = executeDoctor(context.Background(), []string{"--json=false", "--why", "--bogus-flag"}, &stdout, &stderr, probes)
	if code != 2 || stdout.Len() != 0 {
		t.Fatalf("expected exit 2 with empty stdout, got code=%d stdout=%q", code, stdout.String())
	}
	if strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
		t.Fatalf("--json=false failed to override AEGISBOX_OUTPUT=json: %q", stderr.String())
	}
	if !strings.Contains(stderr.String(), "AEG-01") {
		t.Fatalf("expected --why DeepWhy to render AEG-01 details, got: %q", stderr.String())
	}

	// 4. --bogus-flag --json emits valid FixForwardError JSON on stderr.
	stdout.Reset()
	stderr.Reset()
	code = executeDoctor(context.Background(), []string{"--bogus-flag", "--json"}, &stdout, &stderr, readyDarwinProbes())
	if code != 2 || stdout.Len() != 0 {
		t.Fatalf("expected exit 2 with empty stdout, got code=%d stdout=%q", code, stdout.String())
	}
	var ffe ux.FixForwardError
	if err := json.Unmarshal(stderr.Bytes(), &ffe); err != nil {
		t.Fatalf("expected valid FixForwardError JSON on stderr, got %v: %q", err, stderr.String())
	}
	if ffe.Code != "AEGISBOX_DOCTOR_INVALID_FLAGS" || ffe.ExitCode != 2 {
		t.Fatalf("unexpected FixForwardError: %+v", ffe)
	}

	// 5. ANSI / OSC-52 escapes in hypervisor errors must be stripped in human rendering.
	ansiProbes := readyDarwinProbes()
	ansiProbes.verifyHypervisor = func(context.Context) error {
		return errors.New("missing hv \x1b]52;c;SGVsbG8=\x07\x1b[31mRED\x1b[0m")
	}
	stdout.Reset()
	stderr.Reset()
	_ = executeDoctor(context.Background(), nil, &stdout, &stderr, ansiProbes)
	if strings.ContainsRune(stdout.String(), 0x1b) || strings.Contains(stdout.String(), "SGVsbG8") {
		t.Fatalf("ANSI/OSC-52 escape leaked into human doctor output: %q", stdout.String())
	}

	// 6. Explicit LOCKSMITH_SOCKET does not silently fall back to ~/.locksmith/locksmith.sock.
	cands := candidateLocksmithSockets(
		func(k string) string {
			if k == "LOCKSMITH_SOCKET" {
				return "/custom/missing.sock"
			}
			return ""
		},
		func() (string, error) { return "/Users/tester", nil },
	)
	if len(cands) != 1 || cands[0] != "/custom/missing.sock" {
		t.Fatalf("expected explicit LOCKSMITH_SOCKET with no fallback, got %v", cands)
	}
}

func TestRootUnknownFlagDistinguishedFromUnknownCommand(t *testing.T) {
	var stderr bytes.Buffer
	code := handleUnknownRootToken("--bogus-flag-probe", []string{"--json"}, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	var ffe ux.FixForwardError
	if err := json.Unmarshal(stderr.Bytes(), &ffe); err != nil {
		t.Fatalf("invalid FixForwardError JSON: %v (%s)", err, stderr.String())
	}
	if ffe.Code != "AEGISBOX_UNKNOWN_FLAG" {
		t.Fatalf("expected AEGISBOX_UNKNOWN_FLAG, got %q", ffe.Code)
	}

	stderr.Reset()
	code = handleUnknownRootToken("bogus-subcommand", []string{"--json"}, &stderr)
	if code != 2 {
		t.Fatalf("expected exit 2, got %d", code)
	}
	if err := json.Unmarshal(stderr.Bytes(), &ffe); err != nil {
		t.Fatalf("invalid FixForwardError JSON: %v", err)
	}
	if ffe.Code != "AEGISBOX_UNKNOWN_COMMAND" {
		t.Fatalf("expected AEGISBOX_UNKNOWN_COMMAND, got %q", ffe.Code)
	}
}
