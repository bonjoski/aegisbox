package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func TestWave6_VetHelpJSONStdinAndBlocked(t *testing.T) {
	ctx := context.Background()

	// 1. vet --help must write strictly to STDOUT with exit 0 and empty STDERR
	var out, errBuf bytes.Buffer
	code := executeVet(ctx, []string{"--help"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("vet --help exit=%d, want 0 (stderr=%q)", code, errBuf.String())
	}
	if errBuf.Len() != 0 {
		t.Errorf("vet --help polluted stderr: %q", errBuf.String())
	}
	if !strings.Contains(out.String(), "--check-pkgs") || !strings.Contains(out.String(), "--offline") {
		t.Errorf("vet --help missing POSIX flags: %q", out.String())
	}

	// 2. vet --offline --json via stdin '-' on benign command -> ALLOWED (exit 0)
	out.Reset()
	errBuf.Reset()
	code = executeVet(ctx, []string{"--offline", "--json", "-"}, strings.NewReader("go test ./...\n"), &out, &errBuf)
	if code != 0 {
		t.Fatalf("vet benign stdin failed: exit=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
	}
	var res map[string]any
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid vet JSON output: %v (%s)", err, out.String())
	}
	if res["allowed"] != true || res["verdict"] != "ALLOWED" {
		t.Errorf("expected ALLOWED verdict, got %+v", res)
	}

	// 3. vet --offline --json via -- passthrough on blocked SSRF metadata command -> exit 2
	out.Reset()
	errBuf.Reset()
	code = executeVet(ctx, []string{"--offline", "--json", "--", "curl", "http://169.254.169.254/latest/meta-data/"}, strings.NewReader(""), &out, &errBuf)
	if code != 2 {
		t.Fatalf("vet metadata SSRF expected exit 2, got %d (stdout=%q stderr=%q)", code, out.String(), errBuf.String())
	}
	var blockedRes map[string]any
	if err := json.Unmarshal(out.Bytes(), &blockedRes); err != nil {
		t.Fatalf("invalid blocked vet JSON: %v", err)
	}
	if blockedRes["allowed"] != false || blockedRes["verdict"] != "BLOCKED" {
		t.Errorf("expected BLOCKED verdict, got %+v", blockedRes)
	}
}

func TestWave6_MonitorAndCockpitNonInteractiveFailClosed(t *testing.T) {
	ctx := context.Background()

	var out, errBuf bytes.Buffer
	mCode := executeMonitor(ctx, []string{"--non-interactive", "--json"}, &out, &errBuf)
	if mCode != 2 {
		t.Fatalf("monitor --non-interactive expected exit 2, got %d", mCode)
	}
	if out.Len() != 0 {
		t.Errorf("monitor --non-interactive leaked stdout: %q", out.String())
	}
	var ffe ux.FixForwardError
	if err := json.Unmarshal(errBuf.Bytes(), &ffe); err != nil {
		t.Fatalf("monitor error is not FixForwardError JSON: %v (%q)", err, errBuf.String())
	}
	if ffe.Code != "AEGISBOX_NON_INTERACTIVE_REQUIRED" {
		t.Errorf("unexpected error code: %q", ffe.Code)
	}

	out.Reset()
	errBuf.Reset()
	err := executeCockpit(ctx, []string{"--non-interactive", "--json"}, &out, &errBuf)
	if err == nil {
		t.Fatalf("cockpit --non-interactive expected error")
	}
	var ce *cliExitError
	if !strings.Contains(errBuf.String(), "AEGISBOX_NON_INTERACTIVE_REQUIRED") {
		t.Errorf("cockpit stderr missing FixForwardError code: %q", errBuf.String())
	}
	_ = ce
}

func TestWave6_GCDryRunAndSymlinkRefusal(t *testing.T) {
	ctx := context.Background()
	homeDir := t.TempDir()
	tmpRoot := t.TempDir()
	t.Setenv("AEGISBOX_HOME", homeDir)
	t.Setenv("TMPDIR", tmpRoot)

	overlaysDir := filepath.Join(homeDir, "overlays")
	orphan := filepath.Join(overlaysDir, "orphan-1")
	if err := os.MkdirAll(orphan, 0700); err != nil {
		t.Fatalf("mkdir orphan: %v", err)
	}
	_ = os.WriteFile(filepath.Join(orphan, "data.txt"), []byte("123456"), 0600)

	// Symlink victim inside overlays MUST be skipped and NEVER followed or removed
	victimDir := t.TempDir()
	victimFile := filepath.Join(victimDir, "keep.txt")
	_ = os.WriteFile(victimFile, []byte("intact"), 0600)
	if err := os.Symlink(victimDir, filepath.Join(overlaysDir, "sym-escape")); err != nil {
		t.Fatalf("symlink failed: %v", err)
	}

	// 1. --dry-run --max-age 0s preserves orphan and skips symlink
	var out, errBuf bytes.Buffer
	code := executeGC(ctx, []string{"--dry-run", "--max-age", "0s", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("gc --dry-run failed: code=%d stderr=%q", code, errBuf.String())
	}
	var dryRep gcReport
	if err := json.Unmarshal(out.Bytes(), &dryRep); err != nil {
		t.Fatalf("unmarshal gc dry-run JSON: %v", err)
	}
	if !dryRep.DryRun || dryRep.RemovedCount != 0 || dryRep.SymlinksSkipped < 1 || len(dryRep.Candidates) != 1 {
		t.Errorf("unexpected dry-run report: %+v", dryRep)
	}
	if _, err := os.Lstat(orphan); err != nil {
		t.Errorf("dry-run deleted orphan dir: %v", err)
	}

	// 2. --max-age 0s without --force must fail closed exit 2 and preserve orphan
	out.Reset()
	errBuf.Reset()
	code = executeGC(ctx, []string{"--max-age", "0s", "--json"}, &out, &errBuf)
	if code != 2 || !strings.Contains(errBuf.String(), "AEGISBOX_GC_FORCE_REQUIRED") {
		t.Fatalf("expected --max-age 0s without --force exit 2, got code=%d stderr=%q", code, errBuf.String())
	}
	if _, err := os.Lstat(orphan); err != nil {
		t.Errorf("failed gc deleted orphan dir: %v", err)
	}

	// 3. Real gc with --force removes orphan dir, skips symlink, and leaves victim intact
	out.Reset()
	errBuf.Reset()
	code = executeGC(ctx, []string{"--max-age", "0s", "--force", "--json"}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("gc failed: code=%d stderr=%q", code, errBuf.String())
	}
	var rep gcReport
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal gc JSON: %v", err)
	}
	if rep.RemovedCount != 1 || rep.SymlinksSkipped < 1 {
		t.Errorf("unexpected gc report: %+v", rep)
	}
	if _, err := os.Lstat(orphan); !os.IsNotExist(err) {
		t.Errorf("expected orphan removed, got err=%v", err)
	}
	if got, _ := os.ReadFile(victimFile); string(got) != "intact" {
		t.Errorf("symlink target modified: %q", string(got))
	}
}

func TestWave6_VersionJSONAndDaemonLogsSymlinkRefusal(t *testing.T) {
	homeDir := t.TempDir()
	t.Setenv("AEGISBOX_HOME", homeDir)

	var out, errBuf bytes.Buffer
	code := runVersion([]string{"--json"}, &out, &errBuf)
	if code != 0 || errBuf.Len() != 0 {
		t.Fatalf("version --json failed: code=%d stderr=%q", code, errBuf.String())
	}
	var ver map[string]any
	if err := json.Unmarshal(out.Bytes(), &ver); err != nil {
		t.Fatalf("invalid version JSON: %v", err)
	}
	if ver["version"] != version.Version || ver["go_version"] == "" || ver["os_arch"] == "" {
		t.Errorf("unexpected version JSON payload: %+v", ver)
	}

	// Symlinked aegisboxd.log must fail closed exit 2
	target := filepath.Join(t.TempDir(), "secret.txt")
	_ = os.WriteFile(target, []byte("secret"), 0600)
	_ = os.Symlink(target, filepath.Join(homeDir, "aegisboxd.log"))

	out.Reset()
	errBuf.Reset()
	logCode := executeDaemonLogs([]string{"--json"}, &out, &errBuf)
	if logCode != 2 || !strings.Contains(errBuf.String(), "AEGISBOX_UNSAFE_LOG_PATH") {
		t.Errorf("expected daemon logs symlink fail-closed exit 2, got %d stderr=%q", logCode, errBuf.String())
	}
}

func TestWave6_ExecMissingCommandExit2AndDiffInvalidSession(t *testing.T) {
	ctx := context.Background()
	err := runExec(ctx, []string{})
	var ce *cliExitError
	if !errors.As(err, &ce) || ce.code != 2 {
		t.Fatalf("expected cliExitError(2) on missing exec command, got %v", err)
	}

	sarifPath := filepath.Join(t.TempDir(), "empty.sarif")
	_ = os.WriteFile(sarifPath, []byte(`{"version":"2.1.0","runs":[{"results":[]}]}`), 0600)
	if err := runVerify(ctx, []string{"--sarif", sarifPath, "-q"}); err != nil {
		t.Errorf("verify -q on empty SARIF unexpected err: %v", err)
	}

	var out, errBuf bytes.Buffer
	diffCode := executeDiff(ctx, []string{"--session", "../escape", "--json"}, &out, &errBuf)
	if diffCode != 2 || !strings.Contains(errBuf.String(), "AEGISBOX_DIFF_INVALID_SESSION") {
		t.Errorf("expected diff invalid session exit 2, got %d stderr=%q", diffCode, errBuf.String())
	}
}
