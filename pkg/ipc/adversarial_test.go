package ipc

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/kit/uds"
)

func TestAdversarial_ListenSecureIPC_RejectsSymlinkSocket(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix domain socket test on windows")
	}

	tempDir, err := os.MkdirTemp("", "agsymf_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)
	if err := os.Chmod(tempDir, 0700); err != nil {
		t.Fatalf("chmod tempDir: %v", err)
	}

	victim := filepath.Join(tempDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("keep-me"), 0600); err != nil {
		t.Fatalf("write victim: %v", err)
	}

	sockLink := filepath.Join(tempDir, "a.sock")
	if err := os.Symlink(victim, sockLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}

	if _, err := ListenSecureIPC(sockLink); err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected ListenSecureIPC to reject symlinked socket path, got: %v", err)
	}

	// Victim and symlink must not have been altered or unlinked via symlink traversal.
	data, err := os.ReadFile(victim)
	if err != nil || string(data) != "keep-me" {
		t.Fatalf("victim file altered: data=%q err=%v", string(data), err)
	}
}

func TestAdversarial_ListenSecureIPC_UnlinksStaleSocketWithBoundedProbe(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix domain socket test on windows")
	}
	if staleSocketProbeTimeout <= 0 || staleSocketProbeTimeout > 5*time.Second {
		t.Fatalf("staleSocketProbeTimeout must be bounded (0, 5s], got %v", staleSocketProbeTimeout)
	}

	tempDir, err := os.MkdirTemp("", "agstale_*")
	if err != nil {
		t.Fatalf("failed to create temp dir: %v", err)
	}
	defer os.RemoveAll(tempDir)

	sockPath := filepath.Join(tempDir, "s.sock")

	// Create a Unix socket file and close the listener without unlinking?
	// Closing net.UnixListener unlinks on Go stdlib, so simulate a stale socket
	// via net.Listen + syscall/orphan or non-listening socket file, then verify
	// bounded replacement.
	l1, err := net.Listen("unix", sockPath)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	// If another active listener IS alive, ListenSecureIPC must return active error promptly.
	start := time.Now()
	_, activeErr := ListenSecureIPC(sockPath)
	if activeErr == nil {
		t.Fatal("expected active socket to refuse second ListenSecureIPC")
	}
	if elapsed := time.Since(start); elapsed > 2*staleSocketProbeTimeout {
		t.Fatalf("active socket probe exceeded bounded timeout: %v", elapsed)
	}
	_ = l1.Close()

	// Create a non-socket stale placeholder file and verify ListenSecureIPC replaces it cleanly.
	if err := os.WriteFile(sockPath, []byte("stale"), 0600); err != nil {
		t.Fatalf("write stale placeholder: %v", err)
	}
	l2, err := ListenSecureIPC(sockPath)
	if err != nil {
		t.Fatalf("ListenSecureIPC failed to replace stale placeholder: %v", err)
	}
	_ = l2.Close()
}

func TestAdversarial_AdminToken_RejectsSymlinkAndConfines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix symlink test on windows")
	}

	tempDir := t.TempDir()
	sockPath := filepath.Join(tempDir, "state", "aegisboxd.sock")
	victim := filepath.Join(tempDir, "victim.txt")
	if err := os.WriteFile(victim, []byte("untouched"), 0600); err != nil {
		t.Fatalf("write victim: %v", err)
	}

	stateDir := filepath.Dir(sockPath)
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}
	tokenLink := AdminTokenFilePath(sockPath)
	if err := os.Symlink(victim, tokenLink); err != nil {
		t.Fatalf("symlink token: %v", err)
	}

	store := NewTokenStore(time.Minute)
	if err := store.WriteAdminSecretFile(sockPath); err == nil {
		t.Fatal("FAIL-OPEN: WriteAdminSecretFile accepted symlinked admin.token")
	}
	if data, err := os.ReadFile(victim); err != nil || string(data) != "untouched" {
		t.Fatalf("victim file overwritten through symlink: data=%q err=%v", string(data), err)
	}

	if _, err := readConfinedRegularFile(tokenLink, 4096); err == nil {
		t.Fatal("FAIL-OPEN: readConfinedRegularFile followed symlinked admin.token")
	}
	if err := RemoveConfinedFile(tokenLink); err == nil {
		t.Fatal("FAIL-OPEN: RemoveConfinedFile accepted symlinked target")
	}

	// Symlinked parent directory must also be rejected.
	symParent := filepath.Join(tempDir, "symparent")
	if err := os.Symlink(stateDir, symParent); err != nil {
		t.Fatalf("symlink parent: %v", err)
	}
	if err := store.WriteAdminSecretFile(filepath.Join(symParent, "aegisboxd.sock")); err == nil {
		t.Fatal("FAIL-OPEN: WriteAdminSecretFile accepted symlinked parent directory")
	}

	// Happy path: real confined write + read + cleanup.
	cleanSock := filepath.Join(tempDir, "clean", "nested", "aegisboxd.sock")
	if err := store.WriteAdminSecretFile(cleanSock); err != nil {
		t.Fatalf("WriteAdminSecretFile failed on clean confined path: %v", err)
	}
	data, err := readConfinedRegularFile(AdminTokenFilePath(cleanSock), 4096)
	if err != nil || !store.ValidateAdminCapability(strings.TrimSpace(string(data))) {
		t.Fatalf("failed reading or validating written admin token: err=%v", err)
	}
	if err := store.CleanupAdminSecretFile(); err != nil {
		t.Fatalf("CleanupAdminSecretFile failed: %v", err)
	}
	if _, err := os.Lstat(AdminTokenFilePath(cleanSock)); !os.IsNotExist(err) {
		t.Fatalf("expected admin.token to be removed, stat err=%v", err)
	}
}

func TestAdversarial_RemoveConfinedFile(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix symlink test on windows")
	}

	tempDir := t.TempDir()
	realFile := filepath.Join(tempDir, "real.sock")
	if err := os.WriteFile(realFile, []byte("x"), 0600); err != nil {
		t.Fatalf("write realFile: %v", err)
	}
	subDir := filepath.Join(tempDir, "subdir")
	if err := os.Mkdir(subDir, 0700); err != nil {
		t.Fatalf("mkdir subDir: %v", err)
	}

	if err := RemoveConfinedFile(subDir); err == nil {
		t.Fatal("expected RemoveConfinedFile to refuse removing directory")
	}
	if err := RemoveConfinedFile(realFile); err != nil {
		t.Fatalf("RemoveConfinedFile failed on regular file: %v", err)
	}
	if _, err := os.Lstat(realFile); !os.IsNotExist(err) {
		t.Fatalf("expected realFile to be removed, stat err=%v", err)
	}
	// Missing file or Windows pipe returns nil cleanly.
	if err := RemoveConfinedFile(realFile); err != nil {
		t.Fatalf("expected nil on missing file, got: %v", err)
	}
	if err := RemoveConfinedFile(`\\.\pipe\aegisboxd`); err != nil {
		t.Fatalf("expected nil on windows named pipe, got: %v", err)
	}
	_ = context.Background()
}

func TestAdversarial_VerifyPeerCredentials_RejectsNonUnixAndNil(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("skipping unix peercred test on windows")
	}
	if err := VerifyPeerCredentials(nil); err == nil {
		t.Fatal("expected VerifyPeerCredentials(nil) to fail closed")
	}
	c1, c2 := net.Pipe()
	defer func() { _ = c1.Close() }()
	defer func() { _ = c2.Close() }()
	err := VerifyPeerCredentials(c1)
	if err == nil {
		t.Fatal("expected VerifyPeerCredentials(net.Pipe) to reject non-UnixConn")
	}
	if !errors.Is(err, uds.ErrNotUnixConn) {
		t.Fatalf("expected ErrNotUnixConn, got %v", err)
	}
}
