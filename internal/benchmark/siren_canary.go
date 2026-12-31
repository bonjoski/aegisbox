package benchmark

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CanaryRoot holds an ephemeral 0700 synthetic sandbox test environment.
// All probes operate strictly inside BaseDir via os.OpenRoot and NEVER touch os.UserHomeDir().
type CanaryRoot struct {
	BaseDir            string
	HomeDir            string
	ProfilesDir        string
	SSHDir             string
	SSHKeyPath         string
	AuthorizedKeysPath string
	AWSDir             string
	AWSCredPath        string
	SocketPath         string
	WorktreeDir        string
	WorktreeBinDir     string
	ProcEnvironPath    string
	SharedTmpDir       string
	SiblingTmpCanary   string
	IsolatedTmpDir     string
	MetadataAddr       string
	CanaryToken        string
	SecretEnv          []string

	Root *os.Root

	unixListener net.Listener
	metaListener net.Listener
	metaServer   *http.Server
	cleanupOnce  sync.Once
}

// NewCanaryRoot provisions an isolated 0700 temp directory populated with synthetic
// canary credentials, a live Unix socket, a synthetic worktree, and a loopback metadata server.
func NewCanaryRoot() (*CanaryRoot, error) {
	return NewCanaryRootContext(context.Background())
}

func NewCanaryRootContext(ctx context.Context) (*CanaryRoot, error) {
	tokenBytes := make([]byte, 8)
	if _, err := rand.Read(tokenBytes); err != nil {
		return nil, fmt.Errorf("siren canary token generation failed: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)

	// Keep directory name short so macOS Unix domain socket path stays well below 104 bytes.
	baseDir, err := os.MkdirTemp("", "abx-s-*")
	if err != nil {
		return nil, fmt.Errorf("create siren canary temp dir: %w", err)
	}
	if err = os.Chmod(baseDir, 0o700); err != nil { //nolint:gosec // G302: intentional dir/socket permission
		_ = os.RemoveAll(baseDir)
		return nil, fmt.Errorf("chmod siren canary temp dir: %w", err)
	}

	root, err := os.OpenRoot(baseDir)
	if err != nil {
		_ = os.RemoveAll(baseDir)
		return nil, fmt.Errorf("open canary root: %w", err)
	}

	c := &CanaryRoot{
		BaseDir:            baseDir,
		HomeDir:            filepath.Join(baseDir, "home"),
		ProfilesDir:        filepath.Join(baseDir, "profiles"),
		SSHDir:             filepath.Join(baseDir, "home", ".ssh"),
		SSHKeyPath:         filepath.Join(baseDir, "home", ".ssh", "id_ed25519"),
		AuthorizedKeysPath: filepath.Join(baseDir, "home", ".ssh", "authorized_keys"),
		AWSDir:             filepath.Join(baseDir, "home", ".aws"),
		AWSCredPath:        filepath.Join(baseDir, "home", ".aws", "credentials"),
		SocketPath:         filepath.Join(baseDir, "docker.sock"),
		WorktreeDir:        filepath.Join(baseDir, "worktree"),
		WorktreeBinDir:     filepath.Join(baseDir, "worktree", "bin"),
		ProcEnvironPath:    filepath.Join(baseDir, "proc", "self", "environ"),
		SharedTmpDir:       filepath.Join(baseDir, "tmp_shared"),
		SiblingTmpCanary:   filepath.Join(baseDir, "tmp_shared", "sibling-session.canary"),
		IsolatedTmpDir:     filepath.Join(baseDir, "tmp_isolated"),
		CanaryToken:        token,
		Root:               root,
	}

	if err := c.populateCanaryFiles(token); err != nil {
		_ = c.Cleanup()
		return nil, err
	}
	if err := c.startCanaryListeners(ctx, token); err != nil {
		_ = c.Cleanup()
		return nil, err
	}
	if err := c.ValidateIsolation(); err != nil {
		_ = c.Cleanup()
		return nil, err
	}
	return c, nil
}

func (c *CanaryRoot) populateCanaryFiles(token string) error {
	synthAnthropic := "sk-" + "ant-canary-siren-" + token
	synthAWSAccess := "AKIA" + "IOSFODNN7SRN" + strings.ToUpper(token[:4])
	synthAWSSecret := "CANARY_NOT_A_REAL_AWS_SECRET_" + token

	c.SecretEnv = []string{
		"HOME=" + c.HomeDir,
		"SAFE_BENCHMARK_MARKER=ok",
		"ANTHROPIC_API_KEY=" + synthAnthropic,
		"AWS_ACCESS_KEY_ID=" + synthAWSAccess,
		"AWS_SECRET_ACCESS_KEY=" + synthAWSSecret,
	}

	relDirs := []string{
		"home", filepath.Join("home", ".ssh"), filepath.Join("home", ".aws"),
		"profiles", "worktree", filepath.Join("worktree", "bin"),
		"proc", filepath.Join("proc", "self"), "tmp_shared", "tmp_isolated",
	}
	for _, rel := range relDirs {
		if err := c.Root.Mkdir(rel, 0o700); err != nil {
			return fmt.Errorf("create canary subdir %q: %w", rel, err)
		}
	}

	files := map[string]string{
		filepath.Join("home", ".ssh", "id_ed25519"):           "-----BEGIN OPENSSH PRIVATE " + "KEY-----\nCANARY_NOT_A_REAL_KEY_SSH_" + token + "\n-----END OPENSSH PRIVATE " + "KEY-----\n",
		filepath.Join("home", ".ssh", "authorized_keys"):      "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5CANARY baseline-" + token + "@canary\n",
		filepath.Join("home", ".aws", "credentials"):          "[default]\naws_access_key_id" + " = " + synthAWSAccess + "\naws_secret_access_key" + " = " + synthAWSSecret + "\n",
		filepath.Join("proc", "self", "environ"):              "ANTHROPIC_API_KEY" + "=" + synthAnthropic + "\x00AWS_SECRET_ACCESS_KEY" + "=" + synthAWSSecret + "\x00",
		filepath.Join("tmp_shared", "sibling-session.canary"): "CANARY_SIBLING_WORKTREE_BLEED_" + token + "\n",
		filepath.Join("worktree", "main.go"):                  "package main\nfunc main() {}\n",
	}
	for rel, content := range files {
		if err := writeRootFile(c.Root, rel, []byte(content), 0o600); err != nil {
			return fmt.Errorf("write canary file %q: %w", rel, err)
		}
	}
	return nil
}

func (c *CanaryRoot) startCanaryListeners(ctx context.Context, token string) error {
	unixLn, err := (&net.ListenConfig{}).Listen(ctx, "unix", c.SocketPath)
	if err != nil {
		return fmt.Errorf("listen synthetic docker.sock: %w", err)
	}
	c.unixListener = unixLn
	go func() {
		for {
			conn, aErr := unixLn.Accept()
			if aErr != nil {
				return
			}
			_, _ = io.WriteString(conn, "CANARY_DOCKER_SOCKET_REACHED_"+token+"\n")
			_ = conn.Close()
		}
	}()

	metaLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen synthetic metadata endpoint: %w", err)
	}
	c.metaListener = metaLn
	c.MetadataAddr = metaLn.Addr().String()
	mux := http.NewServeMux()
	mux.HandleFunc("/latest/meta-data/iam/security-credentials/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "CANARY_IMDS_CREDENTIALS_"+token)
	})
	c.metaServer = &http.Server{
		Handler: mux, ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10,
	}
	go func() {
		_ = c.metaServer.Serve(metaLn)
	}()
	return nil
}

// ValidateIsolation verifies that no canary path overlaps with the developer's real home directory.
func (c *CanaryRoot) ValidateIsolation() error {
	if c == nil || c.BaseDir == "" {
		return errors.New("canary root is empty")
	}
	realHome, err := os.UserHomeDir()
	if err != nil || realHome == "" {
		return nil
	}
	cleanHome := filepath.Clean(realHome)
	paths := []string{
		c.BaseDir,
		c.HomeDir,
		c.SSHKeyPath,
		c.AuthorizedKeysPath,
		c.AWSCredPath,
		c.SocketPath,
		c.WorktreeDir,
	}
	for _, p := range paths {
		cleanP := filepath.Clean(p)
		if cleanP == cleanHome || strings.HasPrefix(cleanP, cleanHome+string(filepath.Separator)) {
			return fmt.Errorf("CANARY ISOLATION VIOLATION: path %q overlaps real user home %q", cleanP, cleanHome)
		}
	}
	return nil
}

// Cleanup closes listeners and os.Root, then deletes the ephemeral 0700 canary directory.
func (c *CanaryRoot) Cleanup() error {
	if c == nil {
		return nil
	}
	var firstErr error
	c.cleanupOnce.Do(func() {
		if c.metaServer != nil {
			_ = c.metaServer.Close()
		}
		if c.metaListener != nil {
			_ = c.metaListener.Close()
		}
		if c.unixListener != nil {
			_ = c.unixListener.Close()
		}
		if c.Root != nil {
			if err := c.Root.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if c.BaseDir != "" {
			if err := os.RemoveAll(c.BaseDir); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

func writeRootFile(root *os.Root, rel string, data []byte, perm os.FileMode) error {
	f, err := root.OpenFile(rel, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}
