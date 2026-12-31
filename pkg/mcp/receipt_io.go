package mcp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/ux"
)

// WriteReceiptAtomic validates receiptDir against symlinks, opens it via os.OpenRoot,
// creates a mode 0600 temp file with O_CREAT|O_EXCL, fsyncs, and atomically renames it.
func WriteReceiptAtomic(receiptDir string, env *DSSEEnvelope, receiptID string) (string, error) {
	if err := validateReceiptDirNoSymlink(receiptDir); err != nil {
		return "", err
	}

	if err := os.MkdirAll(receiptDir, 0o700); err != nil { //nolint:gosec // G703: validated/confined path
		return "", fmt.Errorf("create receipt dir: %w", err)
	}

	// Re-check after MkdirAll to close any TOCTOU window on the leaf directory.
	if err := validateReceiptDirNoSymlink(receiptDir); err != nil {
		return "", err
	}

	root, err := os.OpenRoot(receiptDir)
	if err != nil {
		return "", fmt.Errorf("open receipt root: %w", err)
	}
	defer func() { _ = root.Close() }()

	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return "", fmt.Errorf("marshal DSSE envelope: %w", err)
	}
	data = append(data, '\n')

	suffix := strings.TrimPrefix(receiptID, "rcpt_")
	if suffix == "" {
		suffix = randomAlphaNum(16)
	}
	finalName := fmt.Sprintf("%d-%s-%s.dsse.json", time.Now().UTC().UnixMilli(), BLPRProducerTool, suffix)
	tmpName := fmt.Sprintf(".tmp-%s-%s", suffix, randomAlphaNum(8))

	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", fmt.Errorf("create atomic receipt temp file: %w", err)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("write receipt temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("fsync receipt temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("close receipt temp file: %w", err)
	}

	if err := root.Rename(tmpName, finalName); err != nil {
		_ = root.Remove(tmpName)
		return "", fmt.Errorf("atomic rename receipt: %w", err)
	}

	return filepath.Join(receiptDir, finalName), nil
}

// validateReceiptDirNoSymlink ensures neither receiptDir nor any non-system ancestor is a symlink.
func validateReceiptDirNoSymlink(receiptDir string) error {
	if strings.TrimSpace(receiptDir) == "" || strings.ContainsRune(receiptDir, '\x00') {
		return fmt.Errorf("%w: empty or invalid path", ErrSymlinkReceiptDir)
	}
	clean := filepath.Clean(receiptDir)

	cur := clean
	for !isDarwinSystemSymlinkRoot(cur) {

		fi, err := os.Lstat(cur) //nolint:gosec // G703: validated/confined path
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%w: %s is a symlink", ErrSymlinkReceiptDir, cur)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%w: %s is not a directory", ErrSymlinkReceiptDir, cur)
			}
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("%w: stat %s: %w", ErrSymlinkReceiptDir, cur, err)
		}

		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return nil
}

func isDarwinSystemSymlinkRoot(p string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	switch p {
	case "/var", "/tmp", "/etc":
		return true
	default:
		return false
	}
}

func normalizeSessionID(sessionID string) string {
	candidates := []string{
		strings.TrimSpace(sessionID),
		strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID")),
	}
	for _, c := range candidates {
		if sessionIDRe.MatchString(c) {
			return c
		}
	}
	return "sess_" + randomAlphaNum(20)
}

func generateReceiptID() string {
	return "rcpt_" + randomAlphaNum(20)
}

func randomAlphaNum(n int) string {
	b := make([]byte, (n+1)/2)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%016X", time.Now().UTC().UnixNano())
	}
	s := strings.ToUpper(hex.EncodeToString(b))
	if len(s) > n {
		return s[:n]
	}
	return s
}

// resolveWorktreeHeadSHA reads .git/HEAD without spawning any subprocesses.
func resolveWorktreeHeadSHA(dir string) string {
	const fallback = "0000000000000000000000000000000000000000"
	if dir == "" {
		var err error
		dir, err = os.Getwd()
		if err != nil {
			return fallback
		}
	}
	cur := filepath.Clean(dir)
	for {
		gitPath := filepath.Join(cur, ".git")
		fi, err := os.Stat(gitPath)
		if err == nil {
			gitDir := gitPath
			if !fi.IsDir() {
				raw, rErr := os.ReadFile(gitPath)
				if rErr == nil {
					line := strings.TrimSpace(string(raw))
					if strings.HasPrefix(line, "gitdir:") {
						target := strings.TrimSpace(strings.TrimPrefix(line, "gitdir:"))
						if !filepath.IsAbs(target) {
							target = filepath.Join(cur, target)
						}
						gitDir = filepath.Clean(target)
					}
				}
			}
			if sha := readGitHeadSHA(gitDir); sha != "" {
				return sha
			}
			break
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		cur = parent
	}
	return fallback
}

func readGitHeadSHA(gitDir string) string {
	raw, err := os.ReadFile(filepath.Join(gitDir, "HEAD")) //nolint:gosec // G304: validated/confined file path
	if err != nil {
		return ""
	}
	head := strings.TrimSpace(string(raw))
	if gitSHARe.MatchString(head) {
		return head
	}
	if strings.HasPrefix(head, "ref:") {
		ref := strings.TrimSpace(strings.TrimPrefix(head, "ref:"))
		if refRaw, rErr := os.ReadFile(filepath.Join(gitDir, filepath.FromSlash(ref))); rErr == nil { //nolint:gosec // G304: validated/confined file path
			sha := strings.TrimSpace(string(refRaw))
			if gitSHARe.MatchString(sha) {
				return sha
			}
		}
		if commonRaw, cErr := os.ReadFile(filepath.Join(gitDir, "commondir")); cErr == nil { //nolint:gosec // G304: validated/confined file path
			commonDir := strings.TrimSpace(string(commonRaw))
			if !filepath.IsAbs(commonDir) {
				commonDir = filepath.Join(gitDir, commonDir)
			}
			if refRaw, rErr := os.ReadFile(filepath.Join(commonDir, filepath.FromSlash(ref))); rErr == nil { //nolint:gosec // G304: validated/confined file path
				sha := strings.TrimSpace(string(refRaw))
				if gitSHARe.MatchString(sha) {
					return sha
				}
			}
		}
	}
	return ""
}

func sanitizeSelfHealArgs(args map[string]interface{}) map[string]interface{} {
	out := make(map[string]interface{}, len(args))
	for k, v := range args {
		cleanKey := ux.SanitizeSingleLine(k)
		if cleanKey == "" {
			continue
		}
		switch val := v.(type) {
		case string:
			out[cleanKey] = ux.SanitizeSingleLine(val)
		case []string:
			arr := make([]string, 0, len(val))
			for _, item := range val {
				arr = append(arr, ux.SanitizeSingleLine(item))
			}
			out[cleanKey] = arr
		default:
			out[cleanKey] = v
		}
	}
	return out
}

func truncateUTF8(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if b.Len()+len(string(r)) > maxLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
