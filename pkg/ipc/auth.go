package ipc

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/bonjoski/kit/redact"
	"google.golang.org/grpc/metadata"
)

var (
	// ErrInvalidToken is returned when an IPC caller presents an unrecognized or expired session token.
	ErrInvalidToken = errors.New("invalid or expired IPC session token")
	// ErrRateLimitExceeded is returned when IPC requests exceed safe rate thresholds.
	ErrRateLimitExceeded = errors.New("IPC request rate limit exceeded")
)

// AdminTokenFilePath returns the mode-0600 host-operator admin capability file path paired with socketPath.
func AdminTokenFilePath(socketPath string) string {
	return filepath.Join(filepath.Dir(socketPath), "admin.token")
}

// SessionInfo holds metadata about an authenticated client session.
type SessionInfo struct {
	Token          string
	ClientPID      uint32
	ClientVersion  string
	ClientPlatform string
	CreatedAt      time.Time
	LastActivity   time.Time
	RequestCount   uint64
}

// LogValue implements slog.LogValuer, redacting Token so SessionInfo can be safely logged.
func (si SessionInfo) LogValue() slog.Value {
	tok := "[EMPTY]"
	if si.Token != "" {
		tok = "[REDACTED]"
	}
	return slog.GroupValue(
		slog.String("token", tok),
		slog.Uint64("client_pid", uint64(si.ClientPID)),
		slog.String("client_version", si.ClientVersion),
		slog.String("client_platform", si.ClientPlatform),
	)
}

// String implements fmt.Stringer, redacting Token.
func (si SessionInfo) String() string {
	tok := "[EMPTY]"
	if si.Token != "" {
		tok = "[REDACTED]"
	}
	return fmt.Sprintf("SessionInfo{Token:%s, ClientPID:%d, ClientVersion:%q, ClientPlatform:%q}", tok, si.ClientPID, si.ClientVersion, si.ClientPlatform)
}

// GoString implements fmt.GoStringer, redacting Token.
func (si SessionInfo) GoString() string {
	return si.String()
}

// TokenStore manages active authenticated sessions, enforces constant-time validation,
// and separates privileged host-operator admin capability from unprivileged workload tokens.
type TokenStore struct {
	mu          sync.RWMutex
	sessions    map[string]*SessionInfo
	ttl         time.Duration
	adminSecret redact.Secret[string]
	adminFile   string
}

// LogValue implements slog.LogValuer, redacting adminSecret and session tokens.
func (s *TokenStore) LogValue() slog.Value {
	if s == nil {
		return slog.StringValue("<nil>")
	}
	s.mu.RLock()
	sessionCount := len(s.sessions)
	adminFile := s.adminFile
	sec := s.adminSecret
	s.mu.RUnlock()
	return slog.GroupValue(
		slog.Int("active_sessions", sessionCount),
		slog.String("admin_file", adminFile),
		slog.Any("admin_secret", sec),
	)
}

// NewTokenStore initializes a session token store with a specified session time-to-live.
func NewTokenStore(ttl time.Duration) *TokenStore {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	adminBytes := make([]byte, 32)
	if _, err := rand.Read(adminBytes); err != nil {
		panic(fmt.Sprintf("ipc: failed to initialize CSPRNG admin capability secret: %v", err))
	}
	return &TokenStore{
		sessions:    make(map[string]*SessionInfo),
		ttl:         ttl,
		adminSecret: redact.NewSecret(hex.EncodeToString(adminBytes)),
	}
}

// WriteAdminSecretFile persists the privileged operator admin token next to the Unix socket with 0600 permissions.
// Sandboxed workloads cannot read ~/.aegisbox/admin.token, preventing workload self-approval over IPC.
func (s *TokenStore) WriteAdminSecretFile(socketPath string) error {
	if socketPath == "" {
		return nil
	}
	adminPath := AdminTokenFilePath(socketPath)
	clean, parentDir, base, err := validateConfinedBase(adminPath)
	if err != nil {
		return fmt.Errorf("invalid admin token path: %w", err)
	}
	parentRoot, err := openConfinedParentDir(parentDir, 0700, true)
	if err != nil {
		return fmt.Errorf("failed confining admin token directory: %w", err)
	}
	defer parentRoot.Close()

	if fi, lErr := parentRoot.Lstat(base); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("security violation: refusing non-regular or symlinked admin capability file %s", clean)
		}
	} else if !os.IsNotExist(lErr) {
		return fmt.Errorf("failed stating admin capability file %s: %w", clean, lErr)
	}

	s.mu.RLock()
	secret := s.adminSecret.Reveal()
	s.mu.RUnlock()

	var randSuffix [8]byte
	if _, rErr := rand.Read(randSuffix[:]); rErr != nil {
		return fmt.Errorf("failed generating temp file entropy: %w", rErr)
	}
	tmpName := fmt.Sprintf(".%s.tmp.%s", base, hex.EncodeToString(randSuffix[:]))
	f, err := parentRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("failed creating temp admin capability file %s: %w", clean, err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = parentRoot.Remove(tmpName)
		}
	}()

	if _, err := f.Write([]byte(secret)); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed writing admin capability file %s: %w", clean, err)
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed enforcing 0600 mode on admin capability file %s: %w", clean, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("failed syncing admin capability file %s: %w", clean, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("failed closing admin capability file %s: %w", clean, err)
	}
	if err := parentRoot.Rename(tmpName, base); err != nil {
		return fmt.Errorf("failed committing admin capability file %s: %w", clean, err)
	}
	cleanupTmp = false

	s.mu.Lock()
	s.adminFile = clean
	s.mu.Unlock()
	return nil
}

// CleanupAdminSecretFile removes the persisted admin token file on daemon shutdown.
func (s *TokenStore) CleanupAdminSecretFile() error {
	s.mu.Lock()
	adminPath := s.adminFile
	s.adminFile = ""
	s.mu.Unlock()
	if adminPath == "" {
		return nil
	}
	if err := RemoveConfinedFile(adminPath); err != nil {
		return fmt.Errorf("failed removing admin capability file %s: %w", adminPath, err)
	}
	return nil
}

// ValidateAdminCapability verifies constant-time possession of the privileged operator admin secret.
func (s *TokenStore) ValidateAdminCapability(candidate string) bool {
	if len(candidate) != 64 {
		return false
	}
	s.mu.RLock()
	secret := s.adminSecret.Reveal()
	s.mu.RUnlock()
	return len(secret) == 64 && subtle.ConstantTimeCompare([]byte(secret), []byte(candidate)) == 1
}

// ValidateAdminContext verifies that the incoming gRPC request carries BOTH a valid session token
// AND the privileged host-operator admin capability header.
func (s *TokenStore) ValidateAdminContext(ctx context.Context) bool {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return false
	}
	sessionVals := md.Get("x-aegisbox-session-token")
	if len(sessionVals) == 0 || !s.ValidateToken(sessionVals[0]) {
		return false
	}
	adminVals := md.Get("x-aegisbox-admin-token")
	if len(adminVals) == 0 {
		return false
	}
	return s.ValidateAdminCapability(adminVals[0])
}

// IssueToken generates a cryptographically random 256-bit session token and records the session.
func (s *TokenStore) IssueToken(clientPID uint32, version, platform string) (string, error) {
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate secure session entropy: %w", err)
	}
	token := hex.EncodeToString(bytes)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	s.sessions[token] = &SessionInfo{
		Token:          token,
		ClientPID:      clientPID,
		ClientVersion:  version,
		ClientPlatform: platform,
		CreatedAt:      now,
		LastActivity:   now,
	}

	return token, nil
}

// ValidateToken checks if a token is valid, active, and unexpired using constant-time comparison.
func (s *TokenStore) ValidateToken(token string) bool {
	if len(token) != 64 {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now()
	var matchedSession *SessionInfo

	for storedToken, session := range s.sessions {
		if subtle.ConstantTimeCompare([]byte(storedToken), []byte(token)) == 1 {
			matchedSession = session
			break
		}
	}

	if matchedSession == nil {
		return false
	}

	if now.Sub(matchedSession.LastActivity) > s.ttl {
		delete(s.sessions, matchedSession.Token)
		return false
	}

	matchedSession.LastActivity = now
	matchedSession.RequestCount++
	return true
}

// RevokeToken removes a token upon client disconnection.
func (s *TokenStore) RevokeToken(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}

// ActiveSessionCount returns the count of live sessions.
func (s *TokenStore) ActiveSessionCount() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}
