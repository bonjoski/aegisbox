package workspace

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ShadowMode defines the workspace isolation strategy.
type ShadowMode string

const (
	ModeGitWorktree ShadowMode = "worktree"
	ModeOverlayCoW  ShadowMode = "cow"
	ModeDirect      ShadowMode = "direct" // Dry-run or test
)

// ShadowConfig defines configuration for an isolated workspace session.
type ShadowConfig struct {
	BaseDir      string            `json:"base_dir"`
	Mode         ShadowMode        `json:"mode"`
	MaskPatterns []string          `json:"mask_patterns"`
	SyntheticEnv map[string]string `json:"synthetic_env,omitempty"`
	InjectFiles  map[string]string `json:"inject_files,omitempty"`
	ReadOnlyGit  bool              `json:"read_only_git"`
}

// SessionWorkspace represents an active isolated workspace.
type SessionWorkspace interface {
	ID() string
	ShadowDir() string
	CaptureDiff(ctx context.Context) (*DiffReport, error)
	ApplyToHost(ctx context.Context) error
	Cleanup(ctx context.Context) error
}

// ForceApplier is implemented by SessionWorkspace implementations that support explicit operator override
// (--force-unvetted on CLI only; never exposed to untrusted MCP tool calls).
type ForceApplier interface {
	ApplyToHostForceUnvetted(ctx context.Context) error
}

// DiffReport summarizes all changes made inside the shadow session.
type DiffReport struct {
	SessionID     string    `json:"session_id"`
	GeneratedAt   time.Time `json:"generated_at"`
	FilesAdded    []string  `json:"files_added"`
	FilesModified []string  `json:"files_modified"`
	FilesDeleted  []string  `json:"files_deleted"`
	RawDiff       string    `json:"raw_diff,omitempty"`
}

// WorkspaceManager creates and tracks ephemeral shadow workspaces.
type WorkspaceManager struct {
	sessionsDir string
}

// NewWorkspaceManager returns a new WorkspaceManager.
func NewWorkspaceManager(sessionsDir string) (*WorkspaceManager, error) {
	if sessionsDir == "" {
		if env := strings.TrimSpace(os.Getenv("AEGISBOX_HOME")); env != "" {
			sessionsDir = filepath.Join(filepath.Clean(env), "sessions")
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return nil, fmt.Errorf("failed to get user home directory: %w", err)
			}
			sessionsDir = filepath.Join(home, ".aegisbox", "sessions")
		}
	}

	if err := os.MkdirAll(sessionsDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create sessions directory %q: %w", sessionsDir, err)
	}

	return &WorkspaceManager{sessionsDir: sessionsDir}, nil
}
