package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
)

const defaultGCMaxAge = 24 * time.Hour

var gcTempPrefixes = []string{
	"aegisbox-matrix-",
	"aegisbox-overlay-",
	"aegisbox-artex-",
	"aegisbox-shm-",
	"aegisbox-sb-",
}

type gcCandidate struct {
	Path      string `json:"path"`
	Kind      string `json:"kind"` // "overlay", "session", "worktree_tmp", "stale_socket"
	SizeBytes int64  `json:"size_bytes"`
	Removed   bool   `json:"removed"`
}

type gcReport struct {
	HomeDir         string        `json:"home_dir"`
	DryRun          bool          `json:"dry_run"`
	MaxAgeSeconds   int64         `json:"max_age_seconds"`
	Scanned         int           `json:"scanned"`
	RemovedCount    int           `json:"removed_count"`
	ReclaimedBytes  int64         `json:"reclaimed_bytes"`
	SymlinksSkipped int           `json:"symlinks_skipped"`
	ActiveSkipped   int           `json:"active_skipped"`
	Candidates      []gcCandidate `json:"candidates"`
}

func runGC(ctx context.Context, args []string) error {
	code := executeGC(ctx, args, os.Stdout, os.Stderr)
	if code != 0 {
		return exitWithCode(code, "", true)
	}
	return nil
}

func executeGC(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("gc", flag.ContinueOnError)
	dryRun := fs.Bool("dry-run", false, "Preview orphaned overlays, temp worktrees, and stale sockets without deleting")
	maxAge := fs.Duration("max-age", defaultGCMaxAge, "Only reap artifacts older than duration (default 24h; <=0s requires --force)")
	force := fs.Bool("force", false, "Permit immediate reaping when --max-age <= 0s (still skips live daemon VMs)")
	asJSON := fs.Bool("json", false, "Emit structured JSON report")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")

	const usage = "Usage: aegisbox gc [--dry-run] [--max-age 24h] [--force] [--json] [-q]\n\nInspect and safely reap orphaned CoW overlay directories, stale temp worktrees, and dead daemon sockets (refuses symlinks fail-closed)."
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, usage, "AEGISBOX_GC_FLAGS", "aegisbox gc --dry-run --json"); !ok {
		return code
	}
	useJSON := *asJSON || wantsJSONOutput(args, os.Getenv)

	if *maxAge <= 0 && !*force && !*dryRun {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_GC_FORCE_REQUIRED",
			Summary:        fmt.Sprintf("refusing immediate gc (--max-age=%v) without --force to protect live N=8 sessions", *maxAge),
			RemediationCmd: "aegisbox gc --dry-run --json",
			WhyOneLiner:    "Use default 24h retention or pass --force explicitly after verifying active sessions have exited.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return 2
	}

	homeDir, code := resolveSafeGCHomeDir(stderr, useJSON)
	if code != 0 {
		return code
	}

	activePaths := queryActiveVMWorkspacePaths(ctx)
	rep := gcReport{
		HomeDir:       homeDir,
		DryRun:        *dryRun,
		MaxAgeSeconds: int64((*maxAge).Seconds()),
		Candidates:    make([]gcCandidate, 0),
	}
	now := time.Now()
	scanGCDir(filepath.Join(homeDir, "overlays"), "overlay", *maxAge, *dryRun, now, activePaths, &rep)
	scanGCDir(filepath.Join(homeDir, "sessions"), "session", *maxAge, *dryRun, now, activePaths, &rep)
	scanGCDir(os.TempDir(), "worktree_tmp", *maxAge, *dryRun, now, activePaths, &rep)
	checkGCStaleSocket(ctx, homeDir, *dryRun, &rep)

	return renderGCReport(stdout, rep, useJSON, *quiet, *dryRun)
}

func resolveSafeGCHomeDir(stderr io.Writer, useJSON bool) (string, int) {
	homeDir, err := aegisboxHomeDir()
	if err != nil {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_GC_HOME_ERROR",
			Summary:        fmt.Sprintf("Failed to resolve Aegisbox home directory: %v", err),
			RemediationCmd: "AEGISBOX_HOME=~/.aegisbox aegisbox gc --dry-run",
			WhyOneLiner:    "Garbage collection scopes cleanup strictly to AEGISBOX_HOME and orphaned temporary workspace directories.",
			ExitCode:       1,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return "", 1
	}
	if hfi, hErr := os.Lstat(homeDir); hErr == nil && hfi.Mode()&os.ModeSymlink != 0 {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_GC_SYMLINK_HOME",
			Summary:        fmt.Sprintf("Refused symlinked AEGISBOX_HOME %s", homeDir),
			RemediationCmd: "AEGISBOX_HOME=~/.aegisbox aegisbox gc --dry-run",
			WhyOneLiner:    "Aegisbox refuses symlinks on home and cleanup directories fail-closed.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return "", 2
	}
	return homeDir, 0
}

func scanGCDir(dir, kind string, maxAge time.Duration, dryRun bool, now time.Time, activePaths map[string]bool, rep *gcReport) {
	dirInfo, lErr := os.Lstat(dir)
	if lErr != nil {
		return
	}
	if dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() {
		if dirInfo.Mode()&os.ModeSymlink != 0 {
			rep.SymlinksSkipped++
		}
		return
	}
	parentRoot, rErr := os.OpenRoot(dir)
	if rErr != nil {
		return
	}
	defer func() { _ = parentRoot.Close() }()

	entries, dErr := os.ReadDir(dir)
	if dErr != nil {
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if kind == "worktree_tmp" && !matchesGCTempPrefix(name) {
			continue
		}
		rep.Scanned++
		fullPath := filepath.Clean(filepath.Join(dir, name))
		if activePaths[fullPath] {
			rep.ActiveSkipped++
			continue
		}
		info, sErr := parentRoot.Lstat(name)
		if sErr != nil {
			continue
		}
		if info.Mode()&os.ModeSymlink != 0 {
			rep.SymlinksSkipped++
			continue
		}
		if maxAge > 0 && now.Sub(info.ModTime()) <= maxAge {
			continue
		}
		sz, hasSym := rootTreeSizeNoSymlinks(parentRoot, name)
		if hasSym {
			rep.SymlinksSkipped++
			continue
		}
		removed := false
		if !dryRun {
			if rmErr := rootRemoveTreeNoSymlinks(parentRoot, name); rmErr == nil {
				removed = true
				rep.RemovedCount++
				rep.ReclaimedBytes += sz
			} else if strings.Contains(rmErr.Error(), "symlink") {
				rep.SymlinksSkipped++
				continue
			}
		} else {
			rep.ReclaimedBytes += sz
		}
		rep.Candidates = append(rep.Candidates, gcCandidate{
			Path: fullPath, Kind: kind, SizeBytes: sz, Removed: removed,
		})
	}
}

func checkGCStaleSocket(ctx context.Context, homeDir string, dryRun bool, rep *gcReport) {
	homeRoot, hErr := os.OpenRoot(homeDir)
	if hErr != nil {
		return
	}
	defer func() { _ = homeRoot.Close() }()

	fi, sErr := homeRoot.Lstat("aegisboxd.sock")
	if sErr != nil {
		return
	}
	rep.Scanned++
	sockPath := filepath.Join(homeDir, "aegisboxd.sock")
	if fi.Mode()&os.ModeSymlink != 0 {
		rep.SymlinksSkipped++
		return
	}
	if fi.Mode()&os.ModeSocket == 0 {
		return
	}
	live := false
	dialCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	if client, dErr := ipc.NewClient(dialCtx, sockPath); dErr == nil {
		if _, aErr := client.Authenticate(dialCtx, version.Version); aErr == nil {
			live = true
		}
		_ = client.Close()
	}
	cancel()
	if live {
		return
	}
	removed := false
	if !dryRun {
		if rmErr := homeRoot.Remove("aegisboxd.sock"); rmErr == nil {
			removed = true
			rep.RemovedCount++
		}
	}
	rep.Candidates = append(rep.Candidates, gcCandidate{
		Path: sockPath, Kind: "stale_socket", Removed: removed,
	})
}

func renderGCReport(stdout io.Writer, rep gcReport, useJSON, quiet, dryRun bool) int {
	if useJSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	if quiet {
		return 0
	}
	if len(rep.Candidates) == 0 {
		_, _ = fmt.Fprintf(stdout, "✓ Aegisbox workspace & daemon state clean (scanned=%d, active_skipped=%d, symlinks_skipped=%d).\n",
			rep.Scanned, rep.ActiveSkipped, rep.SymlinksSkipped)
		return 0
	}
	if dryRun {
		_, _ = fmt.Fprintf(stdout, "✓ [dry-run] Found %d orphaned Aegisbox artifact(s) (%d bytes reclaimable, symlinks_skipped=%d); zero files removed.\n",
			len(rep.Candidates), rep.ReclaimedBytes, rep.SymlinksSkipped)
	} else {
		_, _ = fmt.Fprintf(stdout, "✓ Removed %d orphaned Aegisbox artifact(s) (reclaimed %d bytes, symlinks_skipped=%d).\n",
			rep.RemovedCount, rep.ReclaimedBytes, rep.SymlinksSkipped)
	}
	for _, c := range rep.Candidates {
		_, _ = fmt.Fprintf(stdout, "  • [%s] %s (%d bytes)\n", c.Kind, c.Path, c.SizeBytes)
	}
	return 0
}

func matchesGCTempPrefix(name string) bool {
	for _, p := range gcTempPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

func queryActiveVMWorkspacePaths(ctx context.Context) map[string]bool {
	active := make(map[string]bool)
	sockPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return active
	}
	dialCtx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	client, err := ipc.NewClient(dialCtx, sockPath)
	if err != nil {
		return active
	}
	defer client.Close()
	if _, err := client.Authenticate(dialCtx, version.Version); err != nil {
		return active
	}
	vms, err := client.ListVMs(dialCtx)
	if err != nil || vms == nil {
		return active
	}
	for _, inst := range vms.Instances {
		if ws := strings.TrimSpace(inst.WorkspacePath); ws != "" {
			active[filepath.Clean(ws)] = true
		}
	}
	return active
}

func rootTreeSizeNoSymlinks(parent *os.Root, name string) (int64, bool) {
	info, err := parent.Lstat(name)
	if err != nil {
		return 0, false
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return 0, true
	}
	if !info.IsDir() {
		return info.Size(), false
	}
	subRoot, err := parent.OpenRoot(name)
	if err != nil {
		return 0, false
	}
	defer func() { _ = subRoot.Close() }()

	f, err := subRoot.Open(".")
	if err != nil {
		return 0, false
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		return 0, false
	}
	var total int64
	for _, entry := range entries {
		sz, hasSym := rootTreeSizeNoSymlinks(subRoot, entry.Name())
		if hasSym {
			return total, true
		}
		total += sz
	}
	return total, false
}

func rootRemoveTreeNoSymlinks(parent *os.Root, name string) error {
	info, err := parent.Lstat(name)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink removal: %s", name)
	}
	if !info.IsDir() {
		return parent.Remove(name)
	}
	subRoot, err := parent.OpenRoot(name)
	if err != nil {
		return err
	}
	f, err := subRoot.Open(".")
	if err != nil {
		_ = subRoot.Close()
		return err
	}
	entries, err := f.ReadDir(-1)
	_ = f.Close()
	if err != nil {
		_ = subRoot.Close()
		return err
	}
	for _, entry := range entries {
		if rmErr := rootRemoveTreeNoSymlinks(subRoot, entry.Name()); rmErr != nil {
			_ = subRoot.Close()
			return rmErr
		}
	}
	_ = subRoot.Close()
	return parent.Remove(name)
}
