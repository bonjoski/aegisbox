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

	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/workspace"
)

func renderDiffErr(stderr io.Writer, useJSON bool, code, summary, rem, why string, exitCode int) int {
	ffe := &ux.FixForwardError{
		Tool:           "aegisbox",
		Code:           code,
		Summary:        summary,
		RemediationCmd: rem,
		WhyOneLiner:    why,
		ExitCode:       exitCode,
	}
	_ = ffe.Render(stderr, useJSON, false)
	return exitCode
}

func runDiff(ctx context.Context, args []string) error {
	code := executeDiff(ctx, args, os.Stdout, os.Stderr)
	if code != 0 {
		return exitWithCode(code, "", true)
	}
	return nil
}

func executeDiff(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	diffFlags := flag.NewFlagSet("diff", flag.ContinueOnError)
	sessionID := diffFlags.String("session", "", "Specific session ID to inspect")
	apply := diffFlags.Bool("apply", false, "Apply isolated changes to the current host workspace")
	asJSON := diffFlags.Bool("json", false, "Emit structured JSON delta summary")
	quiet := diffFlags.Bool("quiet", false, "Suppress non-essential output")
	diffFlags.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")

	const usage = "Usage: aegisbox diff [--session <id>] [--apply] [--json] [-q]\n\nInspect or apply workspace changes staged by an aegisbox session."
	if code, ok := parsePOSIXFlags(diffFlags, args, stdout, stderr, usage, "AEGISBOX_DIFF_FLAGS", "aegisbox diff --help"); !ok {
		return code
	}
	useJSON := *asJSON || wantsJSONOutput(args, os.Getenv)

	if *sessionID != "" && (strings.Contains(*sessionID, "/") || strings.Contains(*sessionID, "\\") || strings.Contains(*sessionID, "..")) {
		return renderDiffErr(stderr, useJSON, "AEGISBOX_DIFF_INVALID_SESSION",
			"Invalid session ID: path separators and '..' are not allowed",
			"aegisbox diff --session <id>",
			"Session IDs map directly to a single staging directory under TMPDIR.", 2)
	}

	cwd, err := os.Getwd()
	if err != nil {
		return renderDiffErr(stderr, useJSON, "AEGISBOX_DIFF_CWD_ERROR",
			fmt.Sprintf("Failed to determine current working directory: %v", err),
			"cd <repo-root> && aegisbox diff",
			"Aegisbox diff inspects changes relative to the current workspace root.", 1)
	}

	mgr, err := workspace.NewWorkspaceManager("")
	if err != nil {
		return renderDiffErr(stderr, useJSON, "AEGISBOX_DIFF_MANAGER_ERROR",
			fmt.Sprintf("Failed to initialize workspace manager: %v", err),
			"aegisbox doctor",
			"Workspace manager requires accessible staging storage.", 1)
	}

	targetDir, handled := resolveDiffTargetDir(*sessionID, stdout, useJSON, *quiet)
	if handled {
		return 0
	}

	session, err := mgr.CreateSession(ctx, workspace.ShadowConfig{BaseDir: cwd, Mode: workspace.ModeGitWorktree})
	if err != nil {
		return renderDiffErr(stderr, useJSON, "AEGISBOX_DIFF_SESSION_ERROR",
			fmt.Sprintf("Failed to inspect workspace session: %v", err),
			"aegisbox diff --json",
			"Workspace inspection failed against the current repository state.", 1)
	}
	defer func() { _ = session.Cleanup(ctx) }()

	diff, err := session.CaptureDiff(ctx)
	if err != nil {
		return renderDiffErr(stderr, useJSON, "AEGISBOX_DIFF_CAPTURE_ERROR",
			fmt.Sprintf("Failed to capture diff: %v", err),
			"git status && aegisbox diff",
			"Capturing delta requires a readable workspace.", 1)
	}

	applied := false
	hasChanges := len(diff.FilesAdded) > 0 || len(diff.FilesModified) > 0 || len(diff.FilesDeleted) > 0
	if *apply && hasChanges {
		if err := session.ApplyToHost(ctx); err != nil {
			return renderDiffErr(stderr, useJSON, "AEGISBOX_DIFF_APPLY_ERROR",
				fmt.Sprintf("Failed to apply changes: %v", err),
				"aegisbox diff --session "+filepath.Base(targetDir),
				"Host workspace could not accept the staged patch cleanly.", 1)
		}
		applied = true
	}

	renderDiffOutput(stdout, targetDir, diff, hasChanges, applied, useJSON, *quiet)
	return 0
}

func resolveDiffTargetDir(sessionID string, stdout io.Writer, useJSON, quiet bool) (string, bool) {
	baseTmp := os.TempDir()
	rawMatches, _ := filepath.Glob(filepath.Join(baseTmp, "aegisbox-*"))
	var matches []string
	for _, m := range rawMatches {
		base := filepath.Base(m)
		if base == "aegisbox-events.jsonl" || strings.HasPrefix(base, "aegisbox-telemetry-") || base == "aegisbox-tinmind-traces" {
			continue
		}
		if info, lErr := os.Lstat(m); lErr == nil && info.IsDir() {
			matches = append(matches, m)
		}
	}

	if len(matches) == 0 && sessionID == "" {
		if useJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"active_sessions": 0, "applied": false,
				"files_added": []string{}, "files_modified": []string{}, "files_deleted": []string{},
			}, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(b))
		} else if !quiet {
			_, _ = fmt.Fprintln(stdout, "🔍 Aegisbox Workspace Delta Inspector")
			_, _ = fmt.Fprintln(stdout, "ℹ️  No active ephemeral sessions found in staging.")
			_, _ = fmt.Fprintln(stdout, "   Any changes produced by 'aegisbox exec' without --apply were safely quarantined.")
		}
		return "", true
	}

	targetDir := ""
	if sessionID != "" {
		targetDir = filepath.Join(baseTmp, fmt.Sprintf("aegisbox-%s", sessionID))
	} else if len(matches) > 0 {
		targetDir = matches[len(matches)-1]
	}

	if _, err := os.Lstat(targetDir); os.IsNotExist(err) {
		if useJSON {
			b, _ := json.MarshalIndent(map[string]any{"session_dir": targetDir, "found": false, "applied": false}, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(b))
		} else if !quiet {
			_, _ = fmt.Fprintf(stdout, "Session directory not found: %s\n", targetDir)
		}
		return "", true
	}
	return targetDir, false
}

func renderDiffOutput(stdout io.Writer, targetDir string, diff *workspace.DiffReport, hasChanges, applied, useJSON, quiet bool) {
	if useJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"session_dir": filepath.Base(targetDir), "found": true, "applied": applied,
			"files_added": diff.FilesAdded, "files_modified": diff.FilesModified, "files_deleted": diff.FilesDeleted,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return
	}
	if quiet {
		return
	}
	_, _ = fmt.Fprintf(stdout, "🔍 Aegisbox Workspace Delta Inspector\n📂 Inspecting staged session: %s\n", filepath.Base(targetDir))
	if !hasChanges {
		_, _ = fmt.Fprintln(stdout, "✨ Clean workspace: No file modifications detected.")
		return
	}
	_, _ = fmt.Fprintf(stdout, "Delta Summary: %d added, %d modified, %d deleted\n",
		len(diff.FilesAdded), len(diff.FilesModified), len(diff.FilesDeleted))
	for _, f := range diff.FilesAdded {
		_, _ = fmt.Fprintf(stdout, "  + [ADD] %s\n", f)
	}
	for _, f := range diff.FilesModified {
		_, _ = fmt.Fprintf(stdout, "  ~ [MOD] %s\n", f)
	}
	for _, f := range diff.FilesDeleted {
		_, _ = fmt.Fprintf(stdout, "  - [DEL] %s\n", f)
	}
	if applied {
		_, _ = fmt.Fprintln(stdout, "✅ Changes applied successfully.")
	}
}
