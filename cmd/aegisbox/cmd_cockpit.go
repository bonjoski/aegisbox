package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"

	"github.com/bonjoski/aegisbox/internal/ux"
)

func runCockpit(ctx context.Context, args []string) error {
	return executeCockpit(ctx, args, os.Stdout, os.Stderr)
}

func executeCockpit(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cockpitFlags := flag.NewFlagSet("cockpit", flag.ContinueOnError)
	detach := cockpitFlags.Bool("detach", false, "Run Aegisbox Cockpit detached in the background")
	cockpitFlags.BoolVar(detach, "d", false, "Run Aegisbox Cockpit detached in the background (shorthand)")
	nonInteractive := cockpitFlags.Bool("non-interactive", false, "Fail fast with exit 2 instead of launching GUI app")
	asJSON := cockpitFlags.Bool("json", false, "Emit structured JSON error envelopes under --non-interactive")

	const usage = "Usage: aegisbox cockpit [--detach|-d] [--non-interactive] [--json]\n\nLaunch the Aegisbox Cockpit desktop observability application."
	if code, ok := parsePOSIXFlags(cockpitFlags, args, stdout, stderr, usage, "AEGISBOX_COCKPIT_FLAGS", "aegisbox cockpit --help"); !ok {
		return exitWithCode(code, "", true)
	}

	if isNonInteractiveEnv(*nonInteractive) {
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_NON_INTERACTIVE_REQUIRED",
			Summary:        "aegisbox cockpit requires a desktop GUI session (blocked under --non-interactive)",
			RemediationCmd: "aegisbox daemon status --json",
			WhyOneLiner:    "Use CLI diagnostics (`doctor --json`, `daemon status --json`) in headless or CI environments.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, *asJSON || wantsJSONOutput(args, os.Getenv), false)
		return exitWithCode(2, "", true)
	}

	cockpitPath, isAppBundle, err := findAegisboxCockpit()
	if err != nil {
		return err
	}

	var cmd *exec.Cmd
	if isAppBundle && runtime.GOOS == "darwin" {
		cmdArgs := []string{"-a", cockpitPath}
		if !*detach {
			cmdArgs = append(cmdArgs, "-W") // wait for app to terminate
		}
		cmd = exec.CommandContext(ctx, "open", cmdArgs...)
	} else {
		cmd = exec.CommandContext(ctx, cockpitPath, cockpitFlags.Args()...)
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		cmd.Stdin = os.Stdin
	}

	if *detach {
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("failed to start Aegisbox Cockpit: %w", err)
		}
		fmt.Printf("🚀 Started Aegisbox Cockpit (PID %d)\n", cmd.Process.Pid)
		return nil
	}

	return cmd.Run()
}

func findAegisboxCockpit() (path string, isAppBundle bool, err error) {
	// 1. Check PATH for aegisbox-cockpit or aegisbox-desktop
	for _, name := range []string{"aegisbox-cockpit", "aegisbox-desktop"} {
		if p, err := exec.LookPath(name); err == nil {
			return p, false, nil
		}
	}

	// 2. Check adjacent to current executable
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		for _, name := range []string{"aegisbox-cockpit", "aegisbox-desktop"} {
			candidate := filepath.Join(dir, name)
			if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
				return candidate, false, nil
			}
		}
		for _, appName := range []string{
			filepath.Join(dir, "Aegisbox Cockpit.app"),
			filepath.Join(dir, "..", "Aegisbox Cockpit.app"),
		} {
			if info, err := os.Stat(appName); err == nil && info.IsDir() {
				return appName, true, nil
			}
		}
	}

	// 3. macOS standard application folders
	if runtime.GOOS == "darwin" {
		home := os.Getenv("HOME")
		appPaths := []string{
			"/Applications/Aegisbox Cockpit.app",
			filepath.Join(home, "Applications/Aegisbox Cockpit.app"),
		}
		for _, app := range appPaths {
			if info, err := os.Stat(app); err == nil && info.IsDir() {
				return app, true, nil
			}
		}
	}

	// 4. Local workspace development paths
	devPaths := []string{
		"bin/Aegisbox Cockpit.app",
		"desktop/src-tauri/target/release/aegisbox-desktop",
		"desktop/src-tauri/target/debug/aegisbox-desktop",
	}
	for _, dev := range devPaths {
		if info, err := os.Stat(dev); err == nil {
			if filepath.Ext(dev) == ".app" && info.IsDir() {
				return dev, true, nil
			}
			if !info.IsDir() {
				return dev, false, nil
			}
		}
	}

	return "", false, fmt.Errorf("aegisbox-cockpit not found on PATH or in /Applications.\nBuild with 'cd desktop && npm run build && cd src-tauri && cargo build --release' or install via Homebrew")
}
