package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func runDaemon(ctx context.Context, args []string) error {
	if len(args) == 0 || hasPOSIXHelpFlag([]string{args[0]}) || strings.EqualFold(args[0], "help") {
		printDaemonUsage(os.Stdout)
		return nil
	}

	sub := args[0]
	switch sub {
	case "status":
		return daemonStatus(ctx, args[1:], os.Stdout, os.Stderr)
	case "health":
		code := executeDaemonHealth(ctx, args[1:], os.Stdout, os.Stderr)
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return nil
	case "logs":
		code := executeDaemonLogs(args[1:], os.Stdout, os.Stderr)
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return nil
	case "start":
		return daemonStart(ctx, args[1:])
	case "stop":
		return daemonStop(ctx, args[1:], os.Stdout, os.Stderr)
	default:
		if strings.HasPrefix(sub, "-") {
			ffe := &ux.FixForwardError{
				Tool:           "aegisbox",
				Code:           "AEGISBOX_DAEMON_UNKNOWN_FLAG",
				Summary:        fmt.Sprintf("Unknown daemon flag %q", sub),
				RemediationCmd: "aegisbox daemon --help",
				WhyOneLiner:    "Pass a daemon sub-action (status, health, logs, start, stop) before sub-action flags.",
				ExitCode:       2,
			}
			_ = ffe.Render(os.Stderr, wantsJSONOutput(args, os.Getenv), false)
			return exitWithCode(2, "", true)
		}
		return fmt.Errorf("unknown daemon subcommand %q (expected status, health, logs, start, stop)", sub)
	}
}

func printDaemonUsage(w io.Writer) {
	_, _ = fmt.Fprintln(w, `Manage the headless Aegisbox orchestration daemon (aegisboxd).

Usage:
  aegisbox daemon <command> [flags]

Commands:
  status   Check if aegisboxd is running and display session/feature status [--json] [-q]
  health   Verify daemon heartbeat readiness [--wait] [--timeout 5s] [--json] [-q]
  logs     Display tail of ~/.aegisbox/aegisboxd.log [--lines 50] [--json]
  start    Launch aegisboxd in the background (pass --allow-degraded-local if degraded)
  stop     Gracefully terminate the running aegisboxd service`)
}

func daemonStatus(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("daemon status", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit daemon status as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, "Usage: aegisbox daemon status [--json] [-q]", "AEGISBOX_DAEMON_FLAGS", "aegisbox daemon status --json"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return nil
	}

	socketPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()

	client, err := ipc.NewClient(dialCtx, socketPath)
	if err != nil {
		if *asJSON {
			b, _ := json.MarshalIndent(map[string]any{
				"running":     false,
				"healthy":     false,
				"socket_path": socketPath,
				"error":       err.Error(),
			}, "", "  ")
			_, _ = fmt.Fprintln(stdout, string(b))
			return nil
		}
		if !*quiet {
			_, _ = fmt.Fprintf(stdout, "● aegisboxd is NOT running (could not connect to %s)\n", socketPath)
		}
		return nil
	}
	defer client.Close()

	resp, err := client.Authenticate(dialCtx, version.Version)
	if err != nil {
		return fmt.Errorf("failed to authenticate with daemon: %w", err)
	}

	hb, err := client.Heartbeat(dialCtx)
	if err != nil {
		return fmt.Errorf("failed to query daemon heartbeat: %w", err)
	}

	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"running":            true,
			"healthy":            hb.IsHealthy,
			"socket_path":        socketPath,
			"daemon_version":     resp.DaemonVersion,
			"supported_features": resp.SupportedFeatures,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return nil
	}
	if *quiet {
		return nil
	}

	_, _ = fmt.Fprintf(stdout, "● aegisboxd is RUNNING\n\n")
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintf(w, "  Daemon Version:\t%s\n", resp.DaemonVersion)
	fmt.Fprintf(w, "  Socket Path:\t%s\n", socketPath)
	fmt.Fprintf(w, "  Health Status:\t%v\n", hb.IsHealthy)
	fmt.Fprintf(w, "  Supported Features:\t%v\n", resp.SupportedFeatures)
	_ = w.Flush()
	return nil
}

func executeDaemonHealth(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon health", flag.ContinueOnError)
	wait := fs.Bool("wait", false, "Wait up to --timeout for daemon heartbeat readiness")
	timeout := fs.Duration("timeout", 5*time.Second, "Wait timeout when --wait is enabled")
	asJSON := fs.Bool("json", false, "Emit structured JSON readiness status")
	quiet := fs.Bool("quiet", false, "Suppress output (exit code only)")
	fs.BoolVar(quiet, "q", false, "Suppress output (alias)")
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, "Usage: aegisbox daemon health [--wait] [--timeout 5s] [--json] [-q]", "AEGISBOX_DAEMON_FLAGS", "aegisbox daemon health --json"); !ok {
		return code
	}

	socketPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return 1
	}

	checkOnce := func() (bool, string, string) {
		dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		client, dErr := ipc.NewClient(dialCtx, socketPath)
		if dErr != nil {
			return false, "", dErr.Error()
		}
		defer client.Close()
		authResp, aErr := client.Authenticate(dialCtx, version.Version)
		if aErr != nil {
			return false, "", aErr.Error()
		}
		hb, hErr := client.Heartbeat(dialCtx)
		if hErr != nil {
			return false, authResp.DaemonVersion, hErr.Error()
		}
		return hb.IsHealthy, authResp.DaemonVersion, ""
	}

	healthy, dVer, lastErr := checkOnce()
	if !healthy && *wait {
		deadline := time.Now().Add(*timeout)
		for time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
			healthy, dVer, lastErr = checkOnce()
			if healthy {
				break
			}
		}
	}

	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{
			"healthy":        healthy,
			"socket_path":    socketPath,
			"daemon_version": dVer,
			"error":          lastErr,
		}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
	} else if !*quiet {
		if healthy {
			_, _ = fmt.Fprintf(stdout, "✓ aegisboxd healthy (%s, version=%s)\n", socketPath, dVer)
		} else {
			_, _ = fmt.Fprintf(stdout, "⚠ aegisboxd unhealthy (%s): %s\n", socketPath, lastErr)
		}
	}
	if !healthy {
		return 1
	}
	return 0
}

func executeDaemonLogs(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("daemon logs", flag.ContinueOnError)
	linesCount := fs.Int("lines", 50, "Number of trailing log lines to emit")
	asJSON := fs.Bool("json", false, "Emit log tail as JSON")
	quiet := fs.Bool("quiet", false, "Suppress header line")
	fs.BoolVar(quiet, "q", false, "Suppress header line (alias)")
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, "Usage: aegisbox daemon logs [--lines 50] [--json] [-q]", "AEGISBOX_DAEMON_FLAGS", "aegisbox daemon logs --lines 50"); !ok {
		return code
	}

	homeDir, err := aegisboxHomeDir()
	if err != nil {
		return 1
	}
	useJSON := *asJSON || wantsJSONOutput(args, os.Getenv)
	logPath := filepath.Join(homeDir, "aegisboxd.log")
	if code, done := checkDaemonLogHome(homeDir, logPath, stdout, stderr, useJSON, *quiet); done {
		return code
	}

	homeRoot, rErr := os.OpenRoot(homeDir)
	if rErr != nil {
		return 2
	}
	defer func() { _ = homeRoot.Close() }()

	raw, code, done := readDaemonLogFromRoot(homeRoot, logPath, stdout, stderr, useJSON, *quiet)
	if done {
		return code
	}

	allLines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(allLines) == 1 && allLines[0] == "" {
		allLines = nil
	}
	if n := *linesCount; n > 0 && len(allLines) > n {
		allLines = allLines[len(allLines)-n:]
	}
	if useJSON {
		b, _ := json.MarshalIndent(map[string]any{"log_path": logPath, "exists": true, "lines": allLines}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	if !*quiet {
		_, _ = fmt.Fprintf(stdout, "📄 %s (last %d lines)\n", logPath, len(allLines))
	}
	for _, line := range allLines {
		_, _ = fmt.Fprintln(stdout, line)
	}
	return 0
}

func checkDaemonLogHome(homeDir, logPath string, stdout, stderr io.Writer, useJSON, quiet bool) (int, bool) {
	hfi, hErr := os.Lstat(homeDir)
	if hErr != nil {
		if errors.Is(hErr, os.ErrNotExist) {
			renderMissingDaemonLog(logPath, stdout, useJSON, quiet)
			return 0, true
		}
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_UNSAFE_LOG_PATH",
			Summary:        fmt.Sprintf("Failed inspecting daemon home %s: %v", homeDir, hErr),
			RemediationCmd: "aegisbox doctor --json",
			WhyOneLiner:    "Aegisbox refuses inaccessible or symlinked home/log paths fail-closed.", ExitCode: 2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return 2, true
	}
	if hfi.Mode()&os.ModeSymlink != 0 {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_UNSAFE_LOG_PATH",
			Summary:        fmt.Sprintf("Refused symlinked daemon home %s", homeDir),
			RemediationCmd: "AEGISBOX_HOME=~/.aegisbox aegisbox daemon logs",
			WhyOneLiner:    "Aegisbox refuses symlinks on control and log files fail-closed.", ExitCode: 2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return 2, true
	}
	return 0, false
}

func readDaemonLogFromRoot(homeRoot *os.Root, logPath string, stdout, stderr io.Writer, useJSON, quiet bool) ([]byte, int, bool) {
	fi, lErr := homeRoot.Lstat("aegisboxd.log")
	if lErr != nil {
		if errors.Is(lErr, os.ErrNotExist) {
			renderMissingDaemonLog(logPath, stdout, useJSON, quiet)
			return nil, 0, true
		}
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_UNSAFE_LOG_PATH",
			Summary:        fmt.Sprintf("Failed inspecting daemon log %s: %v", logPath, lErr),
			RemediationCmd: "aegisbox doctor --json",
			WhyOneLiner:    "Aegisbox refuses inaccessible or symlinked log files fail-closed.", ExitCode: 2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return nil, 2, true
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_UNSAFE_LOG_PATH",
			Summary:        fmt.Sprintf("Refused unsafe non-regular/symlink daemon log %s", logPath),
			RemediationCmd: fmt.Sprintf("rm -f %q", logPath),
			WhyOneLiner:    "Aegisbox refuses symlinks on control and log files fail-closed.", ExitCode: 2,
		}
		_ = ffe.Render(stderr, useJSON, false)
		return nil, 2, true
	}
	f, oErr := homeRoot.Open("aegisboxd.log")
	if oErr != nil {
		return nil, 2, true
	}
	defer func() { _ = f.Close() }()
	if openedFI, fErr := f.Stat(); fErr != nil || !openedFI.Mode().IsRegular() {
		return nil, 2, true
	}
	raw, _ := io.ReadAll(io.LimitReader(f, 512*1024))
	return raw, 0, false
}

func renderMissingDaemonLog(logPath string, stdout io.Writer, useJSON, quiet bool) {
	if useJSON {
		b, _ := json.MarshalIndent(map[string]any{"log_path": logPath, "exists": false, "lines": []string{}}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return
	}
	if !quiet {
		_, _ = fmt.Fprintf(stdout, "No daemon log found at %s\n", logPath)
	}
}

func daemonStart(ctx context.Context, extraArgs []string) error {
	socketPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	client, err := ipc.NewClient(dialCtx, socketPath)
	cancel()
	if err == nil {
		_ = client.Close()
		fmt.Println("aegisboxd is already running.")
		return nil
	}

	daemonBin, err := exec.LookPath("aegisboxd")
	if err != nil {
		if gopath := os.Getenv("GOPATH"); gopath != "" {
			candidate := filepath.Join(gopath, "bin", "aegisboxd")
			// #nosec G703 -- GOPATH/bin/aegisboxd fallback lookup
			if _, statErr := os.Stat(candidate); statErr == nil {
				daemonBin = candidate
			}
		}
		if daemonBin == "" {
			if self, selfErr := os.Executable(); selfErr == nil {
				daemonBin = self + "d"
			} else {
				daemonBin = "aegisboxd"
			}
		}
	}

	cmd := buildDaemonCommand(ctx, daemonBin, extraArgs)
	stderrBuf := &limitedStderrBuffer{limit: 64 * 1024}
	cmd.Stderr = stderrBuf

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to spawn aegisboxd: %w", err)
	}

	exited := make(chan error, 1)
	go func() {
		exited <- cmd.Wait()
	}()

	select {
	case waitErr := <-exited:
		errText := strings.TrimSpace(stderrBuf.String())
		if errText != "" {
			return fmt.Errorf("aegisboxd failed to start (%v):\n%s", waitErr, errText)
		}
		return fmt.Errorf("aegisboxd failed to start: %w", waitErr)
	case <-time.After(350 * time.Millisecond):
	}

	fmt.Printf("Started aegisboxd (PID %d)\n", cmd.Process.Pid)
	return nil
}

// buildDaemonCommand constructs the detached aegisboxd command using context.WithoutCancel
// so cancelling or exiting the launcher CLI does not kill the background daemon.
func buildDaemonCommand(ctx context.Context, daemonBin string, extraArgs []string) *exec.Cmd {
	// #nosec G204,G702 -- daemonBin is resolved via exec.LookPath/GOPATH/os.Executable; extraArgs are CLI daemon args
	cmd := exec.CommandContext(context.WithoutCancel(ctx), daemonBin, extraArgs...)
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			if errors.Is(err, os.ErrProcessDone) {
				return os.ErrProcessDone
			}
			return cmd.Process.Kill()
		}
		return nil
	}
	cmd.WaitDelay = 3 * time.Second
	return cmd
}

// limitedStderrBuffer caps captured startup stderr at limit bytes in a concurrency-safe
// buffer so a long-lived daemon cannot cause unbounded memory growth.
type limitedStderrBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	limit int
}

func (b *limitedStderrBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if rem := b.limit - b.buf.Len(); rem > 0 {
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *limitedStderrBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func daemonStop(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("daemon stop", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit stop status as JSON")
	quiet := fs.Bool("quiet", false, "Suppress non-essential output")
	fs.BoolVar(quiet, "q", false, "Suppress non-essential output (alias)")
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, "Usage: aegisbox daemon stop [--json] [-q]", "AEGISBOX_DAEMON_FLAGS", "aegisbox daemon stop --json"); !ok {
		if code != 0 {
			return exitWithCode(code, "", true)
		}
		return nil
	}

	socketPath, err := ipc.DefaultSocketPath()
	if err != nil {
		return err
	}

	dialCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client, err := ipc.NewClient(dialCtx, socketPath)
	if err != nil {
		return errors.New("aegisboxd is not running")
	}
	defer client.Close()

	if _, err := client.Authenticate(dialCtx, version.Version); err != nil {
		return fmt.Errorf("failed to authenticate with daemon: %w", err)
	}

	if *asJSON {
		b, _ := json.MarshalIndent(map[string]any{"stopped": true, "socket_path": socketPath}, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return nil
	}
	if !*quiet {
		_, _ = fmt.Fprintln(stdout, "Sent shutdown signal to aegisboxd.")
	}
	return nil
}
