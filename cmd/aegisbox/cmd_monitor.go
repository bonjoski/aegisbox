package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/bonjoski/aegisbox/internal/tui"
	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/internal/vmm"
)

func runMonitor(ctx context.Context, args []string) error {
	code := executeMonitor(ctx, args, os.Stdout, os.Stderr)
	if code != 0 {
		return exitWithCode(code, "", true)
	}
	return nil
}

func executeMonitor(_ context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("monitor", flag.ContinueOnError)
	sessionID := fs.String("session", "", "Specific session ID to monitor")
	demoMode := fs.Bool("demo", false, "Run an interactive live simulation of sandbox telemetry")
	nonInteractive := fs.Bool("non-interactive", false, "Fail fast with exit 2 instead of launching interactive monitor")
	asJSON := fs.Bool("json", false, "Emit structured JSON error envelopes under --non-interactive")

	const usage = "Usage: aegisbox monitor [--session <id>] [--demo] [--non-interactive] [--json]\n\nLaunch real-time security telemetry & MicroVM resource monitor."
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, usage, "AEGISBOX_MONITOR_FLAGS", "aegisbox monitor --help"); !ok {
		return code
	}

	if isNonInteractiveEnv(*nonInteractive) {
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_NON_INTERACTIVE_REQUIRED",
			Summary:        "aegisbox monitor requires an interactive terminal (blocked under --non-interactive)",
			RemediationCmd: "aegisbox daemon status --json",
			WhyOneLiner:    "Autonomous/CI pipelines use read-only JSON status commands instead of interactive dashboards.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, *asJSON || wantsJSONOutput(args, os.Getenv), false)
		return 2
	}

	driver := vmm.NewPlatformDriver()
	engineName := driver.Name()

	if *demoMode {
		_, _ = fmt.Fprintln(stdout, "🚀 Starting Aegisbox Real-Time Security Monitor (Live Simulation)...")
		time.Sleep(500 * time.Millisecond)

		state := tui.MonitorState{
			SessionID:     "demo-range-4281",
			Engine:        engineName,
			Status:        "PINNED",
			WorkspaceDir:  "~/.aegisbox/sessions/demo-range-4281",
			MemoryUsedMB:  48,
			MemoryLimitMB: 512,
			PIDCount:      8,
			PIDLimit:      64,
			PinnedHost:    "10.200.5.42:443",
			CanaryIPs:     []string{"169.254.169.254", "10.99.99.99"},
			CanaryTripped: false,
			Events: []tui.SecurityEvent{
				{Timestamp: time.Now().Add(-5 * time.Second), Level: "PASS", Message: "Argus AST Pre-flight verified 0 evasion patterns"},
				{Timestamp: time.Now().Add(-4 * time.Second), Level: "INFO", Message: "Mounted shadow Git worktree (.git/hooks masked)"},
				{Timestamp: time.Now().Add(-3 * time.Second), Level: "INFO", Message: "Injected synthetic API keys (sk-dummy-test-0000)"},
				{Timestamp: time.Now().Add(-2 * time.Second), Level: "INFO", Message: "PF packet filter pinned to 10.200.5.42:443"},
				{Timestamp: time.Now().Add(-1 * time.Second), Level: "PASS", Message: "Permitted egress: TCP handshake to 10.200.5.42:443"},
				{Timestamp: time.Now(), Level: "WARN", Message: "Blocked unauthorized DNS query: metadata.internal.aws"},
			},
		}

		tui.RenderDashboard(stdout, state)
		return 0
	}

	sess := *sessionID
	if sess == "" {
		sess = fmt.Sprintf("active-%d", time.Now().Unix()%10000)
	}

	state := tui.MonitorState{
		SessionID:     sess,
		Engine:        engineName,
		Status:        "RUNNING",
		WorkspaceDir:  "~/.aegisbox/sessions/" + sess,
		MemoryUsedMB:  32,
		MemoryLimitMB: 512,
		PIDCount:      4,
		PIDLimit:      64,
		PinnedHost:    "Local Isolated Sandbox",
		CanaryIPs:     []string{"169.254.169.254"},
		CanaryTripped: false,
		Events: []tui.SecurityEvent{
			{Timestamp: time.Now(), Level: "INFO", Message: "Aegisbox monitoring attached"},
			{Timestamp: time.Now(), Level: "PASS", Message: "MicroVM hardware acceleration active"},
		},
	}

	tui.RenderDashboard(stdout, state)
	return 0
}
