package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
)

type cliExitError struct {
	code     int
	msg      string
	rendered bool
}

func (e *cliExitError) Error() string {
	if e == nil {
		return ""
	}
	return e.msg
}

func exitHelp() error {
	return &cliExitError{code: 0, rendered: true}
}

func exitWithCode(code int, msg string, rendered bool) error {
	return &cliExitError{code: code, msg: msg, rendered: rendered}
}

func handleSubcommandErr(err error) {
	if err == nil {
		return
	}
	var ce *cliExitError
	if errors.As(err, &ce) {
		if !ce.rendered && ce.msg != "" {
			fmt.Fprintf(os.Stderr, "Error: %s\n", ce.msg)
		}
		os.Exit(ce.code)
	}
	fmt.Fprintf(os.Stderr, "Error: %v\n", err)
	os.Exit(1)
}

func hasPOSIXHelpFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-h" || a == "--help" || a == "-help" {
			return true
		}
	}
	return false
}

func hasQuietFlag(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == "-q" || a == "--quiet" || a == "--quiet=true" {
			return true
		}
	}
	return false
}

func formatPOSIXFlagName(name string) string {
	if len(name) <= 1 {
		return "-" + name
	}
	return "--" + name
}

func renderPOSIXFlagDefaults(w io.Writer, fs *flag.FlagSet) {
	if fs == nil {
		return
	}
	var flags []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) {
		flags = append(flags, f)
	})
	if len(flags) == 0 {
		return
	}
	sort.Slice(flags, func(i, j int) bool {
		return flags[i].Name < flags[j].Name
	})
	_, _ = fmt.Fprintln(w, "\nFlags:")
	for _, f := range flags {
		label := formatPOSIXFlagName(f.Name)
		if f.DefValue != "" && f.DefValue != "false" {
			_, _ = fmt.Fprintf(w, "  %-22s %s (default: %s)\n", label, f.Usage, f.DefValue)
		} else {
			_, _ = fmt.Fprintf(w, "  %-22s %s\n", label, f.Usage)
		}
	}
}

// parsePOSIXFlags parses subcommand flags fail-closed with ContinueOnError:
// - `--help` / `-h` routes strictly to stdout and returns (0, false)
// - Parse errors render a UB-CLI-v2 FixForwardError strictly to stderr and return (2, false)
func parsePOSIXFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usage, code, fixCmd string) (int, bool) {
	fs.SetOutput(io.Discard)
	if hasPOSIXHelpFlag(args) {
		_, _ = fmt.Fprintln(stdout, strings.TrimRight(usage, "\n"))
		renderPOSIXFlagDefaults(stdout, fs)
		return 0, false
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(stdout, strings.TrimRight(usage, "\n"))
			renderPOSIXFlagDefaults(stdout, fs)
			return 0, false
		}
		asJSON := wantsJSONOutput(args, os.Getenv)
		if strings.TrimSpace(code) == "" {
			code = "AEGISBOX_INVALID_FLAGS"
		}
		if strings.TrimSpace(fixCmd) == "" {
			fixCmd = fmt.Sprintf("aegisbox %s --help", fs.Name())
		}
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           code,
			Summary:        err.Error(),
			RemediationCmd: fixCmd,
			WhyOneLiner:    "Flags use POSIX --double-dash syntax; run --help to view supported flags and defaults.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, asJSON, false)
		return 2, false
	}
	return 0, true
}

func splitDashDash(args []string) ([]string, []string, bool) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:], true
		}
	}
	return args, nil, false
}

func isNonInteractiveEnv(flagVal bool) bool {
	if flagVal {
		return true
	}
	v := strings.TrimSpace(os.Getenv("AEGISBOX_NON_INTERACTIVE"))
	if strings.EqualFold(v, "1") || strings.EqualFold(v, "true") {
		return true
	}
	return false
}

func aegisboxHomeDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("AEGISBOX_HOME")); env != "" {
		return filepath.Clean(env), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".aegisbox"), nil
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "Emit version and daemon provenance as JSON")
	quiet := fs.Bool("quiet", false, "Print bare semantic version only")
	fs.BoolVar(quiet, "q", false, "Print bare semantic version only (alias)")
	if code, ok := parsePOSIXFlags(fs, args, stdout, stderr, "Usage: aegisbox version [--json] [-q]\n\nDisplay Aegisbox CLI, Go runtime, and reachable aegisboxd daemon provenance.", "AEGISBOX_VERSION_FLAGS", "aegisbox version --json"); !ok {
		return code
	}

	daemonVer := ""
	if sockPath, err := ipc.DefaultSocketPath(); err == nil {
		if fi, sErr := os.Lstat(sockPath); sErr == nil && fi.Mode()&os.ModeSymlink == 0 && fi.Mode()&os.ModeSocket != 0 {
			dialCtx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
			if client, dErr := ipc.NewClient(dialCtx, sockPath); dErr == nil {
				if authResp, aErr := client.Authenticate(dialCtx, version.Version); aErr == nil {
					daemonVer = authResp.DaemonVersion
				}
				_ = client.Close()
			}
			cancel()
		}
	}

	if *asJSON {
		payload := map[string]any{
			"version":        version.Version,
			"commit":         version.GitCommit,
			"build_date":     version.BuildDate,
			"go_version":     runtime.Version(),
			"os_arch":        runtime.GOOS + "/" + runtime.GOARCH,
			"daemon_version": daemonVer,
		}
		b, _ := json.MarshalIndent(payload, "", "  ")
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}
	if *quiet {
		_, _ = fmt.Fprintln(stdout, version.Version)
		return 0
	}
	_, _ = fmt.Fprintln(stdout, version.Full())
	return 0
}
