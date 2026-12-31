package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/internal/ux"
	"github.com/bonjoski/aegisbox/internal/vmm"
	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
)

const (
	doctorSchemaVersion     = "aegisbox.doctor.v1"
	doctorHypervisorTimeout = 5 * time.Second
	doctorSocketTimeout     = 500 * time.Millisecond
)

// DoctorCheck represents one diagnostic check in `aegisbox doctor`.
type DoctorCheck struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status"` // "pass", "fail", "degraded", "warn", "optional"
	Required    bool   `json:"required"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

// ProtectionTier summarizes readiness for each of Aegisbox's four defense-in-depth tiers.
type ProtectionTier struct {
	Tier   int    `json:"tier"`
	Name   string `json:"name"`
	Status string `json:"status"` // "ACTIVE", "DEGRADED_LOCAL", "UNAVAILABLE"
	Detail string `json:"detail"`
}

// DoctorReport is the machine-readable JSON contract for `aegisbox doctor --json`.
type DoctorReport struct {
	SchemaVersion         string           `json:"schema_version"`
	Version               string           `json:"version"`
	OS                    string           `json:"os"`
	Arch                  string           `json:"arch"`
	Status                string           `json:"status"` // "READY", "DEGRADED_LOCAL", "FAIL_CLOSED", "FAIL"
	HypervisorDriver      string           `json:"hypervisor_driver"`
	HypervisorAvailable   bool             `json:"hypervisor_available"`
	NetgatePfctlAvailable bool             `json:"netgate_pfctl_available"`
	DegradedLocalRequired bool             `json:"degraded_local_required"`
	AllowDegradedLocal    bool             `json:"allow_degraded_local"`
	ActiveProfile         string           `json:"active_profile"`
	Checks                []DoctorCheck    `json:"checks"`
	ProtectionMatrix      []ProtectionTier `json:"protection_matrix"`
	Remediation           []string         `json:"remediation,omitempty"`
}

type doctorProbes struct {
	goos              string
	goarch            string
	lookPath          func(file string) (string, error)
	trustedExecutable func(goos, path string) bool
	hypervisorName    func() string
	verifyHypervisor  func(ctx context.Context) error
	aegisboxSockPath  func() (string, error)
	queryProfile      func(ctx context.Context, sockPath string) (string, bool, error)
	locksmithSockPath func() []string
	probeSocket       func(path string) (exists bool, status string, detail string, safeToDial bool)
	dialUnixLive      func(ctx context.Context, path string) error
	getenv            func(key string) string
}

func defaultDoctorProbes() doctorProbes {
	driver := vmm.NewPlatformDriver()
	return doctorProbes{
		goos:              runtime.GOOS,
		goarch:            runtime.GOARCH,
		lookPath:          exec.LookPath,
		trustedExecutable: isTrustedSystemExecutable,
		hypervisorName:    driver.Name,
		verifyHypervisor:  driver.VerifyPrerequisites,
		aegisboxSockPath:  ipc.DefaultSocketPath,
		queryProfile:      queryDaemonActiveProfile,
		locksmithSockPath: func() []string {
			return candidateLocksmithSockets(os.Getenv, os.UserHomeDir)
		},
		probeSocket:  probeSocketPathSafety,
		dialUnixLive: dialUnixSocketWithTimeout,
		getenv:       os.Getenv,
	}
}

func runDoctor(ctx context.Context, args []string) int {
	return executeDoctor(ctx, args, os.Stdout, os.Stderr, defaultDoctorProbes())
}

func executeDoctor(ctx context.Context, args []string, stdout, stderr io.Writer, probes doctorProbes) int {
	if len(args) == 1 && args[0] == "help" {
		printDoctorUsage(stdout)
		return 0
	}

	preJSON := wantsJSONOutput(args, probes.getenv)
	preWhy := wantsWhyOutput(args)

	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", false, "Emit machine-readable JSON diagnostics report")
	allowDegradedLocal := fs.Bool("allow-degraded-local", false, "Explicitly permit degraded Tier-1 local host confinement when hardware microVM or packet filter prerequisites are unavailable")
	showWhy := fs.Bool("why", false, "Include progressive-disclosure Fix-Forward diagnostics on error")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printDoctorUsage(stdout)
			return 0
		}
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_DOCTOR_INVALID_FLAGS",
			Summary:        fmt.Sprintf("Invalid flags for `aegisbox doctor`: %v", err),
			RemediationCmd: "aegisbox doctor [--json] [--allow-degraded-local]",
			WhyOneLiner:    "Run `aegisbox doctor --help` to inspect all supported diagnostic flags.",
			DeepWhy:        "Doctor enforces fail-closed AEG-01 readiness verification and accepts --json, --allow-degraded-local, --why, and --help.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, preJSON, preWhy)
		return 2
	}

	jsonOut := resolveDoctorJSONOutput(fs, *asJSON, probes.getenv)
	if fs.NArg() > 0 {
		ffe := &ux.FixForwardError{
			Tool: "aegisbox", Code: "AEGISBOX_DOCTOR_UNEXPECTED_ARGS",
			Summary:        fmt.Sprintf("Unexpected positional arguments for `aegisbox doctor`: %s", strings.Join(fs.Args(), " ")),
			RemediationCmd: "aegisbox doctor [--json] [--allow-degraded-local]",
			WhyOneLiner:    "`aegisbox doctor` takes no positional arguments.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, jsonOut, *showWhy)
		return 2
	}

	report, exitCode := buildDoctorReport(ctx, *allowDegradedLocal, probes)
	if jsonOut {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fmt.Fprintf(stderr, "Error encoding doctor JSON: %v\n", err)
			return 2
		}
		return exitCode
	}
	renderDoctorHuman(stdout, report)
	return exitCode
}

func resolveDoctorJSONOutput(fs *flag.FlagSet, flagVal bool, getenv func(string) string) bool {
	jsonFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "json" {
			jsonFlagSet = true
		}
	})
	if jsonFlagSet {
		return flagVal
	}
	return strings.EqualFold(strings.TrimSpace(getenv("AEGISBOX_OUTPUT")), "json")
}

func buildDoctorReport(ctx context.Context, allowDegradedLocal bool, probes doctorProbes) (DoctorReport, int) {
	report := DoctorReport{
		SchemaVersion:      doctorSchemaVersion,
		Version:            version.Version,
		OS:                 probes.goos,
		Arch:               probes.goarch,
		HypervisorDriver:   probes.hypervisorName(),
		AllowDegradedLocal: allowDegradedLocal,
		ActiveProfile:      "standard (default; daemon offline)",
	}

	var remediations []string
	addRemediation := func(cmd string) {
		cmd = strings.TrimSpace(cmd)
		if cmd == "" {
			return
		}
		for _, existing := range remediations {
			if existing == cmd {
				return
			}
		}
		remediations = append(remediations, cmd)
	}

	gitCheck, gitAvailable := checkGitPrereq(probes)
	if !gitAvailable {
		addRemediation(gitCheck.Remediation)
	}
	report.Checks = append(report.Checks, gitCheck)

	hvCheck, hvAvailable := checkHypervisorPrereq(ctx, probes, report.HypervisorDriver, allowDegradedLocal)
	report.HypervisorAvailable = hvAvailable
	if !hvAvailable {
		addRemediation(hvCheck.Remediation)
	}
	report.Checks = append(report.Checks, hvCheck)

	netCheck, netAvailable := probePacketFilter(probes, allowDegradedLocal)
	report.NetgatePfctlAvailable = netAvailable
	if !netAvailable {
		addRemediation(netCheck.Remediation)
	}
	report.Checks = append(report.Checks, netCheck)

	daemonCheck, activeProfile := probeAegisboxDaemon(ctx, probes)
	report.ActiveProfile = activeProfile
	report.Checks = append(report.Checks, daemonCheck)

	locksmithCheck := probeLocksmithSocket(ctx, probes)
	report.Checks = append(report.Checks, locksmithCheck)

	report.DegradedLocalRequired = !report.HypervisorAvailable || !report.NetgatePfctlAvailable
	report.ProtectionMatrix = buildProtectionMatrix(gitAvailable, report.HypervisorAvailable, report.NetgatePfctlAvailable, allowDegradedLocal, daemonCheck.Status, locksmithCheck.Status)

	status, exitCode := computeDoctorVerdict(gitAvailable, report.DegradedLocalRequired, allowDegradedLocal, addRemediation)
	report.Status = status
	report.Remediation = remediations
	return report, exitCode
}

func checkGitPrereq(probes doctorProbes) (DoctorCheck, bool) {
	check := DoctorCheck{ID: "git", Name: "Git (CoW Shadow Workspaces)", Required: true}
	gitPath, err := probes.lookPath("git")
	if err != nil {
		check.Status = "fail"
		check.Detail = "git not found on PATH (required for ephemeral workspace shadowing)"
		check.Remediation = "Install git (macOS: `xcode-select --install`; Linux: `sudo apt-get install -y git`)"
		return check, false
	}
	check.Status = "pass"
	check.Detail = gitPath
	return check, true
}

func checkHypervisorPrereq(ctx context.Context, probes doctorProbes, driverName string, allowDegradedLocal bool) (DoctorCheck, bool) {
	check := DoctorCheck{ID: "hypervisor", Name: fmt.Sprintf("Hardware Hypervisor (%s)", driverName), Required: true}
	hvCtx, hvCancel := context.WithTimeout(ctx, doctorHypervisorTimeout)
	hvErr := probes.verifyHypervisor(hvCtx)
	hvCancel()
	if hvErr != nil {
		check.Detail = hvErr.Error()
		check.Remediation = "Provision the microVM appliance & hypervisor entitlements (`aegisbox explain microvm`), OR explicitly opt in with `aegisbox doctor --allow-degraded-local`"
		if allowDegradedLocal {
			check.Status = "degraded"
		} else {
			check.Status = "fail"
		}
		return check, false
	}
	check.Status = "pass"
	check.Detail = "hardware virtualization and microVM appliance verified"
	return check, true
}

func computeDoctorVerdict(gitAvailable, degradedRequired, allowDegradedLocal bool, addRemediation func(string)) (string, int) {
	switch {
	case !gitAvailable:
		return "FAIL", 2
	case degradedRequired && !allowDegradedLocal:
		addRemediation("aegisbox exec --allow-degraded-local -- <cmd>  # or run `aegisbox doctor --allow-degraded-local` to verify degraded local mode")
		return "FAIL_CLOSED", 2
	case degradedRequired && allowDegradedLocal:
		return "DEGRADED_LOCAL", 0
	default:
		return "READY", 0
	}
}

func buildProtectionMatrix(gitOK, hvOK, netOK, allowDegraded bool, daemonStatus, locksmithStatus string) []ProtectionTier {
	tier2Status, tier2Detail := "ACTIVE", "Detached Git CoW worktrees & secret masking ready"
	if !gitOK {
		tier2Status, tier2Detail = "UNAVAILABLE", "git missing from PATH"
	}

	tier3Status, tier3Detail := "ACTIVE", "Hardware microVM isolation verified"
	if !hvOK {
		if allowDegraded {
			tier3Status, tier3Detail = "DEGRADED_LOCAL", "Hardware microVM unavailable; opted into Tier-1 host-OS confinement (--allow-degraded-local)"
		} else {
			tier3Status, tier3Detail = "UNAVAILABLE", "Hardware microVM prerequisites missing (AEG-01 fail-closed)"
		}
	}

	tier4Status, tier4Detail := "ACTIVE", "Host Netgate packet filter & canary tripwires verified"
	if !netOK {
		if allowDegraded {
			tier4Status, tier4Detail = "DEGRADED_LOCAL", "Host packet filter unavailable; opted into degraded local mode (--allow-degraded-local)"
		} else {
			tier4Status, tier4Detail = "UNAVAILABLE", "Host packet filter missing (AEG-01 fail-closed)"
		}
	}

	ipcNote := fmt.Sprintf("aegisboxd=%s, locksmith=%s", daemonStatus, locksmithStatus)
	return []ProtectionTier{
		{Tier: 1, Name: "Pre-Flight AST Policy & Slopsquat Gate", Status: "ACTIVE", Detail: "Built-in shell AST analyzer & package registry verifier (" + ipcNote + ")"},
		{Tier: 2, Name: "Ephemeral CoW Shadow Workspace", Status: tier2Status, Detail: tier2Detail},
		{Tier: 3, Name: "Hardware MicroVM Isolation Boundary", Status: tier3Status, Detail: tier3Detail},
		{Tier: 4, Name: "Host Network Governor (Netgate)", Status: tier4Status, Detail: tier4Detail},
	}
}

func renderDoctorHuman(w io.Writer, r DoctorReport) {
	fmt.Fprintf(w, "Aegisbox Diagnostics (%s/%s, v%s)\n", ux.SanitizeSingleLine(r.OS), ux.SanitizeSingleLine(r.Arch), ux.SanitizeSingleLine(r.Version))
	fmt.Fprintf(w, "Verdict:        %s\n", ux.SanitizeSingleLine(r.Status))
	fmt.Fprintf(w, "Active Profile: %s\n\n", ux.SanitizeSingleLine(r.ActiveProfile))

	fmt.Fprintln(w, "Checks:")
	for _, c := range r.Checks {
		reqTag := ""
		if !c.Required {
			reqTag = " [OPTIONAL]"
		}
		_, _ = fmt.Fprintf(w, "  %s %s%s: %s\n", checkIcon(c.Status), ux.SanitizeSingleLine(c.Name), reqTag, ux.SanitizeSingleLine(c.Detail))
	}

	fmt.Fprintln(w, "\nProtection Matrix (Tiers 1-4):")
	for _, t := range r.ProtectionMatrix {
		fmt.Fprintf(w, "  Tier %d | %-38s | %-14s | %s\n", t.Tier, ux.SanitizeSingleLine(t.Name), ux.SanitizeSingleLine(t.Status), ux.SanitizeSingleLine(t.Detail))
	}

	switch r.Status {
	case "READY":
		fmt.Fprintln(w, "\nVerdict: READY — Hardware microVM and Netgate isolation verified.")
	case "DEGRADED_LOCAL":
		fmt.Fprintln(w, "\nVerdict: DEGRADED_LOCAL — Explicitly opted into Tier-1 local host confinement (--allow-degraded-local); hardware microVM/Netgate isolation is NOT active.")
	case "FAIL_CLOSED":
		fmt.Fprintln(w, "\nVerdict: FAIL_CLOSED (AEG-01) — Hardware microVM or Netgate prerequisites are missing; refusing silent fallback to host execution.")
	case "FAIL":
		fmt.Fprintln(w, "\nVerdict: FAIL — Required workstation prerequisite missing.")
	}

	if len(r.Remediation) > 0 && r.Status != "READY" {
		fmt.Fprintln(w, "\nFix:")
		for _, rem := range r.Remediation {
			fmt.Fprintf(w, "  • %s\n", ux.SanitizeSingleLine(rem))
		}
	}
}

func checkIcon(status string) string {
	switch status {
	case "pass":
		return "[PASS]"
	case "degraded":
		return "[DEGRADED]"
	case "warn":
		return "[WARN]"
	case "optional":
		return "[OPTIONAL]"
	default:
		return "[FAIL]"
	}
}

func printDoctorUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage: aegisbox doctor [--json] [--allow-degraded-local] [--why]

Verify host prerequisites for Aegisbox Tiers 1-4 (Git CoW, Hardware MicroVM,
Netgate packet filter, aegisboxd socket, and Locksmith UDS socket).

Enforces invariant AEG-01 (fail-closed): exits with code 2 when hardware
virtualization or packet-filter prerequisites are unavailable unless
--allow-degraded-local is explicitly provided.

Flags:
  --json                  Emit machine-readable JSON diagnostics report
  --allow-degraded-local  Explicitly permit degraded Tier-1 host confinement (exit 0 with DEGRADED_LOCAL)
  --why                   Include progressive-disclosure explanations on CLI errors
  -h, --help              Show this help message and exit 0

Exit Codes:
  0  READY (all required tiers verified) or DEGRADED_LOCAL (--allow-degraded-local)
  2  FAIL_CLOSED / FAIL (required prerequisites missing) or invalid flags`)
}

func wantsBoolFlag(args []string, longName, shortName string, defaultVal bool) bool {
	res := defaultVal
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--"+longName || a == "-"+shortName {
			res = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--"+longName+"="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
			continue
		}
		if val, ok := strings.CutPrefix(a, "-"+shortName+"="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
		}
	}
	return res
}

// wantsJSONOutput resolves pre-parse JSON mode using AEGISBOX_OUTPUT=json as default
// and applying last-wins exact boolean parsing on --json / -json flags (stopping at --).
func wantsJSONOutput(args []string, getenv func(string) string) bool {
	def := strings.EqualFold(strings.TrimSpace(getenv("AEGISBOX_OUTPUT")), "json")
	return wantsBoolFlag(args, "json", "json", def)
}

func wantsWhyOutput(args []string) bool {
	return wantsBoolFlag(args, "why", "why", false)
}
