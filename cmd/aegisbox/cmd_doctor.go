package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/ux"
	"github.com/bonjoski/aegisbox/pkg/version"
	"github.com/bonjoski/aegisbox/pkg/vmm"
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

// doctorProbes abstracts host OS lookups for deterministic unit and adversarial testing.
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
			Tool:           "aegisbox",
			Code:           "AEGISBOX_DOCTOR_INVALID_FLAGS",
			Summary:        fmt.Sprintf("Invalid flags for `aegisbox doctor`: %v", err),
			RemediationCmd: "aegisbox doctor [--json] [--allow-degraded-local]",
			WhyOneLiner:    "Run `aegisbox doctor --help` to inspect all supported diagnostic flags.",
			DeepWhy:        "Doctor enforces fail-closed AEG-01 readiness verification and accepts --json, --allow-degraded-local, --why, and --help.",
			ExitCode:       2,
		}
		_ = ffe.Render(stderr, preJSON, preWhy)
		return 2
	}

	jsonFlagSet := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "json" {
			jsonFlagSet = true
		}
	})
	jsonOut := *asJSON
	if !jsonFlagSet {
		jsonOut = strings.EqualFold(strings.TrimSpace(probes.getenv("AEGISBOX_OUTPUT")), "json")
	}

	if fs.NArg() > 0 {
		ffe := &ux.FixForwardError{
			Tool:           "aegisbox",
			Code:           "AEGISBOX_DOCTOR_UNEXPECTED_ARGS",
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

	// 1. Check Git (required for Tier 2 CoW worktree shadowing).
	gitCheck := DoctorCheck{ID: "git", Name: "Git (CoW Shadow Workspaces)", Required: true}
	gitAvailable := false
	if gitPath, err := probes.lookPath("git"); err != nil {
		gitCheck.Status = "fail"
		gitCheck.Detail = "git not found on PATH (required for ephemeral workspace shadowing)"
		gitCheck.Remediation = "Install git (macOS: `xcode-select --install`; Linux: `sudo apt-get install -y git`)"
		addRemediation(gitCheck.Remediation)
	} else {
		gitAvailable = true
		gitCheck.Status = "pass"
		gitCheck.Detail = gitPath
	}
	report.Checks = append(report.Checks, gitCheck)

	// 2. Check Hardware Hypervisor Prerequisites (Tier 3 MicroVM; bounded timeout; AEG-01 fail-closed).
	hvCheck := DoctorCheck{ID: "hypervisor", Name: fmt.Sprintf("Hardware Hypervisor (%s)", report.HypervisorDriver), Required: true}
	hvCtx, hvCancel := context.WithTimeout(ctx, doctorHypervisorTimeout)
	hvErr := probes.verifyHypervisor(hvCtx)
	hvCancel()
	if hvErr != nil {
		report.HypervisorAvailable = false
		hvCheck.Detail = hvErr.Error()
		hvCheck.Remediation = "Provision the microVM appliance & hypervisor entitlements (`aegisbox explain microvm`), OR explicitly opt in with `aegisbox doctor --allow-degraded-local`"
		if allowDegradedLocal {
			hvCheck.Status = "degraded"
		} else {
			hvCheck.Status = "fail"
		}
		addRemediation(hvCheck.Remediation)
	} else {
		report.HypervisorAvailable = true
		hvCheck.Status = "pass"
		hvCheck.Detail = "hardware virtualization and microVM appliance verified"
	}
	report.Checks = append(report.Checks, hvCheck)

	// 3. Check Host Network Packet Filter Capabilities (Tier 4 Netgate; strictly trusted system paths).
	netCheck, netAvailable := probePacketFilter(probes, allowDegradedLocal)
	report.NetgatePfctlAvailable = netAvailable
	if !netAvailable {
		addRemediation(netCheck.Remediation)
	}
	report.Checks = append(report.Checks, netCheck)

	// 4. Probe aegisboxd Unix socket & active profile (workload client only — zero admin.token exposure).
	daemonCheck, activeProfile := probeAegisboxDaemon(ctx, probes)
	report.ActiveProfile = activeProfile
	report.Checks = append(report.Checks, daemonCheck)

	// 5. Probe Locksmith UDS socket (optional opaque lease / BLPR-v1 signing broker).
	locksmithCheck := probeLocksmithSocket(ctx, probes)
	report.Checks = append(report.Checks, locksmithCheck)

	// 6. Compute Tier 1..4 protection matrix and AEG-01 fail-closed verdict.
	report.DegradedLocalRequired = !report.HypervisorAvailable || !report.NetgatePfctlAvailable
	report.ProtectionMatrix = buildProtectionMatrix(gitAvailable, report.HypervisorAvailable, report.NetgatePfctlAvailable, allowDegradedLocal, daemonCheck.Status, locksmithCheck.Status)

	exitCode := 0
	switch {
	case !gitAvailable:
		report.Status = "FAIL"
		exitCode = 2
	case report.DegradedLocalRequired && !allowDegradedLocal:
		report.Status = "FAIL_CLOSED"
		addRemediation("aegisbox exec --allow-degraded-local -- <cmd>  # or run `aegisbox doctor --allow-degraded-local` to verify degraded local mode")
		exitCode = 2
	case report.DegradedLocalRequired && allowDegradedLocal:
		report.Status = "DEGRADED_LOCAL"
		exitCode = 0
	default:
		report.Status = "READY"
		exitCode = 0
	}

	report.Remediation = remediations
	return report, exitCode
}

func probePacketFilter(probes doctorProbes, allowDegradedLocal bool) (DoctorCheck, bool) {
	failStatus := "fail"
	if allowDegradedLocal {
		failStatus = "degraded"
	}

	switch probes.goos {
	case "darwin":
		// Always probe canonical /sbin/pfctl first to prevent untrusted PATH spoofing
		// and to work cleanly in headless LaunchAgents where /sbin is omitted from PATH.
		if probes.trustedExecutable("darwin", "/sbin/pfctl") {
			detail := "/sbin/pfctl"
			if p, err := probes.lookPath("pfctl"); err != nil || p == "" {
				detail = "/sbin/pfctl (direct /sbin probe; /sbin not in PATH)"
			}
			return DoctorCheck{
				ID:       "netgate_packet_filter",
				Name:     "macOS Packet Filter (pfctl)",
				Status:   "pass",
				Required: true,
				Detail:   detail,
			}, true
		}
		if p, err := probes.lookPath("pfctl"); err == nil && p != "" && probes.trustedExecutable("darwin", p) {
			return DoctorCheck{
				ID:       "netgate_packet_filter",
				Name:     "macOS Packet Filter (pfctl)",
				Status:   "pass",
				Required: true,
				Detail:   p,
			}, true
		}
		return DoctorCheck{
			ID:          "netgate_packet_filter",
			Name:        "macOS Packet Filter (pfctl)",
			Status:      failStatus,
			Required:    true,
			Detail:      "trusted /sbin/pfctl not found (untrusted PATH decoys rejected; required for Netgate egress pinning)",
			Remediation: "Ensure macOS /sbin/pfctl is accessible (`export PATH=\"/sbin:$PATH\"`), or explicitly opt into degraded mode with `--allow-degraded-local`",
		}, false

	case "linux":
		// Linux Netgate (pkg/netgate/nftables_linux.go) exclusively executes `nft`;
		// fail closed if only iptables is present without a trusted system `nft` binary.
		for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"} {
			if probes.trustedExecutable("linux", candidate) {
				return DoctorCheck{
					ID:       "netgate_packet_filter",
					Name:     "Linux Packet Filter (nftables)",
					Status:   "pass",
					Required: true,
					Detail:   candidate,
				}, true
			}
		}
		if p, err := probes.lookPath("nft"); err == nil && p != "" && probes.trustedExecutable("linux", p) {
			return DoctorCheck{
				ID:       "netgate_packet_filter",
				Name:     "Linux Packet Filter (nftables)",
				Status:   "pass",
				Required: true,
				Detail:   p,
			}, true
		}
		return DoctorCheck{
			ID:          "netgate_packet_filter",
			Name:        "Linux Packet Filter (nftables)",
			Status:      failStatus,
			Required:    true,
			Detail:      "trusted system `nft` binary not found in /usr/sbin, /sbin, /usr/bin, or /bin (iptables-only hosts are unsupported by Netgate)",
			Remediation: "Install nftables (`sudo apt-get install -y nftables`), or explicitly opt into degraded mode with `--allow-degraded-local`",
		}, false

	case "windows":
		if p, err := probes.lookPath("powershell"); err == nil && p != "" {
			return DoctorCheck{
				ID:       "netgate_packet_filter",
				Name:     "Windows Firewall API (PowerShell)",
				Status:   "pass",
				Required: true,
				Detail:   p,
			}, true
		}
		return DoctorCheck{
			ID:          "netgate_packet_filter",
			Name:        "Windows Firewall API (PowerShell)",
			Status:      failStatus,
			Required:    true,
			Detail:      "powershell not found on PATH (required for Windows Filtering Platform Netgate rules)",
			Remediation: "Ensure PowerShell is on PATH, or explicitly opt into degraded mode with `--allow-degraded-local`",
		}, false

	default:
		return DoctorCheck{
			ID:          "netgate_packet_filter",
			Name:        "Host Packet Filter",
			Status:      failStatus,
			Required:    true,
			Detail:      fmt.Sprintf("unsupported host OS %q for Netgate packet filtering", probes.goos),
			Remediation: "Run on macOS, Linux, or Windows, or pass `--allow-degraded-local`",
		}, false
	}
}

func probeAegisboxDaemon(ctx context.Context, probes doctorProbes) (DoctorCheck, string) {
	defaultProfile := "standard (default; daemon offline)"
	sockPath, err := probes.aegisboxSockPath()
	if err != nil {
		return DoctorCheck{
			ID:       "aegisboxd_socket",
			Name:     "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status:   "optional",
			Required: false,
			Detail:   fmt.Sprintf("unable to resolve daemon socket path: %v", err),
		}, defaultProfile
	}

	exists, status, detail, safeToDial := probes.probeSocket(sockPath)
	if !exists {
		return DoctorCheck{
			ID:          "aegisboxd_socket",
			Name:        "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status:      "optional",
			Required:    false,
			Detail:      detail,
			Remediation: "Optional: start daemon with `aegisbox daemon start`",
		}, defaultProfile
	}
	if !safeToDial {
		return DoctorCheck{
			ID:          "aegisboxd_socket",
			Name:        "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status:      status,
			Required:    false,
			Detail:      detail,
			Remediation: fmt.Sprintf("Remove untrusted socket file and restart daemon: `rm %q && aegisbox daemon start`", sockPath),
		}, defaultProfile
	}

	profile, mdmLocked, qErr := probes.queryProfile(ctx, sockPath)
	if qErr != nil {
		return DoctorCheck{
			ID:          "aegisboxd_socket",
			Name:        "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status:      "warn",
			Required:    false,
			Detail:      fmt.Sprintf("%s present but unreachable (%v)", sockPath, qErr),
			Remediation: "Restart daemon with `aegisbox daemon stop && aegisbox daemon start`",
		}, defaultProfile
	}

	lockState := "unlocked"
	if mdmLocked {
		lockState = "locked by policy"
	}
	activeProfile := fmt.Sprintf("%s (%s)", profile, lockState)
	return DoctorCheck{
		ID:       "aegisboxd_socket",
		Name:     "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
		Status:   "pass",
		Required: false,
		Detail:   fmt.Sprintf("%s (live; profile=%s)", sockPath, activeProfile),
	}, activeProfile
}

func probeLocksmithSocket(ctx context.Context, probes doctorProbes) DoctorCheck {
	candidates := probes.locksmithSockPath()
	for _, candidate := range candidates {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		exists, status, detail, safeToDial := probes.probeSocket(candidate)
		if !exists {
			continue
		}
		if !safeToDial {
			return DoctorCheck{
				ID:          "locksmith_socket",
				Name:        "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
				Status:      status,
				Required:    false,
				Detail:      detail,
				Remediation: "Verify LOCKSMITH_SOCKET points to a user-owned 0600 socket inside a 0700 directory started by `locksmith daemon start`",
			}
		}
		if err := probes.dialUnixLive(ctx, candidate); err != nil {
			return DoctorCheck{
				ID:          "locksmith_socket",
				Name:        "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
				Status:      "warn",
				Required:    false,
				Detail:      fmt.Sprintf("%s present but failed peer-verified probe (%v)", candidate, err),
				Remediation: "Optional: start Locksmith daemon with `locksmith daemon start` for opaque secret leases and signed receipts",
			}
		}
		return DoctorCheck{
			ID:       "locksmith_socket",
			Name:     "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
			Status:   "pass",
			Required: false,
			Detail:   fmt.Sprintf("%s (live, peer-UID verified)", candidate),
		}
	}

	return DoctorCheck{
		ID:          "locksmith_socket",
		Name:        "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
		Status:      "optional",
		Required:    false,
		Detail:      "not detected (optional; required only for opaque secret_leases and signed BLPR-v1 receipts)",
		Remediation: "Optional: run `locksmith daemon start` and export LOCKSMITH_SOCKET",
	}
}

func buildProtectionMatrix(gitOK, hvOK, netOK, allowDegraded bool, daemonStatus, locksmithStatus string) []ProtectionTier {
	tier2Status := "ACTIVE"
	tier2Detail := "Detached Git CoW worktrees & secret masking ready"
	if !gitOK {
		tier2Status = "UNAVAILABLE"
		tier2Detail = "git missing from PATH"
	}

	tier3Status := "ACTIVE"
	tier3Detail := "Hardware microVM isolation verified"
	if !hvOK {
		if allowDegraded {
			tier3Status = "DEGRADED_LOCAL"
			tier3Detail = "Hardware microVM unavailable; opted into Tier-1 host-OS confinement (--allow-degraded-local)"
		} else {
			tier3Status = "UNAVAILABLE"
			tier3Detail = "Hardware microVM prerequisites missing (AEG-01 fail-closed)"
		}
	}

	tier4Status := "ACTIVE"
	tier4Detail := "Host Netgate packet filter & canary tripwires verified"
	if !netOK {
		if allowDegraded {
			tier4Status = "DEGRADED_LOCAL"
			tier4Detail = "Host packet filter unavailable; opted into degraded local mode (--allow-degraded-local)"
		} else {
			tier4Status = "UNAVAILABLE"
			tier4Detail = "Host packet filter missing (AEG-01 fail-closed)"
		}
	}

	ipcNote := fmt.Sprintf("aegisboxd=%s, locksmith=%s", daemonStatus, locksmithStatus)
	return []ProtectionTier{
		{
			Tier:   1,
			Name:   "Pre-Flight AST Policy & Slopsquat Gate",
			Status: "ACTIVE",
			Detail: "Built-in shell AST analyzer & package registry verifier (" + ipcNote + ")",
		},
		{
			Tier:   2,
			Name:   "Ephemeral CoW Shadow Workspace",
			Status: tier2Status,
			Detail: tier2Detail,
		},
		{
			Tier:   3,
			Name:   "Hardware MicroVM Isolation Boundary",
			Status: tier3Status,
			Detail: tier3Detail,
		},
		{
			Tier:   4,
			Name:   "Host Network Governor (Netgate)",
			Status: tier4Status,
			Detail: tier4Detail,
		},
	}
}

func renderDoctorHuman(w io.Writer, r DoctorReport) {
	fmt.Fprintf(w, "Aegisbox Diagnostics (%s/%s, v%s)\n", ux.SanitizeSingleLine(r.OS), ux.SanitizeSingleLine(r.Arch), ux.SanitizeSingleLine(r.Version))
	fmt.Fprintf(w, "Verdict:        %s\n", ux.SanitizeSingleLine(r.Status))
	fmt.Fprintf(w, "Active Profile: %s\n\n", ux.SanitizeSingleLine(r.ActiveProfile))

	fmt.Fprintln(w, "Checks:")
	for _, c := range r.Checks {
		icon := checkIcon(c.Status)
		reqTag := ""
		if !c.Required {
			reqTag = " [OPTIONAL]"
		}
		fmt.Fprintf(w, "  %s %s%s: %s\n", icon, ux.SanitizeSingleLine(c.Name), reqTag, ux.SanitizeSingleLine(c.Detail))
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

// isTrustedSystemExecutable verifies that path resides inside a canonical system
// binary directory, is regular and executable, and is not group/world-writable.
func isTrustedSystemExecutable(goos, path string) bool {
	cleanPath := filepath.Clean(path)
	if !filepath.IsAbs(cleanPath) {
		return false
	}

	if goos == "darwin" {
		if filepath.Dir(cleanPath) != "/sbin" && filepath.Dir(cleanPath) != "/usr/sbin" {
			return false
		}
		fi, err := os.Lstat(cleanPath)
		if err != nil {
			return false
		}
		return fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0 && fi.Mode().Perm()&0022 == 0
	}

	resolved, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return false
	}
	dir := filepath.Dir(resolved)
	if dir != "/usr/sbin" && dir != "/sbin" && dir != "/usr/bin" && dir != "/bin" {
		return false
	}
	fi, err := os.Lstat(resolved)
	if err != nil {
		return false
	}
	return fi.Mode().IsRegular() && fi.Mode().Perm()&0111 != 0 && fi.Mode().Perm()&0022 == 0
}

// queryDaemonActiveProfile connects via NewWorkloadClient (never loading or transmitting
// host admin.token) over DialSecureIPC (which verifies peer UID via kernel credentials).
func queryDaemonActiveProfile(ctx context.Context, sockPath string) (string, bool, error) {
	dialCtx, cancel := context.WithTimeout(ctx, doctorSocketTimeout)
	defer cancel()

	client, err := ipc.NewWorkloadClient(dialCtx, sockPath)
	if err != nil {
		return "", false, err
	}
	defer client.Close()

	if _, err := client.Authenticate(dialCtx, version.Version); err != nil {
		return "", false, err
	}
	resp, err := client.GetProfile(dialCtx)
	if err != nil {
		return "", false, err
	}
	return resp.ActiveProfile, resp.MdmLocked, nil
}

func dialUnixSocketWithTimeout(ctx context.Context, path string) error {
	dialCtx, cancel := context.WithTimeout(ctx, doctorSocketTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "unix", path)
	if err != nil {
		return err
	}
	if err := ipc.VerifyPeerCredentials(conn); err != nil {
		_ = conn.Close()
		return err
	}
	return conn.Close()
}

// candidateLocksmithSockets matches pkg/mcp.ResolveLocksmithSocket(): when LOCKSMITH_SOCKET
// or LOCKSMITH_SOCK is explicitly set, probe ONLY that configured path without silent fallback.
func candidateLocksmithSockets(getenv func(string) string, userHome func() (string, error)) []string {
	if sock := strings.TrimSpace(getenv("LOCKSMITH_SOCKET")); sock != "" {
		return []string{sock}
	}
	if sock := strings.TrimSpace(getenv("LOCKSMITH_SOCK")); sock != "" {
		return []string{sock}
	}
	if home, err := userHome(); err == nil && home != "" {
		return []string{filepath.Join(home, ".locksmith", "locksmith.sock")}
	}
	return nil
}

// wantsJSONOutput resolves pre-parse JSON mode using AEGISBOX_OUTPUT=json as default
// and applying last-wins exact boolean parsing on --json / -json flags (stopping at --).
func wantsJSONOutput(args []string, getenv func(string) string) bool {
	res := strings.EqualFold(strings.TrimSpace(getenv("AEGISBOX_OUTPUT")), "json")
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--json" || a == "-json" {
			res = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--json="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
			continue
		}
		if val, ok := strings.CutPrefix(a, "-json="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
		}
	}
	return res
}

func wantsWhyOutput(args []string) bool {
	res := false
	for _, a := range args {
		if a == "--" {
			break
		}
		if a == "--why" || a == "-why" {
			res = true
			continue
		}
		if val, ok := strings.CutPrefix(a, "--why="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
			continue
		}
		if val, ok := strings.CutPrefix(a, "-why="); ok {
			if parsed, err := strconv.ParseBool(val); err == nil {
				res = parsed
			}
		}
	}
	return res
}
