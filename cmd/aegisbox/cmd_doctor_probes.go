package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"

	"github.com/bonjoski/aegisbox/pkg/ipc"
	"github.com/bonjoski/aegisbox/pkg/version"
)

func probePacketFilter(probes doctorProbes, allowDegradedLocal bool) (DoctorCheck, bool) {
	failStatus := "fail"
	if allowDegradedLocal {
		failStatus = "degraded"
	}
	switch probes.goos {
	case "darwin":
		return probeDarwinPF(probes, failStatus)
	case "linux":
		return probeLinuxNFT(probes, failStatus)
	case "windows":
		return probeWindowsFW(probes, failStatus)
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

func probeDarwinPF(probes doctorProbes, failStatus string) (DoctorCheck, bool) {
	if probes.trustedExecutable("darwin", "/sbin/pfctl") {
		detail := "/sbin/pfctl"
		if p, err := probes.lookPath("pfctl"); err != nil || p == "" {
			detail = "/sbin/pfctl (direct /sbin probe; /sbin not in PATH)"
		}
		return DoctorCheck{
			ID: "netgate_packet_filter", Name: "macOS Packet Filter (pfctl)",
			Status: "pass", Required: true, Detail: detail,
		}, true
	}
	if p, err := probes.lookPath("pfctl"); err == nil && p != "" && probes.trustedExecutable("darwin", p) {
		return DoctorCheck{
			ID: "netgate_packet_filter", Name: "macOS Packet Filter (pfctl)",
			Status: "pass", Required: true, Detail: p,
		}, true
	}
	return DoctorCheck{
		ID: "netgate_packet_filter", Name: "macOS Packet Filter (pfctl)",
		Status: failStatus, Required: true,
		Detail:      "trusted /sbin/pfctl not found (untrusted PATH decoys rejected; required for Netgate egress pinning)",
		Remediation: "Ensure macOS /sbin/pfctl is accessible (`export PATH=\"/sbin:$PATH\"`), or explicitly opt into degraded mode with `--allow-degraded-local`",
	}, false
}

func probeLinuxNFT(probes doctorProbes, failStatus string) (DoctorCheck, bool) {
	for _, candidate := range []string{"/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft", "/bin/nft"} {
		if probes.trustedExecutable("linux", candidate) {
			return DoctorCheck{
				ID: "netgate_packet_filter", Name: "Linux Packet Filter (nftables)",
				Status: "pass", Required: true, Detail: candidate,
			}, true
		}
	}
	if p, err := probes.lookPath("nft"); err == nil && p != "" && probes.trustedExecutable("linux", p) {
		return DoctorCheck{
			ID: "netgate_packet_filter", Name: "Linux Packet Filter (nftables)",
			Status: "pass", Required: true, Detail: p,
		}, true
	}
	return DoctorCheck{
		ID: "netgate_packet_filter", Name: "Linux Packet Filter (nftables)",
		Status: failStatus, Required: true,
		Detail:      "trusted system `nft` binary not found in /usr/sbin, /sbin, /usr/bin, or /bin (iptables-only hosts are unsupported by Netgate)",
		Remediation: "Install nftables (`sudo apt-get install -y nftables`), or explicitly opt into degraded mode with `--allow-degraded-local`",
	}, false
}

func probeWindowsFW(probes doctorProbes, failStatus string) (DoctorCheck, bool) {
	if p, err := probes.lookPath("powershell"); err == nil && p != "" {
		return DoctorCheck{
			ID: "netgate_packet_filter", Name: "Windows Firewall API (PowerShell)",
			Status: "pass", Required: true, Detail: p,
		}, true
	}
	return DoctorCheck{
		ID: "netgate_packet_filter", Name: "Windows Firewall API (PowerShell)",
		Status: failStatus, Required: true,
		Detail:      "powershell not found on PATH (required for Windows Filtering Platform Netgate rules)",
		Remediation: "Ensure PowerShell is on PATH, or explicitly opt into degraded mode with `--allow-degraded-local`",
	}, false
}

func probeAegisboxDaemon(ctx context.Context, probes doctorProbes) (DoctorCheck, string) {
	defaultProfile := "standard (default; daemon offline)"
	sockPath, err := probes.aegisboxSockPath()
	if err != nil {
		return DoctorCheck{
			ID: "aegisboxd_socket", Name: "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status: "optional", Required: false,
			Detail: fmt.Sprintf("unable to resolve daemon socket path: %v", err),
		}, defaultProfile
	}

	exists, status, detail, safeToDial := probes.probeSocket(sockPath)
	if !exists {
		return DoctorCheck{
			ID: "aegisboxd_socket", Name: "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status: "optional", Required: false, Detail: detail,
			Remediation: "Optional: start daemon with `aegisbox daemon start`",
		}, defaultProfile
	}
	if !safeToDial {
		return DoctorCheck{
			ID: "aegisboxd_socket", Name: "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status: status, Required: false, Detail: detail,
			Remediation: fmt.Sprintf("Remove untrusted socket file and restart daemon: `rm %q && aegisbox daemon start`", sockPath),
		}, defaultProfile
	}

	profile, mdmLocked, qErr := probes.queryProfile(ctx, sockPath)
	if qErr != nil {
		return DoctorCheck{
			ID: "aegisboxd_socket", Name: "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
			Status: "warn", Required: false,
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
		ID: "aegisboxd_socket", Name: "Aegisbox Daemon Socket (~/.aegisbox/aegisboxd.sock)",
		Status: "pass", Required: false,
		Detail: fmt.Sprintf("%s (live; profile=%s)", sockPath, activeProfile),
	}, activeProfile
}

func probeLocksmithSocket(ctx context.Context, probes doctorProbes) DoctorCheck {
	for _, candidate := range probes.locksmithSockPath() {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		exists, status, detail, safeToDial := probes.probeSocket(candidate)
		if !exists {
			continue
		}
		if !safeToDial {
			return DoctorCheck{
				ID: "locksmith_socket", Name: "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
				Status: status, Required: false, Detail: detail,
				Remediation: "Verify LOCKSMITH_SOCKET points to a user-owned 0600 socket inside a 0700 directory started by `locksmith daemon start`",
			}
		}
		if err := probes.dialUnixLive(ctx, candidate); err != nil {
			return DoctorCheck{
				ID: "locksmith_socket", Name: "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
				Status: "warn", Required: false,
				Detail:      fmt.Sprintf("%s present but failed peer-verified probe (%v)", candidate, err),
				Remediation: "Optional: start Locksmith daemon with `locksmith daemon start` for opaque secret leases and signed receipts",
			}
		}
		return DoctorCheck{
			ID: "locksmith_socket", Name: "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
			Status: "pass", Required: false,
			Detail: fmt.Sprintf("%s (live, peer-UID verified)", candidate),
		}
	}

	return DoctorCheck{
		ID: "locksmith_socket", Name: "Locksmith Vault Socket (LOCKSMITH_SOCKET)",
		Status: "optional", Required: false,
		Detail:      "not detected (optional; required only for opaque secret_leases and signed BLPR-v1 receipts)",
		Remediation: "Optional: run `locksmith daemon start` and export LOCKSMITH_SOCKET",
	}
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
	defer func() { _ = client.Close() }()

	if _, err = client.Authenticate(dialCtx, version.Version); err != nil {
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
