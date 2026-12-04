package netgate

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
)

var (
	ErrDNSQueryBlocked = errors.New("DNS query blocked by Aegisbox egress policy")
)

// DefaultWeb3RPCDenyDomains lists public Ethereum/EVM RPC gateways abused by PolinRider /
// EtherHiding / NullReceiver blockchain dead-drop C2 loaders (RFC-2026-11-27-67).
// Evaluated strictly before allowedDomains so deny always overrides broad or wildcard allowlists.
var DefaultWeb3RPCDenyDomains = []string{
	"*.infura.io",
	"*.alchemy.com",
	"*.g.alchemy.com",
	"cloudflare-eth.com",
	"eth.llamarpc.com",
	"*.ankr.com",
	"bsc-dataseed*.binance.org",
	"bsc-dataseed*.defibit.io",
	"polygon-rpc.com",
	"mainnet.base.org",
	"*.quicknode.pro",
	"*.publicnode.com",
	"*.drpc.org",
}

// DNSProxy evaluates DNS queries from microVMs and blocks unvetted or denied domains
// to prevent DNS tunneling and blockchain dead-drop C2 lookups.
type DNSProxy struct {
	allowedDomains []string
	deniedDomains  []string
	upstreamDNS    string
	listener       net.PacketConn
	mu             sync.RWMutex
	running        bool
}

// NewDNSProxy initializes a local DNS inspection proxy pre-populated with defensive
// copies of allowedDomains and the default Web3 RPC deny-list.
func NewDNSProxy(allowedDomains []string, upstreamDNS string) *DNSProxy {
	if upstreamDNS == "" {
		upstreamDNS = "1.1.1.1:53"
	}
	allowed := make([]string, len(allowedDomains))
	copy(allowed, allowedDomains)
	denied := make([]string, len(DefaultWeb3RPCDenyDomains))
	copy(denied, DefaultWeb3RPCDenyDomains)
	return &DNSProxy{
		allowedDomains: allowed,
		deniedDomains:  denied,
		upstreamDNS:    upstreamDNS,
	}
}

// normalizeAndValidateDomain enforces strict RFC 1035 hostname syntax fail-closed:
// rejects leading/trailing/embedded whitespace, control chars, NUL, '/', empty labels,
// labels >63 bytes, or total length >253 bytes before any deny/allow matching (HIGH-1).
func normalizeAndValidateDomain(raw string) (string, bool) {
	if raw == "" {
		return "", false
	}
	// Strip only trailing root dots; NEVER silently trim whitespace inside/around labels!
	s := strings.ToLower(raw)
	for strings.HasSuffix(s, ".") {
		s = strings.TrimSuffix(s, ".")
	}
	if s == "" || len(s) > 253 {
		return "", false
	}
	labels := strings.Split(s, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return "", false
		}
		for i := 0; i < len(lbl); i++ {
			c := lbl[i]
			ok := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_'
			if !ok {
				return "", false
			}
		}
	}
	return s, true
}

// wildcardMatch performs linear-time glob matching supporting only '*' (no '/' or '[' semantics).
func wildcardMatch(pattern, s string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}

func matchDomainPattern(pattern, domain string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	for strings.HasSuffix(pattern, ".") {
		pattern = strings.TrimSuffix(pattern, ".")
	}
	if pattern == "" {
		return false
	}
	if pattern == "*" || pattern == domain {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		rest := pattern[2:] // e.g. "infura.io" or "bsc-dataseed*.binance.org"
		if !strings.Contains(rest, "*") {
			return strings.HasSuffix(domain, "."+rest) || domain == rest
		}
		// Combined leading "*." and interior "*": match apex or any subdomain
		if wildcardMatch(rest, domain) || wildcardMatch("*."+rest, domain) {
			return true
		}
		return false
	}
	if strings.Contains(pattern, "*") {
		return wildcardMatch(pattern, domain)
	}
	return false
}

// IsDomainAllowed checks whether a domain is permitted by policy.
// Malformed hostnames fail closed; denied domains are always evaluated before allowedDomains.
func (p *DNSProxy) IsDomainAllowed(domain string) bool {
	norm, valid := normalizeAndValidateDomain(domain)
	if !valid {
		return false
	}

	p.mu.RLock()
	defer p.mu.RUnlock()

	// 1. Hard deny-list evaluated first (cannot be bypassed by '*' or broad allowlists)
	for _, pattern := range p.deniedDomains {
		if matchDomainPattern(pattern, norm) {
			return false
		}
	}

	// 2. Explicit allowlist
	for _, pattern := range p.allowedDomains {
		if matchDomainPattern(pattern, norm) {
			return true
		}
	}
	return false
}

// AddAllowedDomain dynamically adds an allowed egress domain.
func (p *DNSProxy) AddAllowedDomain(domain string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.allowedDomains = append(p.allowedDomains, domain)
}

// AddDeniedDomain dynamically adds a hard-denied egress domain pattern.
func (p *DNSProxy) AddDeniedDomain(pattern string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.deniedDomains = append(p.deniedDomains, pattern)
}

// DeniedDomains returns a copy of the active deny-list patterns.
func (p *DNSProxy) DeniedDomains() []string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]string, len(p.deniedDomains))
	copy(out, p.deniedDomains)
	return out
}

// HandleDNSQuery parses a raw DNS wire-format packet, enforces QDCOUNT==1 and strict
// RFC 1035 label bounds (rejecting 0xC0 compression pointers), checks deny/allowlists,
// and returns response bytes.
func (p *DNSProxy) HandleDNSQuery(queryBytes []byte) ([]byte, error) {
	if len(queryBytes) < 12 {
		return nil, errors.New("truncated DNS header")
	}

	// Reject multi-question smuggling packets (HIGH-2)
	qdcount := binary.BigEndian.Uint16(queryBytes[4:6])
	if qdcount != 1 {
		return nil, fmt.Errorf("%w: invalid QDCOUNT=%d (must be 1)", ErrDNSQueryBlocked, qdcount)
	}

	// Extract Question Domain Name (RFC 1035 section 4.1.2)
	domain, err := parseDNSQuestionName(queryBytes, 12)
	if err != nil {
		return nil, fmt.Errorf("failed to parse DNS question: %w", err)
	}

	if !p.IsDomainAllowed(domain) {
		// Synthesize NXDOMAIN (RCode = 3, QR = 1)
		resp := make([]byte, len(queryBytes))
		copy(resp, queryBytes)
		resp[2] |= 0x80
		resp[3] = (resp[3] & 0xf0) | 0x03
		return resp, ErrDNSQueryBlocked
	}

	// In test mode or when upstream is not dialed directly, return NOERROR response with 127.0.0.1
	resp := make([]byte, len(queryBytes)+16)
	copy(resp, queryBytes)
	resp[2] |= 0x80 // QR bit
	resp[3] &= 0xf0 // RCODE=0 (NOERROR)
	resp[7] = 1     // ANCOUNT = 1

	return resp, nil
}

func parseDNSQuestionName(buf []byte, offset int) (string, error) {
	var parts []string
	idx := offset
	totalLen := 0

	for {
		if idx >= len(buf) {
			return "", errors.New("unexpected end of DNS packet while parsing label")
		}
		length := int(buf[idx])
		if length == 0 {
			break
		}
		// Reject RFC 1035 compression pointers (top 2 bits 0xC0) and labels > 63 bytes (HIGH-2)
		if length > 63 || (length&0xC0) != 0 {
			return "", fmt.Errorf("invalid DNS label length/compression pointer 0x%02x", length)
		}
		idx++
		if idx+length > len(buf) {
			return "", errors.New("label length exceeds packet boundary")
		}
		label := buf[idx : idx+length]
		for _, b := range label {
			if b <= 0x20 || b >= 0x7f || b == '/' || b == '.' {
				return "", fmt.Errorf("invalid character 0x%02x in DNS label", b)
			}
		}
		totalLen += length + 1
		if totalLen > 254 {
			return "", errors.New("DNS question name exceeds 253 bytes")
		}
		parts = append(parts, string(label))
		idx += length
	}

	return strings.Join(parts, "."), nil
}
