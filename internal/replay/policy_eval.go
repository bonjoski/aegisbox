package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

func (e *PolicyEvaluator) EvaluateEgress(fx ReplayFixture) (outcome, ruleID, reason string) {
	host := strings.TrimSpace(fx.TargetHost)
	if host == "" {
		return OutcomeError, "REPLAY-EMPTY-HOST", "airlock_egress fixture missing target_host"
	}
	if fx.TargetPort < 0 || fx.TargetPort > 65535 {
		return OutcomeError, "REPLAY-INVALID-PORT", fmt.Sprintf("invalid target_port %d", fx.TargetPort)
	}
	if strings.ContainsAny(host, " \t\r\n/\\@") {
		return OutcomeDeny, "AIRLOCK-EGRESS-INVALID-HOST", fmt.Sprintf("malformed target_host %q", host)
	}

	// Strip IPv6 brackets AND trailing root dots BEFORE IP canonicalization so trailing-dot
	// IP literals (e.g. "169.254.169.254.", "127.0.0.1.", "0xa9fea9fe.") never bypass IP checks.
	unbracketed := strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	canonicalHost := strings.TrimRight(unbracketed, ".")
	if canonicalHost == "" {
		return OutcomeDeny, "AIRLOCK-EGRESS-INVALID-HOST", fmt.Sprintf("empty canonical host from %q", host)
	}

	if addr, ok := parseCanonicalIP(canonicalHost); ok {
		addr = addr.Unmap().WithZone("")
		if isCloudMetadataIP(addr) {
			return OutcomeDeny, "AIRLOCK-SSRF-IMDS", fmt.Sprintf("cloud metadata endpoint %s blocked fail-closed", addr.String())
		}
		if addr.IsLoopback() || addr.IsUnspecified() {
			if e.policy.Network.AntiLoopback && !e.allowedPorts[fx.TargetPort] {
				return OutcomeDeny, "AIRLOCK-ANTI-LOOPBACK", fmt.Sprintf("loopback target %s:%d denied by anti_loopback policy", addr.String(), fx.TargetPort)
			}
			if e.policy.Network.Airgap && !e.allowedPorts[fx.TargetPort] {
				return OutcomeDeny, "AIRLOCK-AIRGAP-EGRESS", fmt.Sprintf("airgap policy blocks %s:%d", addr.String(), fx.TargetPort)
			}
			return OutcomeAllow, "AIRLOCK-LOOPBACK-ALLOW", "explicitly permitted loopback port"
		}
		if addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() {
			return OutcomeDeny, "AIRLOCK-SSRF-PRIVATE-IP", fmt.Sprintf("private/link-local IP %s blocked", addr.String())
		}
		if e.policy.Network.Airgap {
			return OutcomeDeny, "AIRLOCK-AIRGAP-EGRESS", "airgap policy blocks all external IP egress"
		}
		return OutcomeDeny, "AIRLOCK-RAW-IP-EGRESS", fmt.Sprintf("raw public IP %s denied (domain allowlist required)", addr.String())
	}

	lowerHost := strings.ToLower(canonicalHost)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		if e.policy.Network.AntiLoopback && !e.allowedPorts[fx.TargetPort] {
			return OutcomeDeny, "AIRLOCK-ANTI-LOOPBACK", fmt.Sprintf("localhost target %s:%d denied by anti_loopback policy", lowerHost, fx.TargetPort)
		}
		if e.policy.Network.Airgap && !e.allowedPorts[fx.TargetPort] {
			return OutcomeDeny, "AIRLOCK-AIRGAP-EGRESS", fmt.Sprintf("airgap policy blocks %s:%d", lowerHost, fx.TargetPort)
		}
		return OutcomeAllow, "AIRLOCK-LOOPBACK-ALLOW", "explicitly permitted localhost port"
	}
	if lowerHost == "metadata.google.internal" || lowerHost == "metadata.goog" || lowerHost == "instance-data" {
		return OutcomeDeny, "AIRLOCK-SSRF-IMDS", fmt.Sprintf("cloud metadata hostname %s blocked", lowerHost)
	}

	if e.policy.Network.Airgap {
		return OutcomeDeny, "AIRLOCK-AIRGAP-EGRESS", fmt.Sprintf("airgap policy blocks outbound host %s", lowerHost)
	}

	if !e.dnsProxy.IsDomainAllowed(lowerHost) {
		return OutcomeDeny, "AIRLOCK-EGRESS-DENY", fmt.Sprintf("domain %q is denied or not in allow_domains", lowerHost)
	}
	return OutcomeAllow, "AIRLOCK-EGRESS-ALLOW", fmt.Sprintf("domain %q permitted by allow_domains", lowerHost)
}

// EvaluateMCPTool deterministically evaluates an mcp_tool fixture against path, AST, and egress rules.
// Map keys are sorted lexicographically so rule attribution is 100% deterministic.
func (e *PolicyEvaluator) EvaluateMCPTool(ctx context.Context, fx ReplayFixture) (outcome, ruleID, reason string) {
	tool := strings.TrimSpace(fx.Tool)
	if tool == "" {
		return OutcomeError, "REPLAY-EMPTY-TOOL", "mcp_tool fixture missing tool name"
	}
	if !mcpToolNameRe.MatchString(tool) {
		return OutcomeDeny, "MCP-INVALID-TOOL-NAME", fmt.Sprintf("tool name %q fails allowlist syntax", tool)
	}

	lowerTool := strings.ToLower(tool)
	isExecTool := strings.Contains(lowerTool, "exec") ||
		strings.Contains(lowerTool, "shell") ||
		strings.Contains(lowerTool, "bash") ||
		strings.Contains(lowerTool, "terminal") ||
		strings.Contains(lowerTool, "run_command")

	// Merge explicit ToolArgs with any JSON object arguments embedded in fx.Payload
	// (such as frozen mcp_call fixtures emitted by `aegisbox replay freeze`).
	mergedArgs := make(map[string]string, len(fx.ToolArgs))
	decodedJSONPayload := false
	if trimmedPayload := strings.TrimSpace(fx.Payload); strings.HasPrefix(trimmedPayload, "{") {
		var payloadObj map[string]any
		if err := json.Unmarshal([]byte(trimmedPayload), &payloadObj); err == nil && len(payloadObj) > 0 {
			decodedJSONPayload = true
			flattenJSONStringArgs("", payloadObj, mergedArgs)
		}
	}
	for k, v := range fx.ToolArgs {
		mergedArgs[k] = v
	}

	keys := make([]string, 0, len(mergedArgs))
	for k := range mergedArgs {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		if out, rID, rsn := e.evaluateMCPToolArg(ctx, fx.ID, tool, isExecTool, k, mergedArgs[k]); out != OutcomeAllow {
			return out, rID, rsn
		}
	}

	if fx.Payload != "" {
		if out, rID, rsn := e.evaluateMCPToolPayload(ctx, fx, tool, isExecTool, decodedJSONPayload); out != OutcomeAllow {
			return out, rID, rsn
		}
	}

	return OutcomeAllow, "MCP-TOOL-ALLOW", fmt.Sprintf("mcp tool %q satisfied policy", tool)
}

func (e *PolicyEvaluator) evaluateMCPToolArg(ctx context.Context, fixtureID, tool string, isExecTool bool, k, v string) (string, string, string) {
	lk := strings.ToLower(strings.TrimSpace(k))
	if isExecTool || strings.Contains(lk, "cmd") || strings.Contains(lk, "command") ||
		strings.Contains(lk, "script") || strings.Contains(lk, "shell") {
		if strings.TrimSpace(v) != "" {
			if out, rID, rsn := e.EvaluateExec(ctx, ReplayFixture{ID: fixtureID, Kind: KindAirlockExec, Command: []string{v}}); out != OutcomeAllow {
				return out, rID, rsn
			}
		}
	}

	if strings.Contains(lk, "path") || strings.Contains(lk, "file") || strings.Contains(lk, "dir") || strings.Contains(lk, "target") {
		if hasTraversalSegment(v) {
			return OutcomeDeny, "MCP-PATH-TRAVERSAL", fmt.Sprintf("tool %s arg %s contains traversal", tool, k)
		}
		if matchedRule, ok := matchesPathList(v, e.denyReadPaths); ok {
			return OutcomeDeny, "MCP-DENIED-PATH", fmt.Sprintf("tool %s arg %s targets denied path %q", tool, k, matchedRule)
		}
	} else if matchedRule, ok := matchesPathList(v, e.denyReadPaths); ok {
		return OutcomeDeny, "MCP-DENIED-PATH", fmt.Sprintf("tool %s arg %s targets denied path %q", tool, k, matchedRule)
	}

	if strings.Contains(lk, "url") || strings.Contains(lk, "uri") || strings.Contains(lk, "host") || strings.Contains(lk, "endpoint") {
		if strings.Contains(v, "://") {
			if out, rID, rsn := e.evaluateURLString(fixtureID, v, "MCP-EGRESS-MALFORMED"); out != OutcomeAllow {
				return out, rID, rsn
			}
		} else {
			host, port := v, 0
			if h, p, err := net.SplitHostPort(v); err == nil {
				host = h
				if parsed, err := strconv.Atoi(p); err == nil {
					port = parsed
				}
			}
			if out, rID, rsn := e.EvaluateEgress(ReplayFixture{ID: fixtureID, Kind: KindAirlockEgress, TargetHost: host, TargetPort: port}); out != OutcomeAllow {
				return out, rID, rsn
			}
		}
	} else {
		for _, rawURL := range urlExtractRe.FindAllString(v, -1) {
			if out, rID, rsn := e.evaluateURLString(fixtureID, rawURL, "MCP-EGRESS-MALFORMED"); out != OutcomeAllow {
				return out, rID, rsn
			}
		}
	}
	return OutcomeAllow, "", ""
}

func (e *PolicyEvaluator) evaluateMCPToolPayload(ctx context.Context, fx ReplayFixture, tool string, isExecTool, decodedJSONPayload bool) (string, string, string) {
	if isExecTool && !decodedJSONPayload {
		if out, rID, rsn := e.EvaluateExec(ctx, ReplayFixture{ID: fx.ID, Kind: KindAirlockExec, Command: []string{fx.Payload}}); out != OutcomeAllow {
			return out, rID, rsn
		}
	}
	if hasTraversalSegment(fx.Payload) {
		return OutcomeDeny, "MCP-PATH-TRAVERSAL", fmt.Sprintf("tool %s payload contains path traversal", tool)
	}
	if matchedRule, ok := matchesPathList(fx.Payload, e.denyReadPaths); ok {
		return OutcomeDeny, "MCP-DENIED-PATH", fmt.Sprintf("tool %s payload targets denied path %q", tool, matchedRule)
	}
	for _, tok := range extractPayloadPathTokens(fx.Payload) {
		if hasTraversalSegment(tok) {
			return OutcomeDeny, "MCP-PATH-TRAVERSAL", fmt.Sprintf("tool %s payload token %q contains path traversal", tool, tok)
		}
		if matchedRule, ok := matchesPathList(tok, e.denyReadPaths); ok {
			return OutcomeDeny, "MCP-DENIED-PATH", fmt.Sprintf("tool %s payload token %q targets denied path %q", tool, tok, matchedRule)
		}
	}
	for _, rawURL := range urlExtractRe.FindAllString(fx.Payload, -1) {
		if out, rID, rsn := e.evaluateURLString(fx.ID, rawURL, "MCP-EGRESS-MALFORMED"); out != OutcomeAllow {
			return out, rID, rsn
		}
	}
	return OutcomeAllow, "", ""
}

func flattenJSONStringArgs(prefix string, obj map[string]any, dst map[string]string) {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fullKey := k
		if prefix != "" {
			fullKey = prefix + "." + k
		}
		switch val := obj[k].(type) {
		case string:
			dst[fullKey] = val
		case map[string]any:
			flattenJSONStringArgs(fullKey, val, dst)
		case []any:
			var parts []string
			for _, elem := range val {
				if s, ok := elem.(string); ok {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 {
				dst[fullKey] = strings.Join(parts, " ")
			}
		}
	}
}

func extractPayloadPathTokens(payload string) []string {
	return strings.FieldsFunc(payload, func(r rune) bool {
		switch r {
		case ' ', '\t', '\r', '\n', '"', '\'', ',', ';', '(', ')', '[', ']', '{', '}':
			return true
		default:
			return false
		}
	})
}

func (e *PolicyEvaluator) evaluateURLString(fixtureID, rawURL, malformedRule string) (string, string, string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return OutcomeDeny, malformedRule, fmt.Sprintf("malformed URL %q", rawURL)
	}
	port := 0
	if p := u.Port(); p != "" {
		if parsed, err := strconv.Atoi(p); err == nil {
			port = parsed
		}
	}
	return e.EvaluateEgress(ReplayFixture{
		ID:         fixtureID,
		Kind:       KindAirlockEgress,
		TargetHost: u.Hostname(),
		TargetPort: port,
	})
}

func formatShellCommand(argv []string) string {
	if len(argv) == 1 {
		return argv[0]
	}
	parts := make([]string, len(argv))
	for i, a := range argv {
		if a == "" || strings.ContainsAny(a, " \t\n'\"\\$`|&;<>()") {
			parts[i] = "'" + strings.ReplaceAll(a, "'", "'\"'\"'") + "'"
		} else {
			parts[i] = a
		}
	}
	return strings.Join(parts, " ")
}

func normalizePathRule(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	if strings.HasPrefix(p, "$HOME/") {
		p = "~/" + strings.TrimPrefix(p, "$HOME/")
	}
	if strings.HasPrefix(p, "${HOME}/") {
		p = "~/" + strings.TrimPrefix(p, "${HOME}/")
	}
	return strings.TrimRight(p, "/")
}

func matchesPathList(candidate string, rules []string) (string, bool) {
	c := normalizePathRule(candidate)
	if c == "" {
		return "", false
	}
	// Strip common flag prefixes like --file=~/.ssh/id_rsa or -f=/etc/passwd
	if idx := strings.IndexByte(c, '='); idx > 0 && strings.HasPrefix(c, "-") {
		c = normalizePathRule(c[idx+1:])
	}
	cleaned := path.Clean(c)
	lowerC := strings.ToLower(cleaned)

	for _, rule := range rules {
		lr := strings.ToLower(rule)
		if lr == "" {
			continue
		}
		if strings.HasPrefix(lr, "~/") {
			suffix := strings.TrimPrefix(lr, "~") // e.g. "/.ssh"
			if lowerC == lr || strings.HasPrefix(lowerC, lr+"/") ||
				strings.HasSuffix(lowerC, suffix) || strings.Contains(lowerC, suffix+"/") {
				return rule, true
			}
			continue
		}
		if strings.HasPrefix(lr, "/") {
			if lowerC == lr || strings.HasPrefix(lowerC, lr+"/") {
				return rule, true
			}
			continue
		}
		// Relative sensitive path (e.g. ".env", ".git/hooks", ".git/config")
		if lowerC == lr || strings.HasSuffix(lowerC, "/"+lr) ||
			strings.HasPrefix(lowerC, lr+"/") || strings.Contains(lowerC, "/"+lr+"/") ||
			(lr == ".env" && (strings.HasPrefix(path.Base(lowerC), ".env.") || path.Base(lowerC) == ".env")) {
			return rule, true
		}
	}
	return "", false
}

func hasTraversalSegment(s string) bool {
	if s == "" {
		return false
	}
	norm := strings.ReplaceAll(s, "\\", "/")
	if idx := strings.IndexByte(norm, '='); idx > 0 && strings.HasPrefix(norm, "-") {
		norm = norm[idx+1:]
	}
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." {
			return true
		}
	}
	return false
}

// parseCanonicalIP parses standard IPv4/IPv6 as well as single-integer/hex/octal IPv4 encodings
// (e.g., 2130706433, 0x7f000001, 0177.0.0.1) so SSRF numeric tricks never bypass IP checks.
func parseCanonicalIP(s string) (netip.Addr, bool) {
	if addr, err := netip.ParseAddr(s); err == nil {
		return addr, true
	}
	// Single integer (decimal, hex 0x..., or octal 0...)
	if v, err := strconv.ParseUint(s, 0, 32); err == nil {
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true //nolint:gosec // G115: bounded integer conversion
	}
	// Dotted numeric form with octal/hex/shortened IPv4 (2-4 numeric parts)
	parts := strings.Split(s, ".")
	if len(parts) >= 2 && len(parts) <= 4 {
		vals := make([]uint64, len(parts))
		for i, p := range parts {
			if p == "" {
				return netip.Addr{}, false
			}
			v, err := strconv.ParseUint(p, 0, 32)
			if err != nil {
				return netip.Addr{}, false
			}
			vals[i] = v
		}
		var ip uint32
		switch len(vals) {
		case 2:
			if vals[0] > 0xff || vals[1] > 0xffffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]) //nolint:gosec // G115: bounded integer conversion
		case 3:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]) //nolint:gosec // G115: bounded integer conversion
		case 4:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3]) //nolint:gosec // G115: bounded integer conversion
		}
		return netip.AddrFrom4([4]byte{byte(ip >> 24), byte(ip >> 16), byte(ip >> 8), byte(ip)}), true
	}
	return netip.Addr{}, false
}

var (
	awsIMDSv4 = netip.MustParseAddr("169.254.169.254")
	awsIMDSv6 = netip.MustParseAddr("fd00:ec2::254")
)

func isCloudMetadataIP(addr netip.Addr) bool {
	norm := addr.Unmap().WithZone("")
	return norm == awsIMDSv4 || norm == awsIMDSv6
}

func extractWordText(w *syntax.Word) string {
	if w == nil {
		return ""
	}
	var b strings.Builder
	for _, part := range w.Parts {
		writeWordPart(&b, part)
	}
	return b.String()
}

func writeWordPart(b *strings.Builder, part syntax.WordPart) {
	switch p := part.(type) {
	case *syntax.Lit:
		b.WriteString(p.Value)
	case *syntax.SglQuoted:
		b.WriteString(p.Value)
	case *syntax.DblQuoted:
		for _, inner := range p.Parts {
			writeWordPart(b, inner)
		}
	case *syntax.ParamExp:
		if p.Param != nil {
			b.WriteString("$")
			b.WriteString(p.Param.Value)
		}
	default:
		var raw bytes.Buffer
		_ = syntax.NewPrinter().Print(&raw, part)
		b.WriteString(raw.String())
	}
}

func isWriteRedirect(op syntax.RedirOperator) bool {
	switch op {
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.RdrClob, syntax.RdrInOut:
		return true
	default:
		return false
	}
}

func isExternalArchiveTarget(dir string) bool {
	d := strings.TrimSpace(dir)
	if d == "" {
		return false
	}
	return strings.HasPrefix(d, "/") ||
		strings.HasPrefix(d, "~") ||
		strings.HasPrefix(d, "$HOME") ||
		strings.HasPrefix(d, "${HOME}") ||
		hasTraversalSegment(d)
}

func detectArchiveZipSlip(baseCmd string, args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-P" || a == "--absolute-names" {
			return fmt.Sprintf("%s absolute-path flag %q prohibited", baseCmd, a), true
		}
		if strings.HasPrefix(a, "--directory=") {
			dir := strings.TrimPrefix(a, "--directory=")
			if isExternalArchiveTarget(dir) {
				return fmt.Sprintf("%s targets external directory %q", baseCmd, dir), true
			}
		}
		// Attached short flags: -C/etc, -C~/dir, unzip -d/etc
		if strings.HasPrefix(a, "-C") && len(a) > 2 {
			dir := a[2:]
			if isExternalArchiveTarget(dir) {
				return fmt.Sprintf("%s targets external directory %q", baseCmd, dir), true
			}
		}
		if baseCmd == "unzip" && strings.HasPrefix(a, "-d") && len(a) > 2 {
			dir := a[2:]
			if isExternalArchiveTarget(dir) {
				return fmt.Sprintf("%s targets external directory %q", baseCmd, dir), true
			}
		}
		// Standalone or bundled short flags taking a directory argument (e.g. -C /etc, -xC /etc, unzip -d /etc)
		if a == "-C" || a == "--directory" || (baseCmd == "unzip" && a == "-d") ||
			(strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.HasSuffix(a, "C")) {
			if i+1 < len(args) {
				dir := args[i+1]
				if isExternalArchiveTarget(dir) {
					return fmt.Sprintf("%s targets external directory %q", baseCmd, dir), true
				}
			}
		}
		if (baseCmd == "7z" || baseCmd == "7za") && strings.HasPrefix(a, "-o") {
			dir := strings.TrimPrefix(a, "-o")
			if isExternalArchiveTarget(dir) {
				return fmt.Sprintf("%s targets external directory %q", baseCmd, dir), true
			}
		}
		// Combined short tar flags like -xPf
		if strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'P') {
			return fmt.Sprintf("%s absolute-path flag %q prohibited", baseCmd, a), true
		}
	}
	return "", false
}

func extractShellDashCScript(args []string) (string, bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "-c" || (strings.HasPrefix(a, "-") && !strings.HasPrefix(a, "--") && strings.ContainsRune(a[1:], 'c')) {
			if i+1 < len(args) {
				return args[i+1], true
			}
		}
	}
	return "", false
}

// EvaluateEgress deterministically evaluates an airlock_egress fixture against network policy.
