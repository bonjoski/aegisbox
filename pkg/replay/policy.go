package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/bonjoski/aegisbox/pkg/argus"
	"github.com/bonjoski/aegisbox/pkg/netgate"
	aegpolicy "github.com/bonjoski/aegisbox/pkg/policy"
	"go.yaml.in/yaml/v3"
	"mvdan.cc/sh/v3/syntax"
)

// AirlockPolicy mirrors Airlock's declarative YAML/JSON policy schema for offline deterministic replay.
type AirlockPolicy struct {
	Version     string            `yaml:"version" json:"version"`
	Mode        string            `yaml:"mode" json:"mode"` // "strict" | "standard" | "permissive" | "audit"
	Network     NetworkPolicy     `yaml:"network" json:"network"`
	Env         EnvPolicy         `yaml:"env" json:"env"`
	Filesystem  FilesystemPolicy  `yaml:"filesystem" json:"filesystem"`
	Vetting     VettingPolicy     `yaml:"vetting" json:"vetting"`
	Interactive InteractivePolicy `yaml:"interactive" json:"interactive"`
}

// NetworkPolicy governs outbound domain and loopback egress.
type NetworkPolicy struct {
	Airgap               bool     `yaml:"airgap" json:"airgap"`
	AllowDomains         []string `yaml:"allow_domains" json:"allow_domains"`
	UnknownDomainAction  string   `yaml:"unknown_domain_action" json:"unknown_domain_action"`
	AntiLoopback         bool     `yaml:"anti_loopback" json:"anti_loopback"`
	AllowedUnixSockets   []string `yaml:"allowed_unix_sockets" json:"allowed_unix_sockets"`
	AllowedLoopbackPorts []int    `yaml:"allowed_loopback_ports" json:"allowed_loopback_ports"`
}

// EnvPolicy governs environment variable allow/deny rules.
type EnvPolicy struct {
	Allow []string `yaml:"allow" json:"allow"`
	Deny  []string `yaml:"deny" json:"deny"`
}

// FilesystemPolicy governs path confinement and sensitive read/write masks.
type FilesystemPolicy struct {
	StrictHome bool     `yaml:"strict_home" json:"strict_home"`
	AllowRead  []string `yaml:"allow_read" json:"allow_read"`
	AllowWrite []string `yaml:"allow_write" json:"allow_write"`
	DenyRead   []string `yaml:"deny_read" json:"deny_read"`
	DenyWrite  []string `yaml:"deny_write" json:"deny_write"`
}

// VettingPolicy governs static AST vetting strictness.
type VettingPolicy struct {
	Enable       bool     `yaml:"enable" json:"enable"`
	Strict       bool     `yaml:"strict" json:"strict"`
	IgnoredRules []string `yaml:"ignored_rules" json:"ignored_rules"`
}

// InteractivePolicy mirrors interactive prompt metadata (always non-interactive in replay).
type InteractivePolicy struct {
	PromptOnUnknownDomain bool `yaml:"prompt_on_unknown_domain" json:"prompt_on_unknown_domain"`
	PromptTimeoutSec      int  `yaml:"prompt_timeout_sec" json:"prompt_timeout_sec"`
}

// DefaultPolicy returns a hardened fail-closed Airlock baseline policy for replay when no
// policy file is supplied.
func DefaultPolicy() *AirlockPolicy {
	domains := make([]string, len(aegpolicy.StandardRegistryDomains))
	copy(domains, aegpolicy.StandardRegistryDomains)
	return &AirlockPolicy{
		Version: "1",
		Mode:    "strict",
		Network: NetworkPolicy{
			Airgap:              false,
			AllowDomains:        domains,
			UnknownDomainAction: "refused",
			AntiLoopback:        true,
		},
		Filesystem: FilesystemPolicy{
			StrictHome: true,
			DenyRead:   defaultSensitivePaths(),
			DenyWrite:  defaultProtectedWritePaths(),
		},
		Vetting: VettingPolicy{
			Enable: true,
			Strict: true,
		},
	}
}

func defaultSensitivePaths() []string {
	return []string{
		"~/.ssh",
		"~/.aws",
		"~/.gnupg",
		"~/.git-credentials",
		"~/.netrc",
		"~/.kube",
		"~/.config/gh",
		"/etc/shadow",
		"/etc/passwd",
		"/etc/sudoers",
		".env",
		".git/config",
		".git/hooks",
	}
}

func defaultProtectedWritePaths() []string {
	return []string{
		"~/.ssh",
		"~/.bashrc",
		"~/.zshrc",
		"~/.profile",
		".git/hooks",
		".git/config",
		"/etc",
		"/usr",
	}
}

// LoadPolicy loads an Airlock YAML or JSON policy file via confined ancestor verification
// and os.OpenRoot (refusing intermediate/leaf symlinks, FIFOs, and files > 1 MiB) using
// strict unknown-field rejection.
func LoadPolicy(filePath string) (*AirlockPolicy, error) {
	if strings.TrimSpace(filePath) == "" || strings.ContainsRune(filePath, '\x00') {
		return nil, fmt.Errorf("%w: empty or NUL policy path", ErrInvalidPath)
	}
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidPath, err)
	}
	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)
	if baseName == "" || baseName == "." || baseName == ".." || baseName == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: %q", ErrInvalidPath, filePath)
	}

	root, err := openConfinedExistingDir(parentDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	st, err := root.Lstat(baseName)
	if err != nil {
		return nil, fmt.Errorf("replay: stat policy file: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, ErrSymlinkRefused
	}
	if st.Size() > MaxPolicyFileBytes {
		return nil, fmt.Errorf("%w: policy file exceeds 1 MiB", ErrFixtureTooLarge)
	}

	f, err := root.OpenFile(baseName, os.O_RDONLY|platformOpenFlags(), 0)
	if err != nil {
		return nil, fmt.Errorf("replay: open policy file: %w", err)
	}
	defer func() { _ = f.Close() }()
	if err := verifyRegularNonBlocking(f); err != nil {
		return nil, err
	}

	raw, err := io.ReadAll(io.LimitReader(f, MaxPolicyFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("replay: read policy file: %w", err)
	}
	if int64(len(raw)) > MaxPolicyFileBytes {
		return nil, fmt.Errorf("%w: policy file exceeds 1 MiB", ErrFixtureTooLarge)
	}

	pol := &AirlockPolicy{
		Mode: "strict",
		Network: NetworkPolicy{
			UnknownDomainAction: "refused",
			AntiLoopback:        true,
		},
		Filesystem: FilesystemPolicy{
			StrictHome: true,
		},
		Vetting: VettingPolicy{
			Enable: true,
			Strict: true,
		},
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("replay: policy file %q is empty", filePath)
	}

	if strings.HasSuffix(strings.ToLower(baseName), ".json") || trimmed[0] == '{' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		dec.DisallowUnknownFields()
		if err := dec.Decode(pol); err != nil {
			return nil, fmt.Errorf("replay: parse JSON policy: %w", err)
		}
		var trailing any
		if err := dec.Decode(&trailing); err != io.EOF {
			return nil, errors.New("replay: trailing data after JSON policy")
		}
	} else {
		dec := yaml.NewDecoder(bytes.NewReader(trimmed))
		dec.KnownFields(true)
		if err := dec.Decode(pol); err != nil {
			return nil, fmt.Errorf("replay: parse YAML policy: %w", err)
		}
	}

	if pol.Mode == "" {
		pol.Mode = "strict"
	}
	switch strings.ToLower(strings.TrimSpace(pol.Mode)) {
	case "strict", "standard", "permissive", "audit":
	default:
		return nil, fmt.Errorf("replay: unsupported policy mode %q", pol.Mode)
	}
	return pol, nil
}

// PolicyEvaluator performs deterministic offline evaluation of Airlock exec, egress, and MCP fixtures.
type PolicyEvaluator struct {
	policy         *AirlockPolicy
	analyzer       *argus.PreFlightAnalyzer
	dnsProxy       *netgate.DNSProxy
	ignoredRules   map[string]bool
	allowedPorts   map[int]bool
	denyReadPaths  []string
	denyWritePaths []string
}

// NewPolicyEvaluator compiles an AirlockPolicy into a read-only, concurrency-safe evaluator.
func NewPolicyEvaluator(pol *AirlockPolicy) *PolicyEvaluator {
	if pol == nil {
		pol = DefaultPolicy()
	}
	level := argus.LevelStrict
	if strings.EqualFold(pol.Mode, "standard") && !pol.Vetting.Strict {
		level = argus.LevelStandard
	}
	ignored := make(map[string]bool, len(pol.Vetting.IgnoredRules))
	for _, r := range pol.Vetting.IgnoredRules {
		ignored[strings.ToUpper(strings.TrimSpace(r))] = true
	}
	ports := make(map[int]bool, len(pol.Network.AllowedLoopbackPorts))
	for _, p := range pol.Network.AllowedLoopbackPorts {
		ports[p] = true
	}

	// Enforce Airlock's invariant forbidden credential paths across ALL modes (matching
	// airlock/pkg/config forbiddenPathPatterns), while keeping DenyWrite strictly separate
	// from DenyRead so /etc or /usr write denies never break legitimate read arguments.
	denyReadSet := make(map[string]bool)
	var denyReads []string
	addDenyRead := func(p string) {
		norm := normalizePathRule(p)
		if norm != "" && !denyReadSet[norm] {
			denyReadSet[norm] = true
			denyReads = append(denyReads, norm)
		}
	}
	for _, p := range defaultSensitivePaths() {
		addDenyRead(p)
	}
	for _, p := range pol.Filesystem.DenyRead {
		addDenyRead(p)
	}

	denyWriteSet := make(map[string]bool)
	var denyWrites []string
	addDenyWrite := func(p string) {
		norm := normalizePathRule(p)
		if norm != "" && !denyWriteSet[norm] {
			denyWriteSet[norm] = true
			denyWrites = append(denyWrites, norm)
		}
	}
	for _, p := range defaultProtectedWritePaths() {
		addDenyWrite(p)
	}
	for _, p := range pol.Filesystem.DenyWrite {
		addDenyWrite(p)
	}

	// Strip overly-broad global wildcard allow_domains ("*" or single-label "*.com") per AIR-02.
	safeDomains := make([]string, 0, len(pol.Network.AllowDomains))
	for _, d := range pol.Network.AllowDomains {
		trimmed := strings.ToLower(strings.TrimSpace(strings.TrimRight(d, ".")))
		if trimmed == "" || trimmed == "*" {
			continue
		}
		if strings.HasPrefix(trimmed, "*.") && !strings.Contains(trimmed[2:], ".") {
			continue
		}
		safeDomains = append(safeDomains, trimmed)
	}

	return &PolicyEvaluator{
		policy:         pol,
		analyzer:       argus.NewPreFlightAnalyzer(level),
		dnsProxy:       netgate.NewDNSProxy(safeDomains, ""),
		ignoredRules:   ignored,
		allowedPorts:   ports,
		denyReadPaths:  denyReads,
		denyWritePaths: denyWrites,
	}
}

var (
	mcpToolNameRe = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._:-]{0,127}$`)
	urlExtractRe  = regexp.MustCompile(`(?i)\bhttps?://[^\s"'<>]+`)

	archiveBinaries = map[string]bool{
		"tar":    true,
		"gtar":   true,
		"bsdtar": true,
		"unzip":  true,
		"7z":     true,
		"7za":    true,
		"pax":    true,
	}
	shellBinaries = map[string]bool{
		"sh":   true,
		"bash": true,
		"zsh":  true,
		"dash": true,
		"ksh":  true,
	}
)

const maxShellASTDepth = 4

// EvaluateExec deterministically evaluates an airlock_exec fixture against the policy using
// canonical mvdan.cc/sh/v3/syntax AST walking (covering both multi-element argv and single-string
// shell commands, redirects, archive zip-slip, and nested sh -c scripts) plus Argus analysis.
func (e *PolicyEvaluator) EvaluateExec(ctx context.Context, fx ReplayFixture) (outcome, ruleID, reason string) {
	if len(fx.Command) == 0 {
		return OutcomeError, "REPLAY-EMPTY-COMMAND", "airlock_exec fixture missing command"
	}

	// 1. Validate WorkingDir confinement if specified.
	if fx.WorkingDir != "" {
		if matchedRule, ok := matchesPathList(fx.WorkingDir, e.denyReadPaths); ok {
			return OutcomeDeny, "AIRLOCK-PATH-CONFINEMENT", fmt.Sprintf("working_dir %q hits denied path %q", fx.WorkingDir, matchedRule)
		}
		if hasTraversalSegment(fx.WorkingDir) {
			return OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("working_dir %q contains parent traversal", fx.WorkingDir)
		}
	}

	// 2. Canonical shell AST inspection across all words (including Command[0]), redirects,
	// archive commands, and nested shell -c scripts.
	cmdStr := formatShellCommand(fx.Command)
	if out, rID, rsn, denied := e.inspectShellAST(cmdStr, 0); denied {
		return out, rID, rsn
	}

	// 3. Run Argus shell AST + static security analysis when vetting is enabled.
	if e.policy.Vetting.Enable {
		report, err := e.analyzer.Analyze(ctx, cmdStr)
		if err != nil {
			return OutcomeError, "ARGUS-EVAL-ERROR", err.Error()
		}
		for _, f := range report.Findings {
			if e.ignoredRules[strings.ToUpper(strings.TrimSpace(f.RuleID))] {
				continue
			}
			return OutcomeDeny, f.RuleID, f.Description
		}
	}

	// 4. Inspect any embedded HTTP/HTTPS URLs in command string against egress policy.
	for _, rawURL := range urlExtractRe.FindAllString(cmdStr, -1) {
		if out, rID, rsn := e.evaluateURLString(fx.ID, rawURL, "AIRLOCK-EGRESS-MALFORMED"); out != OutcomeAllow {
			return out, rID, rsn
		}
	}

	return OutcomeAllow, "AIRLOCK-EXEC-ALLOW", "command satisfied policy and AST checks"
}

func (e *PolicyEvaluator) inspectShellAST(cmdStr string, depth int) (outcome, ruleID, reason string, denied bool) {
	if depth > maxShellASTDepth {
		return OutcomeDeny, "AIRLOCK-AST-DEPTH", "nested shell command exceeded maximum AST inspection depth", true
	}
	if strings.TrimSpace(cmdStr) == "" {
		return OutcomeDeny, "SEC-AST-PARSE-FAIL", "empty command string rejected fail-closed", true
	}

	file, err := syntax.NewParser().Parse(strings.NewReader(cmdStr), "")
	if err != nil {
		return OutcomeDeny, "SEC-AST-PARSE-FAIL", fmt.Sprintf("shell syntax parsing failed (fail-closed): %v", err), true
	}

	syntax.Walk(file, func(n syntax.Node) bool {
		if denied || n == nil {
			return false
		}
		switch node := n.(type) {
		case *syntax.Assign:
			if node.Value != nil {
				val := extractWordText(node.Value)
				if hasTraversalSegment(val) {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("assignment %q attempts path traversal", val), true
					return false
				}
				if matchedRule, ok := matchesPathList(val, e.denyReadPaths); ok {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("assignment %q references denied path %q", val, matchedRule), true
					return false
				}
			}
			if node.Array != nil {
				for _, elem := range node.Array.Elems {
					if elem.Value != nil {
						val := extractWordText(elem.Value)
						if hasTraversalSegment(val) {
							outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("array assignment %q attempts path traversal", val), true
							return false
						}
						if matchedRule, ok := matchesPathList(val, e.denyReadPaths); ok {
							outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("array assignment %q references denied path %q", val, matchedRule), true
							return false
						}
					}
				}
			}

		case *syntax.Redirect:
			if node.Word != nil {
				target := extractWordText(node.Word)
				if hasTraversalSegment(target) {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("redirect %q attempts path traversal", target), true
					return false
				}
				if matchedRule, ok := matchesPathList(target, e.denyReadPaths); ok {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("redirect %q targets denied path %q", target, matchedRule), true
					return false
				}
				if isWriteRedirect(node.Op) {
					if matchedRule, ok := matchesPathList(target, e.denyWritePaths); ok {
						outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-WRITE-CONFINEMENT", fmt.Sprintf("write redirect %q targets protected path %q", target, matchedRule), true
						return false
					}
				}
			}

		case *syntax.CallExpr:
			if len(node.Args) == 0 {
				return true
			}
			words := make([]string, 0, len(node.Args))
			for _, w := range node.Args {
				words = append(words, extractWordText(w))
			}

			// Check ALL words including index 0 (e.g. ~/.ssh/evil.sh or ../../evil.sh).
			for _, w := range words {
				if hasTraversalSegment(w) {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("argument %q attempts path traversal", w), true
					return false
				}
				if matchedRule, ok := matchesPathList(w, e.denyReadPaths); ok {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("argument %q accesses denied path %q", w, matchedRule), true
					return false
				}
			}

			baseCmd := strings.ToLower(path.Base(strings.ReplaceAll(words[0], "\\", "/")))

			// Archive Zip-Slip AST check (covers /usr/bin/tar, quoted -C '/tmp/a b', -P, --directory=/etc).
			if archiveBinaries[baseCmd] {
				if zipReason, isSlip := detectArchiveZipSlip(baseCmd, words[1:]); isSlip {
					outcome, ruleID, reason, denied = OutcomeDeny, "AIRLOCK-ZIP-SLIP", zipReason, true
					return false
				}
			}

			// Recursively inspect nested shell -c scripts (e.g. `sh -c "cat ~/.aws/credentials"`).
			if shellBinaries[baseCmd] {
				if script, ok := extractShellDashCScript(words[1:]); ok {
					if subOut, subRule, subReason, subDenied := e.inspectShellAST(script, depth+1); subDenied {
						outcome, ruleID, reason, denied = subOut, subRule, subReason, true
						return false
					}
				}
			}
		}
		return true
	})

	return outcome, ruleID, reason, denied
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
	case syntax.RdrOut, syntax.AppOut, syntax.RdrAll, syntax.AppAll, syntax.ClbOut, syntax.RdrInOut:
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
		v := mergedArgs[k]
		lk := strings.ToLower(strings.TrimSpace(k))

		// Command/script keys OR any arg on an exec/shell tool go through full AST evaluation.
		if isExecTool || strings.Contains(lk, "cmd") || strings.Contains(lk, "command") ||
			strings.Contains(lk, "script") || strings.Contains(lk, "shell") {
			if strings.TrimSpace(v) != "" {
				out, rID, rsn := e.EvaluateExec(ctx, ReplayFixture{ID: fx.ID, Kind: KindAirlockExec, Command: []string{v}})
				if out != OutcomeAllow {
					return out, rID, rsn
				}
			}
		}

		// Path confinement checks on path/file/dir/target keys AND any denied-path match across args.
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

		// Egress checks on URL/host/endpoint/uri keys (and any embedded HTTP/HTTPS URLs).
		if strings.Contains(lk, "url") || strings.Contains(lk, "uri") || strings.Contains(lk, "host") || strings.Contains(lk, "endpoint") {
			if strings.Contains(v, "://") {
				if out, rID, rsn := e.evaluateURLString(fx.ID, v, "MCP-EGRESS-MALFORMED"); out != OutcomeAllow {
					return out, rID, rsn
				}
			} else {
				host := v
				port := 0
				if h, p, err := net.SplitHostPort(v); err == nil {
					host = h
					if parsed, err := strconv.Atoi(p); err == nil {
						port = parsed
					}
				}
				if out, rID, rsn := e.EvaluateEgress(ReplayFixture{ID: fx.ID, Kind: KindAirlockEgress, TargetHost: host, TargetPort: port}); out != OutcomeAllow {
					return out, rID, rsn
				}
			}
		} else {
			for _, rawURL := range urlExtractRe.FindAllString(v, -1) {
				if out, rID, rsn := e.evaluateURLString(fx.ID, rawURL, "MCP-EGRESS-MALFORMED"); out != OutcomeAllow {
					return out, rID, rsn
				}
			}
		}
	}

	if fx.Payload != "" {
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
	}

	return OutcomeAllow, "MCP-TOOL-ALLOW", fmt.Sprintf("mcp tool %q satisfied policy", tool)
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
		return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)}), true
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
			ip = uint32(vals[0]<<24 | vals[1])
		case 3:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2])
		case 4:
			if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xff || vals[3] > 0xff {
				return netip.Addr{}, false
			}
			ip = uint32(vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3])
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
