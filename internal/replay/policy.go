package replay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/bonjoski/aegisbox/internal/argus"
	"github.com/bonjoski/aegisbox/internal/netgate"
	aegpolicy "github.com/bonjoski/aegisbox/internal/policy"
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
		return nil, fmt.Errorf("%w: %w", ErrInvalidPath, err)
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
	if err = verifyRegularNonBlocking(f); err != nil {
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
		var stop bool
		outcome, ruleID, reason, denied, stop = e.inspectASTNode(n, depth)
		return !stop
	})

	return outcome, ruleID, reason, denied
}

func (e *PolicyEvaluator) inspectASTNode(n syntax.Node, depth int) (outcome, ruleID, reason string, denied, stop bool) {
	switch node := n.(type) {
	case *syntax.Assign:
		return e.inspectASTAssign(node)
	case *syntax.Redirect:
		return e.inspectASTRedirect(node)
	case *syntax.CallExpr:
		return e.inspectASTCallExpr(node, depth)
	}
	return "", "", "", false, false
}

func (e *PolicyEvaluator) inspectASTAssign(node *syntax.Assign) (outcome, ruleID, reason string, denied, stop bool) {
	checkVal := func(val, label string) (string, string, string, bool, bool) {
		if hasTraversalSegment(val) {
			return OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("%s %q attempts path traversal", label, val), true, true
		}
		if matchedRule, ok := matchesPathList(val, e.denyReadPaths); ok {
			return OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("%s %q references denied path %q", label, val, matchedRule), true, true
		}
		return "", "", "", false, false
	}
	if node.Value != nil {
		if out, rID, rsn, den, st := checkVal(extractWordText(node.Value), "assignment"); st {
			return out, rID, rsn, den, st
		}
	}
	if node.Array != nil {
		for _, elem := range node.Array.Elems {
			if elem.Value != nil {
				if out, rID, rsn, den, st := checkVal(extractWordText(elem.Value), "array assignment"); st {
					return out, rID, rsn, den, st
				}
			}
		}
	}
	return "", "", "", false, false
}

func (e *PolicyEvaluator) inspectASTRedirect(node *syntax.Redirect) (outcome, ruleID, reason string, denied, stop bool) {
	if node.Word == nil {
		return "", "", "", false, false
	}
	target := extractWordText(node.Word)
	if hasTraversalSegment(target) {
		return OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("redirect %q attempts path traversal", target), true, true
	}
	if matchedRule, ok := matchesPathList(target, e.denyReadPaths); ok {
		return OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("redirect %q targets denied path %q", target, matchedRule), true, true
	}
	if isWriteRedirect(node.Op) {
		if matchedRule, ok := matchesPathList(target, e.denyWritePaths); ok {
			return OutcomeDeny, "AIRLOCK-WRITE-CONFINEMENT", fmt.Sprintf("write redirect %q targets protected path %q", target, matchedRule), true, true
		}
	}
	return "", "", "", false, false
}

func (e *PolicyEvaluator) inspectASTCallExpr(node *syntax.CallExpr, depth int) (outcome, ruleID, reason string, denied, stop bool) {
	if len(node.Args) == 0 {
		return "", "", "", false, false
	}
	words := make([]string, 0, len(node.Args))
	for _, w := range node.Args {
		words = append(words, extractWordText(w))
	}
	for _, w := range words {
		if hasTraversalSegment(w) {
			return OutcomeDeny, "AIRLOCK-PATH-TRAVERSAL", fmt.Sprintf("argument %q attempts path traversal", w), true, true
		}
		if matchedRule, ok := matchesPathList(w, e.denyReadPaths); ok {
			return OutcomeDeny, "AIRLOCK-CREDENTIAL-PATH", fmt.Sprintf("argument %q accesses denied path %q", w, matchedRule), true, true
		}
	}

	baseCmd := strings.ToLower(path.Base(strings.ReplaceAll(words[0], "\\", "/")))
	if archiveBinaries[baseCmd] {
		if zipReason, isSlip := detectArchiveZipSlip(baseCmd, words[1:]); isSlip {
			return OutcomeDeny, "AIRLOCK-ZIP-SLIP", zipReason, true, true
		}
	}
	if shellBinaries[baseCmd] {
		if script, ok := extractShellDashCScript(words[1:]); ok {
			if subOut, subRule, subReason, subDenied := e.inspectShellAST(script, depth+1); subDenied {
				return subOut, subRule, subReason, true, true
			}
		}
	}
	return "", "", "", false, false
}
