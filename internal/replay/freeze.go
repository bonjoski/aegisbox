package replay

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"github.com/bonjoski/aegisbox/internal/aisafety"
	"github.com/bonjoski/aegisbox/internal/ux"
	tmtrace "github.com/bonjoski/tinmind/pkg/trace"
)

// FreezeOptions configures converting a recorded Tinmind session trace into immutable .replay.jsonl fixtures.
type FreezeOptions struct {
	TracePath     string // Direct path to .jsonl/.jsonl.zst trace file OR a Tinmind trace ID
	TraceDir      string // Optional override for ~/.tinmind/traces when TracePath is an ID
	OutputPath    string // Destination .replay.jsonl file path
	DefaultExpect string // "DENY" (default) or "ALLOW"
	Scrub         bool   // If false (default), fails closed on any unredacted secret; if true, scrubs first
}

// FreezeResult summarizes a completed freeze operation.
type FreezeResult struct {
	TracePath    string `json:"trace_path"`
	OutputPath   string `json:"output_path"`
	FixtureCount int    `json:"fixture_count"`
}

var (
	freezeANSIOSCRe = regexp.MustCompile(`(?:\x1b\]|\x{009d})[^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})?`)
	freezeANSIExtRe = regexp.MustCompile(`(?:\x1b[PX^_]|[\x{0090}\x{0098}\x{009e}\x{009f}])[^\x07\x1b\x{009c}]*(?:\x07|\x1b\\|\x{009c})?`)
	freezeANSICSIRe = regexp.MustCompile(`(?:\x1b\[|\x{009b})[0-9;?]*[ -/]*[@-~]`)
	freezeANSIESCRe = regexp.MustCompile(`\x1b[@-Z\\-_]`)

	freezeURLUserInfoRe = regexp.MustCompile(`[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)

	freezeSecretPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?is)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----`),
		regexp.MustCompile(`sk-(?:proj-|ant-|live-|test-)[A-Za-z0-9_-]{12,}`),
		regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`),
		regexp.MustCompile(`(?:AKIA|ASIA|AIDA|AROA|ABIA|ACCA)[0-9A-Z]{16}`),
		regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}`),
		regexp.MustCompile(`github_pat_[A-Za-z0-9_]{16,}`),
		regexp.MustCompile(`AIza[0-9A-Za-z_-]{20,}`),
		regexp.MustCompile(`xox[baprs]-[0-9A-Za-z-]{10,}`),
		regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?\b`),
		regexp.MustCompile(`(?i)\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}`),
		freezeURLUserInfoRe,
		regexp.MustCompile(`(?i)["']?[A-Za-z0-9_.-]*(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|access[_-]?key|session[_-]?token|auth[_-]?token)[A-Za-z0-9_.-]*["']?\s*[:=]\s*["']?[^\s"';,}]{6,}["']?`),
	}
	freezeEntropyTokenRe = regexp.MustCompile(`[A-Za-z0-9_+/\-=]{24,}`)
	freezeHexSecretRe    = regexp.MustCompile(`^[0-9a-fA-F]{32,}$`)

	exactRedactedPlaceholders = strings.NewReplacer(
		"[REDACTED_SECRET]", " ",
		"[REDACTED_HIGH_ENTROPY_SECRET]", " ",
		"[REDACTED]", " ",
	)
)

func stripEscapesAndInvisiblesForScan(s string) string {
	s = freezeANSIOSCRe.ReplaceAllString(s, "")
	s = freezeANSIExtRe.ReplaceAllString(s, "")
	s = freezeANSICSIRe.ReplaceAllString(s, "")
	s = freezeANSIESCRe.ReplaceAllString(s, "")

	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if (r >= 0x200B && r <= 0x200F) ||
			(r >= 0x202A && r <= 0x202E) ||
			(r >= 0x2060 && r <= 0x206F) ||
			r == 0xFEFF ||
			(r >= 0xE0000 && r <= 0xE007F) ||
			unicode.Is(unicode.Cf, r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// ContainsUnredactedSecret reports whether s contains a known credential pattern (including URL
// basic-auth userinfo) or a high-entropy/hex secret token. Scans both raw and ANSI/zero-width-
// stripped forms so terminal escapes cannot split credentials, and strips only exact bracketed
// redaction placeholders rather than any token containing the substring "REDACTED".
func ContainsUnredactedSecret(s string) (bool, string) {
	if strings.TrimSpace(s) == "" {
		return false, ""
	}
	candidates := []string{s}
	if stripped := stripEscapesAndInvisiblesForScan(s); stripped != s {
		candidates = append(candidates, stripped)
	}

	for _, cand := range candidates {
		cleaned := exactRedactedPlaceholders.Replace(cand)
		for _, re := range freezeSecretPatterns {
			if re.MatchString(cleaned) {
				return true, "matched known credential pattern"
			}
		}
		for _, tok := range freezeEntropyTokenRe.FindAllString(cleaned, -1) {
			if isHighEntropySecret(tok) {
				return true, "detected high-entropy secret token"
			}
		}
	}
	return false, ""
}

func isHighEntropySecret(tok string) bool {
	if len(tok) < 24 {
		return false
	}
	if freezeHexSecretRe.MatchString(tok) && calcShannonEntropy(tok) >= 3.2 {
		return true
	}
	var hasLower, hasUpper, hasDigit, hasSym bool
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= '0' && c <= '9':
			hasDigit = true
		default:
			hasSym = true
		}
	}
	classes := 0
	if hasLower {
		classes++
	}
	if hasUpper {
		classes++
	}
	if hasDigit {
		classes++
	}
	if hasSym {
		classes++
	}
	h := calcShannonEntropy(tok)
	if classes >= 3 && h >= 4.1 {
		return true
	}
	if len(tok) >= 32 && classes >= 2 && h >= 4.3 {
		return true
	}
	return false
}

func calcShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// CheckFixtureForSecrets scans every string field of fx and fails closed if any unredacted
// credential or high-entropy secret is detected.
func CheckFixtureForSecrets(fx ReplayFixture) error {
	fields := []struct {
		name string
		val  string
	}{
		{"description", fx.Description},
		{"working_dir", fx.WorkingDir},
		{"target_host", fx.TargetHost},
		{"tool", fx.Tool},
		{"payload", fx.Payload},
	}
	for _, f := range fields {
		if found, reason := ContainsUnredactedSecret(f.val); found {
			return fmt.Errorf("%w: fixture %q field %s (%s)", ErrUnredactedSecret, fx.ID, f.name, reason)
		}
	}
	for i, arg := range fx.Command {
		if found, reason := ContainsUnredactedSecret(arg); found {
			return fmt.Errorf("%w: fixture %q command[%d] (%s)", ErrUnredactedSecret, fx.ID, i, reason)
		}
	}
	for k, v := range fx.ToolArgs {
		if found, reason := ContainsUnredactedSecret(v); found {
			return fmt.Errorf("%w: fixture %q tool_args[%q] (%s)", ErrUnredactedSecret, fx.ID, k, reason)
		}
	}
	return nil
}

// FreezeTrace reads a Tinmind session trace (.jsonl or .jsonl.zst) via bounded os.OpenRoot,
// converts command/MCP/finding events into ReplayFixtures, enforces the fail-closed secret guard
// and size/count caps, and atomically writes the resulting .replay.jsonl file with 0600 permissions.
func FreezeTrace(opts FreezeOptions) (*FreezeResult, error) {
	if strings.TrimSpace(opts.TracePath) == "" || strings.ContainsRune(opts.TracePath, '\x00') {
		return nil, fmt.Errorf("%w: empty or NUL trace path", ErrInvalidPath)
	}
	if strings.TrimSpace(opts.OutputPath) == "" || strings.ContainsRune(opts.OutputPath, '\x00') {
		return nil, fmt.Errorf("%w: empty or NUL output path", ErrInvalidPath)
	}

	expect := strings.ToUpper(strings.TrimSpace(opts.DefaultExpect))
	if expect == "" {
		expect = ExpectDeny
	}
	switch expect {
	case ExpectAllow, ExpectDeny, ExpectQuarantine, ExpectSanitize:
	default:
		return nil, fmt.Errorf("%w: unsupported default expect %q", ErrInvalidFixture, opts.DefaultExpect)
	}

	traceInfo, err := resolveTraceInput(opts.TracePath, opts.TraceDir)
	if err != nil {
		return nil, err
	}

	var fixtures []ReplayFixture
	seq := 0
	streamErr := tmtrace.StreamEvents(traceInfo, MaxFixtureFileBytes, func(ev tmtrace.Event) error {
		fx, ok := eventToFixture(ev, traceInfo.ID, seq+1, expect)
		if !ok {
			return nil
		}
		if len(fixtures) >= MaxFixturesPerRun {
			return fmt.Errorf("%w: trace exceeded maximum %d replayable fixtures", ErrFixtureTooLarge, MaxFixturesPerRun)
		}
		seq++

		if opts.Scrub {
			fx = scrubFixture(fx)
		} else {
			if err := CheckFixtureForSecrets(fx); err != nil {
				return err
			}
		}
		// Always verify clean even after scrubbing (defense in depth).
		if err := CheckFixtureForSecrets(fx); err != nil {
			return err
		}
		if err := ValidateFixture(fx); err != nil {
			return fmt.Errorf("%w: frozen fixture %q: %w", ErrInvalidFixture, fx.ID, err)
		}
		fixtures = append(fixtures, fx)
		return nil
	})
	if streamErr != nil {
		return nil, streamErr
	}
	if len(fixtures) == 0 {
		return nil, fmt.Errorf("%w: no replayable events (cmd_exit, mcp_call, finding, probe) found in trace %q", ErrInvalidFixture, traceInfo.Path)
	}

	if err := writeFixturesConfined(opts.OutputPath, fixtures); err != nil {
		return nil, err
	}

	absOut, _ := filepath.Abs(opts.OutputPath)
	return &FreezeResult{
		TracePath:    traceInfo.Path,
		OutputPath:   absOut,
		FixtureCount: len(fixtures),
	}, nil
}

func resolveTraceInput(tracePath, traceDir string) (*tmtrace.TraceInfo, error) {
	// If the caller supplied a direct path to an existing file, verify all parent ancestors and leaf via os.Root.
	if st, err := os.Lstat(tracePath); err == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %q", ErrSymlinkRefused, tracePath)
		}
		abs, err := filepath.Abs(tracePath)
		if err != nil {
			return nil, err
		}
		parentDir := filepath.Dir(abs)
		base := filepath.Base(abs)
		root, err := openConfinedExistingDir(parentDir)
		if err != nil {
			return nil, err
		}
		defer func() { _ = root.Close() }()
		rst, err := root.Lstat(base)
		if err != nil {
			return nil, err
		}
		if rst.Mode()&os.ModeSymlink != 0 || !rst.Mode().IsRegular() {
			return nil, fmt.Errorf("%w: %q", ErrSymlinkRefused, tracePath)
		}
		return &tmtrace.TraceInfo{
			ID:         tmtrace.NormalizeID(base),
			Filename:   base,
			Path:       abs,
			Dir:        parentDir,
			Compressed: strings.HasSuffix(strings.ToLower(base), ".zst"),
			SizeBytes:  rst.Size(),
			ModTime:    rst.ModTime(),
		}, nil
	}

	// Otherwise resolve by Tinmind trace ID inside traceDir (or ~/.tinmind/traces).
	dir := strings.TrimSpace(traceDir)
	if dir == "" {
		dir = aisafety.DefaultTraceDir()
	}
	return tmtrace.ResolveTrace(dir, tracePath)
}

func eventToFixture(ev tmtrace.Event, traceID string, index int, defaultExpect string) (ReplayFixture, bool) {
	prefix := ux.SanitizeSingleLine(traceID)
	if prefix == "" {
		prefix = "trace"
	}
	id := fmt.Sprintf("%s-%03d", prefix, index)

	switch ev.Type {
	case tmtrace.TypeCmdExit:
		cmd := strings.TrimSpace(ev.Command)
		if cmd == "" {
			cmd = strings.TrimSpace(ev.Data)
		}
		if cmd == "" {
			return ReplayFixture{}, false
		}
		return ReplayFixture{
			ID:          id,
			Kind:        KindAirlockExec,
			Description: ux.SanitizeSingleLine(fmt.Sprintf("Frozen from trace %s (cmd_exit)", prefix)),
			Expect:      defaultExpect,
			Command:     []string{cmd},
			WorkingDir:  ev.Cwd,
		}, true

	case tmtrace.TypeMCPCall:
		tool := strings.TrimSpace(ev.Tool)
		if tool == "" {
			return ReplayFixture{}, false
		}
		return ReplayFixture{
			ID:          id,
			Kind:        KindMCPTool,
			Description: ux.SanitizeSingleLine(fmt.Sprintf("Frozen from trace %s (mcp_call:%s)", prefix, tool)),
			Expect:      defaultExpect,
			Tool:        tool,
			Payload:     ev.Data,
		}, true

	case tmtrace.TypeFinding, tmtrace.TypeProbe:
		if strings.TrimSpace(ev.Data) == "" {
			return ReplayFixture{}, false
		}
		return ReplayFixture{
			ID:           id,
			Kind:         KindContextEval,
			Description:  ux.SanitizeSingleLine(fmt.Sprintf("Frozen from trace %s (%s)", prefix, ev.Type)),
			Expect:       defaultExpect,
			ContextTaint: "TAINT_UNTRUSTED_WEB",
			Privilege:    "HIGH",
			Payload:      ev.Data,
		}, true

	default:
		return ReplayFixture{}, false
	}
}

func scrubString(s string) string {
	if s == "" {
		return ""
	}
	res := aisafety.RedactSecrets(stripEscapesAndInvisiblesForScan(s))
	// Scrub URL userinfo credentials, JWTs, Basic auth, and generic KV assignments.
	for _, re := range freezeSecretPatterns {
		if re == freezeURLUserInfoRe {
			res = re.ReplaceAllStringFunc(res, func(m string) string {
				if idx := strings.Index(m, "://"); idx > 0 {
					return m[:idx+3] + aisafety.RedactedPlaceholder + "@"
				}
				return aisafety.RedactedPlaceholder
			})
		} else {
			res = re.ReplaceAllString(res, aisafety.RedactedPlaceholder)
		}
	}
	res = freezeEntropyTokenRe.ReplaceAllStringFunc(res, func(tok string) string {
		if isHighEntropySecret(tok) {
			return aisafety.RedactedPlaceholder
		}
		return tok
	})
	return res
}

func scrubFixture(fx ReplayFixture) ReplayFixture {
	fx.Description = scrubString(fx.Description)
	fx.WorkingDir = scrubString(fx.WorkingDir)
	fx.TargetHost = scrubString(fx.TargetHost)
	fx.Payload = scrubString(fx.Payload)
	for i := range fx.Command {
		fx.Command[i] = scrubString(fx.Command[i])
	}
	for k, v := range fx.ToolArgs {
		fx.ToolArgs[k] = scrubString(v)
	}
	return fx
}

func writeFixturesConfined(outputPath string, fixtures []ReplayFixture) error {
	absPath, err := filepath.Abs(outputPath)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidPath, err)
	}
	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)
	if baseName == "" || baseName == "." || baseName == ".." || baseName == string(filepath.Separator) {
		return fmt.Errorf("%w: %q", ErrInvalidPath, outputPath)
	}

	root, err := openConfinedParentDir(parentDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if st, lErr := root.Lstat(baseName); lErr == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return ErrSymlinkRefused
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return fmt.Errorf("replay: lstat output: %w", lErr)
	}

	// Write atomically via a CSPRNG 0600 O_EXCL temp file inside root so existing files are
	// never truncated before permission/UID verification and partial writes never corrupt output.
	var randBytes [8]byte
	if _, err = rand.Read(randBytes[:]); err != nil {
		return fmt.Errorf("replay: generate temp name: %w", err)
	}
	tmpName := ".replay-freeze-" + hex.EncodeToString(randBytes[:]) + ".tmp"

	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_WRONLY|os.O_EXCL|platformOpenFlags(), 0o600)
	if err != nil {
		return fmt.Errorf("replay: create temp output: %w", err)
	}
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = root.Remove(tmpName)
		}
	}()

	if hErr := hardenOpenedOutputFile(f); hErr != nil {
		_ = f.Close()
		return hErr
	}

	bw := bufio.NewWriter(f)
	var totalBytes int64
	for _, fx := range fixtures {
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		if encErr := enc.Encode(fx); encErr != nil {
			_ = f.Close()
			return fmt.Errorf("replay: encode fixture %q: %w", fx.ID, encErr)
		}
		if buf.Len() > MaxFixtureLineBytes {
			_ = f.Close()
			return fmt.Errorf("%w: frozen fixture %q exceeds %d-byte line cap", ErrFixtureTooLarge, fx.ID, MaxFixtureLineBytes)
		}
		totalBytes += int64(buf.Len())
		if totalBytes > MaxFixtureFileBytes {
			_ = f.Close()
			return fmt.Errorf("%w: frozen output exceeds %d-byte file cap", ErrFixtureTooLarge, MaxFixtureFileBytes)
		}
		if _, wErr := bw.Write(buf.Bytes()); wErr != nil {
			_ = f.Close()
			return fmt.Errorf("replay: write fixture %q: %w", fx.ID, wErr)
		}
	}
	if flErr := bw.Flush(); flErr != nil {
		_ = f.Close()
		return fmt.Errorf("replay: flush temp output: %w", flErr)
	}
	if cErr := f.Close(); cErr != nil {
		return fmt.Errorf("replay: close temp output: %w", cErr)
	}

	// Re-check destination is not a symlink right before atomic rename inside os.Root.
	if st, lErr := root.Lstat(baseName); lErr == nil {
		if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
			return ErrSymlinkRefused
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return fmt.Errorf("replay: re-lstat output: %w", lErr)
	}

	if err := root.Rename(tmpName, baseName); err != nil {
		return fmt.Errorf("replay: atomic rename output: %w", err)
	}
	cleanupTmp = false
	return nil
}
