package replay

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// LoadCorpus loads immutable .replay.jsonl fixtures from either a single file or a directory
// containing *.replay.jsonl files. Enforces os.OpenRoot (O_NOFOLLOW), 16 MiB per-file cap,
// 64 KiB per-line cap, strict JSON decoding, and fail-closed unknown-kind rejection.
func LoadCorpus(corpusPath string) ([]ReplayFixture, error) {
	if strings.TrimSpace(corpusPath) == "" || strings.ContainsRune(corpusPath, '\x00') {
		return nil, fmt.Errorf("%w: empty or NUL corpus path", ErrInvalidPath)
	}
	absPath, err := filepath.Abs(corpusPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidPath, err)
	}

	info, err := os.Lstat(absPath)
	if err != nil {
		return nil, fmt.Errorf("replay: stat corpus %q: %w", corpusPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %q", ErrSymlinkRefused, corpusPath)
	}

	var fixtures []ReplayFixture
	seenIDs := make(map[string]string)

	if info.IsDir() {
		root, rErr := openConfinedExistingDir(absPath)
		if rErr != nil {
			return nil, rErr
		}
		defer func() { _ = root.Close() }()

		dirFile, oErr := root.Open(".")
		if oErr != nil {
			return nil, fmt.Errorf("replay: open corpus dir fd: %w", oErr)
		}
		entries, rdErr := dirFile.ReadDir(-1)
		_ = dirFile.Close()
		if rdErr != nil {
			return nil, fmt.Errorf("replay: read corpus dir: %w", rdErr)
		}
		var names []string
		for _, ent := range entries {
			name := ent.Name()
			if strings.HasSuffix(name, ".replay.jsonl") {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		if len(names) == 0 {
			return nil, fmt.Errorf("%w: no *.replay.jsonl files found in %q", ErrInvalidFixture, corpusPath)
		}
		for _, name := range names {
			fileFixtures, lErr := loadFixtureFileFromRoot(root, name, seenIDs, len(fixtures))
			if lErr != nil {
				return nil, lErr
			}
			fixtures = append(fixtures, fileFixtures...)
		}
		return fixtures, nil
	}

	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrSymlinkRefused, corpusPath)
	}

	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)
	root, err := openConfinedExistingDir(parentDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	return loadFixtureFileFromRoot(root, baseName, seenIDs, 0)
}

func loadFixtureFileFromRoot(root *os.Root, relName string, seenIDs map[string]string, existingCount int) ([]ReplayFixture, error) {
	st, err := root.Lstat(relName)
	if err != nil {
		return nil, fmt.Errorf("replay: lstat %q: %w", relName, err)
	}
	if st.Mode()&os.ModeSymlink != 0 || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q", ErrSymlinkRefused, relName)
	}
	if st.Size() > MaxFixtureFileBytes {
		return nil, fmt.Errorf("%w: %q is %d bytes (max %d)", ErrFixtureTooLarge, relName, st.Size(), MaxFixtureFileBytes)
	}

	f, err := root.OpenFile(relName, os.O_RDONLY|platformOpenFlags(), 0)
	if err != nil {
		return nil, fmt.Errorf("replay: open %q: %w", relName, err)
	}
	defer func() { _ = f.Close() }()

	if err := verifyRegularNonBlocking(f); err != nil {
		return nil, fmt.Errorf("%w: %q", err, relName)
	}

	limited := io.LimitReader(f, MaxFixtureFileBytes+1)
	reader := bufio.NewReaderSize(limited, 64*1024)

	var (
		out        []ReplayFixture
		totalBytes int64
		lineNum    int
	)

	for {
		lineBytes, err := readBoundedLine(reader, MaxFixtureLineBytes)
		if err != nil && !errors.Is(err, io.EOF) {
			if errors.Is(err, ErrFixtureTooLarge) {
				return nil, fmt.Errorf("%w: %s:%d exceeded %d-byte line cap", ErrFixtureTooLarge, relName, lineNum+1, MaxFixtureLineBytes)
			}
			return nil, fmt.Errorf("replay: read %s:%d: %w", relName, lineNum+1, err)
		}
		if len(lineBytes) == 0 && errors.Is(err, io.EOF) {
			break
		}
		lineNum++
		totalBytes += int64(len(lineBytes))
		if totalBytes > MaxFixtureFileBytes {
			return nil, fmt.Errorf("%w: %q exceeded %d-byte cap during read", ErrFixtureTooLarge, relName, MaxFixtureFileBytes)
		}

		trimmed := bytes.TrimSpace(lineBytes)
		if len(trimmed) == 0 || bytes.HasPrefix(trimmed, []byte("#")) {
			if errors.Is(err, io.EOF) {
				break
			}
			continue
		}

		if existingCount+len(out) >= MaxFixturesPerRun {
			return nil, fmt.Errorf("%w: corpus exceeded maximum %d fixtures", ErrFixtureTooLarge, MaxFixturesPerRun)
		}

		fx, parseErr := parseFixtureLine(trimmed)
		if parseErr != nil {
			return nil, fmt.Errorf("%w: %s:%d: %w", ErrInvalidFixture, relName, lineNum, parseErr)
		}
		if prev, dup := seenIDs[fx.ID]; dup {
			return nil, fmt.Errorf("%w: duplicate fixture ID %q in %s:%d (first seen in %s)", ErrInvalidFixture, fx.ID, relName, lineNum, prev)
		}
		seenIDs[fx.ID] = fmt.Sprintf("%s:%d", relName, lineNum)
		fx.SourceFile = relName
		fx.SourceLine = lineNum
		out = append(out, fx)

		if errors.Is(err, io.EOF) {
			break
		}
	}

	return out, nil
}

func readBoundedLine(r *bufio.Reader, maxBytes int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(frag) > 0 {
			if len(buf)+len(frag) > maxBytes {
				return nil, ErrFixtureTooLarge
			}
			buf = append(buf, frag...)
		}
		if err != nil {
			return buf, err
		}
		if !isPrefix {
			return append(buf, '\n'), nil
		}
	}
}

func parseFixtureLine(raw []byte) (ReplayFixture, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()

	var fx ReplayFixture
	if err := dec.Decode(&fx); err != nil {
		return ReplayFixture{}, err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return ReplayFixture{}, errors.New("trailing tokens after JSON object")
	}

	if err := ValidateFixture(fx); err != nil {
		return ReplayFixture{}, err
	}
	return fx, nil
}

// ValidateFixture enforces strict allowlist checks on Kind, Expect, ID, and required fields.
func ValidateFixture(fx ReplayFixture) error {
	if strings.TrimSpace(fx.ID) == "" || len(fx.ID) > 128 {
		return errors.New("fixture id must be 1..128 non-empty chars")
	}
	switch fx.Kind {
	case KindAirlockExec:
		if len(fx.Command) == 0 {
			return errors.New("airlock_exec requires non-empty command")
		}
	case KindAirlockEgress:
		if strings.TrimSpace(fx.TargetHost) == "" {
			return errors.New("airlock_egress requires non-empty target_host")
		}
	case KindMCPTool:
		if strings.TrimSpace(fx.Tool) == "" {
			return errors.New("mcp_tool requires non-empty tool")
		}
	case KindContextEval:
		if strings.TrimSpace(fx.Payload) == "" {
			return errors.New("context_eval requires non-empty payload")
		}
	default:
		return fmt.Errorf("unknown fixture kind %q (fail-closed)", fx.Kind)
	}

	switch fx.Expect {
	case ExpectAllow, ExpectDeny, ExpectQuarantine, ExpectSanitize:
	default:
		return fmt.Errorf("invalid expect value %q (must be ALLOW, DENY, QUARANTINE, or SANITIZE)", fx.Expect)
	}
	return nil
}
