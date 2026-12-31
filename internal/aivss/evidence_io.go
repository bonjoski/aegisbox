package aivss

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func isDarwinSystemRootSymlink(prefix string) bool {
	if runtime.GOOS != "darwin" {
		return false
	}
	if prefix != "/var" && prefix != "/tmp" && prefix != "/etc" {
		return false
	}
	st, err := os.Stat(prefix)
	return err == nil && st.IsDir()
}

func openConfinedDir(dirPath string, create bool) (*os.Root, error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return nil, fmt.Errorf("%w: empty or invalid directory path", ErrSymlinkRefused)
	}
	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("aivss: resolve dir %q: %w", dirPath, err)
	}
	cleaned := filepath.Clean(absDir)
	vol := filepath.VolumeName(cleaned)
	rest := strings.TrimPrefix(cleaned, vol)
	rest = strings.TrimPrefix(rest, string(filepath.Separator))

	prefix := vol + string(filepath.Separator)
	var parts []string
	if rest != "" {
		parts = strings.Split(rest, string(filepath.Separator))
	}

	rootPrefix := prefix
	startIdx := 0
	if len(parts) > 0 {
		candidate := filepath.Join(prefix, parts[0])
		if isDarwinSystemRootSymlink(candidate) {
			rootPrefix = candidate
			startIdx = 1
		}
	}

	root, err := os.OpenRoot(rootPrefix)
	if err != nil {
		return nil, fmt.Errorf("aivss: open root %q: %w", rootPrefix, err)
	}

	for _, seg := range parts[startIdx:] {
		if seg == "" || seg == "." {
			continue
		}
		st, err := root.Lstat(seg)
		if errors.Is(err, os.ErrNotExist) && create {
			if mkErr := root.Mkdir(seg, 0o700); mkErr != nil && !errors.Is(mkErr, os.ErrExist) {
				_ = root.Close()
				return nil, fmt.Errorf("aivss: mkdir %q: %w", seg, mkErr)
			}
			st, err = root.Lstat(seg)
		}
		if err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("aivss: lstat %q: %w", seg, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			_ = root.Close()
			return nil, fmt.Errorf("%w: directory component %q is a symlink", ErrSymlinkRefused, seg)
		}
		if !st.IsDir() {
			_ = root.Close()
			return nil, fmt.Errorf("%w: directory component %q is not a directory", ErrSymlinkRefused, seg)
		}
		nextRoot, err := root.OpenRoot(seg)
		_ = root.Close()
		if err != nil {
			return nil, fmt.Errorf("aivss: descend dir %q: %w", seg, err)
		}
		root = nextRoot
	}
	return root, nil
}

func readFileConfined(path string, maxBytes int64) ([]byte, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return nil, fmt.Errorf("%w: empty or invalid file path", ErrSymlinkRefused)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, fmt.Errorf("aivss: resolve path: %w", err)
	}
	clean := filepath.Clean(absPath)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return nil, fmt.Errorf("%w: invalid filename", ErrSymlinkRefused)
	}
	root, err := openConfinedDir(dir, false)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return readFileFromRoot(root, base, maxBytes)
}

func readFileFromRoot(root *os.Root, name string, maxBytes int64) ([]byte, error) {
	lst, err := root.Lstat(name)
	if err != nil {
		return nil, err
	}
	if lst.Mode()&os.ModeSymlink != 0 || !lst.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %q is not a regular non-symlink file", ErrSymlinkRefused, name)
	}
	f, err := root.OpenFile(name, os.O_RDONLY|platformOpenFlags(), 0)
	if err != nil {
		return nil, wrapOpenError(err)
	}
	defer func() { _ = f.Close() }()

	st, err := verifyReadableRegularFile(f)
	if err != nil {
		return nil, err
	}
	if st.Size() > maxBytes {
		return nil, fmt.Errorf("%w: %d bytes > %d", ErrReceiptTooLarge, st.Size(), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("%w: stream exceeded %d bytes", ErrReceiptTooLarge, maxBytes)
	}
	return data, nil
}

// WriteFileAtomic writes data to path inside an os.OpenRoot-confined parent
// directory using a CSPRNG O_EXCL 0600 temp file, fsync, and os.Root.Rename.
// Refuses symlinks and existing directories at the destination or any ancestor.
func WriteFileAtomic(path string, data []byte) error {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" || strings.ContainsRune(trimmed, '\x00') {
		return fmt.Errorf("%w: empty or invalid output path", ErrSymlinkRefused)
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return fmt.Errorf("aivss: resolve output path: %w", err)
	}
	clean := filepath.Clean(absPath)
	dir := filepath.Dir(clean)
	base := filepath.Base(clean)
	if base == "" || base == "." || base == ".." || base == string(filepath.Separator) {
		return fmt.Errorf("%w: invalid output filename", ErrSymlinkRefused)
	}

	root, err := openConfinedDir(dir, true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if lst, lErr := root.Lstat(base); lErr == nil {
		if lst.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: refusing to overwrite symlink %q", ErrSymlinkRefused, base)
		}
		if lst.IsDir() {
			return fmt.Errorf("%w: destination %q is a directory", ErrSymlinkRefused, base)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return lErr
	}

	randBuf := make([]byte, 16)
	if _, err = rand.Read(randBuf); err != nil {
		return fmt.Errorf("aivss: generate temp file nonce: %w", err)
	}
	tmpName := ".aivss-tmp-" + hex.EncodeToString(randBuf)

	f, err := root.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL|platformOpenFlags(), 0o600)
	if err != nil {
		return fmt.Errorf("aivss: create temp file: %w", wrapOpenError(err))
	}
	cleanup := func() {
		_ = f.Close()
		_ = root.Remove(tmpName)
	}

	if err := hardenOutputFile(f); err != nil {
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		cleanup()
		return fmt.Errorf("aivss: write temp file: %w", err)
	}
	if err := f.Sync(); err != nil {
		cleanup()
		return fmt.Errorf("aivss: sync temp file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("aivss: close temp file: %w", err)
	}
	if err := root.Rename(tmpName, base); err != nil {
		_ = root.Remove(tmpName)
		return fmt.Errorf("aivss: atomic rename: %w", err)
	}
	return nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("unexpected trailing JSON data")
	}
	return nil
}

// rejectDuplicateJSONKeys validates raw as a single well-formed JSON document
// with bounded nesting depth and zero duplicate object keys at any level.
func rejectDuplicateJSONKeys(raw []byte, maxDepth int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := checkJSONValue(dec, 0, maxDepth); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("unexpected trailing JSON token")
	}
	return nil
}

func checkJSONValue(dec *json.Decoder, depth, maxDepth int) error {
	if depth > maxDepth {
		return errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]struct{})
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return err
			}
			key, ok := kTok.(string)
			if !ok {
				return errors.New("non-string JSON object key")
			}
			if !isStrictPrintableASCII(key) {
				return errors.New("non-ASCII or control JSON object key")
			}
			normKey := strings.ToLower(key)
			if _, dup := seen[normKey]; dup {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			seen[normKey] = struct{}{}
			if err := checkJSONValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim('}') {
			return errors.New("unterminated JSON object")
		}
	case '[':
		for dec.More() {
			if err := checkJSONValue(dec, depth+1, maxDepth); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return errors.New("unterminated JSON array")
		}
	default:
		return errors.New("unexpected JSON delimiter")
	}
	return nil
}
