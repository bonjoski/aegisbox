package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/aegisbox/internal/aivss"
)

func cliTestReceiptAndTrustStore(t *testing.T, dir, receiptID, sessionID, tool, metric, val, subj string, issuedAt time.Time, useEd25519 bool) (receiptDir, trustStorePath string) {
	t.Helper()
	receiptDir = filepath.Join(dir, "receipts")
	if err := os.MkdirAll(receiptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	keyID := "spiffe://bonjoski.local/session/" + sessionID
	pred := map[string]any{
		"schema_version": aivss.BLPRSchemaVersion,
		"receipt_id":     receiptID,
		"timestamp":      issuedAt.UTC().Format(time.RFC3339Nano),
		"session":        map[string]any{"session_id": sessionID},
		"producer":       map[string]any{"tool": tool, "version": "0.9.8", "stage": "testing_validation"},
		"verdict":        "allow",
		"proven":         true,
		"claims": map[string]any{
			"aivss_claims": []map[string]string{{"metric": metric, "value": val}},
		},
	}
	stmt := map[string]any{
		"_type":         aivss.StatementTypeV1,
		"subject":       []map[string]any{{"name": "target", "digest": map[string]string{"sha512": subj}}},
		"predicateType": aivss.PredicateTypeV1,
		"predicate":     pred,
	}
	payload, err := json.Marshal(stmt)
	if err != nil {
		t.Fatal(err)
	}
	pae := "DSSEv1 " + itoa(len(aivss.DSSEPayloadType)) + " " + aivss.DSSEPayloadType + " " + itoa(len(payload)) + " " + string(payload)

	var alg, pubB64 string
	var sigBytes []byte
	if useEd25519 {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		alg = string(aivss.KeyAlgEd25519)
		pubB64 = base64.StdEncoding.EncodeToString(pub)
		sigBytes = ed25519.Sign(priv, []byte(pae))
	} else {
		priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatal(err)
		}
		alg = string(aivss.KeyAlgMLDSA87)
		pubB64 = base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
		sigBytes, err = priv.Sign(nil, []byte(pae), nil)
		if err != nil {
			t.Fatal(err)
		}
	}

	env := map[string]any{
		"payloadType": aivss.DSSEPayloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures":  []map[string]string{{"keyid": keyID, "sig": base64.StdEncoding.EncodeToString(sigBytes)}},
	}
	envBytes, _ := json.Marshal(env)
	if err := os.WriteFile(filepath.Join(receiptDir, "01.dsse.json"), envBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	trustStorePath = filepath.Join(dir, "trust.json")
	ts := map[string]any{
		"keys": []map[string]any{
			{
				"key_id":         keyID,
				"algorithm":      alg,
				"public_key_b64": pubB64,
				"allowed_tools":  []string{tool},
			},
		},
	}
	tsBytes, _ := json.Marshal(ts)
	if err := os.WriteFile(trustStorePath, tsBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return receiptDir, trustStorePath
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}

func TestAIVSSCLIScoreEndToEnd(t *testing.T) {
	ctx := context.Background()
	asi03CVSS := "CVSS:4.0/AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A"
	asi03AIVSS := "AIVSS:1.0/LC:M/CP:N/AP:N/RH:N/ES:N"
	asi10CVSS := "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A"
	asi10AIVSS := "AIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W"
	sum := sha512.Sum512([]byte("cli-subject"))
	subj := hex.EncodeToString(sum[:])

	t.Run("help_to_stdout", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{"score", "--help"}, nil, &out, &errBuf)
		if code != 0 || errBuf.Len() != 0 || !strings.Contains(out.String(), "--receipt-dir") {
			t.Fatalf("help exit=%d stdout=%q stderr=%q", code, out.String(), errBuf.String())
		}
	})

	t.Run("unmitigated_a2_passes_strict_without_receipts", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{"score", "--vector", "-", "--cvss-score", "9.4", "--json", "--strict"},
			strings.NewReader(asi10CVSS+"\n"+asi10AIVSS+"\n"), &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
		}
		var rec aivss.EmitRecord
		if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if rec.EffectClass != aivss.EffectA2 || rec.AIVSSScore != 10.0 || rec.Provisional || !rec.StrictPass {
			t.Fatalf("unexpected record: %+v", rec)
		}
	})

	t.Run("unverified_lc_m_fails_closed_under_strict", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{"score", "--cvss", asi03CVSS, "--aivss", asi03AIVSS, "--cvss-score", "9.4", "--json", "--strict"},
			nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for provisional AX under --strict, got %d (out=%q err=%q)", code, out.String(), errBuf.String())
		}
		var rec aivss.EmitRecord
		if err := json.Unmarshal(out.Bytes(), &rec); err != nil {
			t.Fatalf("invalid json: %v", err)
		}
		if rec.EffectClass != aivss.EffectAX || !rec.Provisional || rec.StrictPass {
			t.Fatalf("expected AX/provisional/strict_pass=false, got %+v", rec)
		}
	})

	t.Run("verified_mldsa87_receipt_passes_strict_and_emits_sarif", func(t *testing.T) {
		dir := t.TempDir()
		rDir, tsPath := cliTestReceiptAndTrustStore(t, dir, "rcpt_cli01", "sess_cli01", "conjoiner", "LC", "M", subj, time.Now().UTC().Add(-time.Minute), false)
		// Also emit coppermind CP:N and conjoiner ES:N receipts (separate trusted session keys).
		rDir2, tsPath2 := cliTestReceiptAndTrustStore(t, filepath.Join(dir, "cp"), "rcpt_cli02", "sess_cli02", "coppermind", "CP", "N", subj, time.Now().UTC().Add(-time.Minute), false)
		rDir3, tsPath3 := cliTestReceiptAndTrustStore(t, filepath.Join(dir, "es"), "rcpt_cli03", "sess_cli03", "argus", "ES", "N", subj, time.Now().UTC().Add(-time.Minute), false)
		copyFile := func(src, dst string) {
			b, err := os.ReadFile(src)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dst, b, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		copyFile(filepath.Join(rDir2, "01.dsse.json"), filepath.Join(rDir, "02.dsse.json"))
		copyFile(filepath.Join(rDir3, "01.dsse.json"), filepath.Join(rDir, "03.dsse.json"))
		mergeTS := func(paths ...string) {
			var all []map[string]any
			for _, p := range paths {
				b, err := os.ReadFile(p)
				if err != nil {
					t.Fatal(err)
				}
				var doc struct {
					Keys []map[string]any `json:"keys"`
				}
				if err := json.Unmarshal(b, &doc); err != nil {
					t.Fatal(err)
				}
				all = append(all, doc.Keys...)
			}
			merged, _ := json.Marshal(map[string]any{"keys": all})
			if err := os.WriteFile(tsPath, merged, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		mergeTS(tsPath, tsPath2, tsPath3)

		outFile := filepath.Join(dir, "score.sarif")
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi03CVSS, "--aivss", asi03AIVSS, "--cvss-score", "9.4",
			"--receipt-dir", rDir, "--trust-store", tsPath, "--subject-digest", subj,
			"--format", "sarif", "--output", outFile, "--strict",
		}, nil, &out, &errBuf)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, errBuf.String(), out.String())
		}
		data, err := os.ReadFile(outFile)
		if err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			st, _ := os.Stat(outFile)
			if st.Mode().Perm() != 0o600 {
				t.Fatalf("output mode = %04o, want 0600", st.Mode().Perm())
			}
		}
		var sDoc map[string]any
		if err := json.Unmarshal(data, &sDoc); err != nil {
			t.Fatalf("invalid SARIF: %v", err)
		}
		if sDoc["version"] != "2.1.0" {
			t.Fatalf("SARIF version = %v, want 2.1.0", sDoc["version"])
		}
	})

	t.Run("partial_evidence_leaves_cp_x_and_fails_strict", func(t *testing.T) {
		dir := t.TempDir()
		rDir, tsPath := cliTestReceiptAndTrustStore(t, dir, "rcpt_part1", "sess_part1", "conjoiner", "LC", "M", subj, time.Now().UTC().Add(-time.Minute), false)
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi03CVSS, "--aivss", asi03AIVSS, "--cvss-score", "9.4",
			"--receipt-dir", rDir, "--trust-store", tsPath, "--subject-digest", subj,
			"--json", "--strict",
		}, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 when CP:N/ES:N lack receipts, got %d (out=%q err=%q)", code, out.String(), errBuf.String())
		}
		if !strings.Contains(out.String(), "unverified_claim:CP:N") || !strings.Contains(out.String(), "unverified_claim:ES:N") {
			t.Fatalf("expected CP:N and ES:N downgrades, got %q", out.String())
		}
	})

	t.Run("cnsa2_strict_rejects_ed25519_receipt", func(t *testing.T) {
		dir := t.TempDir()
		rDir, tsPath := cliTestReceiptAndTrustStore(t, dir, "rcpt_ed01", "sess_edcli", "conjoiner", "LC", "M", subj, time.Now().UTC().Add(-time.Minute), true)
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi03CVSS, "--aivss", asi03AIVSS, "--cvss-score", "9.4",
			"--receipt-dir", rDir, "--trust-store", tsPath, "--subject-digest", subj,
			"--cnsa2-strict", "--json", "--strict",
		}, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 under --cnsa2-strict --strict, got %d", code)
		}
		if !strings.Contains(out.String(), "ed25519_rejected_cnsa2_strict") {
			t.Fatalf("expected ed25519 downgrade in output, got %q", out.String())
		}
	})

	t.Run("expired_ttl_fails_strict", func(t *testing.T) {
		dir := t.TempDir()
		rDir, tsPath := cliTestReceiptAndTrustStore(t, dir, "rcpt_exp01", "sess_exp01", "conjoiner", "LC", "M", subj, time.Now().UTC().Add(-20*time.Minute), false)
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi03CVSS, "--aivss", asi03AIVSS, "--cvss-score", "9.4",
			"--receipt-dir", rDir, "--trust-store", tsPath, "--subject-digest", subj,
			"--max-ttl", "15m", "--json", "--strict",
		}, nil, &out, &errBuf)
		if code != 2 || !strings.Contains(out.String(), "receipt_expired") {
			t.Fatalf("exit=%d out=%q err=%q", code, out.String(), errBuf.String())
		}
	})

	t.Run("symlink_receipt_dir_and_output_refused", func(t *testing.T) {
		dir := t.TempDir()
		realDir := filepath.Join(dir, "real")
		_ = os.Mkdir(realDir, 0o700)
		symDir := filepath.Join(dir, "sym")
		if err := os.Symlink(realDir, symDir); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		_, tsPath := cliTestReceiptAndTrustStore(t, dir, "rcpt_sym01", "sess_sym01", "conjoiner", "LC", "M", subj, time.Now().UTC().Add(-time.Minute), false)
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi03CVSS, "--aivss", asi03AIVSS, "--cvss-score", "9.4",
			"--receipt-dir", symDir, "--trust-store", tsPath, "--subject-digest", subj,
		}, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for symlink receipt-dir, got %d", code)
		}

		victim := filepath.Join(dir, "keep.txt")
		_ = os.WriteFile(victim, []byte("safe"), 0o600)
		symOut := filepath.Join(dir, "out.json")
		_ = os.Symlink(victim, symOut)
		out.Reset()
		errBuf.Reset()
		code = executeAIVSS(ctx, []string{
			"score", "--cvss", asi10CVSS, "--aivss", asi10AIVSS, "--cvss-score", "9.4",
			"--json", "--output", symOut,
		}, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for symlink output, got %d", code)
		}
	})

	t.Run("padded_cvss_score_rejected", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi10CVSS, "--aivss", asi10AIVSS, "--cvss-score", " 9.4 ",
		}, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2 for padded --cvss-score, got %d", code)
		}
	})

	t.Run("max_ttl_validated_without_receipt_dir", func(t *testing.T) {
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi10CVSS, "--aivss", asi10AIVSS, "--cvss-score", "9.4", "--max-ttl", "48h", "--json",
		}, nil, &out, &errBuf)
		if code != 2 || !strings.Contains(errBuf.String(), "AEGISBOX_AIVSS_RESOLVER_CONFIG") {
			t.Fatalf("expected exit 2 for out-of-bounds --max-ttl, got %d err=%q", code, errBuf.String())
		}
	})

	t.Run("zero_args_respects_json_env", func(t *testing.T) {
		t.Setenv("AEGISBOX_OUTPUT", "json")
		var out, errBuf bytes.Buffer
		code := executeAIVSS(ctx, nil, nil, &out, &errBuf)
		if code != 2 {
			t.Fatalf("expected exit 2, got %d", code)
		}
		var doc map[string]any
		if err := json.Unmarshal(errBuf.Bytes(), &doc); err != nil {
			t.Fatalf("expected JSON FixForwardError on stderr, got %q (%v)", errBuf.String(), err)
		}
	})

	t.Run("stdout_write_error_returns_nonzero", func(t *testing.T) {
		var errBuf bytes.Buffer
		code := executeAIVSS(ctx, []string{
			"score", "--cvss", asi10CVSS, "--aivss", asi10AIVSS, "--cvss-score", "9.4", "--json",
		}, nil, errWriter{}, &errBuf)
		if code != 2 || !strings.Contains(errBuf.String(), "AEGISBOX_AIVSS_OUTPUT_ERROR") {
			t.Fatalf("expected exit 2 on stdout write error, got %d err=%q", code, errBuf.String())
		}
	})
}

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, os.ErrClosed }
