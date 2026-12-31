package aivss

import (
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func testSubjectDigest(label string) string {
	sum := sha512.Sum512([]byte(label))
	return hex.EncodeToString(sum[:])
}

func makeMLDSAKey(t *testing.T, keyID string, allowedTools ...string) (*mldsa.PrivateKey, PinnedKey) {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		t.Fatalf("generate ML-DSA-87 key: %v", err)
	}
	return priv, PinnedKey{
		KeyID:        keyID,
		Algorithm:    KeyAlgMLDSA87,
		MLDSA87:      priv.PublicKey(),
		AllowedTools: allowedTools,
	}
}

func makeEd25519Key(t *testing.T, keyID string, allowedTools ...string) (ed25519.PrivateKey, PinnedKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate Ed25519 key: %v", err)
	}
	return priv, PinnedKey{
		KeyID:        keyID,
		Algorithm:    KeyAlgEd25519,
		Ed25519:      pub,
		AllowedTools: allowedTools,
	}
}

type testReceiptSpec struct {
	ReceiptID     string
	SessionID     string
	KeyID         string
	Tool          string
	Verdict       string
	Proven        bool
	SubjectSHA512 string
	SubjectSHA256 string
	IssuedAt      time.Time
	ExpiresAt     *time.Time
	Claims        map[string]any
	SignMLDSA     *mldsa.PrivateKey
	SignEd25519   ed25519.PrivateKey
	TamperSig     bool
	RawPayload    []byte
}

func buildTestDSSE(t *testing.T, spec testReceiptSpec) []byte {
	t.Helper()
	payload := spec.RawPayload
	if len(payload) == 0 {
		if spec.ReceiptID == "" {
			spec.ReceiptID = "rcpt_test0001"
		}
		if spec.SessionID == "" {
			spec.SessionID = "sess_abc123"
		}
		if spec.Verdict == "" {
			spec.Verdict = "allow"
		}
		digest := map[string]string{"sha512": spec.SubjectSHA512}
		if spec.SubjectSHA256 != "" {
			digest["sha256"] = spec.SubjectSHA256
		}
		pred := map[string]any{
			"schema_version": BLPRSchemaVersion,
			"receipt_id":     spec.ReceiptID,
			"timestamp":      spec.IssuedAt.UTC().Format(time.RFC3339Nano),
			"session":        map[string]any{"session_id": spec.SessionID},
			"producer":       map[string]any{"tool": spec.Tool, "version": "1.0.0", "stage": "testing_validation"},
			"verdict":        spec.Verdict,
			"proven":         spec.Proven,
			"claims":         spec.Claims,
		}
		if spec.ExpiresAt != nil {
			pred["expires_at"] = spec.ExpiresAt.UTC().Format(time.RFC3339Nano)
		}
		stmt := map[string]any{
			"_type":         StatementTypeV1,
			"subject":       []map[string]any{{"name": "target", "digest": digest}},
			"predicateType": PredicateTypeV1,
			"predicate":     pred,
		}
		var err error
		payload, err = json.Marshal(stmt)
		if err != nil {
			t.Fatalf("marshal stmt: %v", err)
		}
	}
	pae := dssePAE(DSSEPayloadType, payload)
	var sigBytes []byte
	var err error
	switch {
	case spec.SignMLDSA != nil:
		sigBytes, err = spec.SignMLDSA.Sign(nil, pae, nil)
		if err != nil {
			t.Fatalf("sign ML-DSA-87: %v", err)
		}
	case len(spec.SignEd25519) > 0:
		sigBytes = ed25519.Sign(spec.SignEd25519, pae)
	default:
		t.Fatal("testReceiptSpec missing signer")
	}
	if spec.TamperSig {
		sigBytes[0] ^= 0xff
	}
	env := dsseEnvelopeJSON{
		PayloadType: DSSEPayloadType,
		Payload:     base64.StdEncoding.EncodeToString(payload),
		Signatures:  []dsseSigJSON{{KeyID: spec.KeyID, Sig: base64.StdEncoding.EncodeToString(sigBytes)}},
	}
	raw, err := json.Marshal(env)
	if err != nil {
		t.Fatalf("marshal env: %v", err)
	}
	return raw
}

func writeReceiptFile(t *testing.T, dir, name string, data []byte, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, mode); err != nil {
		t.Fatalf("write %s: %v", p, err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(p, mode); err != nil {
			t.Fatalf("chmod %s: %v", p, err)
		}
	}
	return p
}

func TestBLPRResolverMLDSA87AndEd25519Transition(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	subj := testSubjectDigest("commit-abc")

	mlPriv, mlKey := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_ml01", "conjoiner")
	edPriv, edKey := makeEd25519Key(t, "spiffe://bonjoski.local/session/sess_ed01", "airlock")

	ts, err := NewTrustStore([]PinnedKey{mlKey, edKey})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writeReceiptFile(t, dir, "01-conjoiner.dsse.json", buildTestDSSE(t, testReceiptSpec{
		ReceiptID:     "rcpt_ml01",
		SessionID:     "sess_ml01",
		KeyID:         mlKey.KeyID,
		Tool:          "conjoiner",
		Verdict:       "allow",
		Proven:        true,
		SubjectSHA512: subj,
		IssuedAt:      now.Add(-2 * time.Minute),
		Claims:        map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
		SignMLDSA:     mlPriv,
	}), 0o600)
	writeReceiptFile(t, dir, "02-airlock.dsse.json", buildTestDSSE(t, testReceiptSpec{
		ReceiptID:     "rcpt_ed01",
		SessionID:     "sess_ed01",
		KeyID:         edKey.KeyID,
		Tool:          "airlock",
		Verdict:       "allow",
		Proven:        true,
		SubjectSHA512: subj,
		IssuedAt:      now.Add(-1 * time.Minute),
		Claims:        map[string]any{"aivss_claims": []map[string]string{{"metric": "AP", "value": "C"}}},
		SignEd25519:   edPriv,
	}), 0o600)

	// Transition mode accepts both ML-DSA-87 and Ed25519.
	res, err := NewBLPRResolver(BLPRResolverOptions{TrustStore: ts})
	if err != nil {
		t.Fatal(err)
	}
	claims, downgrades, err := res.ResolveDetailed(ctx, dir, subj, now)
	if err != nil {
		t.Fatalf("ResolveDetailed failed: %v", err)
	}
	if len(downgrades) != 0 || len(claims) != 2 {
		t.Fatalf("got claims=%d downgrades=%v, want 2 / []", len(claims), downgrades)
	}
	if claims[0].Metric != "LC" || claims[0].ClaimedValue != "M" || claims[1].Metric != "AP" || claims[1].ClaimedValue != "C" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Verify EvidenceResolver interface satisfaction.
	var iface EvidenceResolver = res
	ifaceClaims, err := iface.Resolve(ctx, dir, subj, now)
	if err != nil || len(ifaceClaims) != 2 {
		t.Fatalf("interface Resolve got (%d, %v), want (2, nil)", len(ifaceClaims), err)
	}

	// CNSA2Strict rejects Ed25519 while keeping ML-DSA-87.
	strictRes, err := NewBLPRResolver(BLPRResolverOptions{TrustStore: ts, CNSA2Strict: true})
	if err != nil {
		t.Fatal(err)
	}
	strictClaims, strictDown, err := strictRes.ResolveDetailed(ctx, dir, subj, now)
	if err != nil {
		t.Fatalf("strict ResolveDetailed failed: %v", err)
	}
	if len(strictClaims) != 1 || strictClaims[0].Metric != "LC" {
		t.Fatalf("strict mode claims = %+v, want [LC:M]", strictClaims)
	}
	if len(strictDown) == 0 || !strings.Contains(strictDown[0], "ed25519_rejected_cnsa2_strict") {
		t.Fatalf("expected ed25519_rejected_cnsa2_strict downgrade, got %v", strictDown)
	}
}

func TestBLPRResolverRejectsReplayForgeryTTLAndPoisoning(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	subj := testSubjectDigest("current-commit")
	otherSubj := testSubjectDigest("old-commit")

	mlPriv, mlKey := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_0001")
	roguePriv, rogueKey := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_rogue")
	scopedPriv, scopedKey := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_scoped", "airlock")

	ts, err := NewTrustStore([]PinnedKey{mlKey, scopedKey})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewBLPRResolver(BLPRResolverOptions{TrustStore: ts, MaxTTL: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	futureExp := now.Add(2 * time.Hour)
	pastExp := now.Add(-1 * time.Second)
	beforeIssued := now.Add(-5 * time.Minute)
	cases := []struct {
		name      string
		setup     func(dir string)
		wantCount int
		wantSub   string
	}{
		{
			name: "forged_signature",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv, TamperSig: true,
				}), 0o600)
			},
			wantSub: "mldsa87_signature_invalid",
		},
		{
			name: "unknown_keyid",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_rogue", KeyID: rogueKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: roguePriv,
				}), 0o600)
			},
			wantSub: "unknown_keyid",
		},
		{
			name: "cross_session_keyid_swap",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_other", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "session_keyid_mismatch",
		},
		{
			name: "replay_wrong_subject_digest",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: otherSubj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "subject_digest_mismatch",
		},
		{
			name: "expired_default_ttl",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-16 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "receipt_expired",
		},
		{
			name: "expired_explicit_ttl",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-2 * time.Minute),
					ExpiresAt: &pastExp,
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "receipt_expired",
		},
		{
			name: "expires_exceeds_max_ttl",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					ExpiresAt: &futureExp,
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "ttl_exceeds_max",
		},
		{
			name: "expires_before_issued",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					ExpiresAt: &beforeIssued,
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "expires_before_issued",
		},
		{
			name: "issued_in_future",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(time.Second),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "issued_at_in_future",
		},
		{
			name: "wrong_producer_tool_for_metric",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "aegisbox",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "disallowed_claim:LC:M_from_aegisbox",
		},
		{
			name: "key_allowed_tools_violation",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_scoped", KeyID: scopedKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: scopedPriv,
				}), 0o600)
			},
			wantSub: "producer_tool_not_authorized_for_key",
		},
		{
			name: "deny_receipt_poisons_earlier_allow",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "01-allow.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_allow", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-2 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "02-deny.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_deny", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "deny", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "receipt_not_allow_proven",
		},
		{
			name: "unproven_allow_rejected",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: false, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "receipt_not_allow_proven",
		},
		{
			name: "conflicting_claims_poison_metric",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "01.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "coppermind",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-2 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "CP", "value": "N"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "02.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_02", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "coppermind",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "CP", "value": "S"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "conflicting_claim:CP",
		},
		{
			name: "receipt_id_equivocation",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "01.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_same", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-2 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "02.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_same", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "airlock",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "AP", "value": "C"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "receipt_id_equivocation:rcpt_same",
		},
		{
			name: "duplicate_json_keys_envelope",
			setup: func(dir string) {
				dup := `{"payloadType":"` + DSSEPayloadType + `","payloadType":"` + DSSEPayloadType + `","payload":"e30=","signatures":[]}`
				writeReceiptFile(t, dir, "a.dsse.json", []byte(dup), 0o600)
			},
			wantSub: "invalid_envelope_json",
		},
		{
			name: "duplicate_json_keys_statement",
			setup: func(dir string) {
				raw := []byte(fmt.Sprintf(`{"_type":"%s","_type":"%s","subject":[],"predicateType":"%s","predicate":{}}`, StatementTypeV1, StatementTypeV1, PredicateTypeV1))
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					KeyID: mlKey.KeyID, RawPayload: raw, SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "invalid_statement_json",
		},
		{
			name: "trailing_json_garbage",
			setup: func(dir string) {
				valid := buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_01", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				})
				writeReceiptFile(t, dir, "a.dsse.json", append(valid, []byte(" {}")...), 0o600)
			},
			wantSub: "invalid_envelope_json",
		},
		{
			name: "equivocation_after_overwrite_poisons_metric",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "01-r1.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_r1", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-3 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "02-r2a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_r2", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "03-r2b.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_r2", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-30 * time.Second),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "receipt_id_equivocation:rcpt_r2",
		},
		{
			name: "equivocating_deny_poisons_referenced_metric",
			setup: func(dir string) {
				writeReceiptFile(t, dir, "01-allow-lc.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_coll", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "conjoiner",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-3 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "02-deny-ap.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_coll", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "airlock",
					Verdict: "deny", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-2 * time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "AP", "value": "C"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
				writeReceiptFile(t, dir, "03-allow-ap.dsse.json", buildTestDSSE(t, testReceiptSpec{
					ReceiptID: "rcpt_other", SessionID: "sess_0001", KeyID: mlKey.KeyID, Tool: "airlock",
					Verdict: "allow", Proven: true, SubjectSHA512: subj, IssuedAt: now.Add(-time.Minute),
					Claims:    map[string]any{"aivss_claims": []map[string]string{{"metric": "AP", "value": "C"}}},
					SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "poisoned_metric:AP",
		},
		{
			name: "case_insensitive_duplicate_json_key_rejected",
			setup: func(dir string) {
				raw := fmt.Sprintf(`{"_type":"%s","subject":[{"name":"t","digest":{"sha512":"%s"}}],"predicateType":"%s","predicate":{"schema_version":"1.0.0","receipt_id":"rcpt_ci","timestamp":"%s","session":{"session_id":"sess_0001"},"producer":{"tool":"conjoiner","version":"1","stage":"s"},"verdict":"deny","VERDICT":"allow","proven":true,"claims":{"aivss_claims":[{"metric":"LC","value":"M"}]}}}`,
					StatementTypeV1, subj, PredicateTypeV1, now.Add(-time.Minute).Format(time.RFC3339))
				writeReceiptFile(t, dir, "a.dsse.json", buildTestDSSE(t, testReceiptSpec{
					KeyID: mlKey.KeyID, RawPayload: []byte(raw), SignMLDSA: mlPriv,
				}), 0o600)
			},
			wantSub: "invalid_statement_json",
		},
		{
			name: "non_ascii_json_key_rejected",
			setup: func(dir string) {
				raw := `{"payloadType":"` + DSSEPayloadType + `","pa\u017f":"x","payload":"e30=","signatures":[]}`
				writeReceiptFile(t, dir, "a.dsse.json", []byte(raw), 0o600)
			},
			wantSub: "invalid_envelope_json",
		},
		{
			name: "base64_newline_smuggling",
			setup: func(dir string) {
				raw := `{"payloadType":"` + DSSEPayloadType + `","payload":"eyJ\n9","signatures":[{"keyid":"` + mlKey.KeyID + `","sig":"AAAA"}]}`
				writeReceiptFile(t, dir, "a.dsse.json", []byte(raw), 0o600)
			},
			wantSub: "invalid_payload_encoding",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			tc.setup(dir)
			claims, down, err := resolver.ResolveDetailed(ctx, dir, subj, now)
			if err != nil {
				t.Fatalf("unexpected hard error: %v", err)
			}
			if len(claims) != tc.wantCount {
				t.Fatalf("got %d claims (%+v), want %d (downgrades=%v)", len(claims), claims, tc.wantCount, down)
			}
			joined := strings.Join(down, " | ")
			if !strings.Contains(joined, tc.wantSub) {
				t.Fatalf("downgrades %q missing %q", joined, tc.wantSub)
			}
		})
	}
}

func TestBLPRResolverHardConfinementAndCaps(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	subj := testSubjectDigest("commit")
	_, mlKey := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_0001")
	ts, err := NewTrustStore([]PinnedKey{mlKey})
	if err != nil {
		t.Fatal(err)
	}
	resolver, err := NewBLPRResolver(BLPRResolverOptions{TrustStore: ts})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("invalid_subject_digest", func(t *testing.T) {
		dir := t.TempDir()
		if _, err := resolver.Resolve(ctx, dir, "not-a-sha512", now); !errors.Is(err, ErrInvalidSubjectDigest) {
			t.Fatalf("got %v, want ErrInvalidSubjectDigest", err)
		}
	})

	t.Run("symlink_receipt_dir", func(t *testing.T) {
		target := t.TempDir()
		link := filepath.Join(t.TempDir(), "receipts-link")
		if err := os.Symlink(target, link); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := resolver.Resolve(ctx, link, subj, now); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("got %v, want ErrSymlinkRefused", err)
		}
	})

	t.Run("symlink_receipt_file", func(t *testing.T) {
		outside := t.TempDir()
		secret := writeReceiptFile(t, outside, "secret.json", []byte(`{}`), 0o600)
		dir := t.TempDir()
		if err := os.Symlink(secret, filepath.Join(dir, "escape.dsse.json")); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
		if _, err := resolver.Resolve(ctx, dir, subj, now); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("got %v, want ErrSymlinkRefused", err)
		}
	})

	t.Run("oversized_receipt_file", func(t *testing.T) {
		dir := t.TempDir()
		huge := make([]byte, MaxReceiptBytes+1)
		for i := range huge {
			huge[i] = 'a'
		}
		writeReceiptFile(t, dir, "huge.dsse.json", huge, 0o600)
		if _, err := resolver.Resolve(ctx, dir, subj, now); !errors.Is(err, ErrReceiptTooLarge) {
			t.Fatalf("got %v, want ErrReceiptTooLarge", err)
		}
	})

	t.Run("too_many_receipt_files", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i <= MaxReceiptFiles; i++ {
			writeReceiptFile(t, dir, fmt.Sprintf("r-%03d.dsse.json", i), []byte(`{}`), 0o600)
		}
		if _, err := resolver.Resolve(ctx, dir, subj, now); !errors.Is(err, ErrTooManyReceipts) {
			t.Fatalf("got %v, want ErrTooManyReceipts", err)
		}
	})

	t.Run("too_many_dir_entries_flood", func(t *testing.T) {
		dir := t.TempDir()
		for i := 0; i <= maxDirScanEntries; i++ {
			writeReceiptFile(t, dir, fmt.Sprintf("junk-%04d.txt", i), []byte("x"), 0o600)
		}
		if _, err := resolver.Resolve(ctx, dir, subj, now); !errors.Is(err, ErrTooManyReceipts) {
			t.Fatalf("got %v, want ErrTooManyReceipts", err)
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("world_readable_receipt_refused", func(t *testing.T) {
			dir := t.TempDir()
			writeReceiptFile(t, dir, "open.dsse.json", []byte(`{}`), 0o644)
			if _, err := resolver.Resolve(ctx, dir, subj, now); !errors.Is(err, ErrInsecureFile) {
				t.Fatalf("got %v, want ErrInsecureFile", err)
			}
		})

		t.Run("fifo_non_regular_refused", func(t *testing.T) {
			dir := t.TempDir()
			fifo := filepath.Join(dir, "pipe.dsse.json")
			if err := syscall.Mkfifo(fifo, 0o600); err != nil {
				t.Skipf("mkfifo unavailable: %v", err)
			}
			if _, err := resolver.Resolve(ctx, dir, subj, now); !errors.Is(err, ErrSymlinkRefused) {
				t.Fatalf("got %v, want ErrSymlinkRefused", err)
			}
		})
	}
}

func TestWriteFileAtomicAndTrustStoreLoader(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "nested", "report.json")
	if err := WriteFileAtomic(outPath, []byte("{\"ok\":true}\n")); err != nil {
		t.Fatalf("WriteFileAtomic failed: %v", err)
	}
	st, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("output mode = %04o, want 0600", st.Mode().Perm())
	}

	// Refuse overwriting a symlink.
	victim := filepath.Join(dir, "victim.txt")
	_ = os.WriteFile(victim, []byte("keep"), 0o600)
	symOut := filepath.Join(dir, "out-link.json")
	if err = os.Symlink(victim, symOut); err == nil {
		if err = WriteFileAtomic(symOut, []byte("pwn")); !errors.Is(err, ErrSymlinkRefused) {
			t.Fatalf("got %v, want ErrSymlinkRefused", err)
		}
		got, _ := os.ReadFile(victim)
		if string(got) != "keep" {
			t.Fatalf("symlink victim was modified: %q", string(got))
		}
	}

	// Refuse overwriting a directory.
	subDir := filepath.Join(dir, "is-a-dir")
	_ = os.Mkdir(subDir, 0o700)
	if err = WriteFileAtomic(subDir, []byte("pwn")); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("got %v, want ErrSymlinkRefused for directory target", err)
	}

	// LoadTrustStore round-trip (ML-DSA-87 + Ed25519) + rejects insecure mode & dup keys.
	_, mlKey := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_ts01", "conjoiner", "locksmith")
	tsPath := filepath.Join(dir, "trust.json")
	tsDoc := trustStoreFile{
		Keys: []trustStoreKeyJSON{
			{
				KeyID:        mlKey.KeyID,
				Algorithm:    string(KeyAlgMLDSA87),
				PublicKeyB64: base64.StdEncoding.EncodeToString(mlKey.MLDSA87.Bytes()),
				AllowedTools: []string{"conjoiner", "locksmith"},
			},
		},
	}
	raw, _ := json.Marshal(tsDoc)
	if err = WriteFileAtomic(tsPath, raw); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadTrustStore(tsPath)
	if err != nil {
		t.Fatalf("LoadTrustStore failed: %v", err)
	}
	if _, ok := loaded.keys[mlKey.KeyID]; !ok {
		t.Fatalf("loaded trust store missing %s", mlKey.KeyID)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tsPath, 0o644)
		if _, err := LoadTrustStore(tsPath); !errors.Is(err, ErrInsecureFile) {
			t.Fatalf("expected ErrInsecureFile for 0644 trust store, got %v", err)
		}
	}
}

func TestApplyEvidenceAndEmitters(t *testing.T) {
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)
	cvssVec := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P"
	subj := testSubjectDigest("ws")
	rcpt := testSubjectDigest("rcpt")

	// Claimed LC:M without proof degrades to LC:X -> Provisional AX.
	base := Vector{CVSSVector: cvssVec, CVSSScore: 9.2, LC: LCMediated, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}
	res, err := ScoreWithEvidence(base, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.Vector.LC != LCUnknown || res.EffectClass != EffectAX || !res.Provisional {
		t.Fatalf("expected LC:M without proof -> LC:X/AX/provisional, got %+v", res)
	}
	if len(res.Downgrades) == 0 || !strings.Contains(res.Downgrades[0], "unverified_claim:LC:M") {
		t.Fatalf("expected unverified_claim:LC:M downgrade, got %v", res.Downgrades)
	}

	// Co-signed multi-sig receipt succeeds when sig[0] fails AllowedTools and sig[1] succeeds.
	t.Run("multisig_second_authorized_key_succeeds", func(t *testing.T) {
		ctx := context.Background()
		dir := t.TempDir()
		k1Priv, k1 := makeMLDSAKey(t, "spiffe://bonjoski.local/session/sess_ms01", "airlock")
		k2Priv, k2 := makeMLDSAKey(t, "spiffe://bonjoski.local/tool/conjoiner", "conjoiner")
		mts, tsErr := NewTrustStore([]PinnedKey{k1, k2})
		if tsErr != nil {
			t.Fatal(tsErr)
		}
		mRes, rErr := NewBLPRResolver(BLPRResolverOptions{TrustStore: mts})
		if rErr != nil {
			t.Fatal(rErr)
		}
		stmt := map[string]any{
			"_type":         StatementTypeV1,
			"subject":       []map[string]any{{"name": "target", "digest": map[string]string{"sha512": subj}}},
			"predicateType": PredicateTypeV1,
			"predicate": map[string]any{
				"schema_version": BLPRSchemaVersion,
				"receipt_id":     "rcpt_ms01",
				"timestamp":      now.Add(-time.Minute).UTC().Format(time.RFC3339Nano),
				"session":        map[string]any{"session_id": "sess_ms01"},
				"producer":       map[string]any{"tool": "conjoiner", "version": "1.0.0", "stage": "testing_validation"},
				"verdict":        "allow",
				"proven":         true,
				"claims":         map[string]any{"aivss_claims": []map[string]string{{"metric": "LC", "value": "M"}}},
			},
		}
		payload, _ := json.Marshal(stmt)
		pae := dssePAE(DSSEPayloadType, payload)
		s1, _ := k1Priv.Sign(nil, pae, nil)
		s2, _ := k2Priv.Sign(nil, pae, nil)
		env, _ := json.Marshal(dsseEnvelopeJSON{
			PayloadType: DSSEPayloadType,
			Payload:     base64.StdEncoding.EncodeToString(payload),
			Signatures: []dsseSigJSON{
				{KeyID: k1.KeyID, Sig: base64.StdEncoding.EncodeToString(s1)},
				{KeyID: k2.KeyID, Sig: base64.StdEncoding.EncodeToString(s2)},
			},
		})
		writeReceiptFile(t, dir, "ms.dsse.json", env, 0o600)
		claims, down, rdErr := mRes.ResolveDetailed(ctx, dir, subj, now)
		if rdErr != nil || len(claims) != 1 || claims[0].IssuerKeyID != k2.KeyID || len(down) != 0 {
			t.Fatalf("multisig got claims=%+v down=%v err=%v", claims, down, rdErr)
		}
	})

	// Observed LC:D is never laundered by an ambient LC:M receipt.
	observed := Vector{CVSSVector: cvssVec, CVSSScore: 9.2, LC: LCDirect, CP: CPNone, AP: APNone, RH: RHNone, ES: ESWide}
	ambient := []EvidenceClaim{{
		Metric: "LC", ClaimedValue: "M", ReceiptDigest: rcpt, SubjectDigest: subj,
		IssuerKeyID: "spiffe://bonjoski.local/session/sess_01",
		IssuedAt:    now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute),
	}}
	obsRes, err := ScoreWithEvidence(observed, ambient, nil)
	if err != nil {
		t.Fatal(err)
	}
	if obsRes.Vector.LC != LCDirect || obsRes.EffectClass != EffectA1 || len(obsRes.Evidence) != 0 {
		t.Fatalf("observed LC:D was improperly altered: %+v", obsRes)
	}

	// JSON emitter omits agentic_uplift when ProvisionalU and sets strict_pass=false when Provisional.
	res.Downgrades = []string{"bad\x1b[31mred\x1b]0;title\x07\nline"}
	jBytes, err := FormatSingleJSON(res)
	if err != nil {
		t.Fatal(err)
	}
	var jMap map[string]any
	if err = json.Unmarshal(jBytes, &jMap); err != nil {
		t.Fatalf("invalid emitted JSON: %v", err)
	}
	if _, hasU := jMap["agentic_uplift"]; hasU {
		t.Fatalf("expected agentic_uplift omitted for provisional U, got %v", jMap["agentic_uplift"])
	}
	if jMap["strict_pass"] != false || jMap["provisional"] != true {
		t.Fatalf("expected strict_pass=false provisional=true, got %+v", jMap)
	}
	downs, ok := jMap["downgrades"].([]any)
	if !ok || len(downs) == 0 {
		t.Fatalf("expected downgrades slice, got %T", jMap["downgrades"])
	}
	d0, _ := downs[0].(string)
	if strings.Contains(d0, "\x1b") || strings.Contains(d0, "\n") || strings.Contains(d0, "title") {
		t.Fatalf("unsanitized downgrade string leaked: %q", d0)
	}

	// SARIF 2.1.0 emitter produces valid schema, strips traversal URIs & ANSI escapes.
	sarifBytes, err := FormatSARIF([]SARIFItem{{
		RuleID:    "AEGISBOX-AIVSS-TEST",
		Message:   "finding \x1b[31mmsg\nnext",
		URI:       "../../etc/passwd",
		StartLine: 42,
		Result:    res,
	}}, SARIFOptions{ToolName: "aegisbox", ToolVersion: "0.9.8"})
	if err != nil {
		t.Fatal(err)
	}
	var sDoc map[string]any
	if err = json.Unmarshal(sarifBytes, &sDoc); err != nil {
		t.Fatalf("invalid SARIF JSON: %v", err)
	}
	if sDoc["version"] != SARIFVersion || sDoc["$schema"] != SARIFSchemaURI {
		t.Fatalf("unexpected SARIF header: %v", sDoc)
	}
	runs, _ := sDoc["runs"].([]any)
	run0, _ := runs[0].(map[string]any)
	results, _ := run0["results"].([]any)
	r0, _ := results[0].(map[string]any)
	if r0["level"] != "error" { // Score 9.2 >= 7.0
		t.Fatalf("level = %v, want error", r0["level"])
	}
	if _, hasLoc := r0["locations"]; hasLoc {
		t.Fatalf("traversal URI should have been dropped, got %v", r0["locations"])
	}
	msgObj, _ := r0["message"].(map[string]any)
	msgText, _ := msgObj["text"].(string)
	if strings.Contains(msgText, "\x1b") || strings.Contains(msgText, "\n") {
		t.Fatalf("unsanitized SARIF message: %q", msgText)
	}

	// Direct ApplyEvidence callers enforce conflict poisoning and single SubjectDigest.
	conflictClaims := []EvidenceClaim{
		{Metric: "CP", ClaimedValue: "N", ReceiptDigest: rcpt, SubjectDigest: subj, IssuerKeyID: "k1", IssuedAt: now.Add(-2 * time.Minute), ExpiresAt: now.Add(time.Minute)},
		{Metric: "CP", ClaimedValue: "S", ReceiptDigest: testSubjectDigest("rcpt2"), SubjectDigest: subj, IssuerKeyID: "k1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)},
	}
	cpVec, _, cpDown := ApplyEvidence(Vector{CVSSVector: cvssVec, CVSSScore: 9.2, LC: LCDirect, CP: CPNone, AP: APNone, RH: RHNone, ES: ESWide}, conflictClaims, nil)
	if cpVec.CP != CPUnknown || !strings.Contains(strings.Join(cpDown, ","), "conflicting_claim:CP") {
		t.Fatalf("expected conflicting_claim:CP -> X, got CP=%s down=%v", cpVec.CP, cpDown)
	}
	mixedClaims := []EvidenceClaim{
		{Metric: "LC", ClaimedValue: "M", ReceiptDigest: rcpt, SubjectDigest: subj, IssuerKeyID: "k1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)},
		{Metric: "AP", ClaimedValue: "C", ReceiptDigest: testSubjectDigest("rcpt2"), SubjectDigest: testSubjectDigest("other"), IssuerKeyID: "k1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)},
	}
	mixVec, _, mixDown := ApplyEvidence(Vector{CVSSVector: cvssVec, CVSSScore: 9.2, LC: LCMediated, CP: CPNone, AP: APContained, RH: RHNone, ES: ESWide}, mixedClaims, nil)
	if mixVec.LC != LCUnknown || mixVec.AP != APUnknown || !strings.Contains(strings.Join(mixDown, ","), "mixed_subject_digests") {
		t.Fatalf("expected mixed_subject_digests -> LC:X/AP:X, got %+v down=%v", mixVec, mixDown)
	}

	// sanitizeSARIFURI rejects schemes, drive letters, and percent-encoded traversal.
	for _, badURI := range []string{"javascript:alert(1)", "data:text/html,x", "file:/etc/passwd", `C:\Windows\System32\cmd.exe`, "%2e%2e/%2e%2e/etc/passwd", "../../etc/passwd"} {
		if got := sanitizeSARIFURI(badURI); got != "" {
			t.Fatalf("sanitizeSARIFURI(%q) = %q, want empty", badURI, got)
		}
	}
	if got := sanitizeSARIFURI("pkg/aivss/score.go"); got != "pkg/aivss/score.go" {
		t.Fatalf("sanitizeSARIFURI valid path = %q", got)
	}

	// FormatSARIF escalates shared ruleId level and emits rule.properties.security-severity.
	lowVec, err := Score(Vector{CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P", CVSSScore: 2.1, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone})
	if err != nil {
		t.Fatal(err)
	}
	escSARIF, err := FormatSARIF([]SARIFItem{
		{RuleID: "SHARED-RULE", Result: lowVec},
		{RuleID: "SHARED-RULE", Result: obsRes},
	}, SARIFOptions{ToolName: "aegisbox", ToolVersion: "0.9.8"})
	if err != nil {
		t.Fatal(err)
	}
	var escDoc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID                   string           `json:"id"`
						DefaultConfiguration sarifRuleCfgJSON `json:"defaultConfiguration"`
						Properties           map[string]any   `json:"properties"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(escSARIF, &escDoc); err != nil {
		t.Fatal(err)
	}
	rule0 := escDoc.Runs[0].Tool.Driver.Rules[0]
	if rule0.DefaultConfiguration.Level != "error" || rule0.Properties["security-severity"] != "9.7" {
		t.Fatalf("shared rule did not escalate: %+v", rule0)
	}

	// Tampered ScoreResult rejected by ToEmitRecord.
	tampered := obsRes
	tampered.Score = obsRes.Vector.CVSSScore - 1.0
	if _, err := ToEmitRecord(tampered); err == nil {
		t.Fatal("expected ToEmitRecord to reject tampered ScoreResult")
	}
}

func FuzzRejectDuplicateJSONKeys(f *testing.F) {
	f.Add([]byte(`{"a":1,"b":{"c":[true,null,"x"]}}`))
	f.Add([]byte(`{"a":1,"a":2}`))
	f.Add([]byte(`{"a":{"b":1},"c":2} trailing`))
	f.Add([]byte(strings.Repeat(`{"a":`, 20) + `1` + strings.Repeat(`}`, 20)))
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = rejectDuplicateJSONKeys(data, maxJSONDepth)
	})
}

func FuzzVerifySingleReceipt(f *testing.F) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		f.Fatal(err)
	}
	key := PinnedKey{KeyID: "spiffe://bonjoski.local/session/sess_fuzz", Algorithm: KeyAlgMLDSA87, MLDSA87: priv.PublicKey()}
	ts, err := NewTrustStore([]PinnedKey{key})
	if err != nil {
		f.Fatal(err)
	}
	resolver, err := NewBLPRResolver(BLPRResolverOptions{TrustStore: ts})
	if err != nil {
		f.Fatal(err)
	}
	subj := testSubjectDigest("fuzz")
	now := time.Date(2026, 12, 23, 18, 0, 0, 0, time.UTC)

	f.Add([]byte(`{}`))
	f.Add([]byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`))
	f.Add([]byte(`{"payloadType":"x","payloadType":"y","payload":"","signatures":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		sum := sha512.Sum512(data)
		_, _ = resolver.verifySingleReceipt(data, hex.EncodeToString(sum[:]), subj, now)
	})
}
