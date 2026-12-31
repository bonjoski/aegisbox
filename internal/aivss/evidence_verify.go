package aivss

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

type dsseEnvelopeJSON struct {
	PayloadType string        `json:"payloadType"`
	Payload     string        `json:"payload"`
	Signatures  []dsseSigJSON `json:"signatures"`
}

type dsseSigJSON struct {
	KeyID string `json:"keyid"`
	Sig   string `json:"sig"`
}

type inTotoStatementJSON struct {
	Type          string               `json:"_type"`
	Subject       []receiptSubjectJSON `json:"subject"`
	PredicateType string               `json:"predicateType"`
	Predicate     receiptPredicateJSON `json:"predicate"`
}

type receiptSubjectJSON struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type receiptPredicateJSON struct {
	SchemaVersion string              `json:"schema_version"`
	ReceiptID     string              `json:"receipt_id"`
	Timestamp     time.Time           `json:"timestamp"`
	ExpiresAt     *time.Time          `json:"expires_at,omitempty"`
	Session       receiptSessionJSON  `json:"session"`
	Producer      receiptProducerJSON `json:"producer"`
	Verdict       string              `json:"verdict"`
	Proven        bool                `json:"proven"`
	Claims        json.RawMessage     `json:"claims"`
}

type receiptSessionJSON struct {
	SessionID string `json:"session_id"`
}

type receiptProducerJSON struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Stage   string `json:"stage"`
}

type aivssClaimEntryJSON struct {
	Metric string `json:"metric"`
	Value  string `json:"value"`
}

type parsedReceipt struct {
	receiptID         string
	verdict           string
	proven            bool
	claims            []EvidenceClaim
	referencedMetrics []string
	downgrades        []string
}

func (r *BLPRResolver) verifySingleReceipt(raw []byte, receiptDigest, expectedSubjectDigest string, now time.Time) (parsedReceipt, string) {
	payloadRaw, verifiedKeys, reason := r.decodeAndVerifyEnvelope(raw)
	if reason != "" {
		return parsedReceipt{}, reason
	}

	stmt, verifiedKey, reason := decodeAndAuthorizeStatement(payloadRaw, verifiedKeys)
	if reason != "" {
		return parsedReceipt{}, reason
	}

	if reason = verifySubjectDigest(stmt.Subject, expectedSubjectDigest); reason != "" {
		return parsedReceipt{}, reason
	}

	issuedAt, expiresAt, reason := r.verifyReceiptWindow(stmt.Predicate, now)
	if reason != "" {
		return parsedReceipt{}, reason
	}

	claimEntries, claimErr := parseAIVSSClaimsField(stmt.Predicate.Claims)
	if claimErr != nil {
		return parsedReceipt{}, claimErr.Error()
	}

	out := parsedReceipt{
		receiptID: stmt.Predicate.ReceiptID,
		verdict:   stmt.Predicate.Verdict,
		proven:    stmt.Predicate.Proven,
	}
	for _, entry := range claimEntries {
		out.referencedMetrics = append(out.referencedMetrics, entry.Metric)
		if !isAllowedEvidenceClaim(entry.Metric, entry.Value, stmt.Predicate.Producer.Tool) {
			out.downgrades = append(out.downgrades, fmt.Sprintf("disallowed_claim:%s:%s_from_%s", entry.Metric, entry.Value, stmt.Predicate.Producer.Tool))
			continue
		}
		out.claims = append(out.claims, EvidenceClaim{
			Metric: entry.Metric, ClaimedValue: entry.Value,
			ReceiptDigest: receiptDigest, SubjectDigest: expectedSubjectDigest,
			IssuerKeyID: verifiedKey.KeyID, IssuedAt: issuedAt, ExpiresAt: expiresAt,
		})
	}
	return out, ""
}

func (r *BLPRResolver) decodeAndVerifyEnvelope(raw []byte) ([]byte, []PinnedKey, string) {
	if err := rejectDuplicateJSONKeys(raw, maxJSONDepth); err != nil {
		return nil, nil, "invalid_envelope_json"
	}
	var env dsseEnvelopeJSON
	envDec := json.NewDecoder(bytes.NewReader(raw))
	envDec.DisallowUnknownFields()
	if err := envDec.Decode(&env); err != nil {
		return nil, nil, "invalid_envelope_schema"
	}
	if err := ensureJSONEOF(envDec); err != nil {
		return nil, nil, "envelope_trailing_data"
	}
	if env.PayloadType != DSSEPayloadType {
		return nil, nil, "unexpected_payload_type"
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > maxEnvelopeSigs {
		return nil, nil, "invalid_signature_count"
	}
	if len(env.Payload) == 0 || !isStrictPrintableASCII(env.Payload) {
		return nil, nil, "invalid_payload_encoding"
	}
	payloadRaw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, nil, "invalid_payload_base64"
	}

	pae := dssePAE(env.PayloadType, payloadRaw)
	var verifiedKeys []PinnedKey
	lastSigReason := "unverified_signature"
	for _, sig := range env.Signatures {
		if !isStrictPrintableASCII(sig.KeyID) || !isStrictPrintableASCII(sig.Sig) {
			lastSigReason = "invalid_signature_encoding"
			continue
		}
		key, ok := r.trustStore.keys[sig.KeyID]
		if !ok {
			lastSigReason = "unknown_keyid"
			continue
		}
		sigBytes, decErr := base64.StdEncoding.Strict().DecodeString(sig.Sig)
		if decErr != nil {
			lastSigReason = "invalid_signature_base64"
			continue
		}
		okSig, reason := r.verifySignatureBytes(key, pae, sigBytes)
		if !okSig {
			lastSigReason = reason
			continue
		}
		verifiedKeys = append(verifiedKeys, key)
	}
	if len(verifiedKeys) == 0 {
		return nil, nil, lastSigReason
	}
	return payloadRaw, verifiedKeys, ""
}

func decodeAndAuthorizeStatement(payloadRaw []byte, verifiedKeys []PinnedKey) (inTotoStatementJSON, PinnedKey, string) {
	if err := rejectDuplicateJSONKeys(payloadRaw, maxJSONDepth); err != nil {
		return inTotoStatementJSON{}, PinnedKey{}, "invalid_statement_json"
	}
	var stmt inTotoStatementJSON
	stmtDec := json.NewDecoder(bytes.NewReader(payloadRaw))
	if err := stmtDec.Decode(&stmt); err != nil {
		return inTotoStatementJSON{}, PinnedKey{}, "invalid_statement_schema"
	}
	if err := ensureJSONEOF(stmtDec); err != nil {
		return inTotoStatementJSON{}, PinnedKey{}, "statement_trailing_data"
	}
	if stmt.Type != StatementTypeV1 || stmt.PredicateType != PredicateTypeV1 {
		return inTotoStatementJSON{}, PinnedKey{}, "unexpected_statement_type"
	}
	pred := stmt.Predicate
	if pred.SchemaVersion != BLPRSchemaVersion {
		return inTotoStatementJSON{}, PinnedKey{}, "unsupported_blpr_version"
	}
	if !receiptIDRe.MatchString(pred.ReceiptID) || !sessionIDRe.MatchString(pred.Session.SessionID) {
		return inTotoStatementJSON{}, PinnedKey{}, "invalid_receipt_or_session_id"
	}
	if !toolNameRe.MatchString(pred.Producer.Tool) {
		return inTotoStatementJSON{}, PinnedKey{}, "invalid_producer_tool"
	}
	authFailReason := "session_keyid_mismatch"
	for _, k := range verifiedKeys {
		if strings.HasPrefix(k.KeyID, sessionKeyP) && k.KeyID != sessionKeyP+pred.Session.SessionID {
			authFailReason = "session_keyid_mismatch"
			continue
		}
		if len(k.AllowedTools) > 0 && !slices.Contains(k.AllowedTools, pred.Producer.Tool) {
			authFailReason = "producer_tool_not_authorized_for_key"
			continue
		}
		if pred.Verdict != "allow" && pred.Verdict != "deny" && pred.Verdict != "warn" {
			return inTotoStatementJSON{}, PinnedKey{}, "invalid_verdict"
		}
		return stmt, k, ""
	}
	return inTotoStatementJSON{}, PinnedKey{}, authFailReason
}

func verifySubjectDigest(subjects []receiptSubjectJSON, expectedSubjectDigest string) string {
	if len(subjects) == 0 {
		return "missing_subject"
	}
	subjectMatched := false
	for _, sub := range subjects {
		got512 := sub.Digest["sha512"]
		if !sha512HexRe.MatchString(got512) {
			return "invalid_subject_sha512"
		}
		if got256, ok := sub.Digest["sha256"]; ok && !sha256HexRe.MatchString(got256) {
			return "invalid_subject_sha256"
		}
		if subtle.ConstantTimeCompare([]byte(got512), []byte(expectedSubjectDigest)) == 1 {
			subjectMatched = true
		}
	}
	if !subjectMatched {
		return "subject_digest_mismatch"
	}
	return ""
}

func (r *BLPRResolver) verifyReceiptWindow(pred receiptPredicateJSON, now time.Time) (time.Time, time.Time, string) {
	issuedAt := pred.Timestamp.UTC()
	if issuedAt.IsZero() {
		return time.Time{}, time.Time{}, "missing_issued_at"
	}
	if issuedAt.After(now.Add(r.maxFutureSkew)) {
		return time.Time{}, time.Time{}, "issued_at_in_future"
	}
	maxExp := issuedAt.Add(r.maxTTL)
	expiresAt := maxExp
	if pred.ExpiresAt != nil {
		if pred.ExpiresAt.IsZero() {
			return time.Time{}, time.Time{}, "invalid_expires_at"
		}
		explicit := pred.ExpiresAt.UTC()
		if explicit.Before(issuedAt) {
			return time.Time{}, time.Time{}, "expires_before_issued"
		}
		if explicit.After(maxExp) {
			return time.Time{}, time.Time{}, "ttl_exceeds_max"
		}
		expiresAt = explicit
	}
	if now.After(expiresAt) {
		return time.Time{}, time.Time{}, "receipt_expired"
	}
	return issuedAt, expiresAt, ""
}

func (r *BLPRResolver) verifySignatureBytes(key PinnedKey, pae, sigBytes []byte) (bool, string) {
	switch key.Algorithm {
	case KeyAlgMLDSA87:
		if key.MLDSA87 == nil {
			return false, "nil_mldsa87_key"
		}
		if key.MLDSA87.Parameters() != mldsa.MLDSA87() {
			return false, "unsupported_mldsa_params"
		}
		if len(sigBytes) != mldsa87SigSize {
			return false, "invalid_mldsa87_sig_length"
		}
		if err := mldsa.Verify(key.MLDSA87, pae, sigBytes, nil); err != nil {
			return false, "mldsa87_signature_invalid"
		}
		return true, ""
	case KeyAlgEd25519:
		if r.cnsa2Strict {
			return false, "ed25519_rejected_cnsa2_strict"
		}
		if len(key.Ed25519) != ed25519.PublicKeySize || len(sigBytes) != ed25519.SignatureSize {
			return false, "invalid_ed25519_length"
		}
		if !ed25519.Verify(key.Ed25519, pae, sigBytes) {
			return false, "ed25519_signature_invalid"
		}
		return true, ""
	default:
		return false, "unsupported_key_algorithm"
	}
}

func dssePAE(payloadType string, payload []byte) []byte {
	prefix := fmt.Sprintf("DSSEv1 %d %s %d ", len(payloadType), payloadType, len(payload))
	out := make([]byte, 0, len(prefix)+len(payload))
	out = append(out, prefix...)
	out = append(out, payload...)
	return out
}

func parseAIVSSClaimsField(raw json.RawMessage) ([]aivssClaimEntryJSON, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil {
		return nil, errors.New("invalid_claims_object")
	}
	rawList, ok := obj["aivss_claims"]
	if !ok {
		return nil, nil
	}
	var entries []aivssClaimEntryJSON
	dec := json.NewDecoder(bytes.NewReader(rawList))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, errors.New("invalid_aivss_claims")
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, errors.New("invalid_aivss_claims")
	}
	if len(entries) > maxAIVSSClaimsPerDoc {
		return nil, errors.New("too_many_aivss_claims")
	}
	for _, e := range entries {
		if !isValidMetricKeyValue(e.Metric, e.Value) {
			return nil, errors.New("invalid_aivss_claim_metric_value")
		}
	}
	return entries, nil
}

func isValidMetricKeyValue(metric, value string) bool {
	allowed, ok := aivssMetricValues[metric]
	if !ok {
		return false
	}
	return slices.Contains(allowed, value)
}

// isAllowedEvidenceClaim enforces the default-deny mitigation producer matrix
// from RFC-2026-12-23-103 Section 4.3.
func isAllowedEvidenceClaim(metric, value, tool string) bool {
	switch metric + ":" + value {
	case "LC:M":
		return tool == "conjoiner" || tool == "locksmith"
	case "AP:C":
		return tool == "airlock" || tool == "aegisbox"
	case "CP:N", "CP:S":
		return tool == "coppermind" || tool == "aegisbox"
	case "ES:N", "ES:M":
		return tool == "conjoiner" || tool == "argus"
	default:
		return false
	}
}

func isMitigatedValueRequiringProof(metric, value string) bool {
	switch metric + ":" + value {
	case "LC:M", "AP:C", "CP:N", "CP:S", "ES:N", "ES:M":
		return true
	default:
		return false
	}
}
