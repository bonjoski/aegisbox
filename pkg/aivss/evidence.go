package aivss

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	// BLPR-v1 / in-toto DSSE wire constants.
	StatementTypeV1   = "https://in-toto.io/Statement/v1"
	PredicateTypeV1   = "https://bonjoski.dev/attestation/paved-road/v1"
	DSSEPayloadType   = "application/vnd.in-toto+json"
	BLPRSchemaVersion = "1.0.0"

	// Default and hard resource bounds.
	DefaultMaxReceiptTTL = 15 * time.Minute
	MaxAllowedReceiptTTL = 24 * time.Hour
	MaxReceiptBytes      = 1 << 20 // 1 MiB per receipt / trust store
	MaxReceiptFiles      = 64
	maxDirScanEntries    = 1024
	maxEnvelopeSigs      = 8
	maxJSONDepth         = 16
	maxAIVSSClaimsPerDoc = 16
	mldsa87PubKeySize    = 2592
	mldsa87SigSize       = 4627
)

var (
	// ErrSymlinkRefused indicates a symlink or non-regular file was encountered.
	ErrSymlinkRefused = errors.New("aivss: refusing symlink or non-regular file")
	// ErrInsecureFile indicates ownership or mode validation failed.
	ErrInsecureFile = errors.New("aivss: insecure file ownership or permissions")
	// ErrReceiptTooLarge indicates a receipt or trust store exceeded MaxReceiptBytes.
	ErrReceiptTooLarge = errors.New("aivss: file exceeds 1 MiB limit")
	// ErrTooManyReceipts indicates a session receipt directory exceeded bounds.
	ErrTooManyReceipts = errors.New("aivss: receipt directory exceeds file count limit")
	// ErrInvalidTrustStore indicates the pinned public-key trust store is invalid.
	ErrInvalidTrustStore = errors.New("aivss: invalid trust store")
	// ErrInvalidSubjectDigest indicates expectedSubjectDigest is not 128 lowercase hex SHA-512.
	ErrInvalidSubjectDigest = errors.New("aivss: expected subject digest must be 128 lowercase hex SHA-512 chars")

	sha512HexRe = regexp.MustCompile(`^[a-f0-9]{128}$`)
	sha256HexRe = regexp.MustCompile(`^[a-f0-9]{64}$`)
	receiptIDRe = regexp.MustCompile(`^rcpt_[0-9A-Za-z]{1,64}$`)
	sessionIDRe = regexp.MustCompile(`^sess_[0-9A-Za-z_-]{4,64}$`)
	toolNameRe  = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,62}$`)
	sessionKeyP = "spiffe://bonjoski.local/session/"
)

// KeyAlgorithm identifies a supported DSSE signing key algorithm.
type KeyAlgorithm string

const (
	// KeyAlgMLDSA87 is the CNSA 2.0 default post-quantum signature algorithm.
	KeyAlgMLDSA87 KeyAlgorithm = "mldsa87"
	// KeyAlgEd25519 is supported strictly for legacy transition verification and
	// rejected when CNSA2Strict (or AEGISBOX_CNSA2_STRICT=1) is enabled.
	KeyAlgEd25519 KeyAlgorithm = "ed25519"
)

// PinnedKey represents a single pinned public verification key in a TrustStore.
type PinnedKey struct {
	KeyID        string
	Algorithm    KeyAlgorithm
	MLDSA87      *mldsa.PublicKey
	Ed25519      ed25519.PublicKey
	AllowedTools []string
}

// TrustStore maps pinned KeyIDs to verified public keys.
type TrustStore struct {
	keys map[string]PinnedKey
}

// NewTrustStore validates and builds an immutable TrustStore from pinned keys.
func NewTrustStore(entries []PinnedKey) (*TrustStore, error) {
	if len(entries) == 0 {
		return nil, fmt.Errorf("%w: empty key list", ErrInvalidTrustStore)
	}
	if len(entries) > 256 {
		return nil, fmt.Errorf("%w: too many keys (%d > 256)", ErrInvalidTrustStore, len(entries))
	}
	keys := make(map[string]PinnedKey, len(entries))
	for i, k := range entries {
		if !isStrictPrintableASCII(k.KeyID) || len(k.KeyID) > 256 {
			return nil, fmt.Errorf("%w: key[%d] has invalid key_id", ErrInvalidTrustStore, i)
		}
		if _, dup := keys[k.KeyID]; dup {
			return nil, fmt.Errorf("%w: duplicate key_id %q", ErrInvalidTrustStore, k.KeyID)
		}
		switch k.Algorithm {
		case KeyAlgMLDSA87:
			if k.MLDSA87 == nil {
				return nil, fmt.Errorf("%w: key %q missing ML-DSA-87 public key", ErrInvalidTrustStore, k.KeyID)
			}
			if k.MLDSA87.Parameters() != mldsa.MLDSA87() {
				return nil, fmt.Errorf("%w: key %q unsupported ML-DSA parameter set", ErrInvalidTrustStore, k.KeyID)
			}
			if len(k.Ed25519) != 0 {
				return nil, fmt.Errorf("%w: key %q mixes ML-DSA-87 and Ed25519 material", ErrInvalidTrustStore, k.KeyID)
			}
		case KeyAlgEd25519:
			if len(k.Ed25519) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("%w: key %q invalid Ed25519 public key length %d", ErrInvalidTrustStore, k.KeyID, len(k.Ed25519))
			}
			if k.MLDSA87 != nil {
				return nil, fmt.Errorf("%w: key %q mixes Ed25519 and ML-DSA-87 material", ErrInvalidTrustStore, k.KeyID)
			}
		default:
			return nil, fmt.Errorf("%w: key %q unsupported algorithm %q", ErrInvalidTrustStore, k.KeyID, k.Algorithm)
		}
		var allowed []string
		for _, tool := range k.AllowedTools {
			if !toolNameRe.MatchString(tool) {
				return nil, fmt.Errorf("%w: key %q invalid allowed tool %q", ErrInvalidTrustStore, k.KeyID, tool)
			}
			if !slices.Contains(allowed, tool) {
				allowed = append(allowed, tool)
			}
		}
		k.AllowedTools = allowed
		keys[k.KeyID] = k
	}
	return &TrustStore{keys: keys}, nil
}

type trustStoreFile struct {
	Keys []trustStoreKeyJSON `json:"keys"`
}

type trustStoreKeyJSON struct {
	KeyID        string   `json:"key_id"`
	Algorithm    string   `json:"algorithm"`
	PublicKeyB64 string   `json:"public_key_b64"`
	AllowedTools []string `json:"allowed_tools,omitempty"`
}

// LoadTrustStore reads a pinned public-key trust store JSON file using
// os.OpenRoot confinement, symlink refusal, UID/0600 checks, and a 1 MiB cap.
func LoadTrustStore(path string) (*TrustStore, error) {
	raw, err := readFileConfined(path, MaxReceiptBytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrustStore, err)
	}
	if err := rejectDuplicateJSONKeys(raw, maxJSONDepth); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrustStore, err)
	}
	var doc trustStoreFile
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("%w: decode: %w", ErrInvalidTrustStore, err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidTrustStore, err)
	}
	entries := make([]PinnedKey, 0, len(doc.Keys))
	for i, kj := range doc.Keys {
		if !isStrictPrintableASCII(kj.PublicKeyB64) {
			return nil, fmt.Errorf("%w: key[%d] invalid base64 public key", ErrInvalidTrustStore, i)
		}
		pkBytes, err := base64.StdEncoding.Strict().DecodeString(kj.PublicKeyB64)
		if err != nil {
			return nil, fmt.Errorf("%w: key[%d] decode base64: %w", ErrInvalidTrustStore, i, err)
		}
		pk := PinnedKey{
			KeyID:        kj.KeyID,
			Algorithm:    KeyAlgorithm(kj.Algorithm),
			AllowedTools: kj.AllowedTools,
		}
		switch pk.Algorithm {
		case KeyAlgMLDSA87:
			if len(pkBytes) != mldsa87PubKeySize {
				return nil, fmt.Errorf("%w: key[%d] ML-DSA-87 key length %d != %d", ErrInvalidTrustStore, i, len(pkBytes), mldsa87PubKeySize)
			}
			pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pkBytes)
			if err != nil {
				return nil, fmt.Errorf("%w: key[%d] parse ML-DSA-87 key: %w", ErrInvalidTrustStore, i, err)
			}
			pk.MLDSA87 = pub
		case KeyAlgEd25519:
			if len(pkBytes) != ed25519.PublicKeySize {
				return nil, fmt.Errorf("%w: key[%d] Ed25519 key length %d != %d", ErrInvalidTrustStore, i, len(pkBytes), ed25519.PublicKeySize)
			}
			pk.Ed25519 = ed25519.PublicKey(pkBytes)
		default:
			return nil, fmt.Errorf("%w: key[%d] unsupported algorithm %q", ErrInvalidTrustStore, i, kj.Algorithm)
		}
		entries = append(entries, pk)
	}
	return NewTrustStore(entries)
}

// BLPRResolverOptions configures fail-closed BLPR-v1 DSSE verification.
type BLPRResolverOptions struct {
	TrustStore    *TrustStore
	MaxTTL        time.Duration // defaults to DefaultMaxReceiptTTL (15m)
	MaxFutureSkew time.Duration // defaults to 0 (strict IssuedAt <= now)
	CNSA2Strict   bool          // rejects Ed25519 keys when true (or AEGISBOX_CNSA2_STRICT=1)
}

// BLPRResolver verifies BLPR-v1 DSSE receipts fail-closed and implements EvidenceResolver.
type BLPRResolver struct {
	trustStore    *TrustStore
	maxTTL        time.Duration
	maxFutureSkew time.Duration
	cnsa2Strict   bool
}

// NewBLPRResolver creates a fail-closed BLPR-v1 DSSE EvidenceResolver.
func NewBLPRResolver(opts BLPRResolverOptions) (*BLPRResolver, error) {
	if opts.TrustStore == nil || len(opts.TrustStore.keys) == 0 {
		return nil, fmt.Errorf("%w: TrustStore is required", ErrInvalidTrustStore)
	}
	maxTTL := opts.MaxTTL
	if maxTTL == 0 {
		maxTTL = DefaultMaxReceiptTTL
	}
	if maxTTL < 0 || maxTTL > MaxAllowedReceiptTTL {
		return nil, fmt.Errorf("aivss: MaxTTL %v out of bounds (0, %v]", maxTTL, MaxAllowedReceiptTTL)
	}
	if opts.MaxFutureSkew < 0 || opts.MaxFutureSkew > 5*time.Minute {
		return nil, fmt.Errorf("aivss: MaxFutureSkew %v out of bounds [0, 5m]", opts.MaxFutureSkew)
	}
	strict := opts.CNSA2Strict || os.Getenv("AEGISBOX_CNSA2_STRICT") == "1"
	return &BLPRResolver{
		trustStore:    opts.TrustStore,
		maxTTL:        maxTTL,
		maxFutureSkew: opts.MaxFutureSkew,
		cnsa2Strict:   strict,
	}, nil
}

// Resolve implements EvidenceResolver, verifying all .dsse.json receipts inside
// receiptDir bound to expectedSubjectDigest at time now.
func (r *BLPRResolver) Resolve(ctx context.Context, receiptDir string, expectedSubjectDigest string, now time.Time) ([]EvidenceClaim, error) {
	claims, _, err := r.ResolveDetailed(ctx, receiptDir, expectedSubjectDigest, now)
	return claims, err
}

type verifiedClaimRecord struct {
	claim     EvidenceClaim
	receiptID string
}

// ResolveDetailed verifies all .dsse.json receipts inside receiptDir and returns
// verified EvidenceClaims plus deterministic sanitized downgrade reasons for
// any rejected, expired, forged, conflicting, or denied claims.
// Hard confinement/boundary violations (symlinks, non-regular files, >1 MiB,
// >64 receipt files, insecure ownership/mode, invalid subject digest) return an error.
func (r *BLPRResolver) ResolveDetailed(ctx context.Context, receiptDir string, expectedSubjectDigest string, now time.Time) ([]EvidenceClaim, []string, error) {
	if r == nil || r.trustStore == nil {
		return nil, nil, fmt.Errorf("%w: uninitialized resolver", ErrInvalidTrustStore)
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	expectedSubjectDigest = strings.TrimSpace(expectedSubjectDigest)
	if !sha512HexRe.MatchString(expectedSubjectDigest) {
		return nil, nil, ErrInvalidSubjectDigest
	}
	if now.IsZero() {
		return nil, nil, errors.New("aivss: evaluation time must be non-zero")
	}
	now = now.UTC()

	root, err := openConfinedDir(receiptDir, false)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	if err := verifyDirOwnership(root); err != nil {
		return nil, nil, err
	}

	dirFile, err := root.Open(".")
	if err != nil {
		return nil, nil, fmt.Errorf("aivss: open receipt dir: %w", err)
	}
	defer dirFile.Close()

	entries, readErr := dirFile.ReadDir(maxDirScanEntries + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, nil, fmt.Errorf("aivss: list receipt dir: %w", readErr)
	}
	if len(entries) > maxDirScanEntries {
		return nil, nil, fmt.Errorf("%w: more than %d directory entries", ErrTooManyReceipts, maxDirScanEntries)
	}

	var names []string
	for _, de := range entries {
		name := de.Name()
		if !strings.HasSuffix(name, ".dsse.json") {
			continue
		}
		if strings.ContainsAny(name, `/\`) || name == ".." || name == "." || !isStrictPrintableASCII(name) {
			return nil, nil, fmt.Errorf("%w: suspicious receipt filename", ErrSymlinkRefused)
		}
		names = append(names, name)
	}
	if len(names) > MaxReceiptFiles {
		return nil, nil, fmt.Errorf("%w: %d .dsse.json files (max %d)", ErrTooManyReceipts, len(names), MaxReceiptFiles)
	}
	slices.Sort(names)

	var downgrades []string
	seenDigests := make(map[string]bool, len(names))
	seenReceiptIDs := make(map[string]string, len(names))
	poisonedReceipts := make(map[string]bool)
	poisonedMetrics := make(map[string]bool)
	byMetric := make(map[string]verifiedClaimRecord)
	recordsByReceipt := make(map[string][]string)

	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		raw, err := readFileFromRoot(root, name, MaxReceiptBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("aivss: read receipt %q: %w", name, err)
		}

		sum := sha512.Sum512(raw)
		receiptDigest := hex.EncodeToString(sum[:])
		if seenDigests[receiptDigest] {
			downgrades = append(downgrades, "duplicate_receipt_digest:"+name)
			continue
		}
		seenDigests[receiptDigest] = true

		parsed, reason := r.verifySingleReceipt(raw, receiptDigest, expectedSubjectDigest, now)
		if reason != "" {
			downgrades = append(downgrades, name+":"+reason)
			continue
		}

		rcptID := parsed.receiptID
		isDeny := parsed.verdict != "allow" || !parsed.proven
		// A signed deny/warn/unproven receipt for the matching subject poisons any
		// metrics it references immediately, even if it also triggers equivocation.
		if isDeny {
			for _, m := range parsed.referencedMetrics {
				delete(byMetric, m)
				poisonedMetrics[m] = true
			}
		}

		if prevDigest, exists := seenReceiptIDs[rcptID]; exists && prevDigest != receiptDigest {
			poisonedReceipts[rcptID] = true
		}
		seenReceiptIDs[rcptID] = receiptDigest
		if poisonedReceipts[rcptID] {
			for _, m := range recordsByReceipt[rcptID] {
				delete(byMetric, m)
				poisonedMetrics[m] = true
			}
			for _, m := range parsed.referencedMetrics {
				delete(byMetric, m)
				poisonedMetrics[m] = true
			}
			downgrades = append(downgrades, "receipt_id_equivocation:"+rcptID)
			continue
		}
		if isDeny {
			downgrades = append(downgrades, fmt.Sprintf("%s:receipt_not_allow_proven(verdict=%s,proven=%t)", name, parsed.verdict, parsed.proven))
			continue
		}

		downgrades = append(downgrades, parsed.downgrades...)
		for _, claim := range parsed.claims {
			if poisonedMetrics[claim.Metric] {
				downgrades = append(downgrades, "poisoned_metric:"+claim.Metric)
				continue
			}
			if existing, ok := byMetric[claim.Metric]; ok {
				if existing.claim.ClaimedValue != claim.ClaimedValue {
					delete(byMetric, claim.Metric)
					poisonedMetrics[claim.Metric] = true
					downgrades = append(downgrades, "conflicting_claim:"+claim.Metric)
					continue
				}
				if claim.IssuedAt.After(existing.claim.IssuedAt) ||
					(claim.IssuedAt.Equal(existing.claim.IssuedAt) && claim.ReceiptDigest < existing.claim.ReceiptDigest) {
					byMetric[claim.Metric] = verifiedClaimRecord{claim: claim, receiptID: rcptID}
					recordsByReceipt[rcptID] = append(recordsByReceipt[rcptID], claim.Metric)
				}
				continue
			}
			byMetric[claim.Metric] = verifiedClaimRecord{claim: claim, receiptID: rcptID}
			recordsByReceipt[rcptID] = append(recordsByReceipt[rcptID], claim.Metric)
		}
	}

	metricOrder := [5]string{"LC", "CP", "AP", "RH", "ES"}
	claims := make([]EvidenceClaim, 0, len(byMetric))
	for _, m := range metricOrder {
		if rec, ok := byMetric[m]; ok {
			claims = append(claims, rec.claim)
		}
	}
	return claims, downgrades, nil
}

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
	if err := rejectDuplicateJSONKeys(raw, maxJSONDepth); err != nil {
		return parsedReceipt{}, "invalid_envelope_json"
	}
	var env dsseEnvelopeJSON
	envDec := json.NewDecoder(bytes.NewReader(raw))
	envDec.DisallowUnknownFields()
	if err := envDec.Decode(&env); err != nil {
		return parsedReceipt{}, "invalid_envelope_schema"
	}
	if err := ensureJSONEOF(envDec); err != nil {
		return parsedReceipt{}, "envelope_trailing_data"
	}
	if env.PayloadType != DSSEPayloadType {
		return parsedReceipt{}, "unexpected_payload_type"
	}
	if len(env.Signatures) == 0 || len(env.Signatures) > maxEnvelopeSigs {
		return parsedReceipt{}, "invalid_signature_count"
	}
	if len(env.Payload) == 0 || !isStrictPrintableASCII(env.Payload) {
		return parsedReceipt{}, "invalid_payload_encoding"
	}
	payloadRaw, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return parsedReceipt{}, "invalid_payload_base64"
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
		return parsedReceipt{}, lastSigReason
	}

	if err := rejectDuplicateJSONKeys(payloadRaw, maxJSONDepth); err != nil {
		return parsedReceipt{}, "invalid_statement_json"
	}
	var stmt inTotoStatementJSON
	stmtDec := json.NewDecoder(bytes.NewReader(payloadRaw))
	if err := stmtDec.Decode(&stmt); err != nil {
		return parsedReceipt{}, "invalid_statement_schema"
	}
	if err := ensureJSONEOF(stmtDec); err != nil {
		return parsedReceipt{}, "statement_trailing_data"
	}
	if stmt.Type != StatementTypeV1 || stmt.PredicateType != PredicateTypeV1 {
		return parsedReceipt{}, "unexpected_statement_type"
	}
	pred := stmt.Predicate
	if pred.SchemaVersion != BLPRSchemaVersion {
		return parsedReceipt{}, "unsupported_blpr_version"
	}
	if !receiptIDRe.MatchString(pred.ReceiptID) || !sessionIDRe.MatchString(pred.Session.SessionID) {
		return parsedReceipt{}, "invalid_receipt_or_session_id"
	}
	if !toolNameRe.MatchString(pred.Producer.Tool) {
		return parsedReceipt{}, "invalid_producer_tool"
	}
	var verifiedKey PinnedKey
	authorizedKey := false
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
		verifiedKey = k
		authorizedKey = true
		break
	}
	if !authorizedKey {
		return parsedReceipt{}, authFailReason
	}
	if pred.Verdict != "allow" && pred.Verdict != "deny" && pred.Verdict != "warn" {
		return parsedReceipt{}, "invalid_verdict"
	}

	if len(stmt.Subject) == 0 {
		return parsedReceipt{}, "missing_subject"
	}
	subjectMatched := false
	for _, sub := range stmt.Subject {
		got512 := sub.Digest["sha512"]
		if !sha512HexRe.MatchString(got512) {
			return parsedReceipt{}, "invalid_subject_sha512"
		}
		if got256, ok := sub.Digest["sha256"]; ok && !sha256HexRe.MatchString(got256) {
			return parsedReceipt{}, "invalid_subject_sha256"
		}
		if subtle.ConstantTimeCompare([]byte(got512), []byte(expectedSubjectDigest)) == 1 {
			subjectMatched = true
		}
	}
	if !subjectMatched {
		return parsedReceipt{}, "subject_digest_mismatch"
	}

	issuedAt := pred.Timestamp.UTC()
	if issuedAt.IsZero() {
		return parsedReceipt{}, "missing_issued_at"
	}
	if issuedAt.After(now.Add(r.maxFutureSkew)) {
		return parsedReceipt{}, "issued_at_in_future"
	}
	maxExp := issuedAt.Add(r.maxTTL)
	expiresAt := maxExp
	if pred.ExpiresAt != nil {
		if pred.ExpiresAt.IsZero() {
			return parsedReceipt{}, "invalid_expires_at"
		}
		explicit := pred.ExpiresAt.UTC()
		if explicit.Before(issuedAt) {
			return parsedReceipt{}, "expires_before_issued"
		}
		if explicit.After(maxExp) {
			return parsedReceipt{}, "ttl_exceeds_max"
		}
		expiresAt = explicit
	}
	if now.After(expiresAt) {
		return parsedReceipt{}, "receipt_expired"
	}

	claimEntries, claimErr := parseAIVSSClaimsField(pred.Claims)
	if claimErr != nil {
		return parsedReceipt{}, claimErr.Error()
	}

	out := parsedReceipt{
		receiptID: pred.ReceiptID,
		verdict:   pred.Verdict,
		proven:    pred.Proven,
	}
	for _, entry := range claimEntries {
		out.referencedMetrics = append(out.referencedMetrics, entry.Metric)
		if !isAllowedEvidenceClaim(entry.Metric, entry.Value, pred.Producer.Tool) {
			out.downgrades = append(out.downgrades, fmt.Sprintf("disallowed_claim:%s:%s_from_%s", entry.Metric, entry.Value, pred.Producer.Tool))
			continue
		}
		out.claims = append(out.claims, EvidenceClaim{
			Metric:        entry.Metric,
			ClaimedValue:  entry.Value,
			ReceiptDigest: receiptDigest,
			SubjectDigest: expectedSubjectDigest,
			IssuerKeyID:   verifiedKey.KeyID,
			IssuedAt:      issuedAt,
			ExpiresAt:     expiresAt,
		})
	}
	return out, ""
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

// ApplyEvidence enforces fail-closed receipt gating on mitigated claims in base:
//   - Mitigated values (LC:M, AP:C, CP:N, CP:S, ES:N, ES:M) are retained only if
//     backed by a matching verified EvidenceClaim; otherwise they degrade to X.
//   - Unknown X values may be resolved to a matching verified EvidenceClaim.
//   - Observed unmitigated values (LC:D/I, AP:L, CP:C, RH:D/P, ES:W) are never
//     downgraded by ambient receipts.
func ApplyEvidence(base Vector, claims []EvidenceClaim, resolverDowngrades []string) (Vector, []EvidenceClaim, []string) {
	downgrades := make([]string, 0, len(resolverDowngrades))
	for _, d := range resolverDowngrades {
		downgrades = append(downgrades, sanitizeSingleLineASCII(d, 256))
	}

	claimMap := make(map[string]EvidenceClaim, len(claims))
	poisoned := make(map[string]bool)
	var expectedSubject string
	mixedSubjects := false
	for _, c := range claims {
		if !isMitigatedValueRequiringProof(c.Metric, c.ClaimedValue) ||
			!sha512HexRe.MatchString(c.ReceiptDigest) ||
			!sha512HexRe.MatchString(c.SubjectDigest) ||
			!isStrictPrintableASCII(c.IssuerKeyID) ||
			c.IssuedAt.IsZero() || c.ExpiresAt.IsZero() || c.ExpiresAt.Before(c.IssuedAt) {
			continue
		}
		if expectedSubject == "" {
			expectedSubject = c.SubjectDigest
		} else if c.SubjectDigest != expectedSubject {
			mixedSubjects = true
			continue
		}
		if poisoned[c.Metric] {
			continue
		}
		if existing, ok := claimMap[c.Metric]; ok {
			if existing.ClaimedValue != c.ClaimedValue {
				delete(claimMap, c.Metric)
				poisoned[c.Metric] = true
				downgrades = append(downgrades, "conflicting_claim:"+c.Metric)
				continue
			}
			if c.IssuedAt.After(existing.IssuedAt) ||
				(c.IssuedAt.Equal(existing.IssuedAt) && c.ReceiptDigest < existing.ReceiptDigest) {
				claimMap[c.Metric] = c
			}
			continue
		}
		claimMap[c.Metric] = c
	}
	if mixedSubjects {
		clear(claimMap)
		downgrades = append(downgrades, "mixed_subject_digests")
	}

	out := base
	var used []EvidenceClaim

	applyOne := func(metric string, current string) string {
		if c, ok := claimMap[metric]; ok && c.ClaimedValue == current {
			used = append(used, c)
			return current
		}
		if current == "X" {
			if c, ok := claimMap[metric]; ok {
				used = append(used, c)
				return c.ClaimedValue
			}
			return current
		}
		if isMitigatedValueRequiringProof(metric, current) {
			downgrades = append(downgrades, fmt.Sprintf("unverified_claim:%s:%s", metric, current))
			return "X"
		}
		return current
	}

	out.LC = MetricLC(applyOne("LC", string(out.LC)))
	out.CP = MetricCP(applyOne("CP", string(out.CP)))
	out.AP = MetricAP(applyOne("AP", string(out.AP)))
	out.RH = MetricRH(applyOne("RH", string(out.RH)))
	out.ES = MetricES(applyOne("ES", string(out.ES)))
	return out, used, downgrades
}

// ScoreWithEvidence applies verified EvidenceClaims fail-closed and scores the
// resulting Vector, populating ScoreResult.Evidence and ScoreResult.Downgrades.
func ScoreWithEvidence(base Vector, claims []EvidenceClaim, resolverDowngrades []string) (ScoreResult, error) {
	if err := base.Validate(); err != nil {
		return ScoreResult{}, err
	}
	gated, used, downgrades := ApplyEvidence(base, claims, resolverDowngrades)
	res, err := Score(gated)
	if err != nil {
		return ScoreResult{}, err
	}
	res.Evidence = used
	res.Downgrades = downgrades
	return res, nil
}

// --- Confined filesystem & JSON hardening helpers ---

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
	defer root.Close()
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
	defer f.Close()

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
	defer root.Close()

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
	if _, err := rand.Read(randBuf); err != nil {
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
