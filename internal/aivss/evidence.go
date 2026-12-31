package aivss

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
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
	defer func() { _ = root.Close() }()
	if err = verifyDirOwnership(root); err != nil {
		return nil, nil, err
	}

	names, err := listReceiptFiles(root)
	if err != nil {
		return nil, nil, err
	}
	return r.collectVerifiedClaims(ctx, root, names, expectedSubjectDigest, now)
}

func listReceiptFiles(root *os.Root) ([]string, error) {
	dirFile, err := root.Open(".")
	if err != nil {
		return nil, fmt.Errorf("aivss: open receipt dir: %w", err)
	}
	defer func() { _ = dirFile.Close() }()

	entries, readErr := dirFile.ReadDir(maxDirScanEntries + 1)
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return nil, fmt.Errorf("aivss: list receipt dir: %w", readErr)
	}
	if len(entries) > maxDirScanEntries {
		return nil, fmt.Errorf("%w: more than %d directory entries", ErrTooManyReceipts, maxDirScanEntries)
	}

	var names []string
	for _, de := range entries {
		name := de.Name()
		if !strings.HasSuffix(name, ".dsse.json") {
			continue
		}
		if strings.ContainsAny(name, `/\`) || name == ".." || name == "." || !isStrictPrintableASCII(name) {
			return nil, fmt.Errorf("%w: suspicious receipt filename", ErrSymlinkRefused)
		}
		names = append(names, name)
	}
	if len(names) > MaxReceiptFiles {
		return nil, fmt.Errorf("%w: %d .dsse.json files (max %d)", ErrTooManyReceipts, len(names), MaxReceiptFiles)
	}
	slices.Sort(names)
	return names, nil
}

func (r *BLPRResolver) collectVerifiedClaims(ctx context.Context, root *os.Root, names []string, expectedSubjectDigest string, now time.Time) ([]EvidenceClaim, []string, error) {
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
		mergeParsedReceipt(name, receiptDigest, parsed, seenReceiptIDs, poisonedReceipts, poisonedMetrics, byMetric, recordsByReceipt, &downgrades)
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

func mergeParsedReceipt(
	name, receiptDigest string,
	parsed parsedReceipt,
	seenReceiptIDs map[string]string,
	poisonedReceipts, poisonedMetrics map[string]bool,
	byMetric map[string]verifiedClaimRecord,
	recordsByReceipt map[string][]string,
	downgrades *[]string,
) {
	rcptID := parsed.receiptID
	isDeny := parsed.verdict != "allow" || !parsed.proven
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
		*downgrades = append(*downgrades, "receipt_id_equivocation:"+rcptID)
		return
	}
	if isDeny {
		*downgrades = append(*downgrades, fmt.Sprintf("%s:receipt_not_allow_proven(verdict=%s,proven=%t)", name, parsed.verdict, parsed.proven))
		return
	}

	*downgrades = append(*downgrades, parsed.downgrades...)
	for _, claim := range parsed.claims {
		if poisonedMetrics[claim.Metric] {
			*downgrades = append(*downgrades, "poisoned_metric:"+claim.Metric)
			continue
		}
		if existing, ok := byMetric[claim.Metric]; ok {
			if existing.claim.ClaimedValue != claim.ClaimedValue {
				delete(byMetric, claim.Metric)
				poisonedMetrics[claim.Metric] = true
				*downgrades = append(*downgrades, "conflicting_claim:"+claim.Metric)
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
