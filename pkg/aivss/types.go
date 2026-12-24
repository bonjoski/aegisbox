package aivss

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"
)

const (
	// SpecVersion is the implemented OWASP AIVSS specification version.
	SpecVersion = "1.0"
	// VectorPrefix is the required prefix for AIVSS v1.0 extension vectors.
	VectorPrefix = "AIVSS:1.0"
	// CVSSPrefix is the required prefix for CVSS v4.0 base/threat/env vectors.
	CVSSPrefix = "CVSS:4.0"
)

// MetricLC represents Language-Mediated Control (LC).
type MetricLC string

const (
	LCDirect   MetricLC = "D"
	LCIndirect MetricLC = "I"
	LCMediated MetricLC = "M"
	LCNone     MetricLC = "N"
	LCUnknown  MetricLC = "X"
)

// Valid reports whether m is a defined OWASP AIVSS v1.0 LC value.
func (m MetricLC) Valid() bool {
	switch m {
	case LCDirect, LCIndirect, LCMediated, LCNone, LCUnknown:
		return true
	default:
		return false
	}
}

// MetricCP represents Context Persistence (CP).
type MetricCP string

const (
	CPCrossSession MetricCP = "C"
	CPSession      MetricCP = "S"
	CPNone         MetricCP = "N"
	CPUnknown      MetricCP = "X"
)

// Valid reports whether m is a defined OWASP AIVSS v1.0 CP value.
func (m MetricCP) Valid() bool {
	switch m {
	case CPCrossSession, CPSession, CPNone, CPUnknown:
		return true
	default:
		return false
	}
}

// MetricAP represents Agentic Control Propagation (AP).
type MetricAP string

const (
	APLateral   MetricAP = "L"
	APContained MetricAP = "C"
	APNone      MetricAP = "N"
	APUnknown   MetricAP = "X"
)

// Valid reports whether m is a defined OWASP AIVSS v1.0 AP value.
func (m MetricAP) Valid() bool {
	switch m {
	case APLateral, APContained, APNone, APUnknown:
		return true
	default:
		return false
	}
}

// MetricRH represents Reward Hacking (RH).
type MetricRH string

const (
	RHDirect  MetricRH = "D"
	RHProxy   MetricRH = "P"
	RHNone    MetricRH = "N"
	RHUnknown MetricRH = "X"
)

// Valid reports whether m is a defined OWASP AIVSS v1.0 RH value.
func (m MetricRH) Valid() bool {
	switch m {
	case RHDirect, RHProxy, RHNone, RHUnknown:
		return true
	default:
		return false
	}
}

// MetricES represents Extension Binding Surface (ES).
// ES enters Lookup Table U only and does not affect the Effect Class ladder.
type MetricES string

const (
	ESWide    MetricES = "W"
	ESManaged MetricES = "M"
	ESNone    MetricES = "N"
	ESUnknown MetricES = "X"
)

// Valid reports whether m is a defined OWASP AIVSS v1.0 ES value.
func (m MetricES) Valid() bool {
	switch m {
	case ESWide, ESManaged, ESNone, ESUnknown:
		return true
	default:
		return false
	}
}

// EffectClass represents the ordered non-arithmetic Agentic Effect Class.
type EffectClass string

const (
	EffectA2 EffectClass = "A2"
	EffectA1 EffectClass = "A1"
	EffectAX EffectClass = "AX"
	EffectA0 EffectClass = "A0"
)

// Valid reports whether c is a defined OWASP AIVSS v1.0 Effect Class.
func (c EffectClass) Valid() bool {
	switch c {
	case EffectA2, EffectA1, EffectAX, EffectA0:
		return true
	default:
		return false
	}
}

// Vector holds a CVSS v4.0 vector, its unchanged FIRST CVSS v4.0 score, and
// the five OWASP AIVSS v1.0 categorical agentic metrics.
type Vector struct {
	CVSSVector string
	CVSSScore  float64
	LC         MetricLC
	CP         MetricCP
	AP         MetricAP
	RH         MetricRH
	ES         MetricES
}

// Validate checks CVSSVector syntax, CVSSScore bounds, effective-impact
// consistency with 0.0, and all five agentic metric values fail-closed.
func (v Vector) Validate() error {
	metrics, err := ParseCVSSVector(v.CVSSVector)
	if err != nil {
		return err
	}
	cvssScore, err := validateCVSSScore(v.CVSSScore)
	if err != nil {
		return err
	}
	if err := validateEffectiveImpactScore(metrics, cvssScore); err != nil {
		return err
	}
	return validateAgenticMetrics(v.LC, v.CP, v.AP, v.RH, v.ES)
}

// AIVSSVector formats the canonical single-line AIVSS:1.0 extension vector.
func (v Vector) AIVSSVector() (string, error) {
	return FormatAIVSSVector(v)
}

// Format formats the canonical dual-line CVSS:4.0 + AIVSS:1.0 vector string.
func (v Vector) Format() (string, error) {
	return FormatDualVector(v)
}

// EvidenceClaim links an upgraded mitigation value (e.g., LC:M or AP:C)
// strictly to a verified BLPR-v1 DSSE receipt and subject digest.
type EvidenceClaim struct {
	Metric        string // "LC", "CP", "AP", "RH", "ES"
	ClaimedValue  string // e.g., "M" or "C"
	ReceiptDigest string // hex SHA-512 of verified DSSE envelope
	SubjectDigest string // hex SHA-512 of target binary/commit/workspace
	IssuerKeyID   string // pinned public key ID (ML-DSA-87 / Ed25519)
	IssuedAt      time.Time
	ExpiresAt     time.Time
}

// EvidenceResolver verifies BLPR-v1 DSSE receipts fail-closed.
// Any missing, expired, mismatched, or unverified claim degrades the metric
// to "X" (yielding provisional scoring) or its conservative unmitigated value.
type EvidenceResolver interface {
	Resolve(ctx context.Context, receiptDir string, expectedSubjectDigest string, now time.Time) ([]EvidenceClaim, error)
}

// ScoreResult contains the deterministic OWASP AIVSS v1.0 scoring output.
type ScoreResult struct {
	Vector                Vector
	VectorString          string // two-line: "CVSS:4.0/...\nAIVSS:1.0/..."
	EffectClass           EffectClass
	EffectClassMin        EffectClass
	EffectClassMax        EffectClass
	CVSSBand              string
	AIVSSBand             string
	CVSSNomenclature      string   // "CVSS-B" | "CVSS-BT" | "CVSS-BE" | "CVSS-BTE"
	TableCell             *float64 // nil for A0 and AX
	Rule                  string   // "cvss_score_unchanged" | "cell" | "cvss_score_floor"
	AgenticUplift         *int     // informative point U from Table U; nil when ProvisionalU is true
	UMin                  int
	UMax                  int
	Score                 float64 // guaranteed >= Vector.CVSSScore
	EvidenceIncomplete    bool    // true when any of LC, CP, AP, RH, or ES is X
	Provisional           bool    // true when EffectClass == AX or EffectClassMin != EffectClassMax
	ProvisionalClass      bool    // true when EffectClassMin != EffectClassMax
	ProvisionalU          bool    // true when UMin != UMax
	MinScore              float64 // Table AIVSS score at EffectClassMin (aivss_min)
	MaxScore              float64 // Table AIVSS score at EffectClassMax (aivss_max)
	XMetrics              []string
	BoundaryAdjacentAIVSS *float64
	Evidence              []EvidenceClaim
	Downgrades            []string // reasons claims failed closed (e.g., expired/unsigned)
}

func validateAgenticMetrics(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH, es MetricES) error {
	if err := validateClassifyingMetrics(lc, cp, ap, rh); err != nil {
		return err
	}
	if !es.Valid() {
		return fmt.Errorf("aivss: invalid ES metric value %q", es)
	}
	return nil
}

func validateClassifyingMetrics(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) error {
	if !lc.Valid() {
		return fmt.Errorf("aivss: invalid LC metric value %q", lc)
	}
	if !cp.Valid() {
		return fmt.Errorf("aivss: invalid CP metric value %q", cp)
	}
	if !ap.Valid() {
		return fmt.Errorf("aivss: invalid AP metric value %q", ap)
	}
	if !rh.Valid() {
		return fmt.Errorf("aivss: invalid RH metric value %q", rh)
	}
	return nil
}

const scoreTenthsEps = 1e-12

func validateCVSSScore(score float64) (float64, error) {
	if math.IsNaN(score) || math.IsInf(score, 0) {
		return 0, errors.New("aivss: cvss score must be finite")
	}
	if score < 0.0 || score > 10.0 {
		return 0, fmt.Errorf("aivss: cvss score must be in [0.0, 10.0], got %g", score)
	}
	tenths := math.Round(score * 10.0)
	if math.Abs(score*10.0-tenths) > scoreTenthsEps {
		return 0, fmt.Errorf("aivss: cvss score must be a tenth in [0.0, 10.0], got %g", score)
	}
	if tenths == 0 {
		return 0.0, nil // normalize -0.0 to +0.0
	}
	return tenths / 10.0, nil
}
