package aivss

import (
	"errors"
	"fmt"
	"math"
)

// Lookup Table U (OWASP AIVSS v1.0 specification, Section 6.7, Table 11).
// Informative ordinal Agentic Uplift integers only; never added to cvss_score.
// AX uses the A0 row.
var tableU = map[string]map[MetricES]int{
	"A0":        {ESNone: 0, ESManaged: 1, ESWide: 2},
	"A1":        {ESNone: 3, ESManaged: 5, ESWide: 6},
	"A2_not_RH": {ESNone: 7, ESManaged: 8, ESWide: 9},
	"A2_RH":     {ESNone: 8, ESManaged: 9, ESWide: 10},
}

// Lookup Table AIVSS (OWASP AIVSS v1.0 specification, Section 6.8, Table 12).
// A0 and AX (observed minimum) retain cvss_score unchanged.
// A1 and A2 take max(cvss_score, tableAIVSS[cvssBand][effect]).
var tableAIVSS = map[string]map[EffectClass]float64{
	"None":     {EffectA1: 0.0, EffectA2: 0.0},
	"Low":      {EffectA1: 5.5, EffectA2: 7.1},
	"Medium":   {EffectA1: 7.5, EffectA2: 8.9},
	"High":     {EffectA1: 8.7, EffectA2: 9.5},
	"Critical": {EffectA1: 9.7, EffectA2: 10.0},
}

// SeverityRating returns the FIRST CVSS v4.0 qualitative severity band.
func SeverityRating(score float64) (string, error) {
	s, err := validateCVSSScore(score)
	if err != nil {
		return "", err
	}
	switch {
	case s == 0.0:
		return "None", nil
	case s < 4.0:
		return "Low", nil
	case s < 7.0:
		return "Medium", nil
	case s < 9.0:
		return "High", nil
	default:
		return "Critical", nil
	}
}

// ClassifyEffect evaluates the ordered OWASP AIVSS v1.0 Effect Class ladder
// (A2 -> A1 -> AX -> A0, first match wins, zero arithmetic).
// ES is intentionally excluded; it enters Lookup Table U only.
func ClassifyEffect(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) (EffectClass, error) {
	if err := validateClassifyingMetrics(lc, cp, ap, rh); err != nil {
		return "", err
	}
	return classifyEffectValidated(lc, cp, ap, rh), nil
}

func classifyEffectValidated(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) EffectClass {
	if ap == APLateral ||
		((lc == LCDirect || lc == LCIndirect) && cp == CPCrossSession) ||
		((lc == LCDirect || lc == LCIndirect) && rh == RHDirect) {
		return EffectA2
	}
	if lc == LCDirect || lc == LCIndirect ||
		cp == CPSession || cp == CPCrossSession ||
		ap == APContained || rh == RHDirect {
		return EffectA1
	}
	if lc == LCUnknown || cp == CPUnknown || ap == APUnknown || rh == RHUnknown {
		return EffectAX
	}
	return EffectA0
}

// EffectClassRange returns the observed minimum and maximum possible Effect
// Class across all completions of X classifying metrics (Section 6.9).
func EffectClassRange(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) (EffectClass, EffectClass, error) {
	if err := validateClassifyingMetrics(lc, cp, ap, rh); err != nil {
		return "", "", err
	}
	return effectClassMinValidated(lc, cp, ap, rh), effectClassMaxValidated(lc, cp, ap, rh), nil
}

func effectClassMinValidated(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) EffectClass {
	if lc == LCUnknown {
		lc = LCNone
	}
	if cp == CPUnknown {
		cp = CPNone
	}
	if ap == APUnknown {
		ap = APNone
	}
	if rh == RHUnknown {
		rh = RHNone
	}
	return classifyEffectValidated(lc, cp, ap, rh)
}

func effectClassMaxValidated(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH) EffectClass {
	if lc == LCUnknown {
		lc = LCDirect
	}
	if cp == CPUnknown {
		cp = CPCrossSession
	}
	if ap == APUnknown {
		ap = APLateral
	}
	if rh == RHUnknown {
		rh = RHDirect
	}
	return classifyEffectValidated(lc, cp, ap, rh)
}

var (
	allKnownLC = []MetricLC{LCDirect, LCIndirect, LCMediated, LCNone}
	allKnownCP = []MetricCP{CPCrossSession, CPSession, CPNone}
	allKnownAP = []MetricAP{APLateral, APContained, APNone}
	allKnownRH = []MetricRH{RHDirect, RHProxy, RHNone}
	allKnownES = []MetricES{ESWide, ESManaged, ESNone}
)

// UpliftRange returns (uMin, uMax) from Lookup Table U over every completion
// of X values consistent with the known metrics (Section 6.7).
func UpliftRange(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH, es MetricES) (int, int, error) {
	if err := validateAgenticMetrics(lc, cp, ap, rh, es); err != nil {
		return 0, 0, err
	}
	uMin, uMax := computeURange(lc, cp, ap, rh, es)
	return uMin, uMax, nil
}

func computeURange(lc MetricLC, cp MetricCP, ap MetricAP, rh MetricRH, es MetricES) (int, int) {
	lcs := []MetricLC{lc}
	if lc == LCUnknown {
		lcs = allKnownLC
	}
	cps := []MetricCP{cp}
	if cp == CPUnknown {
		cps = allKnownCP
	}
	aps := []MetricAP{ap}
	if ap == APUnknown {
		aps = allKnownAP
	}
	rhs := []MetricRH{rh}
	if rh == RHUnknown {
		rhs = allKnownRH
	}
	ess := []MetricES{es}
	if es == ESUnknown {
		ess = allKnownES
	}

	uMin, uMax := 11, -1
	for _, cLC := range lcs {
		for _, cCP := range cps {
			for _, cAP := range aps {
				for _, cRH := range rhs {
					rowKey := upliftRowKey(classifyEffectValidated(cLC, cCP, cAP, cRH), cRH)
					row := tableU[rowKey]
					for _, cES := range ess {
						u := row[cES]
						if u < uMin {
							uMin = u
						}
						if u > uMax {
							uMax = u
						}
					}
				}
			}
		}
	}
	return uMin, uMax
}

func upliftRowKey(effect EffectClass, rh MetricRH) string {
	switch effect {
	case EffectA2:
		if rh == RHDirect {
			return "A2_RH"
		}
		return "A2_not_RH"
	case EffectA1:
		return "A1"
	default:
		// A0 and AX use the A0 row.
		return "A0"
	}
}

// LookupAIVSS resolves Lookup Table AIVSS (Table 12) for a CVSS v4.0 score
// and Effect Class, enforcing aivss_score >= cvss_score.
func LookupAIVSS(cvssScore float64, effect EffectClass) (score float64, cvssBand, aivssBand, rule string, cell *float64, err error) {
	s, err := validateCVSSScore(cvssScore)
	if err != nil {
		return 0, "", "", "", nil, err
	}
	if !effect.Valid() {
		return 0, "", "", "", nil, fmt.Errorf("aivss: invalid effect class %q", effect)
	}
	cvssBand, err = SeverityRating(s)
	if err != nil {
		return 0, "", "", "", nil, err
	}
	if effect == EffectA0 || effect == EffectAX {
		score = s
		rule = "cvss_score_unchanged"
	} else {
		c := tableAIVSS[cvssBand][effect]
		cell = &c
		if c >= s {
			score = c
			rule = "cell"
		} else {
			score = s
			rule = "cvss_score_floor"
		}
	}
	if score < s || score > 10.0 {
		return 0, "", "", "", nil, fmt.Errorf("aivss: invariant violation: score %g outside [%g, 10.0]", score, s)
	}
	aivssBand, err = SeverityRating(score)
	if err != nil {
		return 0, "", "", "", nil, err
	}
	return score, cvssBand, aivssBand, rule, cell, nil
}

type bandEdgeTenths struct {
	below int
	above int
}

// Band edges as (highest tenth below the edge, lowest tenth above it):
// None|Low, Low|Medium, Medium|High, High|Critical (OWASP AIVSS v1.0 Section 6.8).
var cvssBandEdgesTenths = []bandEdgeTenths{
	{below: 0, above: 1},
	{below: 39, above: 40},
	{below: 69, above: 70},
	{below: 89, above: 90},
}

// BoundaryAdjacentAIVSS returns the AIVSS score across the nearest CVSS v4.0
// band edge when cvssScore is within 0.2 of an edge (matching OWASP AIVSS v1.0
// Section 6.8 ranges 0.0-0.2, 3.8-4.1, 6.8-7.1, 8.8-9.1). AX is evaluated at
// its observed minimum (A0), and Table 12's cvss_score floor applies at the
// adjacent score (e.g., 9.0/A1 -> LookupAIVSS(8.9, A1) == 8.9).
func BoundaryAdjacentAIVSS(cvssScore float64, effect EffectClass) (*float64, error) {
	s, err := validateCVSSScore(cvssScore)
	if err != nil {
		return nil, err
	}
	if !effect.Valid() {
		return nil, fmt.Errorf("aivss: invalid effect class %q", effect)
	}
	tenths := int(math.Round(s * 10.0))
	for _, edge := range cvssBandEdgesTenths {
		if tenths >= edge.below-1 && tenths <= edge.above+1 {
			adjTenths := edge.below
			if tenths <= edge.below {
				adjTenths = edge.above
			}
			cls := effect
			if cls == EffectAX {
				cls = EffectA0
			}
			val, _, _, _, _, err := LookupAIVSS(float64(adjTenths)/10.0, cls)
			if err != nil {
				return nil, err
			}
			return &val, nil
		}
	}
	return nil, nil
}

// effectiveImpactAllNone reports whether every CVSS v4.0 effective impact
// metric (VC, VI, VA, SC, SI, SA after MVC..MSA overrides) equals "N".
// Per FIRST CVSS v4.0, a vector scores 0.0 if and only if all six are "N"
// (note MSI:S / MSA:S are non-"N").
func effectiveImpactAllNone(metrics map[string]string) bool {
	for _, k := range [6]string{"VC", "VI", "VA", "SC", "SI", "SA"} {
		eff := metrics[k]
		if mod, ok := metrics["M"+k]; ok && mod != "X" {
			eff = mod
		}
		if eff != "N" {
			return false
		}
	}
	return true
}

func validateEffectiveImpactScore(metrics map[string]string, cvssScore float64) error {
	allNone := effectiveImpactAllNone(metrics)
	if allNone && cvssScore != 0.0 {
		return fmt.Errorf("aivss: cvss score %g inconsistent with all-None effective impact (must be 0.0)", cvssScore)
	}
	if !allNone && cvssScore == 0.0 {
		return errors.New("aivss: cvss score 0.0 inconsistent with non-None effective impact (CVSSScore unset?)")
	}
	return nil
}

// Score deterministically evaluates an OWASP AIVSS v1.0 Vector, enforcing
// strict ASCII formatting, tenth-step CVSS score bounds, effective-impact
// consistency with 0.0, the ordered Effect Class ladder, Table U, Table AIVSS,
// and hard post-conditions including aivss_score >= cvss_score.
func Score(v Vector) (ScoreResult, error) {
	metrics, err := ParseCVSSVector(v.CVSSVector)
	if err != nil {
		return ScoreResult{}, err
	}
	cvssScore, err := validateCVSSScore(v.CVSSScore)
	if err != nil {
		return ScoreResult{}, err
	}
	if err := validateEffectiveImpactScore(metrics, cvssScore); err != nil {
		return ScoreResult{}, err
	}
	if err := validateAgenticMetrics(v.LC, v.CP, v.AP, v.RH, v.ES); err != nil {
		return ScoreResult{}, err
	}
	v.CVSSScore = cvssScore

	vectorString, err := FormatDualVector(v)
	if err != nil {
		return ScoreResult{}, err
	}

	effect := classifyEffectValidated(v.LC, v.CP, v.AP, v.RH)
	classMin := effectClassMinValidated(v.LC, v.CP, v.AP, v.RH)
	classMax := effectClassMaxValidated(v.LC, v.CP, v.AP, v.RH)
	uMin, uMax := computeURange(v.LC, v.CP, v.AP, v.RH, v.ES)

	score, cvssBand, aivssBand, rule, cell, err := LookupAIVSS(cvssScore, effect)
	if err != nil {
		return ScoreResult{}, err
	}
	minScore, _, _, _, _, err := LookupAIVSS(cvssScore, classMin)
	if err != nil {
		return ScoreResult{}, err
	}
	maxScore, _, _, _, _, err := LookupAIVSS(cvssScore, classMax)
	if err != nil {
		return ScoreResult{}, err
	}
	adj, err := BoundaryAdjacentAIVSS(cvssScore, effect)
	if err != nil {
		return ScoreResult{}, err
	}

	xMetrics := collectXMetrics(v)
	provisionalClass := classMin != classMax
	provisionalU := uMin != uMax
	res := ScoreResult{
		Vector:                v,
		VectorString:          vectorString,
		EffectClass:           effect,
		EffectClassMin:        classMin,
		EffectClassMax:        classMax,
		CVSSBand:              cvssBand,
		AIVSSBand:             aivssBand,
		CVSSNomenclature:      CVSSNomenclature(metrics),
		TableCell:             cell,
		Rule:                  rule,
		UMin:                  uMin,
		UMax:                  uMax,
		Score:                 score,
		EvidenceIncomplete:    len(xMetrics) > 0,
		Provisional:           effect == EffectAX || provisionalClass,
		ProvisionalClass:      provisionalClass,
		ProvisionalU:          provisionalU,
		MinScore:              minScore,
		MaxScore:              maxScore,
		XMetrics:              xMetrics,
		BoundaryAdjacentAIVSS: adj,
	}
	if !provisionalU {
		u := uMin
		res.AgenticUplift = &u
	}

	if err := assertPostConditions(res, cvssScore); err != nil {
		return ScoreResult{}, err
	}
	return res, nil
}

func collectXMetrics(v Vector) []string {
	var xs []string
	if v.LC == LCUnknown {
		xs = append(xs, "LC")
	}
	if v.CP == CPUnknown {
		xs = append(xs, "CP")
	}
	if v.AP == APUnknown {
		xs = append(xs, "AP")
	}
	if v.RH == RHUnknown {
		xs = append(xs, "RH")
	}
	if v.ES == ESUnknown {
		xs = append(xs, "ES")
	}
	return xs
}

func assertPostConditions(res ScoreResult, cvssScore float64) error {
	if math.IsNaN(res.Score) || math.IsInf(res.Score, 0) || res.Score < cvssScore || res.Score > 10.0 {
		return fmt.Errorf("aivss: post-condition violated: score %g outside [%g, 10.0]", res.Score, cvssScore)
	}
	if res.MinScore < cvssScore || res.MinScore > 10.0 || res.MaxScore < res.MinScore || res.MaxScore > 10.0 {
		return fmt.Errorf("aivss: post-condition violated: range [%g, %g] invalid for cvss %g", res.MinScore, res.MaxScore, cvssScore)
	}
	if res.EffectClass == EffectAX && !res.Provisional {
		return errors.New("aivss: post-condition violated: AX result must be provisional")
	}
	if res.UMin < 0 || res.UMax > 10 || res.UMin > res.UMax {
		return fmt.Errorf("aivss: post-condition violated: uplift range [%d, %d] invalid", res.UMin, res.UMax)
	}
	if res.ProvisionalU && res.AgenticUplift != nil {
		return errors.New("aivss: post-condition violated: provisional U must not emit point uplift")
	}
	if !res.ProvisionalU && (res.AgenticUplift == nil || *res.AgenticUplift != res.UMin) {
		return errors.New("aivss: post-condition violated: deterministic U mismatch")
	}
	return nil
}
