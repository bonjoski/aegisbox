package aivss

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const (
	maxCVSSVectorLen  = 512
	maxAIVSSVectorLen = 64
	maxDualVectorLen  = maxCVSSVectorLen + 1 + maxAIVSSVectorLen
	mandatoryBaseCnt  = 11
)

type cvssMetricSpec struct {
	key    string
	index  int
	values []string
}

var cvssMetricSpecs = []cvssMetricSpec{
	// Base metrics (0..10, all mandatory, exact FIRST CVSS v4.0 order).
	{key: "AV", index: 0, values: []string{"N", "A", "L", "P"}},
	{key: "AC", index: 1, values: []string{"L", "H"}},
	{key: "AT", index: 2, values: []string{"N", "P"}},
	{key: "PR", index: 3, values: []string{"N", "L", "H"}},
	{key: "UI", index: 4, values: []string{"N", "P", "A"}},
	{key: "VC", index: 5, values: []string{"H", "L", "N"}},
	{key: "VI", index: 6, values: []string{"H", "L", "N"}},
	{key: "VA", index: 7, values: []string{"H", "L", "N"}},
	{key: "SC", index: 8, values: []string{"H", "L", "N"}},
	{key: "SI", index: 9, values: []string{"H", "L", "N"}},
	{key: "SA", index: 10, values: []string{"H", "L", "N"}},
	// Threat metric (11).
	{key: "E", index: 11, values: []string{"X", "A", "P", "U"}},
	// Environmental requirement metrics (12..14).
	{key: "CR", index: 12, values: []string{"X", "H", "M", "L"}},
	{key: "IR", index: 13, values: []string{"X", "H", "M", "L"}},
	{key: "AR", index: 14, values: []string{"X", "H", "M", "L"}},
	// Modified base metrics (15..25).
	{key: "MAV", index: 15, values: []string{"X", "N", "A", "L", "P"}},
	{key: "MAC", index: 16, values: []string{"X", "L", "H"}},
	{key: "MAT", index: 17, values: []string{"X", "N", "P"}},
	{key: "MPR", index: 18, values: []string{"X", "N", "L", "H"}},
	{key: "MUI", index: 19, values: []string{"X", "N", "P", "A"}},
	{key: "MVC", index: 20, values: []string{"X", "H", "L", "N"}},
	{key: "MVI", index: 21, values: []string{"X", "H", "L", "N"}},
	{key: "MVA", index: 22, values: []string{"X", "H", "L", "N"}},
	{key: "MSC", index: 23, values: []string{"X", "H", "L", "N"}},
	{key: "MSI", index: 24, values: []string{"X", "S", "H", "L", "N"}},
	{key: "MSA", index: 25, values: []string{"X", "S", "H", "L", "N"}},
	// Supplemental metrics (26..31).
	{key: "S", index: 26, values: []string{"X", "N", "P"}},
	{key: "AU", index: 27, values: []string{"X", "N", "Y"}},
	{key: "R", index: 28, values: []string{"X", "A", "U", "I"}},
	{key: "V", index: 29, values: []string{"X", "D", "C"}},
	{key: "RE", index: 30, values: []string{"X", "L", "M", "H"}},
	{key: "U", index: 31, values: []string{"X", "Clear", "Green", "Amber", "Red"}},
}

var cvssMetricByKey = func() map[string]cvssMetricSpec {
	m := make(map[string]cvssMetricSpec, len(cvssMetricSpecs))
	for _, spec := range cvssMetricSpecs {
		m[spec.key] = spec
	}
	return m
}()

var aivssMetricOrder = [5]string{"LC", "CP", "AP", "RH", "ES"}

var aivssMetricValues = map[string][]string{
	"LC": {"D", "I", "M", "N", "X"},
	"CP": {"C", "S", "N", "X"},
	"AP": {"L", "C", "N", "X"},
	"RH": {"D", "P", "N", "X"},
	"ES": {"W", "M", "N", "X"},
}

// isStrictPrintableASCII accepts only non-whitespace printable ASCII (0x21..0x7E).
// This fails closed on CR, LF, spaces, tabs, NUL, DEL, ANSI escapes, C0/C1
// control bytes, and every non-ASCII UTF-8 sequence (including Unicode Cf/bidi).
func isStrictPrintableASCII(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		b := s[i]
		if b < 0x21 || b > 0x7e {
			return false
		}
	}
	return true
}

func splitMetricSegment(seg string) (string, string, error) {
	idx := strings.IndexByte(seg, ':')
	if idx <= 0 || idx >= len(seg)-1 {
		return "", "", fmt.Errorf("aivss: malformed metric segment %q", seg)
	}
	val := seg[idx+1:]
	if strings.IndexByte(val, ':') >= 0 {
		return "", "", fmt.Errorf("aivss: malformed metric segment %q", seg)
	}
	return seg[:idx], val, nil
}

// ParseCVSSVector strictly parses and validates a single-line CVSS:4.0 vector.
func ParseCVSSVector(s string) (map[string]string, error) {
	if len(s) == 0 || len(s) > maxCVSSVectorLen {
		return nil, fmt.Errorf("aivss: cvss vector length %d out of bounds [1, %d]", len(s), maxCVSSVectorLen)
	}
	if !isStrictPrintableASCII(s) {
		return nil, errors.New("aivss: cvss vector contains disallowed control, whitespace, or non-ASCII byte")
	}
	parts := strings.Split(s, "/")
	if parts[0] != CVSSPrefix {
		return nil, fmt.Errorf("aivss: cvss vector must begin with %q", CVSSPrefix)
	}
	if len(parts)-1 < mandatoryBaseCnt {
		return nil, fmt.Errorf("aivss: cvss vector missing mandatory base metrics (got %d segments)", len(parts)-1)
	}

	metrics := make(map[string]string, len(parts)-1)
	prevIdx := -1
	for _, seg := range parts[1:] {
		key, val, err := splitMetricSegment(seg)
		if err != nil {
			return nil, err
		}
		if isEmbeddedAIVSSKey(key) {
			return nil, fmt.Errorf("aivss: metric %q must be in a separate %s vector line", key, VectorPrefix)
		}
		spec, ok := cvssMetricByKey[key]
		if !ok {
			return nil, fmt.Errorf("aivss: unknown CVSS v4.0 metric %q", key)
		}
		if _, dup := metrics[key]; dup {
			return nil, fmt.Errorf("aivss: duplicate CVSS v4.0 metric %q", key)
		}
		if spec.index < prevIdx {
			return nil, fmt.Errorf("aivss: CVSS v4.0 metric %q is out of order", key)
		}
		if !slices.Contains(spec.values, val) {
			return nil, fmt.Errorf("aivss: illegal value %q for CVSS v4.0 metric %q", val, key)
		}
		metrics[key] = val
		prevIdx = spec.index
	}

	for i := 0; i < mandatoryBaseCnt; i++ {
		req := cvssMetricSpecs[i].key
		if _, ok := metrics[req]; !ok {
			return nil, fmt.Errorf("aivss: missing mandatory CVSS v4.0 base metric %q", req)
		}
	}
	return metrics, nil
}

// isEmbeddedAIVSSKey flags AIVSS and legacy draft metric keys embedded inside
// a CVSS v4.0 vector. "U" is excluded because it is a valid CVSS v4.0
// supplemental metric (whose allowlist rejects numeric uplift values).
func isEmbeddedAIVSSKey(key string) bool {
	switch key {
	case "LC", "CP", "AP", "RH", "ES", "EQ", "SR", "EX", "PT", "CA", "TD":
		return true
	default:
		return false
	}
}

// CVSSNomenclature returns the FIRST metric-group nomenclature label for a
// validated CVSS v4.0 metric map.
func CVSSNomenclature(metrics map[string]string) string {
	threat := false
	if e, ok := metrics["E"]; ok && e != "X" {
		threat = true
	}
	env := false
	for i := 12; i <= 25; i++ {
		if val, ok := metrics[cvssMetricSpecs[i].key]; ok && val != "X" {
			env = true
			break
		}
	}
	switch {
	case threat && env:
		return "CVSS-BTE"
	case threat:
		return "CVSS-BT"
	case env:
		return "CVSS-BE"
	default:
		return "CVSS-B"
	}
}

// ParseAIVSSVector strictly parses a single-line AIVSS:1.0 extension vector
// ("AIVSS:1.0/LC:.../CP:.../AP:.../RH:.../ES:...").
func ParseAIVSSVector(s string) (Vector, error) {
	if len(s) == 0 || len(s) > maxAIVSSVectorLen {
		return Vector{}, fmt.Errorf("aivss: extension vector length %d out of bounds [1, %d]", len(s), maxAIVSSVectorLen)
	}
	if !isStrictPrintableASCII(s) {
		return Vector{}, errors.New("aivss: extension vector contains disallowed control, whitespace, or non-ASCII byte")
	}
	parts := strings.Split(s, "/")
	if parts[0] != VectorPrefix {
		return Vector{}, fmt.Errorf("aivss: extension vector must begin with %q", VectorPrefix)
	}

	found := make(map[string]string, len(aivssMetricOrder))
	for _, seg := range parts[1:] {
		key, val, err := splitMetricSegment(seg)
		if err != nil {
			return Vector{}, err
		}
		switch key {
		case "EX", "PT", "CA", "TD":
			return Vector{}, fmt.Errorf("aivss: legacy draft metric %q is not permitted in %s", key, VectorPrefix)
		case "SR":
			return Vector{}, fmt.Errorf("aivss: legacy metric %q was replaced by RH in %s", key, VectorPrefix)
		case "EQ", "U":
			return Vector{}, fmt.Errorf("aivss: derived field %q is not permitted in %s vector", key, VectorPrefix)
		}
		allowed, ok := aivssMetricValues[key]
		if !ok {
			return Vector{}, fmt.Errorf("aivss: unknown metric %q", key)
		}
		if _, dup := found[key]; dup {
			return Vector{}, fmt.Errorf("aivss: duplicate metric %q", key)
		}
		expectedIdx := len(found)
		if expectedIdx >= len(aivssMetricOrder) || key != aivssMetricOrder[expectedIdx] {
			return Vector{}, fmt.Errorf("aivss: metric %q is out of order; expected %q", key, aivssMetricOrder[expectedIdx])
		}
		if !slices.Contains(allowed, val) {
			return Vector{}, fmt.Errorf("aivss: illegal value %q for metric %q", val, key)
		}
		found[key] = val
	}

	if len(found) != len(aivssMetricOrder) {
		return Vector{}, fmt.Errorf("aivss: extension vector missing required metrics (expected LC/CP/AP/RH/ES, got %d)", len(found))
	}
	return Vector{
		LC: MetricLC(found["LC"]),
		CP: MetricCP(found["CP"]),
		AP: MetricAP(found["AP"]),
		RH: MetricRH(found["RH"]),
		ES: MetricES(found["ES"]),
	}, nil
}

// ParseDualVector strictly parses the canonical two-line vector representation:
//
//	CVSS:4.0/...
//	AIVSS:1.0/LC:.../CP:.../AP:.../RH:.../ES:...
//
// It requires exactly one LF (0x0A) separator, zero CR bytes, zero leading or
// trailing whitespace, zero control chars, and zero non-ASCII bytes.
// CVSSScore is left at 0 for the caller to populate before calling Score;
// Score rejects 0.0 for any vector with non-None effective impact metrics.
func ParseDualVector(s string) (Vector, error) {
	if len(s) == 0 || len(s) > maxDualVectorLen {
		return Vector{}, fmt.Errorf("aivss: dual vector length %d out of bounds [1, %d]", len(s), maxDualVectorLen)
	}
	nl := strings.IndexByte(s, '\n')
	if nl <= 0 || nl >= len(s)-1 {
		return Vector{}, errors.New("aivss: dual vector must contain exactly two lines separated by LF")
	}
	if strings.IndexByte(s[nl+1:], '\n') >= 0 {
		return Vector{}, errors.New("aivss: dual vector must not contain extra LF characters")
	}
	cvssLine := s[:nl]
	aivssLine := s[nl+1:]

	if _, err := ParseCVSSVector(cvssLine); err != nil {
		return Vector{}, err
	}
	vec, err := ParseAIVSSVector(aivssLine)
	if err != nil {
		return Vector{}, err
	}
	vec.CVSSVector = cvssLine
	return vec, nil
}

// FormatAIVSSVector validates and formats the canonical single-line AIVSS:1.0
// extension vector.
func FormatAIVSSVector(v Vector) (string, error) {
	if err := validateAgenticMetrics(v.LC, v.CP, v.AP, v.RH, v.ES); err != nil {
		return "", err
	}
	return fmt.Sprintf("%s/LC:%s/CP:%s/AP:%s/RH:%s/ES:%s", VectorPrefix, v.LC, v.CP, v.AP, v.RH, v.ES), nil
}

// FormatDualVector validates v.CVSSVector and the five agentic metrics and
// formats the canonical dual-line vector string.
func FormatDualVector(v Vector) (string, error) {
	if _, err := ParseCVSSVector(v.CVSSVector); err != nil {
		return "", err
	}
	aivssLine, err := FormatAIVSSVector(v)
	if err != nil {
		return "", err
	}
	return v.CVSSVector + "\n" + aivssLine, nil
}
