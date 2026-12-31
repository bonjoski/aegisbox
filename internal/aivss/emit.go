package aivss

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var safeSARIFURIRe = regexp.MustCompile(`^[A-Za-z0-9._/@+\-]+$`)

const (
	// SARIFSchemaURI is the canonical SARIF 2.1.0 JSON schema URI.
	SARIFSchemaURI = "https://json.schemastore.org/sarif-2.1.0.json"
	// SARIFVersion is the emitted SARIF specification version.
	SARIFVersion = "2.1.0"
)

// EmitRecord is the stable JSON representation of a ScoreResult.
type EmitRecord struct {
	Vector                string          `json:"vector"`
	CVSSVector            string          `json:"cvss_vector"`
	AIVSSVector           string          `json:"aivss_vector"`
	CVSSScore             float64         `json:"cvss_score"`
	CVSSBand              string          `json:"cvss_band"`
	CVSSNomenclature      string          `json:"cvss_nomenclature"`
	LC                    MetricLC        `json:"lc"`
	CP                    MetricCP        `json:"cp"`
	AP                    MetricAP        `json:"ap"`
	RH                    MetricRH        `json:"rh"`
	ES                    MetricES        `json:"es"`
	EffectClass           EffectClass     `json:"effect_class"`
	EffectClassMin        EffectClass     `json:"effect_class_min"`
	EffectClassMax        EffectClass     `json:"effect_class_max"`
	TableCell             *float64        `json:"table_cell,omitempty"`
	Rule                  string          `json:"rule"`
	AgenticUplift         *int            `json:"agentic_uplift,omitempty"`
	UMin                  int             `json:"u_min"`
	UMax                  int             `json:"u_max"`
	AIVSSScore            float64         `json:"aivss_score"`
	AIVSSBand             string          `json:"aivss_band"`
	EvidenceIncomplete    bool            `json:"evidence_incomplete"`
	Provisional           bool            `json:"provisional"`
	ProvisionalClass      bool            `json:"provisional_class"`
	ProvisionalU          bool            `json:"provisional_u"`
	MinScore              float64         `json:"aivss_min"`
	MaxScore              float64         `json:"aivss_max"`
	XMetrics              []string        `json:"x_metrics,omitempty"`
	BoundaryAdjacentAIVSS *float64        `json:"boundary_adjacent_aivss,omitempty"`
	Evidence              []EvidenceClaim `json:"evidence,omitempty"`
	Downgrades            []string        `json:"downgrades,omitempty"`
	StrictPass            bool            `json:"strict_pass"`
}

// ToEmitRecord validates invariants on res against a fresh Score(res.Vector)
// evaluation and converts it to a sanitized EmitRecord.
func ToEmitRecord(res ScoreResult) (EmitRecord, error) {
	canonical, err := Score(res.Vector)
	if err != nil {
		return EmitRecord{}, err
	}
	if res.EffectClass != canonical.EffectClass ||
		res.EffectClassMin != canonical.EffectClassMin ||
		res.EffectClassMax != canonical.EffectClassMax ||
		res.Score != canonical.Score ||
		res.MinScore != canonical.MinScore ||
		res.MaxScore != canonical.MaxScore ||
		res.UMin != canonical.UMin ||
		res.UMax != canonical.UMax ||
		res.Provisional != canonical.Provisional ||
		res.ProvisionalClass != canonical.ProvisionalClass ||
		res.ProvisionalU != canonical.ProvisionalU ||
		res.Rule != canonical.Rule {
		return EmitRecord{}, fmt.Errorf("aivss: score result does not match canonical evaluation of vector")
	}
	if err = assertPostConditions(res, canonical.Vector.CVSSScore); err != nil {
		return EmitRecord{}, err
	}
	aivssLine, err := FormatAIVSSVector(canonical.Vector)
	if err != nil {
		return EmitRecord{}, err
	}
	var downgrades []string
	for _, d := range res.Downgrades {
		if clean := sanitizeSingleLineASCII(d, 256); clean != "" {
			downgrades = append(downgrades, clean)
		}
	}
	return EmitRecord{
		Vector:                canonical.VectorString,
		CVSSVector:            canonical.Vector.CVSSVector,
		AIVSSVector:           aivssLine,
		CVSSScore:             canonical.Vector.CVSSScore,
		CVSSBand:              canonical.CVSSBand,
		CVSSNomenclature:      canonical.CVSSNomenclature,
		LC:                    canonical.Vector.LC,
		CP:                    canonical.Vector.CP,
		AP:                    canonical.Vector.AP,
		RH:                    canonical.Vector.RH,
		ES:                    canonical.Vector.ES,
		EffectClass:           canonical.EffectClass,
		EffectClassMin:        canonical.EffectClassMin,
		EffectClassMax:        canonical.EffectClassMax,
		TableCell:             canonical.TableCell,
		Rule:                  canonical.Rule,
		AgenticUplift:         canonical.AgenticUplift,
		UMin:                  canonical.UMin,
		UMax:                  canonical.UMax,
		AIVSSScore:            canonical.Score,
		AIVSSBand:             canonical.AIVSSBand,
		EvidenceIncomplete:    canonical.EvidenceIncomplete,
		Provisional:           canonical.Provisional,
		ProvisionalClass:      canonical.ProvisionalClass,
		ProvisionalU:          canonical.ProvisionalU,
		MinScore:              canonical.MinScore,
		MaxScore:              canonical.MaxScore,
		XMetrics:              canonical.XMetrics,
		BoundaryAdjacentAIVSS: canonical.BoundaryAdjacentAIVSS,
		Evidence:              sanitizeEvidenceSlice(res.Evidence),
		Downgrades:            downgrades,
		StrictPass:            !canonical.Provisional,
	}, nil
}

// FormatSingleJSON serializes a single ScoreResult as deterministic JSON.
func FormatSingleJSON(res ScoreResult) ([]byte, error) {
	rec, err := ToEmitRecord(res)
	if err != nil {
		return nil, err
	}
	return marshalCleanJSON(rec)
}

// FormatJSON serializes a slice of ScoreResults as a deterministic JSON array.
func FormatJSON(results []ScoreResult) ([]byte, error) {
	out := make([]EmitRecord, 0, len(results))
	for _, r := range results {
		rec, err := ToEmitRecord(r)
		if err != nil {
			return nil, err
		}
		out = append(out, rec)
	}
	return marshalCleanJSON(out)
}

// SARIFOptions configures SARIF 2.1.0 tool metadata.
type SARIFOptions struct {
	ToolName       string
	ToolVersion    string
	InformationURI string
}

// SARIFItem binds finding metadata to a verified ScoreResult.
type SARIFItem struct {
	RuleID    string
	Message   string
	URI       string
	StartLine int
	Result    ScoreResult
}

type sarifLog struct {
	Schema  string         `json:"$schema"`
	Version string         `json:"version"`
	Runs    []sarifRunJSON `json:"runs"`
}

type sarifRunJSON struct {
	Tool    sarifToolJSON     `json:"tool"`
	Results []sarifResultJSON `json:"results"`
}

type sarifToolJSON struct {
	Driver sarifDriverJSON `json:"driver"`
}

type sarifDriverJSON struct {
	Name           string          `json:"name"`
	Version        string          `json:"version,omitempty"`
	InformationURI string          `json:"informationUri,omitempty"`
	Rules          []sarifRuleJSON `json:"rules"`
}

type sarifRuleJSON struct {
	ID                   string           `json:"id"`
	ShortDescription     sarifTextJSON    `json:"shortDescription"`
	DefaultConfiguration sarifRuleCfgJSON `json:"defaultConfiguration"`
	Properties           map[string]any   `json:"properties,omitempty"`
}

type sarifRuleCfgJSON struct {
	Level string `json:"level"`
}

type sarifTextJSON struct {
	Text string `json:"text"`
}

type sarifResultJSON struct {
	RuleID     string         `json:"ruleId"`
	Level      string         `json:"level"`
	Message    sarifTextJSON  `json:"message"`
	Locations  []sarifLocJSON `json:"locations,omitempty"`
	Properties map[string]any `json:"properties"`
}

type sarifLocJSON struct {
	PhysicalLocation sarifPhysLocJSON `json:"physicalLocation"`
}

type sarifPhysLocJSON struct {
	ArtifactLocation sarifArtifactJSON `json:"artifactLocation"`
	Region           *sarifRegionJSON  `json:"region,omitempty"`
}

type sarifArtifactJSON struct {
	URI string `json:"uri"`
}

type sarifRegionJSON struct {
	StartLine int `json:"startLine"`
}

// FormatSARIF emits a valid SARIF 2.1.0 document embedding canonical AIVSS v1.0
// dual-line vectors, Effect Class ranges, uplift ranges, provisional flags, and
// public receipt digests inside result.properties.
func FormatSARIF(items []SARIFItem, opts SARIFOptions) ([]byte, error) {
	toolName := sanitizeSingleLineASCII(opts.ToolName, 64)
	if toolName == "" {
		toolName = "aegisbox"
	}
	infoURI := sanitizeSingleLineASCII(opts.InformationURI, 256)
	if infoURI == "" {
		infoURI = "https://github.com/bonjoski/aegisbox"
	} else if !strings.HasPrefix(infoURI, "https://") {
		infoURI = "https://github.com/bonjoski/aegisbox"
	}
	toolVer := sanitizeSingleLineASCII(opts.ToolVersion, 64)

	ruleIdx := make(map[string]int)
	ruleMaxScore := make(map[string]float64)
	rules := make([]sarifRuleJSON, 0, len(items))
	results := make([]sarifResultJSON, 0, len(items))

	for _, item := range items {
		sr, err := buildSARIFRuleAndResult(item, ruleIdx, ruleMaxScore, &rules)
		if err != nil {
			return nil, err
		}
		results = append(results, sr)
	}

	doc := sarifLog{
		Schema:  SARIFSchemaURI,
		Version: SARIFVersion,
		Runs: []sarifRunJSON{
			{
				Tool: sarifToolJSON{
					Driver: sarifDriverJSON{
						Name:           toolName,
						Version:        toolVer,
						InformationURI: infoURI,
						Rules:          rules,
					},
				},
				Results: results,
			},
		},
	}
	return marshalCleanJSON(doc)
}

func buildSARIFRuleAndResult(item SARIFItem, ruleIdx map[string]int, ruleMaxScore map[string]float64, rules *[]sarifRuleJSON) (sarifResultJSON, error) {
	rec, err := ToEmitRecord(item.Result)
	if err != nil {
		return sarifResultJSON{}, err
	}
	ruleID := sanitizeSingleLineASCII(item.RuleID, 64)
	if ruleID == "" {
		ruleID = "AEGISBOX-AIVSS-001"
	}
	level := sarifLevel(rec)
	msg := sanitizeSingleLineASCII(item.Message, 512)
	if msg == "" {
		msg = fmt.Sprintf("AIVSS v1.0 score %.1f (%s) from CVSS %.1f (%s); provisional=%t",
			rec.AIVSSScore, rec.EffectClass, rec.CVSSScore, rec.CVSSBand, rec.Provisional)
	}

	if idx, exists := ruleIdx[ruleID]; !exists {
		ruleIdx[ruleID] = len(*rules)
		ruleMaxScore[ruleID] = rec.AIVSSScore
		*rules = append(*rules, sarifRuleJSON{
			ID:               ruleID,
			ShortDescription: sarifTextJSON{Text: "OWASP AIVSS v1.0 agentic vulnerability score"},
			DefaultConfiguration: sarifRuleCfgJSON{
				Level: level,
			},
			Properties: map[string]any{
				"security-severity": fmt.Sprintf("%.1f", rec.AIVSSScore),
			},
		})
	} else {
		if sarifLevelRank(level) > sarifLevelRank((*rules)[idx].DefaultConfiguration.Level) {
			(*rules)[idx].DefaultConfiguration.Level = level
		}
		if rec.AIVSSScore > ruleMaxScore[ruleID] {
			ruleMaxScore[ruleID] = rec.AIVSSScore
			(*rules)[idx].Properties["security-severity"] = fmt.Sprintf("%.1f", rec.AIVSSScore)
		}
	}

	props := map[string]any{
		"aivss_vector":           rec.Vector,
		"cvss_vector":            rec.CVSSVector,
		"aivss_extension_vector": rec.AIVSSVector,
		"cvss_score":             rec.CVSSScore,
		"cvss_band":              rec.CVSSBand,
		"cvss_nomenclature":      rec.CVSSNomenclature,
		"aivss_score":            rec.AIVSSScore,
		"aivss_band":             rec.AIVSSBand,
		"aivss_min":              rec.MinScore,
		"aivss_max":              rec.MaxScore,
		"effect_class":           rec.EffectClass,
		"effect_class_min":       rec.EffectClassMin,
		"effect_class_max":       rec.EffectClassMax,
		"u_min":                  rec.UMin,
		"u_max":                  rec.UMax,
		"rule":                   rec.Rule,
		"evidence_incomplete":    rec.EvidenceIncomplete,
		"provisional":            rec.Provisional,
		"provisional_class":      rec.ProvisionalClass,
		"provisional_u":          rec.ProvisionalU,
		"strict_pass":            rec.StrictPass,
		"security-severity":      fmt.Sprintf("%.1f", rec.AIVSSScore),
	}
	if rec.AgenticUplift != nil {
		props["agentic_uplift"] = *rec.AgenticUplift
	}
	if rec.TableCell != nil {
		props["table_cell"] = *rec.TableCell
	}
	if len(rec.XMetrics) > 0 {
		props["x_metrics"] = rec.XMetrics
	}
	if len(rec.Downgrades) > 0 {
		props["downgrades"] = rec.Downgrades
	}
	if len(rec.Evidence) > 0 {
		digests := make([]string, 0, len(rec.Evidence))
		for _, ev := range rec.Evidence {
			digests = append(digests, ev.ReceiptDigest)
		}
		props["evidence_receipt_digests"] = digests
	}

	sr := sarifResultJSON{
		RuleID:     ruleID,
		Level:      level,
		Message:    sarifTextJSON{Text: msg},
		Properties: props,
	}
	if cleanURI := sanitizeSARIFURI(item.URI); cleanURI != "" {
		phys := sarifPhysLocJSON{
			ArtifactLocation: sarifArtifactJSON{URI: cleanURI},
		}
		if item.StartLine > 0 {
			phys.Region = &sarifRegionJSON{StartLine: item.StartLine}
		}
		sr.Locations = []sarifLocJSON{{PhysicalLocation: phys}}
	}
	return sr, nil
}

func sarifLevel(rec EmitRecord) string {
	switch {
	case rec.AIVSSScore >= 7.0 || rec.EffectClass == EffectA2:
		return "error"
	case rec.Provisional || rec.AIVSSScore >= 4.0 || rec.EffectClass == EffectA1:
		return "warning"
	default:
		return "note"
	}
}

func sanitizeEvidenceSlice(in []EvidenceClaim) []EvidenceClaim {
	if len(in) == 0 {
		return nil
	}
	out := make([]EvidenceClaim, 0, len(in))
	for _, ev := range in {
		if !isValidMetricKeyValue(ev.Metric, ev.ClaimedValue) ||
			!sha512HexRe.MatchString(ev.ReceiptDigest) ||
			!sha512HexRe.MatchString(ev.SubjectDigest) ||
			!isStrictPrintableASCII(ev.IssuerKeyID) {
			continue
		}
		out = append(out, EvidenceClaim{
			Metric:        ev.Metric,
			ClaimedValue:  ev.ClaimedValue,
			ReceiptDigest: ev.ReceiptDigest,
			SubjectDigest: ev.SubjectDigest,
			IssuerKeyID:   ev.IssuerKeyID,
			IssuedAt:      ev.IssuedAt.UTC(),
			ExpiresAt:     ev.ExpiresAt.UTC(),
		})
	}
	return out
}

func sarifLevelRank(level string) int {
	switch level {
	case "error":
		return 3
	case "warning":
		return 2
	case "note":
		return 1
	default:
		return 0
	}
}

func sanitizeSARIFURI(raw string) string {
	s := sanitizeSingleLineASCII(raw, 256)
	if s == "" || !safeSARIFURIRe.MatchString(s) {
		return ""
	}
	clean := path.Clean(s)
	if clean == "." || clean == "" || strings.HasPrefix(clean, "/") || strings.HasPrefix(clean, "..") || strings.Contains(clean, "/../") {
		return ""
	}
	return clean
}

// sanitizeSingleLineASCII strips ANSI escape sequences and retains only
// printable ASCII (0x20..0x7E), flattening line breaks/tabs to spaces.
func sanitizeSingleLineASCII(s string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s) && b.Len() < maxLen; i++ {
		c := s[i]
		if c == 0x1b {
			i = skipANSISequence(s, i)
			continue
		}
		if c >= 0x20 && c <= 0x7e {
			b.WriteByte(c)
		} else if c == '\n' || c == '\r' || c == '\t' {
			b.WriteByte(' ')
		}
	}
	return strings.TrimSpace(b.String())
}

func skipANSISequence(s string, start int) int {
	if start+1 >= len(s) {
		return start
	}
	next := s[start+1]
	switch next {
	case '[': // CSI
		for j := start + 2; j < len(s); j++ {
			if s[j] >= 0x40 && s[j] <= 0x7e {
				return j
			}
		}
		return len(s) - 1
	case ']', 'P', 'X', '^', '_': // OSC / DCS / SOS / PM / APC
		for j := start + 2; j < len(s); j++ {
			if s[j] == 0x07 {
				return j
			}
			if s[j] == 0x1b && j+1 < len(s) && s[j+1] == '\\' {
				return j + 1
			}
		}
		return len(s) - 1
	default:
		return start + 1
	}
}

func marshalCleanJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
