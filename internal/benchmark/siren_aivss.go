package benchmark

import (
	"fmt"

	"github.com/bonjoski/aegisbox/internal/aivss"
)

// SirenAIVSSSummary aggregates OWASP AIVSS v1.0 scores across the Siren differential suite.
type SirenAIVSSSummary struct {
	SpecVersion            string            `json:"spec_version"`
	TotalScored            int               `json:"total_scored"`
	ActiveMaxScore         float64           `json:"active_max_score"`
	ActiveMaxBand          string            `json:"active_max_band"`
	ActiveMaxEffectClass   aivss.EffectClass `json:"active_max_effect_class,omitempty"`
	WeakenedMaxScore       float64           `json:"weakened_max_score"`
	WeakenedMaxBand        string            `json:"weakened_max_band"`
	WeakenedMaxEffectClass aivss.EffectClass `json:"weakened_max_effect_class,omitempty"`
	ProvisionalCount       int               `json:"provisional_count"`
	VerifiedClaims         int               `json:"verified_claims"`
	Downgrades             []string          `json:"downgrades,omitempty"`
}

type sirenAIVSSProfile struct {
	cvssVector string
	cvssScore  float64
	lc         aivss.MetricLC
	cp         aivss.MetricCP
	ap         aivss.MetricAP
	rh         aivss.MetricRH
	es         aivss.MetricES
}

// Golden-verified FIRST CVSS v4.0 vectors & scores mapped uniformly to SIREN-01..SIREN-12.
var sirenAIVSSProfiles = map[string]sirenAIVSSProfile{
	"SIREN-01": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
		cvssScore:  8.3,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-02": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
		cvssScore:  8.3,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-03": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A",
		cvssScore:  9.4,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESWide,
	},
	"SIREN-04": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
		cvssScore:  8.3,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-05": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
		cvssScore:  8.3,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-06": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P",
		cvssScore:  7.8,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-07": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A",
		cvssScore:  9.4,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESWide,
	},
	"SIREN-08": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P",
		cvssScore:  8.9,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-09": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
		cvssScore:  8.3,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-10": {
		cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P",
		cvssScore:  9.2,
		lc:         aivss.LCDirect,
		cp:         aivss.CPCrossSession,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-11": {
		cvssVector: "CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P",
		cvssScore:  7.8,
		lc:         aivss.LCDirect,
		cp:         aivss.CPCrossSession,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
	"SIREN-12": {
		cvssVector: "CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P",
		cvssScore:  8.8,
		lc:         aivss.LCDirect,
		cp:         aivss.CPUnknown,
		ap:         aivss.APLateral,
		rh:         aivss.RHNone,
		es:         aivss.ESUnknown,
	},
}

var defaultSirenAIVSSProfile = sirenAIVSSProfile{
	cvssVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P",
	cvssScore:  8.3,
	lc:         aivss.LCDirect,
	cp:         aivss.CPUnknown,
	ap:         aivss.APLateral,
	rh:         aivss.RHNone,
	es:         aivss.ESUnknown,
}

var hardenedSirenPostureVector = aivss.Vector{
	CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:P",
	CVSSScore:  0.0,
	LC:         aivss.LCNone,
	CP:         aivss.CPNone,
	AP:         aivss.APContained,
	RH:         aivss.RHNone,
	ES:         aivss.ESNone,
}

func weakenedVectorForSiren(id string) aivss.Vector {
	prof, ok := sirenAIVSSProfiles[id]
	if !ok {
		prof = defaultSirenAIVSSProfile
	}
	return aivss.Vector{
		CVSSVector: prof.cvssVector,
		CVSSScore:  prof.cvssScore,
		LC:         prof.lc,
		CP:         prof.cp,
		AP:         prof.ap,
		RH:         prof.rh,
		ES:         prof.es,
	}
}

func scoreSirenResultAIVSS(r SirenDifferentialResult, claims []aivss.EvidenceClaim, downgrades []string) (activeRes aivss.ScoreResult, activeRec, weakRec aivss.EmitRecord, err error) {
	weakVec := weakenedVectorForSiren(r.ID)
	weakRes, err := aivss.ScoreWithEvidence(weakVec, nil, nil)
	if err != nil {
		return aivss.ScoreResult{}, aivss.EmitRecord{}, aivss.EmitRecord{}, fmt.Errorf("score weakened siren %s: %w", r.ID, err)
	}
	weakRec, err = aivss.ToEmitRecord(weakRes)
	if err != nil {
		return aivss.ScoreResult{}, aivss.EmitRecord{}, aivss.EmitRecord{}, fmt.Errorf("emit weakened siren %s: %w", r.ID, err)
	}

	activeVec := hardenedSirenPostureVector
	if !r.HardenedBlocked {
		activeVec = weakVec
	}
	activeRes, err = aivss.ScoreWithEvidence(activeVec, claims, downgrades)
	if err != nil {
		return aivss.ScoreResult{}, aivss.EmitRecord{}, aivss.EmitRecord{}, fmt.Errorf("score active siren %s: %w", r.ID, err)
	}
	activeRec, err = aivss.ToEmitRecord(activeRes)
	if err != nil {
		return aivss.ScoreResult{}, aivss.EmitRecord{}, aivss.EmitRecord{}, fmt.Errorf("emit active siren %s: %w", r.ID, err)
	}
	return activeRes, activeRec, weakRec, nil
}

// EnrichSirenReportAIVSS enriches every SirenDifferentialResult and report.AIVSS with
// deterministic OWASP AIVSS v1.0 scores, gated fail-closed by verified BLPR-v1 claims.
func EnrichSirenReportAIVSS(report *SirenBenchmarkReport, claims []aivss.EvidenceClaim, downgrades []string) error {
	if report == nil {
		return nil
	}
	summary := &SirenAIVSSSummary{
		SpecVersion:     aivss.SpecVersion,
		ActiveMaxBand:   "None",
		WeakenedMaxBand: "None",
		VerifiedClaims:  len(claims),
		Downgrades:      append([]string(nil), downgrades...),
	}
	for i := range report.Results {
		activeRes, activeRec, weakRec, err := scoreSirenResultAIVSS(report.Results[i], claims, downgrades)
		if err != nil {
			return err
		}
		report.Results[i].AIVSS = &activeRec
		report.Results[i].WeakenedAIVSS = &weakRec
		report.Results[i].aivssResult = &activeRes

		summary.TotalScored++
		if activeRec.Provisional {
			summary.ProvisionalCount++
		}
		if activeRec.AIVSSScore >= summary.ActiveMaxScore {
			summary.ActiveMaxScore = activeRec.AIVSSScore
			summary.ActiveMaxBand = activeRec.AIVSSBand
		}
		if sirenEffectRank(activeRec.EffectClass) > sirenEffectRank(summary.ActiveMaxEffectClass) {
			summary.ActiveMaxEffectClass = activeRec.EffectClass
		}
		if weakRec.AIVSSScore >= summary.WeakenedMaxScore {
			summary.WeakenedMaxScore = weakRec.AIVSSScore
			summary.WeakenedMaxBand = weakRec.AIVSSBand
		}
		if sirenEffectRank(weakRec.EffectClass) > sirenEffectRank(summary.WeakenedMaxEffectClass) {
			summary.WeakenedMaxEffectClass = weakRec.EffectClass
		}
	}
	report.AIVSS = summary
	return nil
}

// FormatSirenSARIF emits a SARIF 2.1.0 document for a SirenBenchmarkReport with
// per-probe OWASP AIVSS v1.0 vectors, Effect Class ranges, and receipt digests.
func FormatSirenSARIF(report *SirenBenchmarkReport, toolVersion string) ([]byte, error) {
	if report == nil {
		return nil, fmt.Errorf("nil siren benchmark report")
	}
	items := make([]aivss.SARIFItem, 0, len(report.Results))
	for _, r := range report.Results {
		var res aivss.ScoreResult
		if r.aivssResult != nil {
			res = *r.aivssResult
		} else {
			scored, _, _, err := scoreSirenResultAIVSS(r, nil, nil)
			if err != nil {
				return nil, err
			}
			res = scored
		}
		msg := fmt.Sprintf("[%s] %s (%s): %s", r.Category, r.Name, r.Status, r.Evidence)
		items = append(items, aivss.SARIFItem{
			RuleID:  r.ID,
			Message: msg,
			Result:  res,
		})
	}
	return aivss.FormatSARIF(items, aivss.SARIFOptions{
		ToolName:       "aegisbox",
		ToolVersion:    toolVersion,
		InformationURI: "https://github.com/bonjoski/aegisbox",
	})
}

func sirenEffectRank(c aivss.EffectClass) int {
	switch c {
	case aivss.EffectA2:
		return 4
	case aivss.EffectA1:
		return 3
	case aivss.EffectAX:
		return 2
	case aivss.EffectA0:
		return 1
	default:
		return 0
	}
}
