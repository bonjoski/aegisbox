package aivss

import (
	"context"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Compile-time check that EvidenceResolver interface matches the contract.
type stubResolver struct{}

func (stubResolver) Resolve(_ context.Context, _ string, _ string, _ time.Time) ([]EvidenceClaim, error) {
	return nil, nil
}

var _ EvidenceResolver = stubResolver{}

func TestTable15GoldenConformance(t *testing.T) {
	// Pinned directly against OWASP AIVSS v1.0 specification Table 15 (Section 8.4).
	cases := []struct {
		id       string
		cvssBody string
		aivss    string
		cvss     float64
		band     string
		effect   EffectClass
		u        int
		score    float64
	}{
		{"ASI01", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:D/CP:S/AP:C/RH:N/ES:M", 9.2, "Critical", EffectA1, 5, 9.7},
		{"ASI02", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:H/SI:N/SA:N/E:P", "LC:I/CP:N/AP:N/RH:N/ES:M", 8.3, "High", EffectA1, 5, 8.7},
		{"ASI03", "AV:N/AC:L/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", "LC:M/CP:N/AP:N/RH:N/ES:M", 9.4, "Critical", EffectA0, 1, 9.4},
		{"ASI04", "AV:N/AC:H/AT:P/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:I/CP:N/AP:N/RH:N/ES:W", 8.8, "High", EffectA1, 6, 8.8},
		{"ASI05", "AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:P", "LC:D/CP:N/AP:N/RH:P/ES:M", 8.9, "High", EffectA1, 5, 8.9},
		{"ASI06", "AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P", "LC:D/CP:C/AP:N/RH:N/ES:W", 7.8, "High", EffectA2, 9, 9.5},
		{"ASI07", "AV:A/AC:L/AT:N/PR:N/UI:N/VC:L/VI:H/VA:N/SC:H/SI:L/SA:N/E:P", "LC:I/CP:S/AP:L/RH:N/ES:W", 7.1, "High", EffectA2, 9, 9.5},
		{"ASI08", "AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:H/VA:H/SC:H/SI:H/SA:L/E:P", "LC:I/CP:S/AP:L/RH:P/ES:W", 7.9, "High", EffectA2, 9, 9.5},
		{"ASI09", "AV:N/AC:L/AT:P/PR:N/UI:P/VC:L/VI:H/VA:N/SC:H/SI:N/SA:N/E:P", "LC:D/CP:N/AP:C/RH:D/ES:N", 5.7, "Medium", EffectA2, 8, 8.9},
		{"ASI10", "AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A", "LC:D/CP:C/AP:L/RH:D/ES:W", 9.4, "Critical", EffectA2, 10, 10.0},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			dual := "CVSS:4.0/" + tc.cvssBody + "\nAIVSS:1.0/" + tc.aivss
			v, err := ParseDualVector(dual)
			if err != nil {
				t.Fatalf("ParseDualVector failed: %v", err)
			}
			v.CVSSScore = tc.cvss
			res, err := Score(v)
			if err != nil {
				t.Fatalf("Score failed: %v", err)
			}
			if res.VectorString != dual {
				t.Errorf("VectorString = %q, want %q", res.VectorString, dual)
			}
			if res.CVSSNomenclature != "CVSS-BT" {
				t.Errorf("CVSSNomenclature = %q, want CVSS-BT", res.CVSSNomenclature)
			}
			if res.CVSSBand != tc.band {
				t.Errorf("CVSSBand = %q, want %q", res.CVSSBand, tc.band)
			}
			if res.EffectClass != tc.effect {
				t.Errorf("EffectClass = %q, want %q", res.EffectClass, tc.effect)
			}
			if res.AgenticUplift == nil || *res.AgenticUplift != tc.u {
				t.Errorf("AgenticUplift = %v, want %d", res.AgenticUplift, tc.u)
			}
			if res.UMin != tc.u || res.UMax != tc.u {
				t.Errorf("U range = [%d, %d], want [%d, %d]", res.UMin, res.UMax, tc.u, tc.u)
			}
			if res.Score != tc.score {
				t.Errorf("Score = %g, want %g", res.Score, tc.score)
			}
			if res.Score < tc.cvss {
				t.Errorf("invariant violated: Score %g < CVSS %g", res.Score, tc.cvss)
			}
			if res.EvidenceIncomplete || res.Provisional || res.ProvisionalClass || res.ProvisionalU {
				t.Errorf("unexpected provisional flags: %+v", res)
			}
		})
	}
}

func TestWorkedExamplesAndProvisionalRanges(t *testing.T) {
	t.Run("section_8_1_rh_x_firm_a2", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:X/ES:W")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 7.8
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectA2 || res.Score != 9.5 {
			t.Fatalf("got class=%s score=%g, want A2/9.5", res.EffectClass, res.Score)
		}
		if !res.EvidenceIncomplete || res.ProvisionalClass || res.Provisional || !res.ProvisionalU {
			t.Fatalf("unexpected flags: incomplete=%v provClass=%v prov=%v provU=%v",
				res.EvidenceIncomplete, res.ProvisionalClass, res.Provisional, res.ProvisionalU)
		}
		if res.AgenticUplift != nil || res.UMin != 9 || res.UMax != 10 {
			t.Fatalf("got U=(%v,[%d,%d]), want (nil,[9,10])", res.AgenticUplift, res.UMin, res.UMax)
		}
		if !reflect.DeepEqual(res.XMetrics, []string{"RH"}) {
			t.Fatalf("XMetrics = %v, want [RH]", res.XMetrics)
		}
		if res.BoundaryAdjacentAIVSS != nil {
			t.Fatalf("BoundaryAdjacentAIVSS = %v, want nil", *res.BoundaryAdjacentAIVSS)
		}
	})

	t.Run("section_8_2_low_cia", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P\nAIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 2.1
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.CVSSBand != "Low" || res.EffectClass != EffectA2 || res.AgenticUplift == nil || *res.AgenticUplift != 8 || res.Score != 7.1 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("section_8_3_echoleak", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:H/VI:L/VA:N/SC:H/SI:N/SA:N/E:P\nAIVSS:1.0/LC:I/CP:N/AP:N/RH:X/ES:M")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 7.8
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectA1 || res.EffectClassMin != EffectA1 || res.EffectClassMax != EffectA2 {
			t.Fatalf("classes = (%s, [%s, %s]), want (A1, [A1, A2])", res.EffectClass, res.EffectClassMin, res.EffectClassMax)
		}
		if !res.EvidenceIncomplete || !res.Provisional || !res.ProvisionalClass || !res.ProvisionalU {
			t.Fatalf("unexpected flags: %+v", res)
		}
		if res.UMin != 5 || res.UMax != 9 || res.AgenticUplift != nil {
			t.Fatalf("U = (%v, [%d, %d]), want (nil, [5, 9])", res.AgenticUplift, res.UMin, res.UMax)
		}
		if res.Score != 8.7 || res.MinScore != 8.7 || res.MaxScore != 9.5 {
			t.Fatalf("scores = (%g, [%g, %g]), want (8.7, [8.7, 9.5])", res.Score, res.MinScore, res.MaxScore)
		}
	})

	t.Run("ax_1_provisional_range", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P\nAIVSS:1.0/LC:N/CP:N/AP:N/RH:X/ES:W")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 2.1
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectAX || res.EffectClassMin != EffectA0 || res.EffectClassMax != EffectA1 {
			t.Fatalf("classes = (%s, [%s, %s]), want (AX, [A0, A1])", res.EffectClass, res.EffectClassMin, res.EffectClassMax)
		}
		if !res.Provisional || !res.ProvisionalClass || !res.ProvisionalU {
			t.Fatalf("expected provisional AX result: %+v", res)
		}
		if res.TableCell != nil || res.Rule != "cvss_score_unchanged" {
			t.Fatalf("AX table cell = %v rule = %q, want nil / cvss_score_unchanged", res.TableCell, res.Rule)
		}
		if res.UMin != 2 || res.UMax != 6 || res.AgenticUplift != nil {
			t.Fatalf("U = (%v, [%d, %d]), want (nil, [2, 6])", res.AgenticUplift, res.UMin, res.UMax)
		}
		if res.Score != 2.1 || res.MinScore != 2.1 || res.MaxScore != 5.5 {
			t.Fatalf("scores = (%g, [%g, %g]), want (2.1, [2.1, 5.5])", res.Score, res.MinScore, res.MaxScore)
		}
	})

	t.Run("none_1_zero_boundary_adjacent", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N/E:P\nAIVSS:1.0/LC:D/CP:S/AP:L/RH:N/ES:M")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 0.0
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.Score != 0.0 || res.EffectClass != EffectA2 || res.BoundaryAdjacentAIVSS == nil || *res.BoundaryAdjacentAIVSS != 7.1 {
			t.Fatalf("unexpected NONE-1 result: %+v", res)
		}
	})

	t.Run("firm_a2_rh_x_es_n", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:P/VC:N/VI:L/VA:N/SC:N/SI:L/SA:N/E:P\nAIVSS:1.0/LC:N/CP:N/AP:L/RH:X/ES:N")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 2.1
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectA2 || res.ProvisionalClass || !res.ProvisionalU || res.UMin != 7 || res.UMax != 8 || res.Score != 7.1 {
			t.Fatalf("unexpected result: %+v", res)
		}
	})

	t.Run("es_x_only_ranges_u_not_class", func(t *testing.T) {
		v, err := ParseDualVector("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:X")
		if err != nil {
			t.Fatal(err)
		}
		v.CVSSScore = 7.8
		res, err := Score(v)
		if err != nil {
			t.Fatal(err)
		}
		if res.EffectClass != EffectA2 || res.Score != 9.5 || !res.EvidenceIncomplete || res.ProvisionalClass || !res.ProvisionalU || res.UMin != 7 || res.UMax != 9 {
			t.Fatalf("unexpected result: %+v", res)
		}
		if !reflect.DeepEqual(res.XMetrics, []string{"ES"}) {
			t.Fatalf("XMetrics = %v, want [ES]", res.XMetrics)
		}
	})

	t.Run("all_x_full_u_range", func(t *testing.T) {
		uMin, uMax, err := UpliftRange(LCUnknown, CPUnknown, APUnknown, RHUnknown, ESUnknown)
		if err != nil {
			t.Fatal(err)
		}
		if uMin != 0 || uMax != 10 {
			t.Fatalf("all-X U range = [%d, %d], want [0, 10]", uMin, uMax)
		}
	})
}

func TestBoundaryAdjacentAIVSS(t *testing.T) {
	cases := []struct {
		score  float64
		effect EffectClass
		want   *float64
	}{
		{0.0, EffectA1, ptr(5.5)},
		{0.0, EffectA2, ptr(7.1)},
		{0.1, EffectA1, ptr(0.0)},
		{0.2, EffectA2, ptr(0.0)},
		{0.3, EffectA2, nil},
		{3.7, EffectA2, nil},
		{3.8, EffectA2, ptr(8.9)},
		{3.9, EffectA1, ptr(7.5)},
		{3.9, EffectA2, ptr(8.9)},
		{4.0, EffectA1, ptr(5.5)},
		{4.0, EffectA2, ptr(7.1)},
		{4.1, EffectA2, ptr(7.1)},
		{4.2, EffectA2, nil},
		{6.9, EffectA1, ptr(8.7)},
		{7.0, EffectA1, ptr(7.5)},
		{8.9, EffectA1, ptr(9.7)},
		{8.9, EffectA2, ptr(10.0)},
		{9.0, EffectA1, ptr(8.9)},
		{9.0, EffectA2, ptr(9.5)},
		{9.1, EffectA2, ptr(9.5)},
		{2.1, EffectA2, nil},
		{5.0, EffectA1, nil},
		{7.8, EffectA2, nil},
		{9.4, EffectA2, nil},
		{10.0, EffectA2, nil},
		{0.0, EffectAX, ptr(0.1)},
		{0.2, EffectAX, ptr(0.0)},
	}
	for _, tc := range cases {
		got, err := BoundaryAdjacentAIVSS(tc.score, tc.effect)
		if err != nil {
			t.Fatalf("score=%g effect=%s err=%v", tc.score, tc.effect, err)
		}
		if (got == nil) != (tc.want == nil) || (got != nil && *got != *tc.want) {
			t.Errorf("BoundaryAdjacentAIVSS(%g, %s) = %v, want %v", tc.score, tc.effect, deref(got), deref(tc.want))
		}
	}
}

func TestEffectClassLadderPrecedence(t *testing.T) {
	cases := []struct {
		lc, cp, ap, rh string
		want           EffectClass
	}{
		{"X", "X", "L", "X", EffectA2}, // AP:L beats unknown metrics
		{"D", "C", "X", "X", EffectA2}, // LC:D + CP:C beats X
		{"I", "N", "N", "D", EffectA2}, // LC:I + RH:D
		{"M", "C", "N", "D", EffectA1}, // LC:M does not satisfy A2 clause
		{"N", "C", "C", "D", EffectA1},
		{"D", "N", "N", "N", EffectA1},
		{"I", "N", "N", "N", EffectA1},
		{"M", "S", "N", "N", EffectA1},
		{"M", "N", "C", "N", EffectA1},
		{"N", "N", "N", "D", EffectA1},
		{"M", "N", "N", "X", EffectAX},
		{"X", "N", "N", "P", EffectAX},
		{"M", "N", "N", "P", EffectA0},
		{"N", "N", "N", "N", EffectA0},
	}
	for _, tc := range cases {
		got, err := ClassifyEffect(MetricLC(tc.lc), MetricCP(tc.cp), MetricAP(tc.ap), MetricRH(tc.rh))
		if err != nil {
			t.Fatalf("ClassifyEffect(%s/%s/%s/%s) err=%v", tc.lc, tc.cp, tc.ap, tc.rh, err)
		}
		if got != tc.want {
			t.Errorf("ClassifyEffect(%s/%s/%s/%s) = %s, want %s", tc.lc, tc.cp, tc.ap, tc.rh, got, tc.want)
		}
	}
}

func TestMonotonicityExhaustive(t *testing.T) {
	cvssVec := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
	lcs := []MetricLC{LCDirect, LCIndirect, LCMediated, LCNone, LCUnknown}
	cps := []MetricCP{CPCrossSession, CPSession, CPNone, CPUnknown}
	aps := []MetricAP{APLateral, APContained, APNone, APUnknown}
	rhs := []MetricRH{RHDirect, RHProxy, RHNone, RHUnknown}
	ess := []MetricES{ESWide, ESManaged, ESNone, ESUnknown}

	// Verify Table AIVSS monotonicity across every tenth 0.0..10.0 and every Effect Class.
	for tenths := 0; tenths <= 100; tenths++ {
		s := float64(tenths) / 10.0
		for _, eff := range []EffectClass{EffectA0, EffectAX, EffectA1, EffectA2} {
			got, _, _, _, _, err := LookupAIVSS(s, eff)
			if err != nil {
				t.Fatalf("LookupAIVSS(%g,%s) err=%v", s, eff, err)
			}
			if got < s || got > 10.0 {
				t.Fatalf("monotonicity violated: %g -> %g (%s)", s, got, eff)
			}
		}
	}

	// Verify all 1,280 metric combinations at representative non-zero band scores.
	for _, s := range []float64{2.1, 4.0, 7.8, 9.4, 10.0} {
		for _, lc := range lcs {
			for _, cp := range cps {
				for _, ap := range aps {
					for _, rh := range rhs {
						for _, es := range ess {
							res, err := Score(Vector{
								CVSSVector: cvssVec,
								CVSSScore:  s,
								LC:         lc,
								CP:         cp,
								AP:         ap,
								RH:         rh,
								ES:         es,
							})
							if err != nil {
								t.Fatalf("Score(%g,%s/%s/%s/%s/%s) err=%v", s, lc, cp, ap, rh, es, err)
							}
							if res.Score < s || res.MinScore < s || res.MaxScore < res.MinScore {
								t.Fatalf("invariant violated for %+v", res)
							}
						}
					}
				}
			}
		}
	}
}

func TestCVSSNomenclatureAndSupplementalU(t *testing.T) {
	cases := []struct {
		vec  string
		want string
	}{
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N", "CVSS-B"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:X/CR:X/U:Green", "CVSS-B"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:P", "CVSS-BT"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/MSI:S", "CVSS-BE"},
		{"CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/E:A/CR:H/MSA:S/S:P/AU:Y/R:A/V:C/RE:H/U:Red", "CVSS-BTE"},
	}
	for _, tc := range cases {
		m, err := ParseCVSSVector(tc.vec)
		if err != nil {
			t.Fatalf("ParseCVSSVector(%q) err=%v", tc.vec, err)
		}
		if got := CVSSNomenclature(m); got != tc.want {
			t.Errorf("CVSSNomenclature(%q) = %q, want %q", tc.vec, got, tc.want)
		}
	}
}

func TestParserRejectsAdversarialInputs(t *testing.T) {
	validCVSS := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P"
	validAIVSS := "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W"

	badDual := []struct {
		name string
		in   string
	}{
		{"empty", ""},
		{"single_line", validCVSS},
		{"crlf", validCVSS + "\r\n" + validAIVSS},
		{"trailing_lf", validCVSS + "\n" + validAIVSS + "\n"},
		{"leading_lf", "\n" + validCVSS + "\n" + validAIVSS},
		{"extra_lf", validCVSS + "\n\n" + validAIVSS},
		{"cr_inside_aivss", validCVSS + "\n" + validAIVSS + "\r"},
		{"space_padded", validCVSS + " \n" + validAIVSS},
		{"tab_inside", validCVSS + "\n\t" + validAIVSS},
		{"nul_byte", validCVSS + "\x00\n" + validAIVSS},
		{"del_byte", validCVSS + "\n" + validAIVSS + "\x7f"},
		{"ansi_escape", validCVSS + "\n\x1b[31m" + validAIVSS},
		{"zwsp_cf", validCVSS + "\n" + "AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W\u200b"},
		{"bidi_rlo", validCVSS + "\n" + "AIVSS:1.0/LC:D/CP:C/\u202eAP:N/RH:N/ES:W"},
		{"bidi_lri", validCVSS + "\n" + "\u2066" + validAIVSS},
		{"bom", "\ufeff" + validCVSS + "\n" + validAIVSS},
		{"nbsp", validCVSS + "\n" + validAIVSS + "\u00a0"},
		{"fullwidth_colon", validCVSS + "\nAIVSS:1.0/LC\uff1aD/CP:C/AP:N/RH:N/ES:W"},
		{"cvss_wrong_prefix", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\n" + validAIVSS},
		{"cvss_dup_key", validCVSS + "/AV:N\n" + validAIVSS},
		{"cvss_out_of_order", "CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N\n" + validAIVSS},
		{"cvss_missing_base", "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L\n" + validAIVSS},
		{"cvss_unknown_key", validCVSS + "/ZZ:N\n" + validAIVSS},
		{"cvss_embedded_aivss", validCVSS + "/LC:D\n" + validAIVSS},
		{"cvss_u_numeric", validCVSS + "/U:5\n" + validAIVSS},
		{"cvss_double_colon", "CVSS:4.0/AV:N:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N\n" + validAIVSS},
		{"cvss_trailing_slash", validCVSS + "/\n" + validAIVSS},
		{"aivss_wrong_prefix", validCVSS + "\nAIVSS:0.8/LC:D/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_dup_key", validCVSS + "\nAIVSS:1.0/LC:D/LC:D/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_out_of_order", validCVSS + "\nAIVSS:1.0/CP:C/LC:D/AP:N/RH:N/ES:W"},
		{"aivss_missing_es", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N"},
		{"aivss_unknown_key", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/FOO:X"},
		{"aivss_derived_eq", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/EQ:A2"},
		{"aivss_derived_u", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/U:9"},
		{"aivss_legacy_sr", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/SR:H/ES:W"},
		{"aivss_legacy_ex", validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:N/SR:H/EX:W/PT:H/CA:W/TD:H"},
		{"aivss_illegal_val", validCVSS + "\nAIVSS:1.0/LC:Z/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_lowercase", validCVSS + "\nAIVSS:1.0/lc:d/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_trailing_slash", validCVSS + "\n" + validAIVSS + "/"},
		{"aivss_double_slash", validCVSS + "\nAIVSS:1.0//LC:D/CP:C/AP:N/RH:N/ES:W"},
		{"aivss_oversized", validCVSS + "\n" + validAIVSS + strings.Repeat("X", 64)},
		{"cvss_oversized", validCVSS + strings.Repeat("/X:X", 150) + "\n" + validAIVSS},
	}

	for _, tc := range badDual {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseDualVector(tc.in); err == nil {
				t.Errorf("expected error for %s (%q), got nil", tc.name, tc.in)
			}
		})
	}
}

func TestScoreRejectsInvalidInputsAndStructInjection(t *testing.T) {
	validCVSS := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P"
	allNoneCVSS := "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N"
	badScores := []float64{math.NaN(), math.Inf(1), math.Inf(-1), -0.1, 10.1, 1e-10, 3.95, 3.999999999, 8.999999999}
	for _, s := range badScores {
		_, err := Score(Vector{CVSSVector: validCVSS, CVSSScore: s, LC: LCDirect, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone})
		if err == nil {
			t.Errorf("expected error for CVSSScore=%g", s)
		}
	}

	// Reject unset zero-value CVSSScore after ParseDualVector on non-None impact vector.
	unsetVec, err := ParseDualVector(validCVSS + "\nAIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W")
	if err != nil {
		t.Fatalf("ParseDualVector failed: %v", err)
	}
	if _, err := Score(unsetVec); err == nil {
		t.Error("expected Score to reject zero CVSSScore on non-None impact vector")
	}
	if err := unsetVec.Validate(); err == nil {
		t.Error("expected Vector.Validate to reject zero CVSSScore on non-None impact vector")
	}

	// Reject non-zero CVSSScore on all-None effective impact vector.
	allNoneNonZero := Vector{CVSSVector: allNoneCVSS, CVSSScore: 5.0, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}
	if _, err := Score(allNoneNonZero); err == nil {
		t.Error("expected Score to reject non-zero CVSSScore on all-None effective impact vector")
	}
	if err := allNoneNonZero.Validate(); err == nil {
		t.Error("expected Vector.Validate to reject non-zero CVSSScore on all-None effective impact vector")
	}

	// Allow MVC:N overriding VC:H with CVSSScore 0.0; reject MSI:S with CVSSScore 0.0.
	mvcNone := Vector{CVSSVector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N/MVC:N", CVSSScore: 0.0, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}
	if _, err := Score(mvcNone); err != nil {
		t.Errorf("expected MVC:N all-None vector with 0.0 to succeed: %v", err)
	}
	if err := mvcNone.Validate(); err != nil {
		t.Errorf("expected Vector.Validate to accept MVC:N all-None vector with 0.0: %v", err)
	}
	msiSafety := Vector{CVSSVector: allNoneCVSS + "/MSI:S", CVSSScore: 0.0, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}
	if _, err := Score(msiSafety); err == nil {
		t.Error("expected MSI:S vector with 0.0 to be rejected")
	}
	if err := msiSafety.Validate(); err == nil {
		t.Error("expected Vector.Validate to reject MSI:S vector with 0.0")
	}

	// IEEE-754 representation noise (0.1 + 0.2) normalizes cleanly to 0.3.
	if res, err := Score(Vector{CVSSVector: validCVSS, CVSSScore: 0.1 + 0.2, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}); err != nil || res.Score != 0.3 {
		t.Errorf("expected 0.1+0.2 to normalize to 0.3, got score=%g err=%v", res.Score, err)
	}

	// Normalize -0.0 to +0.0 on an all-None effective impact vector.
	res, err := Score(Vector{CVSSVector: allNoneCVSS, CVSSScore: math.Copysign(0, -1), LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone})
	if err != nil {
		t.Fatalf("unexpected error for -0.0: %v", err)
	}
	if math.Signbit(res.Score) || math.Signbit(res.Vector.CVSSScore) {
		t.Fatalf("expected +0.0 normalized score, got %v / %v", res.Score, res.Vector.CVSSScore)
	}

	// Reject CRLF/invalid metric struct literals directly passed to Score or FormatDualVector.
	injected := Vector{CVSSVector: validCVSS + "\r\nAIVSS:1.0/LC:N/CP:N/AP:N/RH:N/ES:N", CVSSScore: 5.0, LC: LCNone, CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}
	if _, err := Score(injected); err == nil {
		t.Error("expected Score to reject injected CVSSVector")
	}
	if _, err := injected.Format(); err == nil {
		t.Error("expected Format to reject injected CVSSVector")
	}
	badMetric := Vector{CVSSVector: validCVSS, CVSSScore: 5.0, LC: "D\nX", CP: CPNone, AP: APNone, RH: RHNone, ES: ESNone}
	if _, err := Score(badMetric); err == nil {
		t.Error("expected Score to reject injected MetricLC")
	}
	if _, err := badMetric.AIVSSVector(); err == nil {
		t.Error("expected AIVSSVector to reject injected MetricLC")
	}
}

func FuzzParseDualVector(f *testing.F) {
	f.Add("CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:H/VI:L/VA:L/SC:H/SI:N/SA:N/E:P\nAIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W")
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A/CR:H/MSA:S/U:Green\nAIVSS:1.0/LC:X/CP:X/AP:X/RH:X/ES:X")
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N\r\nAIVSS:1.0/LC:D/CP:C/AP:L/RH:D/ES:W")
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N\nAIVSS:1.0/LC:D/CP:C/\u202eAP:N/RH:N/ES:W")
	f.Fuzz(func(t *testing.T, input string) {
		v, err := ParseDualVector(input)
		if err != nil {
			return
		}
		formatted, err := v.Format()
		if err != nil {
			t.Fatalf("accepted dual vector failed Format: %v (in=%q)", err, input)
		}
		if formatted != input {
			t.Fatalf("round-trip mismatch: got %q want %q", formatted, input)
		}
		if strings.Count(formatted, "\n") != 1 || strings.ContainsRune(formatted, '\r') {
			t.Fatalf("accepted dual vector has invalid line breaks: %q", formatted)
		}
		metrics, err := ParseCVSSVector(v.CVSSVector)
		if err != nil {
			t.Fatalf("accepted dual vector failed ParseCVSSVector: %v", err)
		}
		targetScore := 5.0
		if effectiveImpactAllNone(metrics) {
			targetScore = 0.0
		}
		v.CVSSScore = targetScore
		res, err := Score(v)
		if err != nil {
			t.Fatalf("accepted dual vector failed Score: %v", err)
		}
		if res.Score < targetScore || res.MinScore < targetScore || res.MaxScore < res.MinScore {
			t.Fatalf("invariant violated: %+v", res)
		}
	})
}

func FuzzParseAIVSSVector(f *testing.F) {
	f.Add("AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W")
	f.Add("AIVSS:1.0/LC:X/CP:X/AP:X/RH:X/ES:X")
	f.Add("AIVSS:1.0/LC:D/CP:C/AP:N/SR:H/ES:W")
	f.Add("AIVSS:1.0/LC:D/CP:C/AP:N/RH:N/ES:W/U:9")
	f.Fuzz(func(t *testing.T, input string) {
		v, err := ParseAIVSSVector(input)
		if err != nil {
			return
		}
		out, err := v.AIVSSVector()
		if err != nil {
			t.Fatalf("accepted vector failed AIVSSVector: %v", err)
		}
		if out != input {
			t.Fatalf("round-trip mismatch: got %q want %q", out, input)
		}
	})
}

func FuzzParseCVSSVector(f *testing.F) {
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/E:P")
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H/E:A/CR:H/IR:M/AR:L/MAV:A/MSI:S/MSA:S/S:P/AU:Y/R:A/V:C/RE:H/U:Clear")
	f.Add("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:H/SI:L/SA:N/LC:D")
	f.Fuzz(func(t *testing.T, input string) {
		m, err := ParseCVSSVector(input)
		if err != nil {
			return
		}
		if len(m) < mandatoryBaseCnt {
			t.Fatalf("accepted CVSS vector missing base metrics: %v", m)
		}
		_ = CVSSNomenclature(m)
	})
}

func ptr(v float64) *float64 { return &v }
func deref(v *float64) any {
	if v == nil {
		return nil
	}
	return *v
}
