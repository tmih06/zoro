package zoro

// CVSS 3.1 base score — Go port of omp-strix src/cvss.ts.
// Spec: https://www.first.org/cvss/v3.1/specification-document

import (
	"fmt"
	"math"
	"strings"
)

var cvssMetricValues = map[string]map[string]float64{
	"AV":  {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
	"AC":  {"L": 0.77, "H": 0.44},
	"PR":  {"N": 0.85, "L": 0.62, "H": 0.27}, // scope U
	"UI":  {"N": 0.85, "R": 0.62},
	"CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}

var cvssPRScopeC = map[string]float64{"N": 0.85, "L": 0.68, "H": 0.5}

// CvssResult is a computed CVSS v3.1 base score.
type CvssResult struct {
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
	Vector   string  `json:"vector"`
}

// roundup rounds up to one decimal per CVSS 3.1 spec (integer-arithmetic roundup).
func cvssRoundup(x float64) float64 {
	i := math.Round(x * 100000)
	if math.Mod(i, 10000) == 0 {
		return i / 100000
	}
	return (math.Floor(i/10000) + 1) / 10
}

// CvssSeverity maps a base score to its qualitative severity band.
func CvssSeverity(score float64) string {
	switch {
	case score <= 0:
		return "none"
	case score < 4.0:
		return "low"
	case score < 7.0:
		return "medium"
	case score < 9.0:
		return "high"
	default:
		return "critical"
	}
}

var cvssRequiredKeys = []string{"AV", "AC", "PR", "UI", "S", "C", "I", "A"}

// CvssBaseScore computes the base score from a metric breakdown like
// {AV:"N", AC:"L", PR:"N", UI:"N", S:"U", C:"H", I:"H", A:"H"}.
// It returns ("", err) on invalid input, mirroring the TS port's error string.
func CvssBaseScore(breakdown map[string]string) (CvssResult, string) {
	b := map[string]string{}
	for _, key := range cvssRequiredKeys {
		raw, ok := breakdown[key]
		if !ok || strings.TrimSpace(raw) == "" {
			return CvssResult{}, fmt.Sprintf("cvss_breakdown missing metric %s", key)
		}
		b[key] = strings.ToUpper(strings.TrimSpace(raw))
	}
	if b["S"] != "U" && b["S"] != "C" {
		return CvssResult{}, fmt.Sprintf("cvss_breakdown S must be U or C (got %s)", b["S"])
	}
	for _, key := range []string{"AV", "AC", "UI"} {
		if _, ok := cvssMetricValues[key][b[key]]; !ok {
			return CvssResult{}, fmt.Sprintf("cvss_breakdown %s invalid: %s", key, b[key])
		}
	}
	prTable := cvssMetricValues["PR"]
	if b["S"] == "C" {
		prTable = cvssPRScopeC
	}
	if _, ok := prTable[b["PR"]]; !ok {
		return CvssResult{}, fmt.Sprintf("cvss_breakdown PR invalid: %s", b["PR"])
	}
	for _, key := range []string{"C", "I", "A"} {
		if _, ok := cvssMetricValues["CIA"][b[key]]; !ok {
			return CvssResult{}, fmt.Sprintf("cvss_breakdown %s invalid: %s", key, b[key])
		}
	}

	iss := 1 - (1-cvssMetricValues["CIA"][b["C"]])*(1-cvssMetricValues["CIA"][b["I"]])*(1-cvssMetricValues["CIA"][b["A"]])
	var impact float64
	if b["S"] == "U" {
		impact = 6.42 * iss
	} else {
		impact = 7.52*(iss-0.029) - 3.25*math.Pow(iss-0.02, 15)
	}
	exploitability := 8.22 * cvssMetricValues["AV"][b["AV"]] * cvssMetricValues["AC"][b["AC"]] * prTable[b["PR"]] * cvssMetricValues["UI"][b["UI"]]

	var score float64
	if impact <= 0 {
		score = 0
	} else if b["S"] == "U" {
		score = cvssRoundup(math.Min(impact+exploitability, 10))
	} else {
		score = cvssRoundup(math.Min(1.08*(impact+exploitability), 10))
	}

	vector := fmt.Sprintf("CVSS:3.1/AV:%s/AC:%s/PR:%s/UI:%s/S:%s/C:%s/I:%s/A:%s",
		b["AV"], b["AC"], b["PR"], b["UI"], b["S"], b["C"], b["I"], b["A"])
	return CvssResult{Score: score, Severity: CvssSeverity(score), Vector: vector}, ""
}
