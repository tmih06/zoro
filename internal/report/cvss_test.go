package report

import (
	"testing"
)

func TestCvssReferenceVectors(t *testing.T) {
	full := map[string]string{"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
	r, errStr := CvssBaseScore(full)
	if errStr != "" || r.Score != 9.8 || r.Severity != "critical" {
		t.Fatalf("full vector: %+v err=%q", r, errStr)
	}
	zero := map[string]string{"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "N", "I": "N", "A": "N"}
	r, _ = CvssBaseScore(zero)
	if r.Score != 0 || r.Severity != "none" {
		t.Fatalf("zero vector: %+v", r)
	}
	scoped := map[string]string{"AV": "N", "AC": "L", "PR": "N", "UI": "N", "S": "C", "C": "H", "I": "H", "A": "H"}
	r, _ = CvssBaseScore(scoped)
	if r.Score != 10.0 {
		t.Fatalf("scope-changed vector: %+v", r)
	}
	local := map[string]string{"AV": "L", "AC": "H", "PR": "H", "UI": "R", "S": "U", "C": "L", "I": "L", "A": "L"}
	r, _ = CvssBaseScore(local)
	if r.Score <= 0 || r.Score >= 5 {
		t.Fatalf("local vector: %+v", r)
	}
	if _, errStr := CvssBaseScore(map[string]string{"AV": "N"}); errStr == "" {
		t.Fatal("missing metric must error")
	}
	bad := map[string]string{"AV": "X", "AC": "L", "PR": "N", "UI": "N", "S": "U", "C": "H", "I": "H", "A": "H"}
	if _, errStr := CvssBaseScore(bad); errStr == "" {
		t.Fatal("invalid metric must error")
	}
	// Tool-param snake_case mapping (TS toCvssMetrics test).
	mapped := ToCvssMetrics(map[string]any{
		"attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
		"user_interaction": "N", "scope": "U", "confidentiality": "H", "integrity": "H", "availability": "H",
	})
	r, errStr = CvssBaseScore(mapped)
	if errStr != "" || r.Score != 9.8 {
		t.Fatalf("snake_case mapping: %+v err=%q", r, errStr)
	}
}

func TestCvssSeverityBands(t *testing.T) {
	cases := map[float64]string{0: "none", 3.9: "low", 4.0: "medium", 6.9: "medium", 7.0: "high", 8.9: "high", 9.0: "critical"}
	for score, want := range cases {
		if got := CvssSeverity(score); got != want {
			t.Errorf("CvssSeverity(%v)=%s want %s", score, got, want)
		}
	}
}

func TestCweMapping(t *testing.T) {
	cases := map[int]string{89: "INJECTION", 79: "XSS", 918: "SSRF", 287: "AUTH", 639: "AUTHZ", 999999: "MISC"}
	for cwe, want := range cases {
		if got := CweToClass(cwe); got != want {
			t.Errorf("CweToClass(%d)=%s want %s", cwe, got, want)
		}
	}
	if ClassToSkill("SSRF") != "vulnerabilities/ssrf" {
		t.Fatal("ClassToSkill SSRF")
	}
	if len(cweClassMap) < 2000 {
		t.Fatalf("cwe table too small: %d", len(cweClassMap))
	}
}
