package report

import (
	"encoding/json"
	"testing"
)

func TestReportLegacyRoundTrip(t *testing.T) {
	legacy := `{"id":"legacy-1","title":"Old finding","severity":"low","cvss":"high","unknown_future_key":{"x":1},"dependency_metadata":{"package_name":"p","installed_version":"1.0"}}`
	var r Report
	if err := json.Unmarshal([]byte(legacy), &r); err != nil {
		t.Fatal(err)
	}
	if r.Class() != FindingDependencyCVE {
		t.Fatalf("class = %s, want dependency_cve (inferred)", r.Class())
	}
	if r.Cvss != nil {
		t.Fatal("wrong-typed cvss must decode as absent, not crash")
	}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["unknown_future_key"]; !ok {
		t.Fatal("unknown key lost on round-trip")
	}
	if _, ok := m["findingClass"]; ok {
		t.Fatal("findingClass must stay absent (no backfill)")
	}
	if m["cvss"] != "high" {
		t.Fatalf("wrong-typed cvss preserved via Extra: %v", m["cvss"])
	}
}

func TestReportReviseTransitions(t *testing.T) {
	cvss := map[string]any{
		"attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
		"user_interaction": "N", "scope": "U", "confidentiality": "H", "integrity": "N", "availability": "N",
	}
	base := map[string]any{
		"title": "T", "description": "d", "impact": "extract token", "target": "example.com",
		"technical_analysis": "ta", "poc_description": "pd", "poc_script_code": "x",
		"remediation_steps": "fix", "evidence": "union select token", "assumptions": "a",
		"counterevidence": "none", "confidence": "high", "severity_change_conditions": "s",
		"fix_effort": "low", "cvss_breakdown": cvss,
	}
	rep, errs := NewVulnerabilityReport(base, "agent")
	if len(errs) > 0 {
		t.Fatalf("construct: %v", errs)
	}
	before, _ := json.Marshal(rep)
	// Foreign field on dynamic report: contextual reasoning rejected, no mutation.
	out := rep.Revise(map[string]any{"contextual_cvss_reasoning": "why"}, "agent", "try")
	if len(out.RejectedFields) != 1 {
		t.Fatalf("foreign outcome = %+v", out)
	}
	after, _ := json.Marshal(rep)
	if string(before) != string(after) {
		t.Fatal("rejected revise must not mutate")
	}
	// Normal revise applies + stamps revision.
	out = rep.Revise(map[string]any{"title": "T2"}, "agent", "polish")
	if len(out.Fields) != 1 || out.Fields[0] != "title" || rep.Title != "T2" {
		t.Fatalf("revise = %+v title=%s", out, rep.Title)
	}
	if len(rep.Revisions) != 1 || rep.Revisions[0].Reason != "polish" {
		t.Fatalf("revisions = %+v", rep.Revisions)
	}
	// Missing title error string.
	_, errs = NewVulnerabilityReport(map[string]any{}, "agent")
	found := false
	for _, e := range errs {
		if e == "Title cannot be empty" {
			found = true
		}
	}
	if !found {
		t.Fatalf("missing-title error not in %v", errs)
	}
}
