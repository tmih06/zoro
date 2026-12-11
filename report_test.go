package zoro

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var tsRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z`)
var scanIDNormRe = regexp.MustCompile(`scan-[a-z0-9]+-[a-f0-9]{6}`)

func normalizeJSON(t *testing.T, data []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("normalize unmarshal: %v", err)
	}
	var walk func(x any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k := range t {
				switch k {
				case "createdAt", "updatedAt", "started_at", "finished_at", "at", "scan_id":
					delete(t, k)
				default:
					walk(t[k])
				}
			}
		case []any:
			for _, e := range t {
				walk(e)
			}
		}
	}
	walk(v)
	out, _ := json.MarshalIndent(v, "", "  ")
	return string(out)
}

func TestReportGoldenScenario(t *testing.T) {
	_, bound := newBoundScan(t)
	capReg := &handlerCapture{handlers: map[string]Handler{}, scanHandlers: map[string]ScanHandler{}}
	registerAll(capReg, newScriptedExecutor())
	call := func(name string, params map[string]any) string {
		h := capReg.scanHandlers[name]
		if h == nil {
			t.Fatalf("no scan handler %s", name)
		}
		return h(&hostCall{params: params, caller: "golden"}, bound)
	}
	cvss := map[string]any{
		"attack_vector": "N", "attack_complexity": "L", "privileges_required": "N",
		"user_interaction": "N", "scope": "U", "confidentiality": "H", "integrity": "N", "availability": "N",
	}
	call("create_vulnerability_report", map[string]any{
		"title": "SQLi in login", "description": "desc", "impact": "extract credentials token data",
		"target": "example.com", "technical_analysis": "ta", "poc_description": "pd",
		"poc_script_code": "curl x", "remediation_steps": "fix it", "evidence": "union select password hash extracted",
		"assumptions": "assumed", "counterevidence": "none: baseline differs", "confidence": "high",
		"severity_change_conditions": "drop if patched", "fix_effort": "low", "cvss_breakdown": cvss,
		"endpoint": "/login", "method": "POST", "cwe": "CWE-89",
		"code_locations": []any{map[string]any{"file": "app/login.go", "start_line": float64(10)}},
	})
	call("create_dependency_report", map[string]any{
		"title": "CVE in lodash", "description": "proto pollution", "target": "repo",
		"cve": "CVE-2021-23337", "package_name": "lodash", "installed_version": "4.17.20",
		"package_ecosystem": "npm", "impact": "pollution", "remediation_steps": "upgrade",
		"assumptions": "reachable", "advisory_cvss": 7.2, "fix_effort": "trivial",
		"manifest_path":             "package-lock.json",
		"contextual_cvss_breakdown": cvss,
		"contextual_cvss_reasoning": "used in request handling",
		"fixed_version":             "4.17.21",
	})
	call("update_vulnerability_report", map[string]any{
		"report_id": "vuln-0001", "update_reason": "title polish", "title": "SQL injection in login form",
	})
	call("disprove_report", map[string]any{
		"report_id": "vuln-0001", "status": "disproven", "reason": "reproduced as benign echo, not injection",
	})
	finish := capReg.scanHandlers["finish_scan"]
	_ = finish(&hostCall{params: map[string]any{"executive_summary": "golden run"}, caller: "golden"}, bound)

	for _, name := range []string{"vuln-0001.json", "vuln-0001.md", "dep-0001.json", "dep-0001.md",
		"final-report.json", "final-report.md", "final-report.sarif"} {
		golden, err := os.ReadFile(filepath.Join("testdata", name+".golden"))
		if err != nil {
			t.Fatalf("golden %s: %v", name, err)
		}
		var got []byte
		if strings.HasPrefix(name, "final-") {
			got, err = os.ReadFile(filepath.Join(bound.Dir(), name))
		} else {
			got, err = os.ReadFile(filepath.Join(bound.Dir(), "reports", name))
		}
		if err != nil {
			t.Fatalf("scenario %s: %v", name, err)
		}
		if strings.HasSuffix(name, ".json") {
			if normalizeJSON(t, got) != normalizeJSON(t, golden) {
				t.Errorf("%s mismatch:\n got: %s\nwant: %s", name, normalizeJSON(t, got), normalizeJSON(t, golden))
			}
		} else {
			gNorm := scanIDNormRe.ReplaceAllString(tsRe.ReplaceAllString(string(golden), "TS"), "SCANID")
			oNorm := scanIDNormRe.ReplaceAllString(tsRe.ReplaceAllString(string(got), "TS"), "SCANID")
			if oNorm != gNorm {
				t.Errorf("%s mismatch:\n got: %s\nwant: %s", name, oNorm, gNorm)
			}
		}
	}
}

func TestReportLegacyRoundTrip(t *testing.T) {
	_, bound := newBoundScan(t)
	legacy := `{"id":"legacy-1","title":"Old finding","severity":"low","cvss":"high","unknown_future_key":{"x":1},"dependency_metadata":{"package_name":"p","installed_version":"1.0"}}`
	dir := filepath.Join(bound.Dir(), "reports")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "legacy-1.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	r := bound.GetReport("legacy-1")
	if r == nil {
		t.Fatal("legacy report not loaded")
	}
	if r.Class() != FindingDependencyCVE {
		t.Fatalf("class = %s, want dependency_cve (inferred)", r.Class())
	}
	if r.Cvss != nil {
		t.Fatal("wrong-typed cvss must decode as absent, not crash")
	}
	if err := bound.PutReport(r); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(dir, "legacy-1.json"))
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
	_, bound := newBoundScan(t)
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
	_ = bound
}
