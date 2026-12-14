package tools

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var tsRe = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z`)
var scanIDNormRe = regexp.MustCompile(`scan-[a-z0-9]+-[a-f0-9]{6}`)
var versionNormRe = regexp.MustCompile(`"version": "[^"]*"`)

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
	bound := boundForTest(t)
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
	time.Sleep(2 * time.Millisecond) // keep report ordering deterministic at millisecond timestamp precision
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
	if err := WriteFinalReport(bound, "session.jsonl", "golden run"); err != nil {
		t.Fatal(err)
	}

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
		if os.Getenv("ZORO_UPDATE_GOLDEN") == "1" {
			if err := os.WriteFile(filepath.Join("testdata", name+".golden"), got, 0o644); err != nil {
				t.Fatalf("update golden %s: %v", name, err)
			}
		}
		if strings.HasSuffix(name, ".json") {
			if normalizeJSON(t, got) != normalizeJSON(t, golden) {
				t.Errorf("%s mismatch:\n got: %s\nwant: %s", name, normalizeJSON(t, got), normalizeJSON(t, golden))
			}
		} else {
			gNorm := scanIDNormRe.ReplaceAllString(tsRe.ReplaceAllString(string(golden), "TS"), "SCANID")
			oNorm := scanIDNormRe.ReplaceAllString(tsRe.ReplaceAllString(string(got), "TS"), "SCANID")
			if strings.HasSuffix(name, ".sarif") {
				// SARIF driver.version tracks the plugin Version const,
				// which changes on every release bump — normalize it so
				// the golden stays valid across versions.
				gNorm = versionNormRe.ReplaceAllString(gNorm, `"version": "VERSION"`)
				oNorm = versionNormRe.ReplaceAllString(oNorm, `"version": "VERSION"`)
			}
			if oNorm != gNorm {
				t.Errorf("%s mismatch:\n got: %s\nwant: %s", name, oNorm, gNorm)
			}
		}
	}
}

func TestWriteFinalReportUsesNativeExecutiveSummary(t *testing.T) {
	bound := boundForTest(t)
	if err := os.WriteFile(filepath.Join(bound.Dir(), "notes", "note-x.json"), []byte(`{"id":"note-x","title":"x","content":"y","category":"general","agent":"root","createdAt":"2026-01-01T00:00:00.000Z","updatedAt":"2026-01-01T00:00:00.000Z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bound.Dir(), "executive-summary.md"), []byte("native executive summary"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteFinalReport(bound, "session.jsonl", "fallback"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(bound.Dir(), "final-report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		ExecutiveSummary string `json:"executive_summary"`
	}
	if err := json.Unmarshal(data, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ExecutiveSummary != "native executive summary" {
		t.Fatalf("summary = %q", payload.ExecutiveSummary)
	}
}
