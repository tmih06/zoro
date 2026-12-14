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
