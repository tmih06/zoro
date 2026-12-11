package store

import (
	"os"
	"path/filepath"

	"errors"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/report"
	"github.com/tmih06/zoro/internal/scope"
	"testing"
)

func newBoundScan(t *testing.T) (*Store, *Scan) {
	t.Helper()
	st := NewStore(t.TempDir(), "k")
	if _, err := st.BeginScan("example.com", "quick", true); err != nil {
		t.Fatal(err)
	}
	sc, err := st.BoundScan()
	if err != nil {
		t.Fatal(err)
	}
	return st, sc
}

func TestBoundScanMissing(t *testing.T) {
	st := NewStore(t.TempDir(), "k")
	if _, err := st.BoundScan(); !errors.Is(err, ErrNoScan) {
		t.Fatalf("BoundScan err = %v, want ErrNoScan", err)
	}
}

func TestScanCoverageConflictAndHistory(t *testing.T) {
	_, sc := newBoundScan(t)
	in := CoverageInput{Surface: "/login", RiskArea: "auth", Outcome: "needs_follow_up", Evidence: "pending", Agent: "a"}
	if _, err := sc.RecordCoverage(in); err != nil {
		t.Fatal(err)
	}
	_, err := sc.RecordCoverage(in)
	var conflict *CoverageConflictError
	if !errors.As(err, &conflict) {
		t.Fatalf("dup err = %v, want *CoverageConflictError", err)
	}
	if conflict.Existing.Outcome != "needs_follow_up" {
		t.Fatalf("conflict existing outcome = %s", conflict.Existing.Outcome)
	}
	// Update appends history and closes it.
	entries := sc.ListCoverage()
	if len(entries) != 1 {
		t.Fatalf("entries = %d, want 1", len(entries))
	}
	upd, err := sc.UpdateCoverage(entries[0].ID, "no_issue_found", "", "b")
	if err != nil {
		t.Fatal(err)
	}
	if upd.Outcome != "no_issue_found" || len(upd.History) != 1 || upd.History[0].Outcome != "needs_follow_up" {
		t.Fatalf("updated = %+v", upd)
	}
}

func TestScanArtifactDedupe(t *testing.T) {
	_, sc := newBoundScan(t)
	a1, deduped, err := sc.RecordArtifact(&Artifact{Kind: "credential", Value: "pw", Source: "s", Scope: "user", Agent: "a"})
	if err != nil || deduped {
		t.Fatalf("first: %+v deduped=%v err=%v", a1, deduped, err)
	}
	a2, deduped, err := sc.RecordArtifact(&Artifact{Kind: "credential", Value: "pw", Source: "s2", Scope: "USER", Agent: "b"})
	if err != nil || !deduped || a2.ID != a1.ID {
		t.Fatalf("second: %+v deduped=%v err=%v", a2, deduped, err)
	}
	if len(sc.ListArtifacts("credential")) != 1 {
		t.Fatal("dedupe: want exactly 1 artifact")
	}
}

func TestScanVerdictTransitions(t *testing.T) {
	_, sc := newBoundScan(t)
	cand, err := sc.RecordCandidate("XSS", map[string]any{
		"render_context": "html", "encoding_observed": "none", "witness_payload": "<script>",
	}, nil, "hunter")
	if err != nil {
		t.Fatal(err)
	}
	// confirmed without PoE 3 fails
	if _, _, err := sc.SubmitVerdict(VerdictInput{CandidateID: cand.ID, Verdict: "confirmed", PoeLevel: 2, BaselineControl: "x", Agent: "v"}); err == nil {
		t.Fatal("confirmed PoE2 must fail")
	}
	// confirmed ok -> exploited
	_, status, err := sc.SubmitVerdict(VerdictInput{CandidateID: cand.ID, Verdict: "confirmed", PoeLevel: 3, BaselineControl: "baseline 200", Agent: "v"})
	if err != nil || status != "exploited" {
		t.Fatalf("confirmed: status=%s err=%v", status, err)
	}
	// rejected -> false_positive (needs what_we_tried)
	cand2, _ := sc.RecordCandidate("MISC", map[string]any{
		"observed_behavior": "o", "expected_behavior": "e", "impact": "i",
	}, nil, "hunter")
	_, status, err = sc.SubmitVerdict(VerdictInput{CandidateID: cand2.ID, Verdict: "rejected", WhatWeTried: "tried", Agent: "v"})
	if err != nil || status != "false_positive" {
		t.Fatalf("rejected: status=%s err=%v", status, err)
	}
}

func TestScanEgressRegistration(t *testing.T) {
	_, sc := newBoundScan(t)
	regs, skipped, err := sc.RegisterEgress(
		[]string{"https://Proxy.Example.com:8080/x", "169.254.169.254", "proxy.example.com"}, "proxy", "a")
	if err != nil {
		t.Fatal(err)
	}
	if len(regs) != 2 || !regs[0].Deduped && regs[1].Deduped {
		// first registers, second (same host) dedupes
		if !(len(regs) == 2 && regs[1].Deduped) {
			t.Fatalf("regs = %+v", regs)
		}
	}
	if len(skipped) != 1 || skipped[0] != "169.254.169.254" {
		t.Fatalf("skipped = %v", skipped)
	}
}

func TestScanPlanValidation(t *testing.T) {
	_, sc := newBoundScan(t)
	err := sc.ReplacePlan([]PlanTask{
		{ID: "a", Content: "scan evil.org", Status: "pending"},
		{ID: "a", Content: "dup", Status: "pending"},
	}, "agent")
	var pve *PlanValidationError
	if !errors.As(err, &pve) || len(pve.Messages) != 2 {
		t.Fatalf("plan err = %v (%+v)", err, pve)
	}
	if len(sc.GetPlan()) != 0 {
		t.Fatal("invalid plan must not be written")
	}
	// Valid plan: bad status coerces to pending.
	if err := sc.ReplacePlan([]PlanTask{{ID: "x", Content: "check example.com", Status: "bogus"}}, "agent"); err != nil {
		t.Fatal(err)
	}
	if got := sc.GetPlan(); len(got) != 1 || got[0].Status != "pending" {
		t.Fatalf("plan = %+v", got)
	}
}

func TestScanThreatModelPreservesAmendments(t *testing.T) {
	_, sc := newBoundScan(t)
	if err := sc.SaveThreatModel("example.com", "v1", "a"); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.AmendThreatModel("example.com", "correction", "b"); err != nil {
		t.Fatal(err)
	}
	if err := sc.SaveThreatModel("example.com", "v2", "a"); err != nil {
		t.Fatal(err)
	}
	m := sc.GetThreatModel("example.com")
	if m == nil || m.Model != "v2" || len(m.Amendments) != 1 {
		t.Fatalf("threat model = %+v", m)
	}
}

func TestStoreRoundTrip(t *testing.T) {
	dir := t.TempDir()
	st := NewStore(dir, "sess1")
	scan, err := st.BeginScan("example.com", "quick", true)
	if err != nil {
		t.Fatal(err)
	}
	if st.ActiveScan() == nil || st.ActiveScan().ScanID != scan.ScanID {
		t.Fatal("active scan mismatch")
	}
	sst, err := st.BoundScan()
	if err != nil {
		t.Fatal(err)
	}
	n, err := sst.CreateNote(&Note{Title: "t", Content: "c", Category: "findings", Tags: []string{"x"}, Agent: "agent1"})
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
	if err := sst.SaveThreatModel("https://Example.com/login", "m", "a"); err != nil {
		t.Fatal(err)
	}
	if got := sst.GetThreatModel("example.com/login"); got == nil || got.Model != "m" {
		t.Fatalf("threat model: %+v", got)
	}
	// Candidate + witness.
	if ok, missing := ValidateWitness("XSS", map[string]any{"render_context": "html"}); ok || len(missing) != 2 {
		t.Fatalf("witness validation: ok=%v missing=%v", ok, missing)
	}
	cand, err := sst.RecordCandidate("XSS", map[string]any{"render_context": "html", "encoding_observed": "none", "witness_payload": "<script>"}, nil, "hunter")
	if err != nil || cand.ID != "XSS-01" {
		t.Fatalf("candidate id: %+v err=%v", cand, err)
	}
	// Egress public-host rules.
	if !scope.IsPublicEgressHost("proxy.example.com") || !scope.IsPublicEgressHost("8.8.8.8") {
		t.Fatal("public hosts accepted")
	}
	if scope.IsPublicEgressHost("169.254.169.254") || scope.IsPublicEgressHost("db.internal") || scope.IsPublicEgressHost("192.168.1.5") {
		t.Fatal("internal hosts must be refused")
	}
	// Report filing writes JSON + MD sibling.
	score := 7.5
	rep, err := sst.AddReport("vuln", &report.Report{
		FindingClass: report.FindingDynamic, Agent: "reporter", CreatedAt: params.IsoNow(), UpdatedAt: params.IsoNow(),
		Revisions: []report.Revision{}, Title: "Test finding", Severity: "high", Cvss: &score,
		Description: "d", Target: "example.com",
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.ID != "vuln-0001" {
		t.Fatalf("report id: %v", rep.ID)
	}
	if _, err := os.Stat(filepath.Join(sst.Dir(), "reports", "vuln-0001.md")); err != nil {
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
