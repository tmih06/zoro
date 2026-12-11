package zoro

// Scan handle — the bound-scan side of the store module. A *Scan is obtained
// from Store.BoundScan (or nil error); its dir is guaranteed non-empty, so
// callers never re-check scan binding. Bucket invariants (validation,
// dedupe, transitions) live in these verbs, not in tool handlers.

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

func candidateIDRe(prefix string) *regexp.Regexp {
	return regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-(\d+)\.json$`)
}

func atoiSafe(s string) int {
	n, _ := strconv.Atoi(s)
	return n
}

// ErrNoScan is returned by BoundScan when no scan dir resolves.
var ErrNoScan = errors.New("no active scan")

// NewStore constructs a session Store.
func NewStore(projectRoot, key string) *Store {
	return &Store{ProjectRoot: projectRoot, Key: key}
}

// StateRoot is the exported session state root (see stateRoot).
func (s *Store) StateRoot() string { return s.stateRoot() }

// Scan is a bound handle to one scan directory.
type Scan struct {
	store  *Store
	dir    string
	record *ActiveScan // live record; nil when bound via rotated .last
	live   bool
}

// BoundScan resolves the current scan dir (active, else .last fallback).
func (s *Store) BoundScan() (*Scan, error) {
	dir := s.scanDir()
	if dir == "" {
		return nil, ErrNoScan
	}
	rec := s.ActiveScan()
	return &Scan{store: s, dir: dir, record: rec, live: rec != nil}, nil
}

// Dir is the scan directory path.
func (s *Scan) Dir() string { return s.dir }

// Record is the live active-scan record, or nil when bound via .last.
func (s *Scan) Record() *ActiveScan { return s.record }

// Live reports whether the binding came from active.json (not .last).
func (s *Scan) Live() bool { return s.live }

// Scope builds the host-scope verdict for this scan.
func (s *Scan) Scope() Scope {
	target := ""
	if s.record != nil {
		target = s.record.Target
	}
	var egress []string
	for _, e := range s.ListEgress() {
		egress = append(egress, e.Host)
	}
	return NewScope(target, egress)
}

func scanWriteEntry[T any](s *Scan, bucket, prefix string, value *T, idOf func(*T) *string) (string, error) {
	id := prefix + "-" + randHex(4)
	*idOf(value) = id
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "", err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, bucket, id+".json"), data); err != nil {
		return "", err
	}
	return id, nil
}

func (s *Scan) writeJSON(path string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return s.store.atomicWrite(path, data)
}

// --- notes -------------------------------------------------------------------

var noteCategories = map[string]bool{
	"general": true, "findings": true, "methodology": true, "questions": true, "assets": true, "finding": true,
}

// CreateNote applies category fallback and defaults, then writes the note.
func (s *Scan) CreateNote(n *Note) (*Note, error) {
	if n.Category == "" || !noteCategories[n.Category] {
		n.Category = "general"
	}
	if n.Tags == nil {
		n.Tags = []string{}
	}
	n.CreatedAt, n.UpdatedAt = isoNow(), isoNow()
	if _, err := scanWriteEntry(s, "notes", "note", n, func(v *Note) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return n, nil
}

func (s *Scan) ListNotes() []Note {
	out := listJSON[Note](filepath.Join(s.dir, "notes"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (s *Scan) GetNote(id string) *Note {
	if !validID(id) {
		return nil
	}
	n, ok := readJSONFile[Note](filepath.Join(s.dir, "notes", id+".json"))
	if !ok {
		return nil
	}
	return n
}

// NotePatch is an update_note patch; nil fields keep current values.
type NotePatch struct {
	Title   *string
	Content *string
	Tags    []string // nil = keep
}

func (s *Scan) UpdateNote(id string, p NotePatch) (*Note, error) {
	n := s.GetNote(id)
	if n == nil {
		return nil, fmt.Errorf("Note '%s' not found", id)
	}
	if p.Title != nil {
		n.Title = *p.Title
	}
	if p.Content != nil {
		n.Content = *p.Content
	}
	if p.Tags != nil {
		n.Tags = p.Tags
	}
	n.UpdatedAt = isoNow()
	if err := s.writeJSON(filepath.Join(s.dir, "notes", n.ID+".json"), n); err != nil {
		return nil, err
	}
	return n, nil
}

func (s *Scan) DeleteNote(id string) bool {
	if !validID(id) {
		return false
	}
	if _, err := os.Stat(filepath.Join(s.dir, "notes", id+".json")); err != nil {
		return false
	}
	_ = os.Remove(filepath.Join(s.dir, "notes", id+".json"))
	return true
}

// --- coverage -----------------------------------------------------------------

var coverageOutcomesList = []string{"reported", "no_issue_found", "ruled_out", "not_applicable", "needs_follow_up"}

var coverageOutcomes = map[string]bool{
	"reported": true, "no_issue_found": true, "ruled_out": true,
	"not_applicable": true, "needs_follow_up": true,
}

var evidenceRequiredOutcomes = map[string]bool{
	"ruled_out": true, "not_applicable": true, "needs_follow_up": true,
}

// CoverageInput is a record_coverage request.
type CoverageInput struct {
	Surface, RiskArea, Outcome, Evidence, Agent string
}

// CoverageConflictError reports an existing (surface, risk) entry.
type CoverageConflictError struct{ Existing *CoverageEntry }

func (e *CoverageConflictError) Error() string {
	return "An entry for this surface+risk already exists. Call update_coverage on the existing id instead."
}

func validateCoverageOutcome(outcome, evidence string) error {
	if !coverageOutcomes[outcome] {
		return fmt.Errorf("outcome must be one of %s", strings.Join(coverageOutcomesList, ", "))
	}
	if evidenceRequiredOutcomes[outcome] && strings.TrimSpace(evidence) == "" {
		return fmt.Errorf("evidence is required for outcome=%s", outcome)
	}
	return nil
}

func (s *Scan) findCoverage(surface, riskArea string) *CoverageEntry {
	su, ru := strings.ToLower(strings.TrimSpace(surface)), strings.ToLower(strings.TrimSpace(riskArea))
	for _, e := range s.ListCoverage() {
		if strings.ToLower(strings.TrimSpace(e.Surface)) == su && strings.ToLower(strings.TrimSpace(e.RiskArea)) == ru {
			ee := e
			return &ee
		}
	}
	return nil
}

// RecordCoverage records a new entry; a duplicate (surface, risk) is a
// *CoverageConflictError carrying the existing entry.
func (s *Scan) RecordCoverage(in CoverageInput) (*CoverageEntry, error) {
	surface := strings.TrimSpace(in.Surface)
	risk := strings.TrimSpace(in.RiskArea)
	outcome := strings.TrimSpace(in.Outcome)
	evidence := strings.TrimSpace(in.Evidence)
	if surface == "" || risk == "" || outcome == "" {
		return nil, fmt.Errorf("surface, risk_area and outcome are required")
	}
	if err := validateCoverageOutcome(outcome, evidence); err != nil {
		return nil, err
	}
	if existing := s.findCoverage(surface, risk); existing != nil {
		return nil, &CoverageConflictError{Existing: existing}
	}
	e := &CoverageEntry{Surface: surface, RiskArea: risk, Outcome: outcome, Evidence: evidence, Agent: in.Agent}
	e.CreatedAt, e.UpdatedAt = isoNow(), isoNow()
	e.History = []CoverageHistoryEntry{}
	if _, err := scanWriteEntry(s, "coverage", "cov", e, func(v *CoverageEntry) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return e, nil
}

// UpdateCoverage moves an entry to a new outcome, appending its previous
// state to history. Empty evidence keeps the stored evidence.
func (s *Scan) UpdateCoverage(id, outcome, evidence, agent string) (*CoverageEntry, error) {
	outcome = strings.TrimSpace(outcome)
	evidence = strings.TrimSpace(evidence)
	if err := validateCoverageOutcome(outcome, evidence); err != nil {
		return nil, err
	}
	var target *CoverageEntry
	for _, c := range s.ListCoverage() {
		if c.ID == id {
			cc := c
			target = &cc
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("Coverage entry %s not found", id)
	}
	target.History = append(target.History, CoverageHistoryEntry{
		Outcome: target.Outcome, Evidence: target.Evidence, At: target.UpdatedAt, Agent: target.Agent,
	})
	target.Outcome = outcome
	if evidence != "" {
		target.Evidence = evidence
	}
	target.Agent = agent
	target.UpdatedAt = isoNow()
	if err := s.writeJSON(filepath.Join(s.dir, "coverage", target.ID+".json"), target); err != nil {
		return nil, err
	}
	return target, nil
}

func (s *Scan) ListCoverage() []CoverageEntry {
	out := listJSON[CoverageEntry](filepath.Join(s.dir, "coverage"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- artifacts ----------------------------------------------------------------

func (s *Scan) findArtifact(kind, value, scope string) *Artifact {
	v, sc := strings.TrimSpace(value), strings.ToLower(strings.TrimSpace(scope))
	for _, a := range s.ListArtifacts(kind) {
		aa := a
		if strings.TrimSpace(aa.Value) == v && strings.ToLower(strings.TrimSpace(aa.Scope)) == sc {
			return &aa
		}
	}
	return nil
}

// RecordArtifact dedupes on kind+value+scope (second return = deduped).
func (s *Scan) RecordArtifact(a *Artifact) (*Artifact, bool, error) {
	if existing := s.findArtifact(a.Kind, a.Value, a.Scope); existing != nil {
		return existing, true, nil
	}
	a.CreatedAt = isoNow()
	if _, err := scanWriteEntry(s, "artifacts", "art", a, func(v *Artifact) *string { return &v.ID }); err != nil {
		return nil, false, err
	}
	return a, false, nil
}

func (s *Scan) ListArtifacts(kind string) []Artifact {
	out := listJSON[Artifact](filepath.Join(s.dir, "artifacts"))
	filtered := out[:0]
	for _, a := range out {
		if kind == "" || a.Kind == kind {
			filtered = append(filtered, a)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	return filtered
}

// --- attack path --------------------------------------------------------------

func (s *Scan) RecordAttackHop(h *AttackHop) (*AttackHop, error) {
	h.CreatedAt = isoNow()
	if _, err := scanWriteEntry(s, "attack-path", "hop", h, func(v *AttackHop) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return h, nil
}

func (s *Scan) ListAttackPath() []AttackHop {
	out := listJSON[AttackHop](filepath.Join(s.dir, "attack-path"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- signals ------------------------------------------------------------------

func (s *Scan) RecordSignal(sig *Signal) (*Signal, error) {
	sig.Kind = strings.ToLower(sig.Kind)
	sig.Detail = strings.TrimSpace(sig.Detail)
	sig.SuggestedAction = strings.TrimSpace(sig.SuggestedAction)
	if sig.Detail == "" {
		return nil, fmt.Errorf("detail is required")
	}
	sig.Acked = false
	sig.CreatedAt = isoNow()
	if _, err := scanWriteEntry(s, "signals", "sig", sig, func(v *Signal) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return sig, nil
}

func (s *Scan) ListSignals(acked *bool) []Signal {
	out := listJSON[Signal](filepath.Join(s.dir, "signals"))
	filtered := out[:0]
	for _, sig := range out {
		if acked == nil || sig.Acked == *acked {
			filtered = append(filtered, sig)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	return filtered
}

func (s *Scan) AckSignal(id string) bool {
	if !validID(id) {
		return false
	}
	sig, ok := readJSONFile[Signal](filepath.Join(s.dir, "signals", id+".json"))
	if !ok {
		return false
	}
	sig.Acked = true
	return s.writeJSON(filepath.Join(s.dir, "signals", id+".json"), sig) == nil
}

// --- degradation --------------------------------------------------------------

func (s *Scan) RecordDegradation(d *Degradation) (*Degradation, error) {
	valid := false
	for _, r := range DegradationReasons {
		if r == d.Reason {
			valid = true
		}
	}
	if !valid {
		return nil, fmt.Errorf("Invalid reason '%s'. Must be one of: %s", d.Reason, strings.Join(DegradationReasons, ", "))
	}
	d.CreatedAt = isoNow()
	if _, err := scanWriteEntry(s, "degradation", "deg", d, func(v *Degradation) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Scan) ListDegradation() []Degradation {
	out := listJSON[Degradation](filepath.Join(s.dir, "degradation"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- egress -------------------------------------------------------------------

// EgressRegistration is one register_egress outcome row.
type EgressRegistration struct {
	Endpoint EgressEndpoint
	Deduped  bool
}

// RegisterEgress normalizes, classifies (public-only), and dedupes hosts.
// Returns registrations and the skipped raw inputs (non-public hosts).
// A write error aborts mid-loop after partial registrations, as before.
func (s *Scan) RegisterEgress(hosts []string, purpose, agent string) ([]EgressRegistration, []string, error) {
	var registered []EgressRegistration
	var skipped []string
	for _, raw := range hosts {
		host := NormalizeHost(raw)
		if host == "" || !IsPublicEgressHost(host) {
			skipped = append(skipped, raw)
			continue
		}
		if existing := s.findEgress(host); existing != nil {
			registered = append(registered, EgressRegistration{Endpoint: *existing, Deduped: true})
			continue
		}
		ep := &EgressEndpoint{Host: host, Purpose: purpose, Agent: agent}
		ep.CreatedAt = isoNow()
		if _, err := scanWriteEntry(s, "egress", "egr", ep, func(v *EgressEndpoint) *string { return &v.ID }); err != nil {
			return registered, skipped, err
		}
		registered = append(registered, EgressRegistration{Endpoint: *ep})
	}
	return registered, skipped, nil
}

func (s *Scan) findEgress(host string) *EgressEndpoint {
	h := NormalizeHost(host)
	for _, e := range s.ListEgress() {
		ee := e
		if ee.Host == h {
			return &ee
		}
	}
	return nil
}

func (s *Scan) ListEgress() []EgressEndpoint {
	out := listJSON[EgressEndpoint](filepath.Join(s.dir, "egress"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- plan ---------------------------------------------------------------------

// PlanValidationError carries every plan validation message.
type PlanValidationError struct{ Messages []string }

func (e *PlanValidationError) Error() string { return "Plan validation failed" }

func (s *Scan) GetPlan() []PlanTask {
	if tasks, ok := readJSONFile[[]PlanTask](filepath.Join(s.dir, "plan.json")); ok {
		return *tasks
	}
	return []PlanTask{}
}

// ReplacePlan validates (dup ids, scope-checked content, status coercion,
// createdAt preservation) and stamps agent/times. Nothing is written when
// validation fails.
func (s *Scan) ReplacePlan(raw []PlanTask, agent string) error {
	scope := s.Scope()
	var errs []string
	seen := map[string]bool{}
	var tasks []PlanTask
	now := isoNow()
	existing := map[string]PlanTask{}
	for _, t := range s.GetPlan() {
		existing[t.ID] = t
	}
	for _, r := range raw {
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = "task-" + strconv36(nowUnixMilli())
		}
		if seen[id] {
			errs = append(errs, fmt.Sprintf("Duplicate task id '%s'", id))
			continue
		}
		seen[id] = true
		content := strings.TrimSpace(r.Content)
		if outOfScope := scope.ProseViolations(content); len(outOfScope) > 0 {
			errs = append(errs, fmt.Sprintf("Task '%s' references out-of-scope host(s): %s", id, strings.Join(outOfScope, ", ")))
		}
		status := r.Status
		switch status {
		case "pending", "in_progress", "completed", "blocked":
		default:
			status = "pending"
		}
		created := now
		if prev, ok := existing[id]; ok {
			created = prev.CreatedAt
		}
		tasks = append(tasks, PlanTask{
			ID: id, Content: content, Status: status,
			Agent: agent, CreatedAt: created, UpdatedAt: now,
		})
	}
	if len(errs) > 0 {
		return &PlanValidationError{Messages: errs}
	}
	if tasks == nil {
		tasks = []PlanTask{}
	}
	return s.writeJSON(filepath.Join(s.dir, "plan.json"), tasks)
}

// --- threat model -------------------------------------------------------------

func (s *Scan) GetThreatModel(target string) *ThreatModel {
	m, ok := readJSONFile[ThreatModel](filepath.Join(s.dir, "threat-models", ThreatSlug(target)+".json"))
	if !ok {
		return nil
	}
	return m
}

func (s *Scan) ListThreatModels() []ThreatModel {
	return listJSON[ThreatModel](filepath.Join(s.dir, "threat-models"))
}

func (s *Scan) SaveThreatModel(target, model, agent string) error {
	m := &ThreatModel{Target: target, Model: model, Agent: agent, UpdatedAt: isoNow(), Amendments: []ThreatAmendment{}}
	if existing := s.GetThreatModel(target); existing != nil {
		m.Amendments = existing.Amendments
	}
	return s.writeJSON(filepath.Join(s.dir, "threat-models", ThreatSlug(m.Target)+".json"), m)
}

func (s *Scan) AmendThreatModel(target, addendum, agent string) (int, error) {
	target = strings.TrimSpace(target)
	addendum = strings.TrimSpace(addendum)
	if target == "" || addendum == "" {
		return 0, fmt.Errorf("target and addendum are required")
	}
	m := s.GetThreatModel(target)
	if m == nil {
		m = &ThreatModel{Target: target, Model: "", Agent: agent, Amendments: []ThreatAmendment{}}
	}
	m.Amendments = append(m.Amendments, ThreatAmendment{Agent: agent, At: isoNow(), Text: addendum})
	m.UpdatedAt = isoNow()
	if err := s.writeJSON(filepath.Join(s.dir, "threat-models", ThreatSlug(m.Target)+".json"), m); err != nil {
		return 0, err
	}
	return len(m.Amendments), nil
}

// --- candidates + verdicts ----------------------------------------------------

var candidateClasses = map[string]bool{
	"INJECTION": true, "XSS": true, "AUTH": true, "AUTHZ": true, "SSRF": true, "MISC": true,
}

// RecordCandidate validates class + witness schema, then queues the candidate.
func (s *Scan) RecordCandidate(class string, witness map[string]any, evidenceRefs []string, createdBy string) (*Candidate, error) {
	cls := strings.ToUpper(class)
	if !candidateClasses[cls] {
		return nil, fmt.Errorf("Invalid class '%s'. Must be one of: INJECTION, XSS, AUTH, AUTHZ, SSRF, MISC", cls)
	}
	if witness == nil {
		return nil, fmt.Errorf("witness object is required")
	}
	if valid, missing := ValidateWitness(cls, witness); !valid {
		return nil, fmt.Errorf("Missing witness fields for %s: %s", cls, strings.Join(missing, ", "))
	}
	if evidenceRefs == nil {
		evidenceRefs = []string{}
	}
	c := &Candidate{Class: cls, Status: "pending", Witness: witness, EvidenceRefs: evidenceRefs, CreatedBy: createdBy}
	c.ID = s.nextCandidateID(cls)
	c.CreatedAt, c.UpdatedAt = isoNow(), isoNow()
	if err := s.writeJSON(filepath.Join(s.dir, "candidates", c.ID+".json"), c); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Scan) nextCandidateID(cls string) string {
	prefix := ""
	for _, r := range strings.ToUpper(cls) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			prefix += string(r)
		}
	}
	if len(prefix) > 4 {
		prefix = prefix[:4]
	}
	if prefix == "" {
		prefix = "MISC"
	}
	max := 0
	re := candidateIDRe(prefix)
	if entries, err := os.ReadDir(filepath.Join(s.dir, "candidates")); err == nil {
		for _, e := range entries {
			if m := re.FindStringSubmatch(e.Name()); m != nil {
				if n := atoiSafe(m[1]); n > max {
					max = n
				}
			}
		}
	}
	return fmt.Sprintf("%s-%02d", prefix, max+1)
}

func (s *Scan) getCandidate(id string) *Candidate {
	if !validID(id) {
		return nil
	}
	c, ok := readJSONFile[Candidate](filepath.Join(s.dir, "candidates", id+".json"))
	if !ok {
		return nil
	}
	return c
}

func (s *Scan) putCandidate(c *Candidate) error {
	return s.writeJSON(filepath.Join(s.dir, "candidates", c.ID+".json"), c)
}

// VerdictInput is a submit_verdict request.
type VerdictInput struct {
	CandidateID     string
	Verdict         string
	PoeLevel        int
	BaselineControl string
	WhatWeTried     string
	Agent           string
}

// SubmitVerdict records a verdict and transitions the candidate status.
// Returns the verdict and the resulting candidate status.
func (s *Scan) SubmitVerdict(in VerdictInput) (*Verdict, string, error) {
	verdict := strings.ToLower(in.Verdict)
	candidate := s.getCandidate(in.CandidateID)
	if candidate == nil {
		return nil, "", fmt.Errorf("Candidate '%s' not found", in.CandidateID)
	}
	if verdict == "confirmed" && in.PoeLevel < 3 {
		return nil, "", fmt.Errorf("confirmed requires PoE level 3+ (data extraction or JS execution)")
	}
	if verdict == "confirmed" && strings.TrimSpace(in.BaselineControl) == "" {
		return nil, "", fmt.Errorf("baseline_control is required for confirmed verdicts")
	}
	if (verdict == "rejected" || verdict == "inconclusive") && strings.TrimSpace(in.WhatWeTried) == "" {
		return nil, "", fmt.Errorf("what_we_tried is required for rejected/inconclusive verdicts")
	}
	v := &Verdict{
		CandidateID: in.CandidateID, Verdict: verdict, PoeLevel: in.PoeLevel,
		BaselineControl: strings.TrimSpace(in.BaselineControl), WhatWeTried: strings.TrimSpace(in.WhatWeTried), Agent: in.Agent,
	}
	v.CreatedAt = isoNow()
	if _, err := scanWriteEntry(s, "verdicts", "verdict", v, func(x *Verdict) *string { return &x.ID }); err != nil {
		return nil, "", err
	}
	switch verdict {
	case "confirmed":
		candidate.Status = "exploited"
	case "rejected":
		candidate.Status = "false_positive"
	default:
		candidate.Status = "pending"
	}
	candidate.UpdatedAt = isoNow()
	if err := s.putCandidate(candidate); err != nil {
		return nil, "", err
	}
	return v, candidate.Status, nil
}

// --- reports (storage verbs; typed deepening lands separately) -------------

// DuplicateKey carries the fuzzy-dedupe inputs (nil fields = absent).
type DuplicateKey struct {
	Endpoint, Method, CWE *string
}

// DuplicateReport finds an exact (title+target) duplicate, then — when fuzzy
// is non-nil — a canonical-key or high-Jaccard-title match.
func (s *Scan) DuplicateReport(title, target string, fuzzy *DuplicateKey) Report {
	reports := s.ListReports()
	t := normalizeTitle(title)
	tgt := strings.ToLower(strings.TrimSpace(target))
	for _, r := range reports {
		if normalizeTitle(reportStr(r, "title")) == t &&
			strings.ToLower(strings.TrimSpace(reportStr(r, "target"))) == tgt {
			return r
		}
	}
	if fuzzy == nil {
		return nil
	}
	ep := target
	if fuzzy.Endpoint != nil {
		ep = *fuzzy.Endpoint
	}
	mth, c := "", ""
	if fuzzy.Method != nil {
		mth = *fuzzy.Method
	}
	if fuzzy.CWE != nil {
		c = *fuzzy.CWE
	}
	key := FindingKey(mth, ep, "", c)
	for _, r := range reports {
		ep2 := reportStr(r, "endpoint")
		if ep2 == "" {
			ep2 = reportStr(r, "target")
		}
		if FindingKey(reportStr(r, "method"), ep2, "", reportStr(r, "cwe")) == key {
			return r
		}
		if JaccardSimilarity(t, normalizeTitle(reportStr(r, "title"))) > 0.7 {
			return r
		}
	}
	return nil
}

// EvidenceGrounded reports whether evidence contains a verbatim 20-char
// excerpt from a recent captured tool output. Missing dir -> true (nothing
// captured yet, cannot verify); existing-but-empty dir -> false.
func (s *Scan) EvidenceGrounded(evidence string) bool {
	rawDir := filepath.Join(s.dir, "raw-output")
	entries, err := os.ReadDir(rawDir)
	if err != nil {
		return true
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	if len(files) > 20 {
		files = files[len(files)-20:]
	}
	const excerptLen = 20
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(rawDir, name))
		if err != nil {
			continue
		}
		content := string(data)
		for i := 0; i+excerptLen <= len(evidence); i++ {
			if strings.Contains(content, evidence[i:i+excerptLen]) {
				return true
			}
		}
	}
	return false
}

// WriteRawOutput saves raw bytes under raw-output/ and returns the path.
func (s *Scan) WriteRawOutput(name string, data []byte) (string, error) {
	dir := filepath.Join(s.dir, "raw-output")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

var captureTools = map[string]bool{"bash": true, "scan": true, "python": true, "terminal": true}

// CaptureToolOutput saves a tool result's text under raw-output/ (newest 50
// kept, lexicographic by filename). Returns the saved path or "".
func (s *Scan) CaptureToolOutput(toolName, text string) string {
	if !captureTools[toolName] || strings.TrimSpace(text) == "" {
		return ""
	}
	name := fmt.Sprintf("%s-%s-%s.txt", strconv36(nowUnixMilli()), toolName, randHex(3))
	path, err := s.WriteRawOutput(name, []byte(text))
	if err != nil {
		return ""
	}
	s.pruneRawOutput()
	return path
}

func (s *Scan) pruneRawOutput() {
	dir := filepath.Join(s.dir, "raw-output")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for len(names) > 50 {
		_ = os.Remove(filepath.Join(dir, names[0]))
		names = names[1:]
	}
}
