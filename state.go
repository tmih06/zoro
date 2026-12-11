package zoro

// Scan-state store — Go port of omp-strix src/state.ts, minus the Docker
// sandbox control plane (zoro runs entirely inside its container).
//
// Layout (per ompig-slim session, under the workspace checkout):
//
//	<project>/.zoro/sessions/<session-key>/
//	  active.json                      -> { scanId, dir, target, scanMode, sandboxed, startedAt }
//	  scans/<scanId>/
//	    notes/<id>.json                -> one file per note (append-only, no RMW races)
//	    coverage/<id>.json             -> one file per coverage entry
//	    egress/<id>.json               -> declared infra egress endpoints
//	    threat-models/<slug>.json      -> { target, model, amendments[] }
//	    candidates/<CLASS>-NN.json     -> hunter queue entries
//	    verdicts/<id>.json             -> validator decisions
//	    signals/<id>.json              -> cross-agent signal bus
//	    artifacts/<id>.json            -> harvested credentials / object refs
//	    attack-path/<id>.json          -> directed exploit hop graph
//	    degradation/<id>.json          -> partial-coverage reason codes
//	    plan.json                      -> shared task decomposition
//	    reports/vuln-NNNN.json         -> filed report (+ vuln-NNNN.md sibling)
//	    final-report.json              -> finish_scan payload (+ .md/.sarif)

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Store is one session's view of the .zoro tree. All methods are safe for
// concurrent use by the extension's tool handlers (file writes are atomic).
type Store struct {
	ProjectRoot string
	Key         string // session key; "" = legacy flat .zoro root
	scanPath    string // bound scan dir (see ForScan); "" for the session-level store
}

func isoNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

func sessionKeyFor(identity string) string {
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])[:24]
}

// --- directory plumbing -----------------------------------------------------

func (s *Store) stateRoot() string {
	base := filepath.Join(s.ProjectRoot, ".zoro")
	if s.Key == "" {
		return base
	}
	return filepath.Join(base, "sessions", s.Key)
}

func (s *Store) scansDir() string { return filepath.Join(s.stateRoot(), "scans") }
func (s *Store) activeFile() string {
	return filepath.Join(s.stateRoot(), "active.json")
}

// ensureDir creates dir (0700) refusing any symlinked component below .zoro.
func (s *Store) ensureDir(dir string) error {
	root := filepath.Join(s.ProjectRoot, ".zoro")
	rel, err := filepath.Rel(root, dir)
	if err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return os.MkdirAll(dir, 0o700)
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	cur := root
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err == nil {
			if !fi.IsDir() {
				return fmt.Errorf("unsafe scan directory: %s", cur)
			}
			continue
		}
		if err := os.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
	}
	// .gitignore so scan state never lands in commits.
	ignore := filepath.Join(root, ".gitignore")
	if _, err := os.Stat(ignore); os.IsNotExist(err) {
		_ = os.WriteFile(ignore, []byte("*\n"), 0o600)
	}
	return nil
}

func (s *Store) atomicWrite(path string, data []byte) error {
	if err := s.ensureDir(filepath.Dir(path)); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%d-%s", path, os.Getpid(), randHex(4))
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func readJSONFile[T any](path string) (*T, bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false
	}
	var v T
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, false
	}
	return &v, true
}

func listJSON[T any](dir string) []T {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []T
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".json") || e.IsDir() {
			continue
		}
		if v, ok := readJSONFile[T](filepath.Join(dir, e.Name())); ok {
			out = append(out, *v)
		}
	}
	return out
}

var validIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func validID(id string) bool { return validIDRe.MatchString(id) }

func writeEntry[T any](s *Store, bucket, prefix string, value *T, idOf func(*T) *string) (string, error) {
	id := prefix + "-" + randHex(4)
	*idOf(value) = id // assign BEFORE serialize — the file carries its own id
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return "", err
	}
	if err := s.atomicWrite(filepath.Join(s.scanPath, bucket, id+".json"), data); err != nil {
		return "", err
	}
	return id, nil
}

// --- active scan lifecycle --------------------------------------------------

// ActiveScan is the active.json record.
type ActiveScan struct {
	ScanID    string `json:"scanId"`
	Dir       string `json:"dir"`
	Target    string `json:"target"`
	ScanMode  string `json:"scanMode"`
	Sandboxed bool   `json:"sandboxed"`
	StartedAt string `json:"startedAt"`
}

var scanIDRe = regexp.MustCompile(`^scan-[a-z0-9]+-[a-f0-9]{6}$`)

func (s *Store) readActiveScan(path string) *ActiveScan {
	scan, ok := readJSONFile[ActiveScan](path)
	if !ok || !scanIDRe.MatchString(scan.ScanID) {
		return nil
	}
	if scan.Dir != filepath.Join(s.scansDir(), scan.ScanID) {
		return nil
	}
	fi, err := os.Lstat(scan.Dir)
	if err != nil || !fi.IsDir() {
		return nil
	}
	return scan
}

// BeginScan starts a new scan record and makes it active.
func (s *Store) BeginScan(target, scanMode string, sandboxed bool) (*ActiveScan, error) {
	scanID := fmt.Sprintf("scan-%s-%s", strconv.FormatInt(time.Now().UnixMilli(), 36), randHex(3))
	dir := filepath.Join(s.scansDir(), scanID)
	if err := s.ensureDir(dir); err != nil {
		return nil, err
	}
	scan := &ActiveScan{
		ScanID: scanID, Dir: dir, Target: target, ScanMode: scanMode,
		Sandboxed: sandboxed, StartedAt: isoNow(),
	}
	data, err := json.MarshalIndent(scan, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := s.atomicWrite(s.activeFile(), data); err != nil {
		return nil, err
	}
	return scan, nil
}

// EndScan rotates active.json aside and stamps ended.json.
func (s *Store) EndScan() {
	file := s.activeFile()
	if _, err := os.Stat(file); err != nil {
		return
	}
	defer func() { _ = os.Rename(file, file+".last") }()
	if scan := s.readActiveScan(file); scan != nil {
		_ = s.atomicWrite(filepath.Join(scan.Dir, "ended.json"),
			[]byte(fmt.Sprintf("{\"endedAt\": %q}", isoNow())))
	}
}

// ActiveScan returns the validated active scan, if any.
func (s *Store) ActiveScan() *ActiveScan { return s.readActiveScan(s.activeFile()) }

// ResumableScan returns an interrupted (not ended) active scan.
func (s *Store) ResumableScan() *ActiveScan {
	scan := s.ActiveScan()
	if scan == nil {
		return nil
	}
	if _, err := os.Stat(filepath.Join(scan.Dir, "ended.json")); err == nil {
		return nil
	}
	return scan
}

// ScanDir resolves the current scan directory (active, else rotated .last).
func (s *Store) ScanDir() string {
	if a := s.readActiveScan(s.activeFile()); a != nil {
		return a.Dir
	}
	if a := s.readActiveScan(s.activeFile() + ".last"); a != nil {
		return a.Dir
	}
	return ""
}

// withScanDir returns a clone of s bound to dir (the current scan dir).
// Tool handlers call s.ForScan() to get a store whose writes land in the scan.
func (s *Store) ForScan() *Store {
	clone := *s
	clone.scanPath = s.ScanDir()
	return &clone
}

// --- notes ------------------------------------------------------------------

type Note struct {
	ID        string   `json:"id"`
	Title     string   `json:"title"`
	Content   string   `json:"content"`
	Category  string   `json:"category"`
	Tags      []string `json:"tags"`
	Agent     string   `json:"agent"`
	CreatedAt string   `json:"createdAt"`
	UpdatedAt string   `json:"updatedAt"`
}

func (s *Store) AddNote(n *Note) (*Note, error) {
	n.CreatedAt, n.UpdatedAt = isoNow(), isoNow()
	if n.Tags == nil {
		n.Tags = []string{}
	}
	if _, err := writeEntry(s, "notes", "note", n, func(v *Note) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return n, nil
}

func (s *Store) ListNotes() []Note {
	out := listJSON[Note](filepath.Join(s.scanPath, "notes"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (s *Store) GetNote(id string) *Note {
	if !validID(id) {
		return nil
	}
	n, ok := readJSONFile[Note](filepath.Join(s.scanPath, "notes", id+".json"))
	if !ok {
		return nil
	}
	return n
}

func (s *Store) PutNote(n *Note) error {
	if !validID(n.ID) {
		return fmt.Errorf("invalid note id")
	}
	data, err := json.MarshalIndent(n, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "notes", n.ID+".json"), data)
}

func (s *Store) DeleteFile(bucket, id string) {
	if !validID(bucket) || !validID(id) {
		return
	}
	_ = os.Remove(filepath.Join(s.scanPath, bucket, id+".json"))
}

// --- coverage ---------------------------------------------------------------

type CoverageHistoryEntry struct {
	Outcome  string `json:"outcome"`
	Evidence string `json:"evidence"`
	At       string `json:"at"`
	Agent    string `json:"agent"`
}

type CoverageEntry struct {
	ID        string                 `json:"id"`
	Surface   string                 `json:"surface"`
	RiskArea  string                 `json:"riskArea"`
	Outcome   string                 `json:"outcome"`
	Evidence  string                 `json:"evidence"`
	Agent     string                 `json:"agent"`
	CreatedAt string                 `json:"createdAt"`
	UpdatedAt string                 `json:"updatedAt"`
	History   []CoverageHistoryEntry `json:"history"`
}

func (s *Store) FindCoverage(surface, riskArea string) *CoverageEntry {
	su, ru := strings.ToLower(strings.TrimSpace(surface)), strings.ToLower(strings.TrimSpace(riskArea))
	for _, e := range s.ListCoverage() {
		if strings.ToLower(strings.TrimSpace(e.Surface)) == su && strings.ToLower(strings.TrimSpace(e.RiskArea)) == ru {
			return &e
		}
	}
	return nil
}

func (s *Store) AddCoverage(e *CoverageEntry) (*CoverageEntry, error) {
	e.CreatedAt, e.UpdatedAt = isoNow(), isoNow()
	e.History = []CoverageHistoryEntry{}
	if _, err := writeEntry(s, "coverage", "cov", e, func(v *CoverageEntry) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Store) PutCoverage(e *CoverageEntry) error {
	if !validID(e.ID) {
		return fmt.Errorf("invalid coverage id")
	}
	data, err := json.MarshalIndent(e, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "coverage", e.ID+".json"), data)
}

func (s *Store) ListCoverage() []CoverageEntry {
	out := listJSON[CoverageEntry](filepath.Join(s.scanPath, "coverage"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- artifacts --------------------------------------------------------------

type Artifact struct {
	ID        string `json:"id"`
	Kind      string `json:"kind"` // credential | object_ref | session | token | key | other
	Value     string `json:"value"`
	Source    string `json:"source"`
	Scope     string `json:"scope"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

func (s *Store) AddArtifact(a *Artifact) (*Artifact, error) {
	a.CreatedAt = isoNow()
	if _, err := writeEntry(s, "artifacts", "art", a, func(v *Artifact) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return a, nil
}

func (s *Store) ListArtifacts(kind string) []Artifact {
	out := listJSON[Artifact](filepath.Join(s.scanPath, "artifacts"))
	filtered := out[:0]
	for _, a := range out {
		if kind == "" || a.Kind == kind {
			filtered = append(filtered, a)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	return filtered
}

func (s *Store) FindArtifact(kind, value, scope string) *Artifact {
	v, sc := strings.TrimSpace(value), strings.ToLower(strings.TrimSpace(scope))
	for _, a := range s.ListArtifacts(kind) {
		if strings.TrimSpace(a.Value) == v && strings.ToLower(strings.TrimSpace(a.Scope)) == sc {
			return &a
		}
	}
	return nil
}

// --- scope matching ---------------------------------------------------------

var schemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)

// NormalizeHost strips scheme, userinfo, port, and path from a target token.
func NormalizeHost(token string) string {
	h := strings.ToLower(strings.TrimSpace(token))
	h = schemeRe.ReplaceAllString(h, "")
	if at := strings.LastIndex(h, "@"); at >= 0 {
		h = h[at+1:]
	}
	if i := strings.Index(h, "/"); i >= 0 {
		h = h[:i]
	}
	h = regexp.MustCompile(`:\d+$`).ReplaceAllString(h, "")
	h = strings.Trim(h, ".")
	return h
}

// HostAllowed is symmetric label-boundary containment: example.com ↔ sub.example.com.
func HostAllowed(host string, allowed []string) bool {
	for _, t := range allowed {
		if host == t || strings.HasSuffix(host, "."+t) || strings.HasSuffix(t, "."+host) {
			return true
		}
	}
	return false
}

// ScopeHosts returns the hosts a command literal may reference: scan
// target(s) plus registered egress endpoints.
func (s *Store) ScopeHosts(scan *ActiveScan) []string {
	var out []string
	if scan != nil && scan.Target != "" {
		for _, tok := range strings.FieldsFunc(scan.Target, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\n' }) {
			if h := NormalizeHost(tok); h != "" {
				out = append(out, h)
			}
		}
	}
	if s.scanPath != "" {
		for _, e := range s.ListEgress() {
			out = append(out, e.Host)
		}
	}
	return out
}

var localLiteralRe = regexp.MustCompile(`^127(?:\.\d{1,3}){3}$`)

// IsLocalLiteral reports loopback/unspecified literals (local forwarders, never targets).
func IsLocalLiteral(host string) bool {
	return localLiteralRe.MatchString(host) || host == "0.0.0.0"
}

var internalSuffixRe = regexp.MustCompile(`\.(internal|local|lan|corp|home|private|svc|cluster)$`)
var dottedHostRe = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)

// IsPublicEgressHost reports whether a host may be registered as egress
// infrastructure — never an internal/metadata address.
func IsPublicEgressHost(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		var oct [4]int
		isIP := true
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 255 {
				isIP = false
				break
			}
			oct[i] = n
		}
		if isIP {
			a, b := oct[0], oct[1]
			if a == 0 || a == 10 || a == 127 || a >= 224 {
				return false
			}
			if a == 169 && b == 254 {
				return false // link-local — cloud metadata lives here
			}
			if a == 100 && b >= 64 && b <= 127 {
				return false // CGNAT
			}
			if a == 172 && b >= 16 && b <= 31 {
				return false
			}
			if a == 192 && b == 168 {
				return false
			}
			if a == 198 && (b == 18 || b == 19) {
				return false
			}
			return true
		}
	}
	if !dottedHostRe.MatchString(host) {
		return false
	}
	return !internalSuffixRe.MatchString(host)
}

// --- egress -----------------------------------------------------------------

type EgressEndpoint struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Purpose   string `json:"purpose"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

func (s *Store) AddEgress(e *EgressEndpoint) (*EgressEndpoint, error) {
	e.CreatedAt = isoNow()
	if _, err := writeEntry(s, "egress", "egr", e, func(v *EgressEndpoint) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return e, nil
}

func (s *Store) ListEgress() []EgressEndpoint {
	out := listJSON[EgressEndpoint](filepath.Join(s.scanPath, "egress"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (s *Store) FindEgress(host string) *EgressEndpoint {
	h := NormalizeHost(host)
	for _, e := range s.ListEgress() {
		if e.Host == h {
			return &e
		}
	}
	return nil
}

// --- attack path ------------------------------------------------------------

type AttackHop struct {
	ID        string `json:"id"`
	From      string `json:"from"`
	To        string `json:"to"`
	Via       string `json:"via"`
	Evidence  string `json:"evidence"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

func (s *Store) AddAttackHop(h *AttackHop) (*AttackHop, error) {
	h.CreatedAt = isoNow()
	if _, err := writeEntry(s, "attack-path", "hop", h, func(v *AttackHop) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return h, nil
}

func (s *Store) ListAttackPath() []AttackHop {
	out := listJSON[AttackHop](filepath.Join(s.scanPath, "attack-path"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- plan -------------------------------------------------------------------

type PlanTask struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Status    string `json:"status"` // pending | in_progress | completed | blocked
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
}

func (s *Store) PutPlan(tasks []PlanTask) error {
	data, err := json.MarshalIndent(tasks, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "plan.json"), data)
}

func (s *Store) GetPlan() []PlanTask {
	if tasks, ok := readJSONFile[[]PlanTask](filepath.Join(s.scanPath, "plan.json")); ok {
		return *tasks
	}
	return []PlanTask{}
}

// --- witness schemas + candidates + verdicts --------------------------------

var WitnessSchemas = map[string][]string{
	"INJECTION": {"slot_type", "sanitization_observed", "concat_occurrences", "witness_payload", "mismatch_reason"},
	"XSS":       {"render_context", "encoding_observed", "witness_payload"},
	"AUTH":      {"source_endpoint", "vulnerable_code_location", "missing_defense", "exploitation_hypothesis", "suggested_exploit_technique"},
	"AUTHZ":     {"role_context", "guard_evidence", "side_effect", "minimal_witness"},
	"SSRF":      {"target_url", "callback_received", "redirect_chain", "server_side_proof"},
	"MISC":      {"observed_behavior", "expected_behavior", "impact"},
}

func ValidateWitness(cls string, witness map[string]any) (bool, []string) {
	required := WitnessSchemas[cls]
	if required == nil {
		required = WitnessSchemas["MISC"]
	}
	var missing []string
	for _, f := range required {
		v, ok := witness[f]
		if !ok || v == nil || strings.TrimSpace(fmt.Sprint(v)) == "" {
			missing = append(missing, f)
		}
	}
	return len(missing) == 0, missing
}

type Candidate struct {
	ID           string         `json:"id"`
	Class        string         `json:"class"`
	Status       string         `json:"status"` // pending | exploited | blocked | false_positive
	Witness      map[string]any `json:"witness"`
	EvidenceRefs []string       `json:"evidence_refs"`
	CreatedBy    string         `json:"created_by"`
	CreatedAt    string         `json:"createdAt"`
	UpdatedAt    string         `json:"updatedAt"`
}

func (s *Store) NextCandidateID(cls string) string {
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
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-(\d+)\.json$`)
	if entries, err := os.ReadDir(filepath.Join(s.scanPath, "candidates")); err == nil {
		for _, e := range entries {
			if m := re.FindStringSubmatch(e.Name()); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil && n > max {
					max = n
				}
			}
		}
	}
	return fmt.Sprintf("%s-%02d", prefix, max+1)
}

func (s *Store) AddCandidate(c *Candidate) (*Candidate, error) {
	c.ID = s.NextCandidateID(c.Class)
	c.CreatedAt, c.UpdatedAt = isoNow(), isoNow()
	if c.EvidenceRefs == nil {
		c.EvidenceRefs = []string{}
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := s.atomicWrite(filepath.Join(s.scanPath, "candidates", c.ID+".json"), data); err != nil {
		return nil, err
	}
	return c, nil
}

func (s *Store) GetCandidate(id string) *Candidate {
	if !validID(id) {
		return nil
	}
	c, ok := readJSONFile[Candidate](filepath.Join(s.scanPath, "candidates", id+".json"))
	if !ok {
		return nil
	}
	return c
}

func (s *Store) PutCandidate(c *Candidate) error {
	if !validID(c.ID) {
		return fmt.Errorf("invalid candidate id")
	}
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "candidates", c.ID+".json"), data)
}

func (s *Store) ListCandidates(status string) []Candidate {
	out := listJSON[Candidate](filepath.Join(s.scanPath, "candidates"))
	filtered := out[:0]
	for _, c := range out {
		if status == "" || c.Status == status {
			filtered = append(filtered, c)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	return filtered
}

type Verdict struct {
	ID              string `json:"id"`
	CandidateID     string `json:"candidate_id"`
	Verdict         string `json:"verdict"` // confirmed | rejected | inconclusive
	PoeLevel        int    `json:"poe_level"`
	BaselineControl string `json:"baseline_control"`
	WhatWeTried     string `json:"what_we_tried"`
	Agent           string `json:"agent"`
	CreatedAt       string `json:"createdAt"`
}

func (s *Store) AddVerdict(v *Verdict) (*Verdict, error) {
	v.CreatedAt = isoNow()
	if _, err := writeEntry(s, "verdicts", "verdict", v, func(x *Verdict) *string { return &x.ID }); err != nil {
		return nil, err
	}
	return v, nil
}

func (s *Store) ListVerdicts(candidateID string) []Verdict {
	out := listJSON[Verdict](filepath.Join(s.scanPath, "verdicts"))
	filtered := out[:0]
	for _, v := range out {
		if candidateID == "" || v.CandidateID == candidateID {
			filtered = append(filtered, v)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	return filtered
}

// --- signals ----------------------------------------------------------------

type Signal struct {
	ID              string `json:"id"`
	Kind            string `json:"kind"`
	Detail          string `json:"detail"`
	SuggestedAction string `json:"suggested_action"`
	Acked           bool   `json:"acked"`
	Agent           string `json:"agent"`
	CreatedAt       string `json:"createdAt"`
}

func (s *Store) AddSignal(sig *Signal) (*Signal, error) {
	sig.Acked = false
	sig.CreatedAt = isoNow()
	if _, err := writeEntry(s, "signals", "sig", sig, func(v *Signal) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return sig, nil
}

func (s *Store) ListSignals(acked *bool) []Signal {
	out := listJSON[Signal](filepath.Join(s.scanPath, "signals"))
	filtered := out[:0]
	for _, sig := range out {
		if acked == nil || sig.Acked == *acked {
			filtered = append(filtered, sig)
		}
	}
	sort.Slice(filtered, func(i, j int) bool { return filtered[i].CreatedAt < filtered[j].CreatedAt })
	return filtered
}

func (s *Store) AckSignal(id string) {
	if !validID(id) {
		return
	}
	sig, ok := readJSONFile[Signal](filepath.Join(s.scanPath, "signals", id+".json"))
	if !ok {
		return
	}
	sig.Acked = true
	data, err := json.MarshalIndent(sig, "", "  ")
	if err == nil {
		_ = s.atomicWrite(filepath.Join(s.scanPath, "signals", id+".json"), data)
	}
}

// --- finding keys -----------------------------------------------------------

var (
	numSegRe  = regexp.MustCompile(`/(\d+)`)
	uuidSegRe = regexp.MustCompile(`/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	oidSegRe  = regexp.MustCompile(`/[0-9a-f]{24}`)
)

// NormalizePath replaces numeric/UUID path segments with {id}/{uuid}/{oid}.
// UUID/OID segments are rewritten before numeric ones (the TS applied the
// numeric rule first, which mangled UUIDs starting with digits).
func NormalizePath(path string) string {
	p := numSegRe.ReplaceAllString(oidSegRe.ReplaceAllString(uuidSegRe.ReplaceAllString(path, "/{uuid}"), "/{oid}"), "/{id}")
	return p
}

// FindingKey is the canonical dedup key: method + normalized path + param + CWE.
func FindingKey(method, endpoint, param, cwe string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	p := NormalizePath(strings.ToLower(strings.TrimSpace(endpoint)))
	return strings.TrimSpace(fmt.Sprintf("%s %s %s %s", m, p,
		strings.ToLower(strings.TrimSpace(param)), strings.ToUpper(strings.TrimSpace(cwe))))
}

// JaccardSimilarity is token-set Jaccard similarity for fuzzy title dedup.
func JaccardSimilarity(a, b string) float64 {
	sa := tokenSet(a)
	sb := tokenSet(b)
	inter := 0
	for t := range sa {
		if sb[t] {
			inter++
		}
	}
	union := len(sa) + len(sb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func tokenSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, t := range strings.Fields(strings.ToLower(s)) {
		if t != "" {
			out[t] = true
		}
	}
	return out
}

// --- degradation ------------------------------------------------------------

var DegradationReasons = []string{
	"agent_timeout", "tool_error", "endpoint_unreachable", "auth_failed",
	"rate_limited", "scope_excluded", "sast_failed", "reconciliation_failed",
	"report_omitted",
}

type Degradation struct {
	ID        string `json:"id"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

func (s *Store) AddDegradation(d *Degradation) (*Degradation, error) {
	d.CreatedAt = isoNow()
	if _, err := writeEntry(s, "degradation", "deg", d, func(v *Degradation) *string { return &v.ID }); err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Store) ListDegradation() []Degradation {
	out := listJSON[Degradation](filepath.Join(s.scanPath, "degradation"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- threat model -----------------------------------------------------------

type ThreatAmendment struct {
	Agent string `json:"agent"`
	At    string `json:"at"`
	Text  string `json:"text"`
}

type ThreatModel struct {
	Target     string            `json:"target"`
	Model      string            `json:"model"`
	Agent      string            `json:"agent"`
	UpdatedAt  string            `json:"updatedAt"`
	Amendments []ThreatAmendment `json:"amendments"`
}

var slugNonAlnumRe = regexp.MustCompile(`[^a-z0-9]+`)
var slugSchemeRe = regexp.MustCompile(`^[a-z]+://`)

func ThreatSlug(target string) string {
	slug := strings.ToLower(slugSchemeRe.ReplaceAllString(strings.TrimSpace(target), ""))
	slug = slugNonAlnumRe.ReplaceAllString(slug, "-")
	slug = strings.Trim(slug, "-")
	if len(slug) > 80 {
		slug = slug[:80]
	}
	if slug == "" {
		slug = "target"
	}
	return slug
}

func (s *Store) GetThreatModel(target string) *ThreatModel {
	m, ok := readJSONFile[ThreatModel](filepath.Join(s.scanPath, "threat-models", ThreatSlug(target)+".json"))
	if !ok {
		return nil
	}
	return m
}

func (s *Store) ListThreatModels() []ThreatModel {
	return listJSON[ThreatModel](filepath.Join(s.scanPath, "threat-models"))
}

func (s *Store) PutThreatModel(m *ThreatModel) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "threat-models", ThreatSlug(m.Target)+".json"), data)
}

// --- reports ----------------------------------------------------------------

// Report is a filed finding. It is a JSON map by design: the TS Report type
// is an open record, and renderers/tools read fields dynamically.
type Report = map[string]any

func reportStr(r Report, key string) string {
	if v, ok := r[key].(string); ok {
		return v
	}
	return ""
}

func (s *Store) nextReportID(prefix string) (string, error) {
	if !validID(prefix) {
		return "", fmt.Errorf("invalid report prefix")
	}
	max := 0
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-(\d+)\.json$`)
	if entries, err := os.ReadDir(filepath.Join(s.scanPath, "reports")); err == nil {
		for _, e := range entries {
			if m := re.FindStringSubmatch(e.Name()); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil && n > max {
					max = n
				}
			}
		}
	}
	return fmt.Sprintf("%s-%04d", prefix, max+1), nil
}

func (s *Store) AddReport(prefix string, report Report) (Report, error) {
	id, err := s.nextReportID(prefix)
	if err != nil {
		return nil, err
	}
	report["id"] = id
	if err := s.writeReportFiles(report); err != nil {
		return nil, err
	}
	return report, nil
}

func (s *Store) writeReportFiles(report Report) error {
	id := reportStr(report, "id")
	if !validID(id) {
		return fmt.Errorf("invalid report id")
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := s.atomicWrite(filepath.Join(s.scanPath, "reports", id+".json"), data); err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "reports", id+".md"),
		[]byte(RenderReportMarkdown(report)))
}

func (s *Store) GetReport(id string) Report {
	if !validID(id) {
		return nil
	}
	r, ok := readJSONFile[Report](filepath.Join(s.scanPath, "reports", id+".json"))
	if !ok {
		return nil
	}
	return *r
}

func (s *Store) PutReport(report Report) error { return s.writeReportFiles(report) }

func (s *Store) ListReports() []Report {
	out := listJSON[Report](filepath.Join(s.scanPath, "reports"))
	sort.Slice(out, func(i, j int) bool {
		return reportStr(out[i], "createdAt") < reportStr(out[j], "createdAt")
	})
	return out
}

// WriteFinalReport writes final-report.json/.md/.sarif for a finish_scan payload.
func (s *Store) WriteFinalReport(payload map[string]any) error {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := s.atomicWrite(filepath.Join(s.scanPath, "final-report.json"), data); err != nil {
		return err
	}
	if err := s.atomicWrite(filepath.Join(s.scanPath, "final-report.md"),
		[]byte(RenderFinalReportMarkdown(payload))); err != nil {
		return err
	}
	return s.atomicWrite(filepath.Join(s.scanPath, "final-report.sarif"),
		[]byte(RenderSarif(payload)))
}
