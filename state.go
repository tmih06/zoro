package zoro

// Scan-state store. Zoro runs entirely inside its container, so there is
// no sandbox control plane — just this file-backed store.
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
func (s *Store) scanDir() string {
	if a := s.readActiveScan(s.activeFile()); a != nil {
		return a.Dir
	}
	if a := s.readActiveScan(s.activeFile() + ".last"); a != nil {
		return a.Dir
	}
	return ""
}

// Tool handlers obtain the bound handle via Store.BoundScan (see scan.go).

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

// --- egress -----------------------------------------------------------------

type EgressEndpoint struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Purpose   string `json:"purpose"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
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

// --- plan -------------------------------------------------------------------

type PlanTask struct {
	ID        string `json:"id"`
	Content   string `json:"content"`
	Status    string `json:"status"` // pending | in_progress | completed | blocked
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
	UpdatedAt string `json:"updatedAt"`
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

// --- reports ----------------------------------------------------------------

// Report is a filed finding: an open JSON record read dynamically by
// renderers and tools (typed deepening lands with the report module).
type Report = map[string]any

func reportStr(r Report, key string) string {
	if v, ok := r[key].(string); ok {
		return v
	}
	return ""
}

func (s *Scan) nextReportID(prefix string) (string, error) {
	if !validID(prefix) {
		return "", fmt.Errorf("invalid report prefix")
	}
	max := 0
	re := regexp.MustCompile(`^` + regexp.QuoteMeta(prefix) + `-(\d+)\.json$`)
	if entries, err := os.ReadDir(filepath.Join(s.dir, "reports")); err == nil {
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

func (s *Scan) AddReport(prefix string, report Report) (Report, error) {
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

func (s *Scan) writeReportFiles(report Report) error {
	id := reportStr(report, "id")
	if !validID(id) {
		return fmt.Errorf("invalid report id")
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, "reports", id+".json"), data); err != nil {
		return err
	}
	return s.store.atomicWrite(filepath.Join(s.dir, "reports", id+".md"),
		[]byte(RenderReportMarkdown(report)))
}

func (s *Scan) GetReport(id string) Report {
	if !validID(id) {
		return nil
	}
	r, ok := readJSONFile[Report](filepath.Join(s.dir, "reports", id+".json"))
	if !ok {
		return nil
	}
	return *r
}

func (s *Scan) PutReport(report Report) error { return s.writeReportFiles(report) }

func (s *Scan) ListReports() []Report {
	out := listJSON[Report](filepath.Join(s.dir, "reports"))
	sort.Slice(out, func(i, j int) bool {
		return reportStr(out[i], "createdAt") < reportStr(out[j], "createdAt")
	})
	return out
}

// WriteFinalReport writes final-report.json/.md/.sarif for a finish_scan payload.
func (s *Scan) WriteFinalReport(payload map[string]any) error {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, "final-report.json"), data); err != nil {
		return err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, "final-report.md"),
		[]byte(RenderFinalReportMarkdown(payload))); err != nil {
		return err
	}
	return s.store.atomicWrite(filepath.Join(s.dir, "final-report.sarif"),
		[]byte(RenderSarif(payload)))
}
