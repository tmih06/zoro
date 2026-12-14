package store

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
//	    final-report.json              -> automatic final report payload (+ .md/.sarif)

import (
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

	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/report"
)

// Store is one session's view of the .zoro tree. All methods are safe for
// concurrent use by the extension's tool handlers (file writes are atomic).
type Store struct {
	ProjectRoot string
	Key         string // session key; "" = legacy flat .zoro root
}

func SessionKeyFor(identity string) string {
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
	tmp := fmt.Sprintf("%s.tmp-%d-%s", path, os.Getpid(), params.RandHex(4))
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

// --- session scan workspace ------------------------------------------------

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

var scanStateBuckets = []string{
	"notes", "coverage", "artifacts", "attack-path", "signals", "candidates",
	"verdicts", "degradation", "threat-models", "reports", "egress",
}

// EnsureScan returns the session's implicit scan workspace, creating it on
// first use. The conversation is the scan lifecycle: there is no separate
// start/finish tool or scan session boundary.
func (s *Store) EnsureScan() (*ActiveScan, error) {
	if scan := s.ActiveScan(); scan != nil {
		return scan, nil
	}
	return s.BeginScan("", "standard", true)
}

// SetScanTargetIfEmpty records the first authoritative target inference for
// the session workspace. Later prompts do not silently widen or replace scope.
func (s *Store) SetScanTargetIfEmpty(target string) error {
	target = strings.TrimSpace(target)
	if target == "" {
		return nil
	}
	scan := s.ActiveScan()
	if scan == nil || strings.TrimSpace(scan.Target) != "" {
		return nil
	}
	scan.Target = target
	data, err := json.MarshalIndent(scan, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(s.activeFile(), data)
}

// SetScanMode records the operator-selected methodology depth on the session
// workspace. Unlike target scope, depth is not a safety boundary and may be
// revised by later operator messages.
func (s *Store) SetScanMode(scanMode string) error {
	scanMode = strings.TrimSpace(scanMode)
	if scanMode == "" {
		return nil
	}
	scan := s.ActiveScan()
	if scan == nil || scan.ScanMode == scanMode {
		return nil
	}
	scan.ScanMode = scanMode
	data, err := json.MarshalIndent(scan, "", "  ")
	if err != nil {
		return err
	}
	return s.atomicWrite(s.activeFile(), data)
}

// BeginScan creates the session scan workspace record.
func (s *Store) BeginScan(target, scanMode string, sandboxed bool) (*ActiveScan, error) {
	scanID := fmt.Sprintf("scan-%s-%s", strconv.FormatInt(time.Now().UnixMilli(), 36), params.RandHex(3))
	dir := filepath.Join(s.scansDir(), scanID)
	if err := s.ensureDir(dir); err != nil {
		return nil, err
	}
	for _, bucket := range scanStateBuckets {
		if err := s.ensureDir(filepath.Join(dir, bucket)); err != nil {
			return nil, err
		}
	}
	scan := &ActiveScan{
		ScanID: scanID, Dir: dir, Target: target, ScanMode: scanMode,
		Sandboxed: sandboxed, StartedAt: params.IsoNow(),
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

// ActiveScan returns the validated active scan, if any.
func (s *Store) ActiveScan() *ActiveScan { return s.readActiveScan(s.activeFile()) }

// ScanDir resolves the session scan workspace.
func (s *Store) scanDir() string {
	if a := s.readActiveScan(s.activeFile()); a != nil {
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

// --- egress -----------------------------------------------------------------

type EgressEndpoint struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Purpose   string `json:"purpose"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

// --- degradation ------------------------------------------------------------

type Degradation struct {
	ID        string `json:"id"`
	Reason    string `json:"reason"`
	Detail    string `json:"detail"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

// --- reports ----------------------------------------------------------------

// Report storage on the bound Scan (typed value defined in report.go).
// Persistence stays here; shape/transitions live in the report module.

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

func (s *Scan) AddReport(prefix string, rep *report.Report) (*report.Report, error) {
	id, err := s.nextReportID(prefix)
	if err != nil {
		return nil, err
	}
	rep.ID = id
	rep.Mark("id")
	if err := s.writeReportFiles(rep); err != nil {
		return nil, err
	}
	return rep, nil
}

func (s *Scan) writeReportFiles(rep *report.Report) error {
	if !validID(rep.ID) {
		return fmt.Errorf("invalid report id")
	}
	data, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, "reports", rep.ID+".json"), data); err != nil {
		return err
	}
	return s.store.atomicWrite(filepath.Join(s.dir, "reports", rep.ID+".md"),
		[]byte(report.RenderReportMarkdown(*rep)))
}

func (s *Scan) GetReport(id string) *report.Report {
	if !validID(id) {
		return nil
	}
	r, ok := readJSONFile[report.Report](filepath.Join(s.dir, "reports", id+".json"))
	if !ok {
		return nil
	}
	return r
}

func (s *Scan) PutReport(rep *report.Report) error { return s.writeReportFiles(rep) }

func (s *Scan) ListReports() []report.Report {
	out := listJSON[report.Report](filepath.Join(s.dir, "reports"))
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt < out[j].CreatedAt
	})
	return out
}

// WriteFinalReport writes final-report.json/.md/.sarif for an automatic final report payload.
func (s *Scan) WriteFinalReport(payload report.FinalReport) error {
	data, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, "final-report.json"), data); err != nil {
		return err
	}
	if err := s.store.atomicWrite(filepath.Join(s.dir, "final-report.md"),
		[]byte(report.RenderFinalReportMarkdown(payload))); err != nil {
		return err
	}
	return s.store.atomicWrite(filepath.Join(s.dir, "final-report.sarif"),
		[]byte(report.RenderSarif(payload)))
}
