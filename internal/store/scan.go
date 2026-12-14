package store

// Scan handle — the bound scan side of the store module. Scan state is plain
// JSON edited by native ompig-slim file tools; these methods are only the
// readers and runtime integrations zoro still needs for scope, evidence,
// validated reports, and automatic final-report assembly.

import (
	"errors"
	"path/filepath"
	"sort"

	"github.com/tmih06/zoro/internal/evidence"
	"github.com/tmih06/zoro/internal/report"
	"github.com/tmih06/zoro/internal/scope"
)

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
	record *ActiveScan
}

// BoundScan resolves the session's active scan workspace.
func (s *Store) BoundScan() (*Scan, error) {
	rec := s.ActiveScan()
	if rec == nil {
		return nil, ErrNoScan
	}
	return &Scan{store: s, dir: rec.Dir, record: rec}, nil
}

// Dir is the scan directory path.
func (s *Scan) Dir() string { return s.dir }

// Record is the active scan workspace metadata.
func (s *Scan) Record() *ActiveScan { return s.record }

// StateRoot is the owning store's state root (terminal ownership key).
func (s *Scan) StateRoot() string { return s.store.StateRoot() }

// Scope builds the host-scope verdict for this scan. Native egress JSON is
// filtered here as well as in the schema guidance so malformed/private entries
// cannot become guard exceptions merely because they were written to disk.
func (s *Scan) Scope() scope.Scope {
	target := ""
	if s.record != nil {
		target = s.record.Target
	}
	var egress []string
	for _, e := range s.ListEgress() {
		if host := scope.NormalizeHost(e.Host); scope.IsPublicEgressHost(host) {
			egress = append(egress, host)
		}
	}
	return scope.NewScope(target, egress)
}

func (s *Scan) ListNotes() []Note {
	out := listJSON[Note](filepath.Join(s.dir, "notes"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (s *Scan) ListCoverage() []CoverageEntry {
	out := listJSON[CoverageEntry](filepath.Join(s.dir, "coverage"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (s *Scan) ListDegradation() []Degradation {
	out := listJSON[Degradation](filepath.Join(s.dir, "degradation"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

func (s *Scan) ListEgress() []EgressEndpoint {
	out := listJSON[EgressEndpoint](filepath.Join(s.dir, "egress"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// DuplicateKey carries the fuzzy-dedupe inputs (nil fields = absent).
type DuplicateKey struct {
	Endpoint, Method, CWE *string
}

// DuplicateReport finds an exact (title+target) duplicate, then — when fuzzy
// is non-nil — a canonical-key or high-Jaccard-title match.
func (s *Scan) DuplicateReport(title, target string, fuzzy *DuplicateKey) *report.Report {
	reports := s.ListReports()
	if dup := report.FindDuplicate(reports, title, target); dup != nil {
		return dup
	}
	if fuzzy == nil {
		return nil
	}
	return report.FindFuzzyDuplicate(reports, title, target, fuzzy.Endpoint, fuzzy.Method, fuzzy.CWE)
}

// EvidenceGrounded reports whether evidence contains a verbatim 20-char
// excerpt from a recent captured tool output. Missing dir -> true (nothing
// captured yet, cannot verify); existing-but-empty dir -> false.
func (s *Scan) EvidenceGrounded(evidence string) bool {
	return s.Evidence().IsGrounded(evidence)
}

// Evidence returns the evidence seam for this scan.
func (s *Scan) Evidence() evidence.EvidenceStore {
	return evidence.NewEvidenceStore(s.dir)
}
