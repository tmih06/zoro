package store

// Workspace-state store. Zoro runs inside its container with the host's .zoro/
// folder mounted at /workspace, so the store writes directly into the workspace
// root — no session or scan subdirectories:
//
//	<workspace>/                     (host .zoro/, container /workspace)
//	  active.json                    -> { scanId, target, scanMode, startedAt }
//	  notes/<id>.json                -> one file per note (append-only, no RMW races)
//	  coverage/<id>.json             -> one file per coverage entry
//	  egress/<id>.json               -> declared infra egress endpoints
//	  threat-models/<slug>.json      -> { target, model, amendments[] }
//	  candidates/<CLASS>-NN.json     -> hunter queue entries
//	  verdicts/<id>.json             -> validator decisions
//	  signals/<id>.json              -> cross-agent signal bus
//	  artifacts/<id>.json            -> harvested credentials / object refs
//	  attack-path/<id>.json          -> directed exploit hop graph
//	  degradation/<id>.json          -> partial-coverage reason codes
//	  plan.json                      -> shared task decomposition
//	  reports/vuln-NNNN.json         -> filed report (+ vuln-NNNN.md sibling)
//	  final-report.json              -> automatic final report payload (+ .md/.sarif)

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tmih06/zoro/internal/scope"
)

// Store is the workspace root view of the state tree. All methods are safe for
// concurrent use by extension lifecycle handlers (file writes are atomic).
type Store struct {
	Root string
}

func isoNow() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000Z") }

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// ErrNoScan is returned by BoundScan when the workspace metadata is missing.
var ErrNoScan = errors.New("no active scan")

// NewStore constructs a workspace Store rooted at the container workspace.
func NewStore(root string) *Store {
	return &Store{Root: filepath.Clean(root)}
}

// Scan is a bound handle to the workspace directory.
type Scan struct {
	store  *Store
	dir    string
	record *ActiveScan
}

// BoundScan resolves the workspace's active scan metadata.
func (s *Store) BoundScan() (*Scan, error) {
	rec := s.ActiveScan()
	if rec == nil {
		return nil, ErrNoScan
	}
	return &Scan{store: s, dir: s.Root, record: rec}, nil
}

// Dir is the workspace directory path.
func (s *Scan) Dir() string { return s.dir }

// Record is the active scan workspace metadata.
func (s *Scan) Record() *ActiveScan { return s.record }

// Scope builds the host-scope verdict for this workspace. Native egress JSON is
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

func (s *Scan) ListEgress() []EgressEndpoint {
	out := listJSON[EgressEndpoint](filepath.Join(s.dir, "egress"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
}

// --- directory plumbing -----------------------------------------------------

func (s *Store) activeFile() string {
	return filepath.Join(s.Root, "active.json")
}

// ensureDir creates dir (0700) refusing any symlinked/non-directory component
// below the workspace root.
func (s *Store) ensureDir(dir string) error {
	root := filepath.Clean(s.Root)
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return err
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return err
	}
	rel, err := filepath.Rel(absRoot, absDir)
	if err != nil {
		return err
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("unsafe workspace directory: %s", dir)
	}
	cur := absRoot
	for _, part := range strings.Split(rel, string(filepath.Separator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err == nil {
			if !fi.IsDir() {
				return fmt.Errorf("unsafe workspace directory: %s", cur)
			}
			continue
		}
		if err := os.Mkdir(cur, 0o700); err != nil && !os.IsExist(err) {
			return err
		}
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

// --- workspace metadata -----------------------------------------------------

// ActiveScan is the active.json record. It is intentionally small and may also
// be written by the agent through native file tools.
type ActiveScan struct {
	ScanID    string `json:"scanId,omitempty"`
	Target    string `json:"target"`
	ScanMode  string `json:"scanMode"`
	StartedAt string `json:"startedAt,omitempty"`
}

var scanStateBuckets = []string{
	"notes", "coverage", "artifacts", "attack-path", "signals", "candidates",
	"verdicts", "degradation", "threat-models", "reports", "egress",
}

// EnsureScan returns the workspace metadata, creating the workspace layout and
// active.json on first use.
func (s *Store) EnsureScan() (*ActiveScan, error) {
	if scan := s.ActiveScan(); scan != nil {
		for _, bucket := range scanStateBuckets {
			if err := s.ensureDir(filepath.Join(s.Root, bucket)); err != nil {
				return nil, err
			}
		}
		return scan, nil
	}
	return s.BeginScan("", "standard")
}

// SetScanTargetIfEmpty records the first authoritative target for the
// workspace. Later writes do not silently widen or replace scope.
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

// SetScanMode records the operator-selected methodology depth on the workspace.
// Unlike target scope, depth is not a safety boundary and may be revised.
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

// BeginScan ensures the workspace layout and writes active.json metadata.
func (s *Store) BeginScan(target, scanMode string) (*ActiveScan, error) {
	if scanMode == "" {
		scanMode = "standard"
	}
	for _, bucket := range scanStateBuckets {
		if err := s.ensureDir(filepath.Join(s.Root, bucket)); err != nil {
			return nil, err
		}
	}
	scan := &ActiveScan{
		ScanID:    fmt.Sprintf("scan-%s-%s", strconv.FormatInt(time.Now().UnixMilli(), 36), randHex(3)),
		Target:    target,
		ScanMode:  scanMode,
		StartedAt: isoNow(),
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

// ActiveScan returns the workspace metadata, if any.
func (s *Store) ActiveScan() *ActiveScan {
	scan, ok := readJSONFile[ActiveScan](s.activeFile())
	if !ok {
		return nil
	}
	return scan
}

// --- egress -----------------------------------------------------------------

type EgressEndpoint struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Purpose   string `json:"purpose"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}
