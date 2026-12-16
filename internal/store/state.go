package store

// Workspace-state store. Zoro runs inside its container with the host's .zoro/
// folder mounted at /workspace, so state lives directly in that directory:
//
//	<workspace>/                     (host .zoro/, container /workspace)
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
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/tmih06/zoro/internal/scope"
)

// Store is the workspace root view of scan-adjacent egress declarations. All
// state is plain files owned by the workspace; there is no session/scan metadata file.
type Store struct {
	Root string
}

// NewStore constructs a workspace Store rooted at the container workspace.
func NewStore(root string) *Store {
	return &Store{Root: filepath.Clean(root)}
}

// EgressEndpoint is one declared public third-party egress endpoint.
type EgressEndpoint struct {
	ID        string `json:"id"`
	Host      string `json:"host"`
	Purpose   string `json:"purpose"`
	Agent     string `json:"agent"`
	CreatedAt string `json:"createdAt"`
}

// ScopeForTarget builds the host-scope verdict for an in-memory session target.
// Native egress JSON is filtered here as well as in the schema guidance so
// malformed/private entries cannot become guard exceptions merely because they
// were written to disk.
func (s *Store) ScopeForTarget(target string) scope.Scope {
	var egress []string
	for _, e := range s.ListEgress() {
		if host := scope.NormalizeHost(e.Host); scope.IsPublicEgressHost(host) {
			egress = append(egress, host)
		}
	}
	return scope.NewScope(target, egress)
}

// ListEgress returns all valid egress endpoint JSON files under egress/.
func (s *Store) ListEgress() []EgressEndpoint {
	out := listJSON[EgressEndpoint](filepath.Join(s.Root, "egress"))
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt < out[j].CreatedAt })
	return out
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
