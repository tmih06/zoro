package zoro

// Session scoping — Go port of omp-strix src/session.ts, adapted to the
// ompig-slim SDK Context (Cwd + session file/id instead of omp's
// sessionManager). Each owning ompig-slim session gets a private store under
// .zoro/sessions/<key>/; specialist child sessions resolve to their owner's
// store via transcript ancestry, never via another session's active marker.

import (
	"os"
	"path/filepath"
	"strings"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
)

// SessionScope identifies the store a tool call belongs to.
type SessionScope struct {
	ProjectRoot string
	Key         string // "" when no session identity is available yet
	Child       bool
	Store       *Store
}

func hasSessionDir(root, key string) bool {
	fi, err := os.Lstat(filepath.Join(root, ".zoro", "sessions", key))
	return err == nil && fi.IsDir()
}

func hasActiveSession(root, key string) bool {
	if !hasSessionDir(root, key) {
		return false
	}
	dir := filepath.Join(root, ".zoro", "sessions", key)
	for _, name := range []string{"sandbox.json", "active.json"} {
		if fi, err := os.Lstat(filepath.Join(dir, name)); err == nil && !fi.IsDir() {
			return true
		}
	}
	return false
}

// attachedChildren memoizes child -> owner resolution for this process.
var attachedChildren = map[string]SessionScope{}

// ResolveScope derives the session scope for a ctx.
func ResolveScope(ctx sdk.Context) SessionScope {
	cwd := ctx.Cwd()
	if cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}
	root := cwd
	if resolved, err := filepath.EvalSymlinks(cwd); err == nil {
		root = resolved
	}
	filePtr, _ := ctx.GetSessionFile()
	file := ""
	if filePtr != nil {
		file = *filePtr
	}
	if file != "" {
		transcript, err := filepath.Abs(file)
		if err == nil {
			childID := root + "\x00" + transcript
			if sc, ok := attachedChildren[childID]; ok {
				return sc
			}
			ownKey := sessionKeyFor(transcript)
			if hasSessionDir(root, ownKey) {
				return SessionScope{ProjectRoot: root, Key: ownKey, Store: &Store{ProjectRoot: root, Key: ownKey}}
			}
			// A nested specialist's transitive parent owns the scan.
			ancestor := filepath.Dir(transcript)
			for {
				parent := ancestor + ".jsonl"
				if fi, err := os.Lstat(parent); err != nil || fi.IsDir() {
					break
				}
				key := sessionKeyFor(parent)
				if hasActiveSession(root, key) {
					sc := SessionScope{ProjectRoot: root, Key: key, Child: true, Store: &Store{ProjectRoot: root, Key: key}}
					attachedChildren[childID] = sc
					return sc
				}
				next := filepath.Dir(ancestor)
				if next == ancestor {
					break
				}
				ancestor = next
			}
			return SessionScope{ProjectRoot: root, Key: ownKey, Store: &Store{ProjectRoot: root, Key: ownKey}}
		}
	}
	if id, err := ctx.GetSessionID(); err == nil && id != "" {
		key := sessionKeyFor(id)
		return SessionScope{ProjectRoot: root, Key: key, Store: &Store{ProjectRoot: root, Key: key}}
	}
	return SessionScope{ProjectRoot: root, Store: &Store{ProjectRoot: root}}
}

// CallerAgent derives a stable agent identity from the calling session's
// file path (TS callerAgent).
func CallerAgent(ctx sdk.Context) string {
	sc := ResolveScope(ctx)
	_ = sc
	filePtr, _ := ctx.GetSessionFile()
	if filePtr == nil || *filePtr == "" {
		return "agent"
	}
	base := filepath.Base(strings.ReplaceAll(*filePtr, "\\", "/"))
	return strings.TrimSuffix(base, ".jsonl")
}

// AgentDir resolves ompig-slim's agent directory (~/.pi/agent, honoring
// PIG_HOME as the config-root override ompig-slim itself uses for staging).
func AgentDir() string {
	if home := os.Getenv("PIG_HOME"); home != "" {
		expanded := expandHome(home)
		return filepath.Join(expanded, "agent")
	}
	homeDir, err := os.UserHomeDir()
	if err != nil {
		return filepath.Join(".pi", "agent")
	}
	return filepath.Join(homeDir, ".pi", "agent")
}

func expandHome(p string) string {
	if p == "~" {
		if h, err := os.UserHomeDir(); err == nil {
			return h
		}
	}
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}
