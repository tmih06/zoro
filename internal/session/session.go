package session

// Session scoping, adapted to the ompig-slim SDK Context
// (Cwd + session file/id). Each owning ompig-slim session gets a private store under
// .zoro/sessions/<key>/; specialist child sessions resolve to their owner's
// store via transcript ancestry, never via another session's active marker.

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/store"
)

// SessionScope identifies the store a tool call belongs to.
type SessionScope struct {
	ProjectRoot string
	Key         string // "" when no session identity is available yet
	Child       bool
	Store       *store.Store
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
var attachedChildren = struct {
	sync.RWMutex
	m map[string]SessionScope
}{m: map[string]SessionScope{}}

// ResolveScope derives the session scope for a ctx.
func ResolveScope(ctx sdk.Context) SessionScope {
	return resolveScope(ctx.Cwd(), sessionFileOf(ctx), sessionIDOf(ctx))
}

// resolveScope is the pure core of ResolveScope (no host context).
func resolveScope(cwd, file, id string) SessionScope {
	if cwd == "" {
		if wd, err := os.Getwd(); err == nil {
			cwd = wd
		}
	}
	root := cwd
	if resolved, err := filepath.EvalSymlinks(cwd); err == nil {
		root = resolved
	}
	if file != "" {
		transcript, err := filepath.Abs(file)
		if err == nil {
			childID := root + "\x00" + transcript
			attachedChildren.RLock()
			if sc, ok := attachedChildren.m[childID]; ok {
				attachedChildren.RUnlock()
				return sc
			}
			attachedChildren.RUnlock()
			ownKey := store.SessionKeyFor(transcript)
			if hasSessionDir(root, ownKey) {
				return SessionScope{ProjectRoot: root, Key: ownKey, Store: store.NewStore(root, ownKey)}
			}
			// A nested specialist's transitive parent owns the scan.
			ancestor := filepath.Dir(transcript)
			for {
				parent := ancestor + ".jsonl"
				if fi, err := os.Lstat(parent); err != nil || fi.IsDir() {
					break
				}
				key := store.SessionKeyFor(parent)
				if hasActiveSession(root, key) {
					sc := SessionScope{ProjectRoot: root, Key: key, Child: true, Store: store.NewStore(root, key)}
					attachedChildren.Lock()
					attachedChildren.m[childID] = sc
					attachedChildren.Unlock()
					return sc
				}
				next := filepath.Dir(ancestor)
				if next == ancestor {
					break
				}
				ancestor = next
			}
			return SessionScope{ProjectRoot: root, Key: ownKey, Store: store.NewStore(root, ownKey)}
		}
	}
	if id != "" {
		key := store.SessionKeyFor(id)
		return SessionScope{ProjectRoot: root, Key: key, Store: store.NewStore(root, key)}
	}
	return SessionScope{ProjectRoot: root, Store: store.NewStore(root, "")}
}

// BoundScope is the one-resolution bundle entry points/handlers receive:
// scope + session id + session file from a single ResolveScope call.
type BoundScope struct {
	Scope       SessionScope
	SessionID   string
	SessionFile string
}

func BindScope(ctx sdk.Context) BoundScope {
	file := sessionFileOf(ctx)
	id := sessionIDOf(ctx)
	return BoundScope{Scope: resolveScope(ctx.Cwd(), file, id), SessionID: id, SessionFile: file}
}

func sessionFileOf(ctx sdk.Context) string {
	filePtr, _ := ctx.GetSessionFile()
	if filePtr == nil {
		return ""
	}
	return *filePtr
}

func sessionIDOf(ctx sdk.Context) string {
	id, err := ctx.GetSessionID()
	if err != nil {
		return ""
	}
	return id
}

// callerAgent derives a stable agent identity from a session file path.
func callerAgent(file string) string {
	if file == "" {
		return "agent"
	}
	base := filepath.Base(strings.ReplaceAll(file, "\\", "/"))
	return strings.TrimSuffix(base, ".jsonl")
}

// CallerAgentFromFile derives the agent identity from a session file path.
func CallerAgentFromFile(file string) string { return callerAgent(file) }

// CallerAgent derives a stable agent identity from the calling session.
func CallerAgent(ctx sdk.Context) string {
	return callerAgent(sessionFileOf(ctx))
}

// AgentDir resolves ompig-slim's agent directory (~/.pi/agent), honoring the
// same coding-agent override environment variables as ompig-slim and then
// PIG_HOME as the config-root override used for staging.
func AgentDir() string {
	for _, key := range []string{"OMPIG_SLIM_CODING_AGENT_DIR", "PIG_CODING_AGENT_DIR", "PI_CODING_AGENT_DIR"} {
		if dir := os.Getenv(key); dir != "" {
			return expandHome(dir)
		}
	}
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
