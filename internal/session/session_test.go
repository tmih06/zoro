package session

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tmih06/zoro/internal/store"
)

func TestCallerAgentForScope(t *testing.T) {
	root := CallerAgentForScope(false, "/tmp/2026-01-01_root.jsonl", "root-id")
	if root != "2026-01-01_root" {
		t.Fatalf("root caller = %q", root)
	}
	child := CallerAgentForScope(true, "/tmp/subagents/root/2026-01-01_agent_1.jsonl", "agent_1")
	if child != "agent_1" {
		t.Fatalf("child caller = %q", child)
	}
	fallback := CallerAgentForScope(true, "/tmp/subagents/root/2026-01-01_child.jsonl", "")
	if fallback != "2026-01-01_child" {
		t.Fatalf("child fallback caller = %q", fallback)
	}
}

func TestResolveScopeUsesOmpigSubagentOwnerTranscript(t *testing.T) {
	root := t.TempDir()
	sessionDir := filepath.Join(root, "agent", "sessions", "--work--")
	rootTranscript := filepath.Join(sessionDir, "2026-01-01T00-00-00-000Z_root123.jsonl")
	childTranscript := filepath.Join(sessionDir, "subagents", "root123", "2026-01-01T00-00-01-000Z_agent_child.jsonl")
	grandchildTranscript := filepath.Join(sessionDir, "subagents", "root123", "subagents", "agent_child", "2026-01-01T00-00-02-000Z_agent_grandchild.jsonl")
	for _, path := range []string{rootTranscript, childTranscript, grandchildTranscript} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("{}\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := store.SessionKeyFor(rootTranscript)
	activeDir := filepath.Join(root, ".zoro", "sessions", key)
	if err := os.MkdirAll(activeDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(activeDir, "active.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		transcript string
		id         string
	}{
		{childTranscript, "agent_child"},
		{grandchildTranscript, "agent_grandchild"},
	} {
		scope := resolveScope(root, tc.transcript, tc.id)
		if !scope.Child {
			t.Fatalf("%s did not resolve as child", tc.transcript)
		}
		if scope.Key != key {
			t.Fatalf("%s key = %q, want owner %q", tc.transcript, scope.Key, key)
		}
	}
}
