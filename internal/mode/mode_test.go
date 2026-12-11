package mode

import (
	"github.com/tmih06/zoro/internal/session"
	"github.com/tmih06/zoro/internal/store"
	"strings"
	"testing"
)

func testBoundScope(t *testing.T) (session.BoundScope, *store.Store) {
	t.Helper()
	st := store.NewStore(t.TempDir(), "ownerkey")
	b := session.BoundScope{
		Scope:     session.SessionScope{ProjectRoot: st.ProjectRoot, Key: "ownerkey", Store: st},
		SessionID: "owner-1",
	}
	return b, st
}

func TestModeActivateIdempotentAndLookup(t *testing.T) {
	m := NewMode()
	b, _ := testBoundScope(t)
	snap, already := m.Activate(b, "PROMPT", []string{"bash"})
	if already || snap.SystemPrompt != "PROMPT" {
		t.Fatalf("activate: %+v already=%v", snap, already)
	}
	snap2, already := m.Activate(b, "OTHER", []string{"read"})
	if !already || snap2.SystemPrompt != "PROMPT" {
		t.Fatalf("second activate must be idempotent: %+v already=%v", snap2, already)
	}
	if !m.IsActive(b.Scope) {
		t.Fatal("IsActive false after activate")
	}
	// Child scope with same canonical key resolves to owner activation.
	child := b.Scope
	child.Child = true
	if _, ok := m.Lookup(child); !ok {
		t.Fatal("child lookup missed owner activation")
	}
}

func TestModePromptClaimAndAbort(t *testing.T) {
	m := NewMode()
	b, _ := testBoundScope(t)
	// Not active: no inject.
	if dec := m.Prompt(b); dec.Inject {
		t.Fatal("prompt injected while inactive")
	}
	m.Activate(b, "PROMPT", nil)
	// Non-owner session: no inject.
	other := b
	other.SessionID = "someone-else"
	if dec := m.Prompt(other); dec.Inject {
		t.Fatal("prompt injected for non-owner")
	}
	// Owner first turn claims start; second does not re-claim.
	dec := m.Prompt(b)
	if !dec.Inject || !dec.ClaimStart || dec.Prompt != "PROMPT" {
		t.Fatalf("first prompt = %+v", dec)
	}
	if dec := m.Prompt(b); !dec.Inject || dec.ClaimStart {
		t.Fatalf("second prompt = %+v", dec)
	}
	// Abort releases the claim: next turn claims again.
	m.AbortScanStart(b.Scope)
	if dec := m.Prompt(b); !dec.ClaimStart {
		t.Fatalf("after abort claim = %+v", dec)
	}
}

func TestModeDeactivateByOwner(t *testing.T) {
	m := NewMode()
	b, _ := testBoundScope(t)
	m.Activate(b, "PROMPT", []string{"bash", "read"})
	snap, ok := m.DeactivateByOwner("owner-1", b.Scope.ProjectRoot)
	if !ok || snap.OwnerSessionID != "owner-1" || snap.Scope.ProjectRoot != b.Scope.ProjectRoot {
		t.Fatalf("deactivate: %+v ok=%v", snap, ok)
	}
	if m.IsActive(b.Scope) {
		t.Fatal("still active after deactivate")
	}
	if _, ok := m.DeactivateByOwner("owner-1", ""); ok {
		t.Fatal("double deactivate must miss")
	}
}

func TestModeGuardTable(t *testing.T) {
	m := NewMode()
	b, st := testBoundScope(t)
	// Inactive: zoro tools blocked, everything else allowed.
	if blocked, _ := m.Guard(b, "create_note", nil); !blocked {
		t.Fatal("inactive zoro tool must block")
	}
	if blocked, _ := m.Guard(b, "bash", map[string]any{"command": "id"}); blocked {
		t.Fatal("inactive bash must pass")
	}
	// Activate + begin a scan for scope checks.
	if _, err := st.BeginScan("example.com", "quick", true); err != nil {
		t.Fatal(err)
	}
	m.Activate(b, "PROMPT", nil)
	if blocked, _ := m.Guard(b, "read", nil); !blocked {
		t.Fatal("active read must block")
	}
	if blocked, _ := m.Guard(b, "Agent", map[string]any{"subagent_type": "general-purpose"}); !blocked {
		t.Fatal("generic agent must block")
	}
	if blocked, _ := m.Guard(b, "Agent", map[string]any{"subagent_type": "pentest-hunter"}); blocked {
		t.Fatal("pentest agent must pass")
	}
	if blocked, reason := m.Guard(b, "bash", map[string]any{"command": "rm -rf /etc"}); !blocked || !strings.Contains(reason, "guardrail") {
		t.Fatalf("dangerous bash: %v %q", blocked, reason)
	}
	if blocked, reason := m.Guard(b, "bash", map[string]any{"command": "curl https://evil.com"}); !blocked || !strings.Contains(reason, "out-of-scope") {
		t.Fatalf("egress bash: %v %q", blocked, reason)
	}
	if blocked, _ := m.Guard(b, "bash", map[string]any{"command": "curl https://api.example.com"}); blocked {
		t.Fatal("in-scope bash must pass")
	}
	if blocked, _ := m.Guard(b, "create_note", nil); blocked {
		t.Fatal("active zoro tool must pass")
	}
}

func TestModeActiveToolSet(t *testing.T) {
	m := NewMode()
	got := m.ActiveToolSet([]string{"read", "bash", "todo", "edit"})
	// bash+todo retained (orchestration), read/edit dropped, zoro appended.
	if got[0] != "bash" || got[1] != "todo" {
		t.Fatalf("head = %v", got[:2])
	}
	if len(got) != 2+len(ToolNames) {
		t.Fatalf("len = %d", len(got))
	}
}
