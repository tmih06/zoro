package zoro

// Mode module — owns pentest-mode activation lifecycle behind one interface:
// activate/deactivate/prompt-inject/guard. One registry keyed by canonical
// scope (child sessions resolve to their owner's key via ResolveScope), so
// every factory instance and entry point reads the same answer. The host
// adapter in zoro.go performs effects (theme, tools, status) from snapshots.

import (
	"fmt"
	"strings"
	"sync"
)

// Mode is the pentest-mode activation registry.
type Mode struct {
	mu      sync.Mutex
	byScope map[string]*activation
}

func NewMode() *Mode { return &Mode{byScope: map[string]*activation{}} }

var globalMode = NewMode()

// GlobalMode is the process-wide mode (the extension factory may run per
// session; activation must be shared).
func GlobalMode() *Mode { return globalMode }

type activation struct {
	scope          SessionScope // canonical owner scope, captured at Activate
	ownerSessionID string
	systemPrompt   string
	preTools       []string
	scanStarted    bool
}

// ActivationSnapshot is a copy of one activation handed to the adapter.
type ActivationSnapshot struct {
	Scope          SessionScope
	OwnerSessionID string
	SystemPrompt   string
	PreTools       []string
	ScanStarted    bool
}

func (a *activation) snapshot() ActivationSnapshot {
	return ActivationSnapshot{
		Scope: a.scope, OwnerSessionID: a.ownerSessionID,
		SystemPrompt: a.systemPrompt, PreTools: a.preTools, ScanStarted: a.scanStarted,
	}
}

func scopeKeyOf(sc SessionScope) string {
	return sc.ProjectRoot + "|" + sc.Key
}

var zoroToolSet = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range ZoroToolNames {
		m[n] = true
	}
	return m
}()

var allowedInMode = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range ZoroToolNames {
		m[n] = true
	}
	for _, n := range orchestrationTools {
		m[n] = true
	}
	return m
}()

// Activate registers an activation for b's scope. Idempotent: an existing
// record is returned unchanged with already=true.
func (m *Mode) Activate(b boundScope, prompt string, preTools []string) (ActivationSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := scopeKeyOf(b.Scope)
	if existing, ok := m.byScope[key]; ok {
		return existing.snapshot(), true
	}
	act := &activation{
		scope: b.Scope, ownerSessionID: b.SessionID,
		systemPrompt: prompt, preTools: preTools,
	}
	m.byScope[key] = act
	return act.snapshot(), false
}

// Lookup returns the activation for a canonical scope.
func (m *Mode) Lookup(sc SessionScope) (ActivationSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	act, ok := m.byScope[scopeKeyOf(sc)]
	if !ok {
		return ActivationSnapshot{}, false
	}
	return act.snapshot(), true
}

// IsActive reports whether a scope has an activation.
func (m *Mode) IsActive(sc SessionScope) bool {
	_, ok := m.Lookup(sc)
	return ok
}

// DeactivateByScope removes and returns the activation for a scope.
func (m *Mode) DeactivateByScope(sc SessionScope) (ActivationSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key := scopeKeyOf(sc)
	act, ok := m.byScope[key]
	if !ok {
		return ActivationSnapshot{}, false
	}
	delete(m.byScope, key)
	return act.snapshot(), true
}

// DeactivateByOwner removes and returns the activation owned by a session
// id (preferring a project-root match when ids collide across roots).
func (m *Mode) DeactivateByOwner(sessionID, projectRoot string) (ActivationSnapshot, bool) {
	if sessionID == "" {
		return ActivationSnapshot{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var fallbackKey string
	var fallback *activation
	for key, act := range m.byScope {
		if act.ownerSessionID != sessionID {
			continue
		}
		if projectRoot != "" && act.scope.ProjectRoot == projectRoot {
			delete(m.byScope, key)
			return act.snapshot(), true
		}
		fallbackKey, fallback = key, act
	}
	if fallback != nil {
		delete(m.byScope, fallbackKey)
		return fallback.snapshot(), true
	}
	return ActivationSnapshot{}, false
}

// PromptDecision is the before_agent_start verdict for one turn.
type PromptDecision struct {
	Inject     bool
	ClaimStart bool
	Prompt     string
}

// Prompt decides prompt injection for a turn, atomically claiming the scan
// start for the first injecting turn. The claimer must call AbortScanStart
// if BeginScan fails so a later turn retries.
func (m *Mode) Prompt(b boundScope) PromptDecision {
	m.mu.Lock()
	defer m.mu.Unlock()
	act, ok := m.byScope[scopeKeyOf(b.Scope)]
	if !ok || act.systemPrompt == "" {
		return PromptDecision{}
	}
	if act.ownerSessionID != "" && b.SessionID != act.ownerSessionID {
		return PromptDecision{}
	}
	dec := PromptDecision{Inject: true, Prompt: act.systemPrompt}
	if !act.scanStarted {
		act.scanStarted = true
		dec.ClaimStart = true
	}
	return dec
}

// AbortScanStart releases a claimed scan start after BeginScan failure.
func (m *Mode) AbortScanStart(sc SessionScope) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if act, ok := m.byScope[scopeKeyOf(sc)]; ok {
		act.scanStarted = false
	}
}

// Guard decides whether a tool call may proceed under pentest mode.
// Rule order and reason strings are preserved from the original hook.
// Unlike Prompt, Guard does not check ownerSessionID: child sessions
// resolving to the owner's scope are guarded and allowed.
func (m *Mode) Guard(b boundScope, toolName string, input map[string]any) (bool, string) {
	_, active := m.Lookup(b.Scope)
	if zoroToolSet[toolName] && !active {
		return true, "Pentest mode is off. Run /zoro to activate the scan tools."
	}
	if !active {
		return false, ""
	}
	if !allowedInMode[toolName] {
		return true, "Pentest mode is on: host-side tools are disabled. Read source and write scratch through bash in the container (the checkout is at /workspace; scratch is /tmp/zoro-scratch)."
	}
	if toolName == "Agent" {
		agentType, _ := input["subagent_type"].(string)
		if agentType != "" && !SandboxAgents[strings.ToLower(strings.TrimSpace(agentType))] {
			return true, "Pentest mode can spawn only pentest-* specialist agents (pentest-recon, pentest-hunter, pentest-validator, pentest-privesc, pentest-pivot, pentest-reporter)."
		}
	}
	if toolName == "bash" {
		cmd, _ := input["command"].(string)
		if reason := dangerousCommandReason(cmd); reason != "" {
			return true, "Blocked by scan safety guardrail: " + reason
		}
		if bound, err := b.Scope.Store.BoundScan(); err == nil && bound.Live() {
			if violations := bound.Scope().CommandViolations(cmd); len(violations) > 0 {
				return true, fmt.Sprintf("Bash command references out-of-scope host(s): %s. Scope is the scan target(s) plus register_egress-declared infrastructure — declare the endpoint with register_egress if it is legitimate infra.", strings.Join(violations, ", "))
			}
		}
	}
	return false, ""
}

// ActiveToolSet computes the mode's active tool list from the pre-mode set:
// orchestration tools present in preTools, then all zoro tools, deduped.
func (m *Mode) ActiveToolSet(preTools []string) []string {
	keep := map[string]bool{}
	for _, t := range orchestrationTools {
		keep[t] = true
	}
	var out []string
	seen := map[string]bool{}
	for _, t := range preTools {
		if keep[t] && !seen[t] {
			out = append(out, t)
			seen[t] = true
		}
	}
	for _, t := range ZoroToolNames {
		if !seen[t] {
			out = append(out, t)
			seen[t] = true
		}
	}
	return out
}
