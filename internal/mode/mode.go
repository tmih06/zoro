package mode

// Mode module — owns pentest-mode activation lifecycle behind one interface:
// activate/deactivate/prompt-inject/guard. One registry keyed by canonical
// scope (child sessions resolve to their owner's key via ResolveScope), so
// every factory instance and entry point reads the same answer. The host
// adapter in zoro.go performs effects (theme, tools, status) from snapshots.

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/tmih06/zoro/internal/scope"
	"github.com/tmih06/zoro/internal/session"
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
	scope          session.SessionScope // canonical owner scope, captured at Activate
	ownerSessionID string
	systemPrompt   string
	preTools       []string
	scanStarted    bool
}

// ActivationSnapshot is a copy of one activation handed to the adapter.
type ActivationSnapshot struct {
	Scope          session.SessionScope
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

func scopeKeyOf(sc session.SessionScope) string {
	return sc.ProjectRoot + "|" + sc.Key
}

var zoroToolSet = func() map[string]bool {
	m := map[string]bool{}
	for _, n := range ToolNames {
		m[n] = true
	}
	return m
}()

// Activate registers an activation for b's scope. Idempotent: an existing
// record is returned unchanged with already=true.
func (m *Mode) Activate(b session.BoundScope, prompt string, preTools []string) (ActivationSnapshot, bool) {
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
func (m *Mode) Lookup(sc session.SessionScope) (ActivationSnapshot, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	act, ok := m.byScope[scopeKeyOf(sc)]
	if !ok {
		return ActivationSnapshot{}, false
	}
	return act.snapshot(), true
}

// IsActive reports whether a scope has an activation.
func (m *Mode) IsActive(sc session.SessionScope) bool {
	_, ok := m.Lookup(sc)
	return ok
}

// DeactivateByScope removes and returns the activation for a scope.
func (m *Mode) DeactivateByScope(sc session.SessionScope) (ActivationSnapshot, bool) {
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
func (m *Mode) Prompt(b session.BoundScope) PromptDecision {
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
func (m *Mode) AbortScanStart(sc session.SessionScope) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if act, ok := m.byScope[scopeKeyOf(sc)]; ok {
		act.scanStarted = false
	}
}

// Guard decides whether a tool call may proceed under pentest mode. Zoro is
// an overlay, not a replacement tool set: every non-zoro tool remains usable
// while the mode is on; zoro only gates its own tools, pentest agents, and
// dangerous/out-of-scope shell calls.
func (m *Mode) Guard(b session.BoundScope, toolName string, input map[string]any) (bool, string) {
	_, active := m.Lookup(b.Scope)
	if zoroToolSet[toolName] && !active {
		return true, "Pentest mode is off. Run /zoro to activate the scan tools."
	}
	if !active {
		return false, ""
	}
	if toolName == "Agent" {
		agentType, _ := input["subagent_type"].(string)
		if agentType != "" && !SandboxAgents[strings.ToLower(strings.TrimSpace(agentType))] {
			return true, "Pentest mode can spawn only pentest-* specialist agents (pentest-recon, pentest-hunter, pentest-validator, pentest-privesc, pentest-pivot, pentest-reporter)."
		}
	}
	if toolName == "read" {
		path, _ := input["path"].(string)
		lowerPath := strings.ToLower(strings.TrimSpace(path))
		if strings.HasPrefix(lowerPath, "http://") || strings.HasPrefix(lowerPath, "https://") || strings.HasPrefix(lowerPath, "www.") {
			if scope.BlockedFetchURL(path) {
				return true, "Blocked: URL resolves to a restricted metadata/internal address."
			}
			return true, "Pentest mode blocks the native read URL branch because it is not SSRF-guarded. Use deferred fetch_url for external documentation/intel, bash+curl for target requests, and read for local files/directories."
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

// WithoutZoroTools removes zoro tools from a declaration list. Deferred zoro
// tools are never meant to be direct declarations, even if a pre-mode
// tool_search activation left one loaded.
func WithoutZoroTools(tools []string) []string {
	out := make([]string, 0, len(tools))
	seen := map[string]bool{}
	for _, t := range tools {
		if zoroToolSet[t] || seen[t] {
			continue
		}
		out = append(out, t)
		seen[t] = true
	}
	return out
}

// ActiveToolSet preserves the ompig-slim loadout and adds only discovery
// tools needed to reach the deferred zoro namespace. Zoro tools are callable
// from codemode whether or not tool_search loads them into declarations.
func (m *Mode) ActiveToolSet(preTools []string) []string {
	out := WithoutZoroTools(preTools)
	seen := map[string]bool{}
	for _, t := range out {
		seen[t] = true
	}
	for _, t := range discoveryTools {
		if !seen[t] {
			out = append(out, t)
			seen[t] = true
		}
	}
	return out
}

var SandboxAgents = map[string]bool{
	"pentest-recon":     true,
	"pentest-hunter":    true,
	"pentest-validator": true,
	"pentest-reporter":  true,
	"pentest-privesc":   true,
	"pentest-pivot":     true,
}

// discoveryTools are the ompig-slim primitives that expose the deferred zoro
// namespace without declaring its tools upfront.
var discoveryTools = []string{"codemode", "tool_search"}

// dangerousCommands block destructive/exfiltrating commands even inside the
// container — a pentest agent should never need them.
var dangerousCommands = []struct {
	Pattern *regexp.Regexp
	Reason  string
}{
	{regexp.MustCompile(`\brm\s+(-[a-zA-Z]*f[a-zA-Z]*\s+(-[a-zA-Z]*r[a-zA-Z]*)?|(-[a-zA-Z]*r[a-zA-Z]*\s+)?-[a-zA-Z]*f[a-zA-Z]*)\s+(?:--\s+)?/(\s|$|\*|etc|boot|bin|sbin|usr|lib|var|dev|proc|sys|root|home)`),
		"Recursive forced deletion of system-critical paths"},
	{regexp.MustCompile(`\bdd\b.*\bof\s*=\s*/dev/`), "Direct write to block device"},
	{regexp.MustCompile(`\bmkfs\b`), "Filesystem format command"},
	{regexp.MustCompile(`>\s*/dev/[sh]d[a-z]`), "Redirect to block device"},
	{regexp.MustCompile(`:\(\)\{\s*:\|\s*:&\s*\}\s*;`), "Fork bomb"},
	{regexp.MustCompile(`\b(shutdown|poweroff|halt)\b(\s|$)`), "System shutdown/halt"},
	{regexp.MustCompile(`\bcurl\b.*\$\(env\)`), "Environment variable exfiltration via curl"},
	{regexp.MustCompile(`\bcurl\b.*\$\(cat\s+/etc/(passwd|shadow)`), "Credential exfiltration via curl"},
	{regexp.MustCompile(`\bbase64\s+(-d|--decode)\b.*\|\s*(ba)?sh\b`), "Base64 decode-and-pipe to shell"},
}

func dangerousCommandReason(cmd string) string {
	for _, d := range dangerousCommands {
		if d.Pattern.MatchString(cmd) {
			return d.Reason
		}
	}
	return ""
}

// ToolNames is every tool the extension registers, in registration order.
var ToolNames = []string{
	"create_note", "list_notes", "get_note", "update_note", "delete_note",
	"record_coverage", "update_coverage", "list_coverage",
	"get_threat_model", "save_threat_model", "amend_threat_model",
	"create_vulnerability_report", "create_dependency_report",
	"update_vulnerability_report", "list_reports", "get_report", "disprove_report",
	"record_artifact", "list_artifacts",
	"record_attack_hop", "get_attack_path",
	"update_plan", "get_plan",
	"record_signal", "list_signals", "ack_signal",
	"fetch_url", "finish_scan",
	"terminal",
	"verify_sqli", "verify_ssti", "verify_path_traversal", "verify_timing", "diff_probe",
	"scan",
	"record_candidate", "submit_verdict",
	"record_degradation", "list_degradation",
	"register_egress", "list_egress",
	"totp",
}
