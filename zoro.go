package zoro

// Zoro — adversarial security-testing mode for ompig-slim, a Go-native port
// of omp-strix (the TS omp plugin) to ompig-slim's PiG extension SDK.
//
// `/zoro` toggles pentest mode on/off. Unlike omp-strix, there is no Docker
// routing layer: the whole engagement runs inside one zoro container image
// (ompig-slim + this plugin + the pentest toolchain baked together), so
// bash/terminal/python execute directly where the agent already lives. On
// activation the pentest system prompt replaces the base prompt, the scan
// toolset is activated, the pentest-red theme is applied, and the first
// prompt after activation is captured as the scan target. Off (or session
// shutdown) ends the scan; finish_scan keeps the mode on for discussion.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
)

// scopeKeyOf is the global registry key for an active pentest scope.
func scopeKeyOf(sc SessionScope) string {
	return sc.ProjectRoot + "|" + sc.Key
}

var activeScopes = struct {
	sync.Mutex
	m map[string]bool
}{m: map[string]bool{}}

func markScopeActive(sc SessionScope, on bool) {
	activeScopes.Lock()
	defer activeScopes.Unlock()
	if on {
		activeScopes.m[scopeKeyOf(sc)] = true
	} else {
		delete(activeScopes.m, scopeKeyOf(sc))
	}
}

func isScopeActive(sc SessionScope) bool {
	activeScopes.Lock()
	defer activeScopes.Unlock()
	return activeScopes.m[scopeKeyOf(sc)]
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

func strixStatusText(total int64) string {
	s := "◆ ZORO v" + Version
	if total > 0 {
		if total >= 1_000_000 {
			s += fmt.Sprintf(" · Σ %.1fM", float64(total)/1_000_000)
		} else {
			s += fmt.Sprintf(" · Σ %dK", total/1000)
		}
	}
	return s
}

type zoroExt struct {
	mu             sync.Mutex
	active         bool
	ownerSessionID string
	scanStarted    bool
	systemPrompt   string
	preTools       []string
}

// Extension is the factory ompig-slim loads (source form) or the standalone
// binary runs (baked form).
func Extension() *sdk.Extension {
	z := &zoroExt{}
	e := sdk.New("zoro")
	registerZoroTools(e)

	handler := func(ctx sdk.Context, args string) error {
		return z.toggle(ctx, args)
	}
	e.Command("zoro", "Toggle pentest security-testing mode (runs inside the zoro container). `/zoro <target> [depth]` starts the scan immediately; bare `/zoro` waits for the target in chat. Off: restores tools and ends the scan.", handler)
	e.Command("strix", "Alias for /zoro (omp-strix compatibility name).", handler)

	e.OnSessionStart(func(ctx sdk.Context, _ map[string]any) (any, error) {
		installAssets(ctx)
		return nil, nil
	})

	e.OnEvent(sdk.EventBeforeAgentStart, func(ctx sdk.Context, data map[string]any) (any, error) {
		return z.beforeAgentStart(ctx, data)
	})

	e.OnEvent(sdk.EventToolCall, func(ctx sdk.Context, data map[string]any) (any, error) {
		return z.toolCallGuard(ctx, data)
	})

	e.OnEvent(sdk.EventToolResult, func(ctx sdk.Context, data map[string]any) (any, error) {
		captureToolResult(ctx, data)
		return nil, nil
	})

	e.OnSessionShutdown(func(ctx sdk.Context, _ map[string]any) (any, error) {
		z.mu.Lock()
		isOwner := z.active && z.ownerSessionID != "" && sessionIDOf(ctx) == z.ownerSessionID
		z.mu.Unlock()
		if isOwner {
			_ = z.deactivate(ctx, false)
		}
		return nil, nil
	})

	return e
}

func sessionIDOf(ctx sdk.Context) string {
	id, err := ctx.GetSessionID()
	if err != nil {
		return ""
	}
	return id
}

// --- activation / deactivation ----------------------------------------------

func (z *zoroExt) toggle(ctx sdk.Context, args string) error {
	sc := ResolveScope(ctx)
	if sc.Child {
		ctx.Notify("Only the owning session can toggle Pentest mode.", "error")
		return nil
	}
	z.mu.Lock()
	active := z.active
	z.mu.Unlock()
	if active {
		return z.deactivate(ctx, true)
	}
	return z.activate(ctx, sc, strings.TrimSpace(args))
}

func (z *zoroExt) activate(ctx sdk.Context, sc SessionScope, target string) error {
	installAssets(ctx)
	if ok, _ := ctx.SetTheme("pentest-red"); !ok {
		ctx.Notify("Theme 'pentest-red' not loaded (continuing without it).", "warning")
	}
	_ = ctx.SetSessionName("pentest")

	preTools, err := ctx.GetActiveTools()
	if err == nil {
		z.mu.Lock()
		z.preTools = preTools
		z.mu.Unlock()
	}
	keep := map[string]bool{}
	for _, t := range orchestrationTools {
		keep[t] = true
	}
	var activeTools []string
	seen := map[string]bool{}
	for _, t := range preTools {
		if keep[t] && !seen[t] {
			activeTools = append(activeTools, t)
			seen[t] = true
		}
	}
	for _, t := range ZoroToolNames {
		if !seen[t] {
			activeTools = append(activeTools, t)
			seen[t] = true
		}
	}
	ctx.SetActiveTools(activeTools)

	z.mu.Lock()
	z.systemPrompt = BuildSystemPrompt(PromptOptions{})
	z.active = true
	z.scanStarted = false
	z.ownerSessionID = sessionIDOf(ctx)
	z.mu.Unlock()
	markScopeActive(sc, true)

	ctx.SetStatus("zoro_mode", strixStatusText(0))
	if target != "" {
		ctx.Notify("Pentest mode on — starting scan on: "+target, "info")
		if err := ctx.SendUserMessage(target, "nextTurn"); err != nil {
			ctx.Notify("Pentest mode on. Name the target in your next message to start the scan.", "warning")
		}
	} else {
		ctx.Notify("Pentest mode on. Name the target and depth (quick / standard / deep) in your next message — the scan starts there. /zoro again to exit.", "info")
	}
	return nil
}

func (z *zoroExt) deactivate(ctx sdk.Context, notifyUser bool) error {
	sc := ResolveScope(ctx)
	CloseTerminals(sc.Store.stateRoot())
	markScopeActive(sc, false)
	z.mu.Lock()
	z.active = false
	z.scanStarted = false
	z.systemPrompt = ""
	z.ownerSessionID = ""
	preTools := z.preTools
	z.preTools = nil
	z.mu.Unlock()
	if preTools != nil {
		ctx.SetActiveTools(preTools)
	}
	ctx.ClearStatus("zoro_mode")
	sc.Store.EndScan()
	if notifyUser {
		ctx.Notify("Pentest mode off.", "info")
	}
	return nil
}

// --- before_agent_start -------------------------------------------------------

func (z *zoroExt) beforeAgentStart(ctx sdk.Context, data map[string]any) (any, error) {
	z.mu.Lock()
	if !z.active || z.systemPrompt == "" {
		z.mu.Unlock()
		return nil, nil
	}
	if z.ownerSessionID != "" && sessionIDOf(ctx) != z.ownerSessionID {
		z.mu.Unlock()
		return nil, nil
	}
	prompt := z.systemPrompt
	alreadyStarted := z.scanStarted
	z.mu.Unlock()

	sc := ResolveScope(ctx)
	// Refresh the token total in the status line once per turn.
	z.refreshStatus(ctx, sc)

	if alreadyStarted {
		return map[string]any{"systemPrompt": prompt}, nil
	}
	z.mu.Lock()
	z.scanStarted = true
	z.mu.Unlock()

	if prior := sc.Store.ResumableScan(); prior != nil {
		_ = ctx.SetSessionName("pentest: " + truncateRunes(prior.Target, 60))
		rel := prior.Dir
		if r, err := filepath.Rel(sc.ProjectRoot, prior.Dir); err == nil {
			rel = r
		}
		return map[string]any{
			"systemPrompt": prompt,
			"message": map[string]any{
				"customType": "zoro_scan_resume",
				"content":    fmt.Sprintf("[scan] Resuming interrupted scan %s of %q (started %s). Prior artifacts are in %s — read notes/, coverage/, reports/ and threat-models/ there before re-running work.", prior.ScanID, prior.Target, prior.StartedAt, rel),
				"display":    true,
			},
		}, nil
	}
	target := strings.TrimSpace(fmt.Sprint(data["prompt"]))
	if target == "" || target == "<nil>" {
		target = "unspecified"
	}
	if _, err := sc.Store.BeginScan(target, "conversation", true); err != nil {
		ctx.Notify("Could not start scan state: "+err.Error(), "error")
		return map[string]any{"systemPrompt": prompt}, nil
	}
	_ = ctx.SetSessionName("pentest: " + truncateRunes(target, 60))
	return map[string]any{"systemPrompt": prompt}, nil
}

func (z *zoroExt) refreshStatus(ctx sdk.Context, sc SessionScope) {
	filePtr, _ := ctx.GetSessionFile()
	sessionFile := ""
	if filePtr != nil {
		sessionFile = *filePtr
	}
	main := MainSessionUsage(sessionFile)
	sub := CollectSubagentMetrics(sessionFile)
	total := main.EffectiveTokens + sub.SubagentUsage.EffectiveTokens
	ctx.SetStatus("zoro_mode", strixStatusText(total))
}

// --- tool_call guard ----------------------------------------------------------

func blockReason(reason string) (any, error) {
	return map[string]any{"block": true, "reason": reason}, nil
}

func (z *zoroExt) toolCallGuard(ctx sdk.Context, data map[string]any) (any, error) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return nil, nil
	}
	sc := ResolveScope(ctx)
	z.mu.Lock()
	selfActive := z.active && (z.ownerSessionID == "" || sessionIDOf(ctx) == z.ownerSessionID)
	z.mu.Unlock()
	active := selfActive || isScopeActive(sc)

	if zoroToolSet[toolName] && !active {
		return blockReason("Pentest mode is off. Run /zoro to activate the scan tools.")
	}
	if !active {
		return nil, nil
	}
	if !allowedInMode[toolName] {
		return blockReason("Pentest mode is on: host-side tools are disabled. Read source and write scratch through bash in the container (the checkout is at /workspace; scratch is /tmp/zoro-scratch).")
	}
	if toolName == "Agent" {
		input, _ := data["input"].(map[string]any)
		agentType, _ := input["subagent_type"].(string)
		if agentType != "" && !SandboxAgents[strings.ToLower(strings.TrimSpace(agentType))] {
			return blockReason("Pentest mode can spawn only pentest-* specialist agents (pentest-recon, pentest-hunter, pentest-validator, pentest-privesc, pentest-pivot, pentest-reporter).")
		}
	}
	if toolName == "bash" {
		input, _ := data["input"].(map[string]any)
		cmd, _ := input["command"].(string)
		if reason := dangerousCommandReason(cmd); reason != "" {
			return blockReason("Blocked by scan safety guardrail: " + reason)
		}
		st := sc.Store.ForScan()
		if st.scanPath != "" {
			if scan := sc.Store.ActiveScan(); scan != nil {
				if violations := CommandScopeViolations(cmd, st, scan); len(violations) > 0 {
					return blockReason(fmt.Sprintf("Bash command references out-of-scope host(s): %s. Scope is the scan target(s) plus register_egress-declared infrastructure — declare the endpoint with register_egress if it is legitimate infra.", strings.Join(violations, ", ")))
				}
			}
		}
	}
	return nil, nil
}

// --- evidence capture (feeds checkEvidenceGrounding) --------------------------

func captureToolResult(ctx sdk.Context, data map[string]any) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return
	}
	switch toolName {
	case "bash", "scan", "python", "terminal":
	default:
		return
	}
	sc := ResolveScope(ctx)
	st := sc.Store.ForScan()
	if st.scanPath == "" {
		return
	}
	text := toolResultText(data)
	if strings.TrimSpace(text) == "" {
		return
	}
	dir := filepath.Join(st.scanPath, "raw-output")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	name := fmt.Sprintf("%s-%s-%s.txt", strconv36(nowUnixMilli()), toolName, randHex(3))
	if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
		return
	}
	// Keep the newest 50 captures.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	for len(names) > 50 {
		oldest := names[0]
		for _, n := range names {
			if n < oldest {
				oldest = n
			}
		}
		_ = os.Remove(filepath.Join(dir, oldest))
		names = removeString(names, oldest)
	}
}

func removeString(in []string, s string) []string {
	out := in[:0]
	for _, v := range in {
		if v != s {
			out = append(out, v)
		}
	}
	return out
}

func toolResultText(data map[string]any) string {
	var parts []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 6 {
			return
		}
		switch t := v.(type) {
		case string:
			parts = append(parts, t)
		case []any:
			for _, x := range t {
				walk(x, depth+1)
			}
		case map[string]any:
			for _, k := range []string{"text", "content", "output", "result"} {
				if x, ok := t[k]; ok {
					walk(x, depth+1)
				}
			}
		}
	}
	for _, k := range []string{"content", "result", "output"} {
		if v, ok := data[k]; ok {
			walk(v, 0)
		}
	}
	return strings.Join(parts, "\n")
}

// --- baked asset installation ---------------------------------------------------

func installAssets(ctx sdk.Context) {
	sc := ResolveScope(ctx)
	if sc.Child {
		return
	}
	agentDir := AgentDir()
	// Specialist agents (only when absent — never clobber operator edits).
	if entries, err := agentsFS.ReadDir("assets/agents"); err == nil {
		destDir := filepath.Join(agentDir, "agents")
		_ = os.MkdirAll(destDir, 0o755)
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			dest := filepath.Join(destDir, e.Name())
			if _, err := os.Stat(dest); err == nil {
				continue
			}
			data, err := agentsFS.ReadFile("assets/agents/" + e.Name())
			if err == nil {
				_ = os.WriteFile(dest, data, 0o644)
			}
		}
	}
	// Theme.
	if len(pentestTheme) > 0 {
		destDir := filepath.Join(agentDir, "themes")
		_ = os.MkdirAll(destDir, 0o755)
		dest := filepath.Join(destDir, "pentest-red.json")
		if _, err := os.Stat(dest); err != nil {
			_ = os.WriteFile(dest, pentestTheme, 0o644)
		}
	}
	// Subagents on (only when the settings file does not exist yet).
	settingsPath := filepath.Join(agentDir, "subagents.json")
	if _, err := os.Stat(settingsPath); err != nil {
		_ = os.MkdirAll(agentDir, 0o755)
		_ = os.WriteFile(settingsPath, []byte("{\"enabled\": true}\n"), 0o644)
	}
}
