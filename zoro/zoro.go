package zoro

// Zoro — adversarial security-testing mode for ompig-slim: a Go-native
// PiG extension plugin.
//
// `/zoro` toggles pentest mode on/off. There is no Docker
// routing layer: the whole engagement runs inside one zoro container image
// (ompig-slim + this plugin + the pentest toolchain baked together), so
// bash/terminal execute directly where the agent already lives. On
// activation a compact pentest section is added to ompig-slim's prompt, the
// zoro skill bundle is exposed, the pentest-red theme is applied, and the
// first prompt after activation is captured as the scan target. Zoro tools
// stay deferred behind codemode/tool_search. Off (or session shutdown) ends
// the scan; finish_scan keeps the mode on for discussion.
//
// This file is the thin host adapter: activation state lives in mode.go;
// this file performs host effects (theme, tools, status, notifications)
// from mode snapshots.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/executor"
	"github.com/tmih06/zoro/internal/mode"
	"github.com/tmih06/zoro/internal/params"
	"github.com/tmih06/zoro/internal/prompt"
	"github.com/tmih06/zoro/internal/report"
	"github.com/tmih06/zoro/internal/session"
	"github.com/tmih06/zoro/internal/store"
	"github.com/tmih06/zoro/internal/tools"
)

func zoroStatusText(total int64) string {
	s := "◆ ZORO v" + report.Version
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
	mode *mode.Mode
}

// Extension is the factory ompig-slim loads (source form) or the standalone
// binary runs (baked form).
func Extension() *sdk.Extension {
	z := &zoroExt{mode: mode.GlobalMode()}
	e := sdk.New("zoro")
	tools.Register(e, executor.Default())

	handler := func(ctx sdk.Context, args string) error {
		return z.toggle(ctx, args)
	}
	e.Command("zoro", "Toggle pentest security-testing mode (runs inside the zoro container). `/zoro <target> [depth]` starts the scan immediately; bare `/zoro` waits for the target in chat. Off: restores tools and ends the scan.", handler)

	e.OnSessionStart(func(ctx sdk.Context, _ map[string]any) (any, error) {
		installAssets(session.BindScope(ctx))
		return nil, nil
	})

	e.OnEvent(sdk.EventResourcesDiscover, func(ctx sdk.Context, _ map[string]any) (any, error) {
		installAssets(session.BindScope(ctx))
		agentDir := session.AgentDir()
		result := map[string]any{}
		skillPath := filepath.Join(agentDir, "skills", prompt.SkillName, "SKILL.md")
		if _, err := os.Stat(skillPath); err == nil {
			result["skillPaths"] = []string{skillPath}
		}
		themePath := filepath.Join(agentDir, "themes", "pentest-red.json")
		if _, err := os.Stat(themePath); err == nil {
			result["themePaths"] = []string{themePath}
		}
		return result, nil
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
		b := session.BindScope(ctx)
		if snap, ok := z.mode.DeactivateByOwner(b.SessionID, b.Scope.ProjectRoot); ok {
			z.teardown(ctx, snap, false)
		}
		return nil, nil
	})

	return e
}

// --- activation / deactivation ----------------------------------------------

func (z *zoroExt) toggle(ctx sdk.Context, args string) error {
	b := session.BindScope(ctx)
	if b.Scope.Child {
		ctx.Notify("Only the owning session can toggle Pentest mode.", "error")
		return nil
	}
	if _, ok := z.mode.Lookup(b.Scope); ok {
		return z.deactivate(ctx, true)
	}
	return z.activate(ctx, b, strings.TrimSpace(args))
}

func (z *zoroExt) activate(ctx sdk.Context, b session.BoundScope, target string) error {
	installAssets(b)
	if ok, _ := ctx.SetTheme("pentest-red"); !ok {
		ctx.Notify("Theme 'pentest-red' not loaded (continuing without it).", "warning")
	}
	_ = ctx.SetSessionName("pentest")

	preTools, err := ctx.GetActiveTools()
	if err != nil {
		preTools = nil
	}
	snap, already := z.mode.Activate(b, prompt.BuildSystemPrompt(prompt.PromptOptions{}), preTools)
	_ = already
	ctx.SetActiveTools(z.mode.ActiveToolSet(snap.PreTools))

	ctx.SetStatus("zoro_mode", zoroStatusText(0))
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
	b := session.BindScope(ctx)
	snap, ok := z.mode.DeactivateByOwner(b.SessionID, b.Scope.ProjectRoot)
	if !ok {
		snap, ok = z.mode.DeactivateByScope(b.Scope)
	}
	if !ok {
		return nil
	}
	z.teardown(ctx, snap, notifyUser)
	return nil
}

// teardown performs host effects from the STORED activation snapshot (never
// a re-resolved scope).
func (z *zoroExt) teardown(ctx sdk.Context, snap mode.ActivationSnapshot, notifyUser bool) {
	executor.Default().CloseTerminals(snap.Scope.Store.StateRoot())
	if snap.PreTools != nil {
		ctx.SetActiveTools(mode.WithoutZoroTools(snap.PreTools))
	}
	ctx.ClearStatus("zoro_mode")
	snap.Scope.Store.EndScan()
	if notifyUser {
		ctx.Notify("Pentest mode off.", "info")
	}
}

// --- before_agent_start -------------------------------------------------------

func (z *zoroExt) beforeAgentStart(ctx sdk.Context, data map[string]any) (any, error) {
	b := session.BindScope(ctx)
	dec := z.mode.Prompt(b)
	if !dec.Inject {
		return nil, nil
	}
	z.refreshStatus(ctx, b)
	injectPromptOverlay(data, dec.Prompt)
	if !dec.ClaimStart {
		return nil, nil
	}
	if prior := b.Scope.Store.ResumableScan(); prior != nil {
		_ = ctx.SetSessionName("pentest: " + params.TruncateRunes(prior.Target, 60))
		rel := prior.Dir
		if r, err := filepath.Rel(b.Scope.ProjectRoot, prior.Dir); err == nil {
			rel = r
		}
		return map[string]any{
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
	if _, err := b.Scope.Store.BeginScan(target, "conversation", true); err != nil {
		z.mode.AbortScanStart(b.Scope)
		ctx.Notify("Could not start scan state: "+err.Error(), "error")
		return nil, nil
	}
	_ = ctx.SetSessionName("pentest: " + params.TruncateRunes(target, 60))
	return nil, nil
}

// injectPromptOverlay edits ompig-slim's prompt inputs instead of replacing
// the whole rendered prompt. Mutation is enough: before_agent_start handlers
// receive the normalized options object and may return nil after editing it.
func injectPromptOverlay(data map[string]any, layer string) {
	options, _ := data["systemPromptOptions"].(map[string]any)
	if options == nil {
		return
	}
	if sections, ok := options["sections"].(*sdk.SystemPromptSections); ok {
		sections.Set("zoro", layer)
	}
	entry := prompt.SkillPromptEntry(session.AgentDir())
	skills, _ := options["skills"].([]any)
	for _, item := range skills {
		if existing, _ := item.(map[string]any); existing != nil && existing["name"] == prompt.SkillName {
			return
		}
	}
	options["skills"] = append(skills, entry)
}

func (z *zoroExt) refreshStatus(ctx sdk.Context, b session.BoundScope) {
	main := store.MainSessionUsage(b.SessionFile)
	sub := store.CollectSubagentMetrics(b.SessionFile)
	total := main.EffectiveTokens + sub.SubagentUsage.EffectiveTokens
	ctx.SetStatus("zoro_mode", zoroStatusText(total))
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
	input, _ := data["input"].(map[string]any)
	if blocked, reason := z.mode.Guard(session.BindScope(ctx), toolName, input); blocked {
		return blockReason(reason)
	}
	return nil, nil
}

// --- evidence capture (feeds grounding) ---------------------------------------

func captureToolResult(ctx sdk.Context, data map[string]any) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return
	}
	b := session.BindScope(ctx)
	bound, err := b.Scope.Store.BoundScan()
	if err != nil {
		return
	}
	bound.Evidence().CaptureToolResult(data)
}

// --- baked asset installation ---------------------------------------------------

func installAssets(b session.BoundScope) {
	if b.Scope.Child {
		return
	}
	_ = InstallAssets()
}

// InstallAssets installs zoro-managed agent, skill, theme, and subagent
// enablement files into ompig-slim's agent directory. The container entrypoint
// calls this before the harness starts because ompig-slim snapshots typed
// subagent definitions while constructing each session; it also migrates
// existing zoro-home volumes.
func InstallAssets() error {
	agentDir := session.AgentDir()
	if abs, err := filepath.Abs(agentDir); err == nil {
		agentDir = abs
	}
	var firstErr error
	remember := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}

	// Specialist agents are zoro-managed assets; refresh them so installations
	// do not keep stale, tool-bloated frontmatter from older releases.
	if entries, err := prompt.AgentsFS.ReadDir("assets/agents"); err == nil {
		destDir := filepath.Join(agentDir, "agents")
		remember(os.MkdirAll(destDir, 0o755))
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".md") {
				continue
			}
			data, err := prompt.AgentsFS.ReadFile("assets/agents/" + e.Name())
			if err == nil {
				remember(writeFileIfChanged(filepath.Join(destDir, e.Name()), data, 0o644))
			}
		}
	} else {
		remember(err)
	}

	remember(prompt.WriteSkillBundle(filepath.Join(agentDir, "skills", prompt.SkillName)))
	if len(prompt.ThemeBytes) > 0 {
		destDir := filepath.Join(agentDir, "themes")
		remember(os.MkdirAll(destDir, 0o755))
		remember(writeFileIfChanged(filepath.Join(destDir, "pentest-red.json"), prompt.ThemeBytes, 0o644))
	}

	settingsPath := filepath.Join(agentDir, "subagents.json")
	if _, err := os.Stat(settingsPath); err != nil {
		remember(os.MkdirAll(agentDir, 0o755))
		remember(writeFileIfChanged(settingsPath, []byte("{\"enabled\": true}\n"), 0o644))
	}
	return firstErr
}

func writeFileIfChanged(path string, data []byte, mode os.FileMode) error {
	if existing, err := os.ReadFile(path); err == nil && string(existing) == string(data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, mode)
}
