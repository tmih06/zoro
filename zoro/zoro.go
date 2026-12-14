package zoro

// Zoro — adversarial security-testing overlay for ompig-slim: a Go-native
// PiG extension plugin.
//
// There is no slash command, mode switch, or first-prompt capture. The
// container is the pentest harness, and loading the plugin simply adds a
// compact authorized-testing section to ompig-slim's ordinary chat loop,
// contributes the zoro skill/roles, keeps zoro tools deferred behind
// codemode/tool_search, and applies scan guardrails. Scan state is explicit:
// the model calls start_scan when the operator names an authorized target.
// Session shutdown closes any live scan and zoro-owned terminals.
//
// This file is the thin host adapter around ompig-slim lifecycle events.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/executor"
	"github.com/tmih06/zoro/internal/prompt"
	"github.com/tmih06/zoro/internal/session"
	"github.com/tmih06/zoro/internal/tools"
)

// Extension is the factory ompig-slim loads (source form) or the standalone
// binary runs (baked form).
func Extension() *sdk.Extension {
	e := sdk.New("zoro")
	tools.Register(e, executor.Default())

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
		return beforeAgentStart(ctx, data)
	})

	e.OnEvent(sdk.EventToolCall, func(ctx sdk.Context, data map[string]any) (any, error) {
		return toolCallGuard(ctx, data)
	})

	e.OnEvent(sdk.EventToolResult, func(ctx sdk.Context, data map[string]any) (any, error) {
		captureToolResult(ctx, data)
		return nil, nil
	})

	e.OnSessionShutdown(func(ctx sdk.Context, _ map[string]any) (any, error) {
		b := session.BindScope(ctx)
		if b.Scope.Child {
			return nil, nil
		}
		executor.Default().CloseTerminals(b.Scope.Store.StateRoot())
		b.Scope.Store.EndScan()
		return nil, nil
	})

	return e
}

// --- before_agent_start -------------------------------------------------------

func beforeAgentStart(ctx sdk.Context, data map[string]any) (any, error) {
	b := session.BindScope(ctx)
	if b.Scope.Child {
		return nil, nil
	}
	ensureDiscoveryTools(ctx)
	opts := prompt.PromptOptions{}
	if active := b.Scope.Store.ActiveScan(); active != nil {
		opts.Target = active.Target
		opts.ScanMode = active.ScanMode
	}
	injectPromptOverlay(data, prompt.BuildSystemPrompt(opts))
	return nil, nil
}

// ensureDiscoveryTools activates only ompig-slim's existing tool-discovery
// primitives when they are configured inactive. Deferred zoro tools remain
// undeclared and callable through codemode; tool_search can still opt a narrow
// subset into direct declarations.
func ensureDiscoveryTools(ctx sdk.Context) {
	active, err := ctx.GetActiveTools()
	if err != nil {
		return
	}
	seen := make(map[string]bool, len(active))
	for _, name := range active {
		seen[name] = true
	}
	missing := make([]string, 0, 2)
	for _, name := range []string{"codemode", "tool_search"} {
		if !seen[name] {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		ctx.SetActiveTools(append(active, missing...))
	}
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

// --- tool_call guard ----------------------------------------------------------

func toolCallGuard(ctx sdk.Context, data map[string]any) (any, error) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return nil, nil
	}
	input, _ := data["input"].(map[string]any)
	if blocked, reason := guardToolCall(session.BindScope(ctx), toolName, input); blocked {
		return map[string]any{"block": true, "reason": reason}, nil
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

// InstallAssets installs zoro-managed role prompts, role settings, skill,
// theme, and subagent enablement files into ompig-slim's agent directory. The
// container entrypoint calls this before the harness starts because
// ompig-slim loads SettingsManager and subagent role configuration during
// startup; it also migrates existing zoro-home volumes.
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

	roleDir := filepath.Join(agentDir, "prompts")
	remember(os.MkdirAll(roleDir, 0o755))
	for _, specialist := range prompt.Specialists() {
		if specialist.Name == "" {
			continue
		}
		remember(writeFileIfChanged(filepath.Join(roleDir, specialist.Name+".md"), []byte(prompt.RolePrompt(specialist)), 0o644))
		// Zoro owned these typed-agent files in earlier installations. v0.3.3
		// uses native dynamic roles instead, so stale copies would only be
		// unused duplicate definitions in the agents directory.
		if err := os.Remove(filepath.Join(agentDir, "agents", specialist.Name+".md")); err != nil && !os.IsNotExist(err) {
			remember(err)
		}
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
	remember(ensureRoleSettings(agentDir))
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

func objectMember(root map[string]any, key string) (map[string]any, bool) {
	value, ok := root[key].(map[string]any)
	if !ok {
		value = map[string]any{}
		root[key] = value
		return value, true
	}
	return value, false
}

func roleDisplayName(name string) string {
	short := strings.TrimPrefix(name, "pentest-")
	if short == "" {
		return name
	}
	return strings.ToUpper(short[:1]) + short[1:]
}

// ensureRoleSettings adopts ompig-slim v0.3.3's native dynamic role system.
// Zoro owns only the pentest-* role entries; unrelated settings, model roles,
// tags, file permissions, and user-chosen pentest role model assignments are
// preserved.
func ensureRoleSettings(agentDir string) error {
	path := filepath.Join(agentDir, "settings.json")
	root := map[string]any{}
	var fileMode os.FileMode = 0o600
	if info, err := os.Stat(path); err == nil {
		fileMode = info.Mode().Perm()
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if len(strings.TrimSpace(string(data))) > 0 {
			if err := json.Unmarshal(data, &root); err != nil {
				return fmt.Errorf("parse %s: %w", path, err)
			}
		}
	}
	changed := false
	modelRoles, rolesChanged := objectMember(root, "modelRoles")
	changed = changed || rolesChanged
	modelTags, tagsChanged := objectMember(root, "modelTags")
	changed = changed || tagsChanged
	for _, specialist := range prompt.Specialists() {
		if specialist.Name == "" {
			continue
		}
		if current, _ := modelRoles[specialist.Name].(string); strings.TrimSpace(current) == "" {
			modelRoles[specialist.Name] = "@default"
			changed = true
		}
		tag, _ := modelTags[specialist.Name].(map[string]any)
		if tag == nil {
			tag = map[string]any{}
			modelTags[specialist.Name] = tag
			changed = true
		}
		if tag["name"] == nil {
			tag["name"] = "Pentest " + roleDisplayName(specialist.Name)
			changed = true
		}
		if tag["color"] == nil {
			tag["color"] = "error"
			changed = true
		}
		if tag["subagent"] != true {
			tag["subagent"] = true
			changed = true
		}
		promptPath := filepath.Join(agentDir, "prompts", specialist.Name+".md")
		if tag["systemPrompt"] != promptPath {
			tag["systemPrompt"] = promptPath
			changed = true
		}
	}
	if !changed {
		return nil
	}
	data, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".zoro.tmp"
	if err := os.WriteFile(tmp, data, fileMode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
