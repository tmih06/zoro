package zoro

// Zoro — adversarial security-testing overlay for ompig-slim: a Go-native
// PiG extension plugin.
//
// There is no slash command, mode switch, or scan lifecycle ceremony. The
// container is the pentest harness, and loading the plugin simply adds a
// compact authorized-testing section to ompig-slim's ordinary chat loop,
// contributes the zoro skill/roles, keeps zoro tools deferred behind
// codemode/tool_search, maintains one implicit scan workspace per session,
// and applies scope guardrails. Session shutdown closes zoro-owned terminals
// and leaves the session scan resumable.
//
// This file is the thin host adapter around ompig-slim lifecycle events.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/executor"
	"github.com/tmih06/zoro/internal/prompt"
	"github.com/tmih06/zoro/internal/scope"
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
		refreshFinalReport(b)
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
	if scan, err := b.Scope.Store.EnsureScan(); err == nil {
		if text, _ := data["prompt"].(string); text != "" {
			if target := inferAuthorizedTarget(text); target != "" {
				_ = b.Scope.Store.SetScanTargetIfEmpty(target)
			}
			if scanMode := inferScanMode(text); scanMode != "" {
				_ = b.Scope.Store.SetScanMode(scanMode)
			}
			if updated := b.Scope.Store.ActiveScan(); updated != nil {
				scan = updated
			}
		}
		opts.Target = scan.Target
		opts.ScanMode = scan.ScanMode
		opts.ScanDir = scan.Dir
	}
	refreshFinalReport(b)
	injectPromptOverlay(data, prompt.BuildSystemPrompt(opts))
	return nil, nil
}

// refreshFinalReport keeps final-report artifacts current without a finish
// tool. It is deliberately cheap and best-effort: ordinary conversation does
// not generate a report, while any coverage/degradation/filed-finding state
// does. Open follow-ups and unfiled proof notes remain visible as gaps.
func refreshFinalReport(b session.BoundScope) {
	bound, err := b.Scope.Store.BoundScan()
	if err != nil || !tools.HasFinalReportInput(bound) {
		return
	}
	_ = tools.WriteFinalReport(bound, b.SessionFile,
		"Authorized security test session. See findings, coverage, and open follow-ups for current status.")
}

var targetKeywordRe = regexp.MustCompile(`\b(target|scope|authoriz\w*|scan|pentest|test|security|assess|audit|vulnerab\w*|exploit|recon)\b`)

var targetFileSuffixes = []string{
	".json", ".md", ".go", ".py", ".txt", ".yaml", ".yml", ".toml", ".xml",
	".html", ".htm", ".js", ".ts", ".tsx", ".jsx", ".css", ".lock", ".mod",
}

func plausibleTargetHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || host == "localhost" {
		return false
	}
	for _, suffix := range targetFileSuffixes {
		if strings.HasSuffix(host, suffix) {
			return false
		}
	}
	return true
}

// inferAuthorizedTarget conservatively derives session scope from operator
// text. It only accepts hosts on lines that explicitly talk about targeting,
// authorization, scanning, or testing, plus bare target-only lines. Random
// documentation links and filenames in ordinary discussion do not widen scope.
func inferAuthorizedTarget(text string) string {
	seen := map[string]bool{}
	var out []string
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		lower := strings.ToLower(line)
		explicit := targetKeywordRe.MatchString(lower) || strings.Contains(lower, "attack surface")
		bareTargetLine := len(line) <= 120 && len(strings.Fields(line)) <= 3
		if !explicit && !bareTargetLine {
			continue
		}
		for _, host := range scopeHostsInProse(line) {
			if !plausibleTargetHost(host) || seen[host] {
				continue
			}
			seen[host] = true
			out = append(out, host)
		}
	}
	return strings.Join(out, "\n")
}

// inferScanMode recognizes explicit operator depth wording. Absent wording
// leaves the workspace default of standard.
func inferScanMode(text string) string {
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "diff") || strings.Contains(lower, "white-box") || strings.Contains(lower, "whitebox"):
		return "diff"
	case strings.Contains(lower, "quick"):
		return "quick"
	case strings.Contains(lower, "deep"):
		return "deep"
	case strings.Contains(lower, "standard"):
		return "standard"
	default:
		return ""
	}
}

// scopeHostsInProse is a tiny indirection so target inference uses the same
// host extraction/normalization rules as the scope package without exposing a
// second regex dialect here.
func scopeHostsInProse(text string) []string {
	return scope.HostsInProse(text)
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
	if refreshesFinalReport(toolName) {
		refreshFinalReport(b)
	}
}

func refreshesFinalReport(toolName string) bool {
	switch toolName {
	case "write", "edit", "multi_edit", "bash", "terminal", "codemode",
		"create_vulnerability_report", "create_dependency_report", "register_egress":
		return true
	}
	return false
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
