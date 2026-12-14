package zoro

// Zoro — adversarial security-testing overlay for ompig-slim: a Go-native
// PiG extension plugin.
//
// There is no slash command, mode switch, or scan lifecycle ceremony. The
// container is the pentest harness, and loading the plugin simply adds a
// compact authorized-testing section to ompig-slim's ordinary chat loop,
// contributes the zoro skill/roles, maintains one implicit scan workspace per session,
// and applies scope guardrails. Session shutdown refreshes final-report artifacts
// and leaves the session scan resumable.
//
// This file is the thin host adapter around ompig-slim lifecycle events.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	sdk "github.com/MichaelKinsy/PiG/extensions/sdk"
	"github.com/tmih06/zoro/internal/prompt"
	"github.com/tmih06/zoro/internal/scope"
	"github.com/tmih06/zoro/internal/session"
)

// Extension is the factory ompig-slim loads (source form) or the standalone
// binary runs (baked form).
func Extension() *sdk.Extension {
	e := sdk.New("zoro")
	e.OnEvent(sdk.EventResourcesDiscover, func(ctx sdk.Context, _ map[string]any) (any, error) {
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
		afterToolResult(ctx, data)
		return nil, nil
	})

	e.OnSessionShutdown(func(ctx sdk.Context, _ map[string]any) (any, error) {
		b := session.BindScope(ctx)
		if b.Scope.Child {
			return nil, nil
		}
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
	scan := b.Scope.Store.ActiveScan()
	if scan == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "zoro-tool", "report", scan.Dir,
		"--session-file", b.SessionFile,
		"--scan-id", scan.ScanID,
		"--target", scan.Target,
		"--scan-mode", scan.ScanMode,
		"--started-at", scan.StartedAt,
		"--summary", "Authorized security test session. See findings, coverage, and open follow-ups for current status.")
	// Reporting is best-effort and container-first: zoro-tool is baked into the
	// image, while a missing/failing helper must never interrupt the agent turn.
	_ = cmd.Run()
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
		for _, host := range scope.HostsInProse(line) {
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

// ensureDiscoveryTools activates only ompig-slim's existing tool-discovery
// primitives when they are configured inactive. Zoro registers no extension
// tools; codemode remains needed for native subagent fan-in and tool_search
// remains ompig-slim's discovery surface.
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

// --- tool-result refresh -----------------------------------------------------------

func afterToolResult(ctx sdk.Context, data map[string]any) {
	toolName, _ := data["toolName"].(string)
	if toolName == "" {
		return
	}
	b := session.BindScope(ctx)
	if refreshesFinalReport(toolName) {
		refreshFinalReport(b)
	}
}

func refreshesFinalReport(toolName string) bool {
	switch toolName {
	case "write", "edit", "multi_edit", "bash", "codemode":
		return true
	}
	return false
}
