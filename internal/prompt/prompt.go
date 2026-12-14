package prompt

// Zoro is a thin overlay on ompig-slim: the root prompt is a compact section,
// while methodology lives in one native skill whose references are loaded on
// demand instead of being inlined into every turn. Skill/role/theme files are
// filesystem assets installed by scripts/agent_assets.py; only the tiny prompt
// template is embedded because the extension needs it on every root turn.

import (
	_ "embed"
	"path/filepath"
	"strings"
)

//go:embed assets/prompt_template.txt
var promptTemplate string

const (
	// SkillName is the single native skill exposed to ompig-slim.
	SkillName = "zoro-pentest"
	// SkillDescription stays short because it is part of the native skills catalog.
	SkillDescription = "Authorized penetration-testing methodology: scan modes, vulnerability playbooks, coordination, evidence, and tool recipes. Load only the reference matching the immediate test."
)

// SkillPromptEntry returns ompig-slim's prompt-option shape for the installed bundle.
func SkillPromptEntry(agentDir string) map[string]any {
	skillPath := filepath.Join(agentDir, "skills", SkillName, "SKILL.md")
	return map[string]any{
		"name": SkillName, "description": SkillDescription,
		"filePath": skillPath, "baseDir": filepath.Dir(skillPath),
	}
}

// PromptOptions mirrors the scan metadata available to the prompt overlay.
type PromptOptions struct {
	Target   string
	ScanMode string
	ScanDir  string
}

// BuildSystemPrompt renders only zoro's overlay section; ompig-slim owns the
// base prompt, tool declarations, context files, and native skill catalog.
func BuildSystemPrompt(opts PromptOptions) string {
	targets := "- (not yet inferred — the operator-named target in this conversation is authoritative)"
	if strings.TrimSpace(opts.Target) != "" {
		var lines []string
		for _, t := range strings.Split(opts.Target, "\n") {
			if t = strings.TrimSpace(t); t != "" {
				lines = append(lines, "- "+t)
			}
		}
		if len(lines) > 0 {
			targets = strings.Join(lines, "\n")
		}
	}
	rendered := strings.Replace(promptTemplate, "__ZORO_TARGETS__", targets, 1)
	scanDir := strings.TrimSpace(opts.ScanDir)
	if scanDir == "" {
		scanDir = ".zoro (available after the first agent turn)"
	}
	return strings.Replace(rendered, "__ZORO_SCAN_DIR__", scanDir, 1)
}
