package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tmih06/zoro/internal/mode"
)

func TestPromptBuildAndSkills(t *testing.T) {
	p := BuildSystemPrompt(PromptOptions{})
	for _, want := range []string{"YOU ARE THE ROOT AGENT", "AUTHORIZED TARGETS:", "operator names the target", "deferred `zoro` tool namespace", "new_subagent", "run_specialist", "agent_type:\"pentest-recon\"", "zoro-pentest"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	if strings.Contains(p, "__ZORO_") {
		t.Fatal("unresolved prompt placeholder")
	}
	var foundSQL, foundXSS bool
	for _, sk := range ListSkills() {
		foundSQL = foundSQL || sk.Category+"/"+sk.Name == "vulnerabilities/sql_injection"
		foundXSS = foundXSS || sk.Category+"/"+sk.Name == "vulnerabilities/xss"
	}
	if !foundSQL || !foundXSS {
		t.Fatal("vulnerability references missing from embedded corpus")
	}
	if len(ListSkills()) < 75 {
		t.Fatalf("skill count: %d", len(ListSkills()))
	}
}

func TestSpecialistAgentsSelectOnlyNeededZoroTools(t *testing.T) {
	entries, err := AgentsFS.ReadDir("assets/agents")
	if err != nil {
		t.Fatal(err)
	}
	zoroNames := map[string]bool{}
	for _, name := range mode.ToolNames {
		zoroNames[name] = true
	}
	for _, entry := range entries {
		data, err := AgentsFS.ReadFile("assets/agents/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		start := strings.Index(text, "tools: [")
		end := strings.Index(text, "]\n---")
		if start < 0 || end < 0 {
			t.Fatalf("%s missing tools frontmatter", entry.Name())
		}
		selected := 0
		for _, raw := range strings.Split(text[start+len("tools: ["):end], ",") {
			tool := strings.TrimSpace(raw)
			if zoroNames[tool] {
				t.Fatalf("%s directly declares deferred zoro tool %s", entry.Name(), tool)
			}
			if strings.HasPrefix(tool, "ext:") {
				name := strings.TrimPrefix(tool, "ext:zoro/")
				if !strings.HasPrefix(tool, "ext:zoro/") || !zoroNames[name] {
					t.Fatalf("%s selects invalid extension tool %q", entry.Name(), tool)
				}
				selected++
			}
		}
		if selected == 0 || selected > 12 {
			t.Fatalf("%s selects %d zoro tools; expected a small role-specific subset", entry.Name(), selected)
		}
		if !strings.Contains(text, "codemode") || !strings.Contains(text, "already declared") {
			t.Fatalf("%s does not retain native deferred-tool access", entry.Name())
		}
	}
}

func TestSpecialistNamesComeFromAgentAssets(t *testing.T) {
	names := SpecialistNames()
	if len(names) != 6 {
		t.Fatalf("specialist count: %d (%v)", len(names), names)
	}
	for _, name := range names {
		if !strings.HasPrefix(name, "pentest-") {
			t.Fatalf("bad specialist name %q in %v", name, names)
		}
	}
}

func TestWriteSkillBundle(t *testing.T) {
	agentDir := t.TempDir()
	dir := filepath.Join(agentDir, "skills", SkillName)
	if err := WriteSkillBundle(dir); err != nil {
		t.Fatal(err)
	}
	index, err := os.ReadFile(filepath.Join(dir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"name: zoro-pentest", "description: \"", "references/vulnerabilities/sql_injection.md", "Reference index:"} {
		if !strings.Contains(string(index), want) {
			t.Errorf("skill index missing %q", want)
		}
	}
	ref, err := os.ReadFile(filepath.Join(dir, "references", "vulnerabilities", "sql_injection.md"))
	if err != nil || !strings.Contains(string(ref), "SQL") || strings.HasPrefix(string(ref), "---") {
		t.Fatalf("reference install failed: %v", err)
	}
	entry := SkillPromptEntry(agentDir)
	if entry["name"] != SkillName || entry["filePath"] != filepath.Join(agentDir, "skills", SkillName, "SKILL.md") {
		t.Fatalf("bad skill entry: %#v", entry)
	}
}
