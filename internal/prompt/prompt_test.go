package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tmih06/zoro/internal/tools"
)

func TestPromptBuildAndSkills(t *testing.T) {
	p := BuildSystemPrompt(PromptOptions{})
	for _, want := range []string{"YOU ARE THE ROOT AGENT", "AUTHORIZED TARGETS:", "12 deferred runtime/security tools", "This session's workspace", "automatically rolls `final-report.*`", "new_subagent", "role:\"@pentest-recon\"", "run_in_background:false", "zoro-pentest"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	if strings.Contains(p, "__ZORO_") {
		t.Fatal("unresolved prompt placeholder")
	}
	var foundSQL, foundXSS, foundState bool
	for _, sk := range ListSkills() {
		foundSQL = foundSQL || sk.Category+"/"+sk.Name == "vulnerabilities/sql_injection"
		foundXSS = foundXSS || sk.Category+"/"+sk.Name == "vulnerabilities/xss"
		foundState = foundState || sk.Category+"/"+sk.Name == "coordination/state_files"
	}
	if !foundSQL || !foundXSS || !foundState {
		t.Fatal("vulnerability/state references missing from embedded corpus")
	}
	if len(ListSkills()) < 75 {
		t.Fatalf("skill count: %d", len(ListSkills()))
	}
}

func TestSpecialistRolesSelectOnlyNeededZoroTools(t *testing.T) {
	entries, err := rolesFS.ReadDir("assets/roles")
	if err != nil {
		t.Fatal(err)
	}
	zoroNames := map[string]bool{}
	for _, name := range tools.ZoroToolNames {
		zoroNames[name] = true
	}
	for _, entry := range entries {
		data, err := rolesFS.ReadFile("assets/roles/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		start := strings.Index(text, "zoro_tools: [")
		end := strings.Index(text, "]\n---")
		if start < 0 || end < 0 {
			t.Fatalf("%s missing zoro_tools frontmatter", entry.Name())
		}
		selected := 0
		for _, raw := range strings.Split(text[start+len("zoro_tools: ["):end], ",") {
			tool := strings.TrimSpace(raw)
			if !zoroNames[tool] {
				t.Fatalf("%s selects invalid zoro tool %q", entry.Name(), tool)
			}
			selected++
		}
		if selected == 0 || selected > 12 {
			t.Fatalf("%s selects %d zoro tools; expected a small role-specific subset", entry.Name(), selected)
		}
		if !strings.Contains(text, "codemode") || !strings.Contains(text, "hides those declarations") {
			t.Fatalf("%s does not retain native deferred-tool access", entry.Name())
		}
	}
}

func TestSpecialistsBecomeNativeRolePrompts(t *testing.T) {
	specialists := Specialists()
	if len(specialists) != 6 {
		t.Fatalf("specialist count: %d", len(specialists))
	}
	for _, specialist := range specialists {
		if !strings.HasPrefix(specialist.Name, "pentest-") {
			t.Fatalf("bad specialist name %q", specialist.Name)
		}
		if len(specialist.Tools) == 0 || len(specialist.Tools) > 12 {
			t.Fatalf("%s has %d scoped zoro tools", specialist.Name, len(specialist.Tools))
		}
		rolePrompt := RolePrompt(specialist)
		if strings.HasPrefix(rolePrompt, "---") || !strings.Contains(rolePrompt, "Role-scoped zoro tools") || !strings.Contains(rolePrompt, "codemode") {
			t.Fatalf("%s role prompt is not a scoped native role prompt: %.160q", specialist.Name, rolePrompt)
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
