package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPromptBuildAndSkills(t *testing.T) {
	p := BuildSystemPrompt(PromptOptions{})
	for _, want := range []string{"YOU ARE THE ROOT AGENT", "AUTHORIZED TARGETS:", "This session's workspace", "automatically rolls `final-report.*`", "new_subagent", "role:\"@pentest-recon\"", "run_in_background:false", "zoro-pentest"} {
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

func TestSpecialistRolesDoNotDeclareZoroTools(t *testing.T) {
	entries, err := rolesFS.ReadDir("assets/roles")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		data, err := rolesFS.ReadFile("assets/roles/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if strings.Contains(text, "zoro_tools") {
			t.Fatalf("%s still declares zoro tool scope", entry.Name())
		}
		if !strings.Contains(text, "zoro-tool terminal") || !strings.Contains(text, "no extension tools") {
			t.Fatalf("%s does not retain CLI-helper guidance", entry.Name())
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
		rolePrompt := RolePrompt(specialist)
		if strings.HasPrefix(rolePrompt, "---") || strings.Contains(rolePrompt, "Role-scoped zoro tools") {
			t.Fatalf("%s role prompt is not clean native role guidance: %.160q", specialist.Name, rolePrompt)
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
