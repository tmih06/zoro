package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPromptBuild(t *testing.T) {
	p := BuildSystemPrompt(PromptOptions{Target: "app.example.com", ScanDir: "/tmp/scan"})
	for _, want := range []string{"YOU ARE THE ROOT AGENT", "- app.example.com", "This session's workspace", "automatically rolls `final-report.*`", "new_subagent", "role:\"@pentest-recon\"", "run_in_background:false", "zoro-pentest"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	if strings.Contains(p, "__ZORO_") {
		t.Fatal("unresolved prompt placeholder")
	}
	entry := SkillPromptEntry("/tmp/agent")
	if entry["name"] != SkillName || entry["filePath"] != filepath.Join("/tmp/agent", "skills", SkillName, "SKILL.md") {
		t.Fatalf("bad skill entry: %#v", entry)
	}
}

func TestFilesystemAssetsRemainValid(t *testing.T) {
	roles, err := os.ReadDir("assets/roles")
	if err != nil {
		t.Fatal(err)
	}
	if len(roles) != 6 {
		t.Fatalf("role count: %d", len(roles))
	}
	for _, entry := range roles {
		data, err := os.ReadFile(filepath.Join("assets/roles", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		text := string(data)
		if strings.Contains(text, "zoro_tools") || !strings.Contains(text, "zoro-tool terminal") || !strings.Contains(text, "`zoro-tool` CLI commands") {
			t.Fatalf("%s lost native-role CLI-helper guidance", entry.Name())
		}
	}
	count := 0
	if err := filepath.WalkDir("assets/skills", func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".md") && entry.Name() != "README.md" && !strings.HasPrefix(entry.Name(), "__") {
			count++
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if count < 75 {
		t.Fatalf("skill count: %d", count)
	}
}
