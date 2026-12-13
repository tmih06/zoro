package zoro

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallAssetsRefreshesManagedFilesWithoutTouchingSettings(t *testing.T) {
	agentDir := t.TempDir()
	t.Setenv("OMPIG_SLIM_CODING_AGENT_DIR", agentDir)
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"defaultProvider":"openai","defaultModel":"gpt-5","customKeep":{"x":1}}`
	settingsPath := filepath.Join(agentDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := InstallAssets(); err != nil {
		t.Fatal(err)
	}

	for _, rel := range []string{
		"agents/pentest-recon.md",
		"skills/zoro-pentest/SKILL.md",
		"themes/pentest-red.json",
		"subagents.json",
	} {
		if _, err := os.Stat(filepath.Join(agentDir, rel)); err != nil {
			t.Errorf("missing installed asset %s: %v", rel, err)
		}
	}
	agent, err := os.ReadFile(filepath.Join(agentDir, "agents", "pentest-recon.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(agent), "---") || !strings.Contains(string(agent), "ext:zoro/scan") {
		t.Fatalf("bad typed specialist asset: %.160q", agent)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != original {
		t.Fatalf("settings changed: %s", data)
	}
	if info, err := os.Stat(settingsPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("settings mode not preserved: %v %v", info, err)
	}
	if err := InstallAssets(); err != nil {
		t.Fatal(err)
	}
}
