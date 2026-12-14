package zoro

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInstallAssetsConfiguresNativeRolesWithoutClobberingSettings(t *testing.T) {
	agentDir := t.TempDir()
	t.Setenv("OMPIG_SLIM_CODING_AGENT_DIR", agentDir)
	if err := os.MkdirAll(agentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	original := `{"defaultProvider":"openai","defaultModel":"gpt-5","customKeep":{"x":1},"modelRoles":{"custom-role":"@slow","pentest-hunter":"@slow"},"modelTags":{"custom-role":{"name":"Custom","subagent":true}}}`
	settingsPath := filepath.Join(agentDir, "settings.json")
	if err := os.WriteFile(settingsPath, []byte(original), 0o640); err != nil {
		t.Fatal(err)
	}
	staleAgent := filepath.Join(agentDir, "agents", "pentest-recon.md")
	if err := os.MkdirAll(filepath.Dir(staleAgent), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(staleAgent, []byte("stale typed agent"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := InstallAssets(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(staleAgent); !os.IsNotExist(err) {
		t.Fatalf("stale typed specialist was not migrated away: %v", err)
	}

	for _, rel := range []string{
		"prompts/pentest-recon.md",
		"skills/zoro-pentest/SKILL.md",
		"themes/pentest-red.json",
		"subagents.json",
	} {
		if _, err := os.Stat(filepath.Join(agentDir, rel)); err != nil {
			t.Errorf("missing installed asset %s: %v", rel, err)
		}
	}
	rolePrompt, err := os.ReadFile(filepath.Join(agentDir, "prompts", "pentest-recon.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(rolePrompt)
	if strings.HasPrefix(text, "---") || !strings.Contains(text, "reconnaissance specialist") || !strings.Contains(text, "Role-scoped zoro tools: `terminal`") || !strings.Contains(text, "Call them through `codemode`") {
		t.Fatalf("bad native role prompt: %.240q", text)
	}

	data, err := os.ReadFile(settingsPath)
	if err != nil {
		t.Fatal(err)
	}
	var settings map[string]any
	if err := json.Unmarshal(data, &settings); err != nil {
		t.Fatal(err)
	}
	if settings["defaultProvider"] != "openai" || settings["defaultModel"] != "gpt-5" {
		t.Fatalf("provider defaults changed: %s", data)
	}
	if keep, ok := settings["customKeep"].(map[string]any); !ok || keep["x"] != float64(1) {
		t.Fatalf("custom settings not preserved: %s", data)
	}
	roles := settings["modelRoles"].(map[string]any)
	if roles["custom-role"] != "@slow" || roles["pentest-hunter"] != "@slow" || roles["pentest-recon"] != "@default" {
		t.Fatalf("modelRoles not merged: %#v", roles)
	}
	tags := settings["modelTags"].(map[string]any)
	custom := tags["custom-role"].(map[string]any)
	recon := tags["pentest-recon"].(map[string]any)
	if custom["name"] != "Custom" || custom["subagent"] != true {
		t.Fatalf("custom role tag not preserved: %#v", custom)
	}
	if recon["subagent"] != true || recon["systemPrompt"] != filepath.Join(agentDir, "prompts", "pentest-recon.md") {
		t.Fatalf("pentest role tag not configured: %#v", recon)
	}
	if info, err := os.Stat(settingsPath); err != nil || info.Mode().Perm() != 0o640 {
		t.Fatalf("settings mode not preserved: %v %v", info, err)
	}
	if err := InstallAssets(); err != nil {
		t.Fatal(err)
	}
}

func TestInferAuthorizedTargetIsConservative(t *testing.T) {
	cases := []struct {
		name string
		text string
		want string
	}{
		{"target-only line", "target.example, standard depth", "target.example"},
		{"explicit URL", "Please pentest https://app.example.com/login today", "app.example.com"},
		{"security assessment", "Please assess the security of https://api.example.com", "api.example.com"},
		{"ordinary documentation", "Read https://go.dev/doc/effective_go and then explain the design in detail", ""},
		{"latest is not test", "Read https://example.com/docs/latest/release-notes in detail", ""},
		{"filename", "Inspect settings.json and report what changed", ""},
		{"localhost ignored", "scan localhost with nmap", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := inferAuthorizedTarget(tc.text); got != tc.want {
				t.Fatalf("inferAuthorizedTarget(%q) = %q, want %q", tc.text, got, tc.want)
			}
		})
	}
}

func TestInferScanMode(t *testing.T) {
	for text, want := range map[string]string{
		"target.example, quick depth":       "quick",
		"run a deep test on target.example": "deep",
		"diff-scope review target.example":  "diff",
		"target.example":                    "",
	} {
		if got := inferScanMode(text); got != want {
			t.Errorf("inferScanMode(%q) = %q, want %q", text, got, want)
		}
	}
}

func TestRefreshesFinalReportOnlyAfterMutations(t *testing.T) {
	for _, name := range []string{"write", "edit", "bash", "terminal", "codemode", "create_vulnerability_report"} {
		if !refreshesFinalReport(name) {
			t.Fatalf("%s should refresh final report", name)
		}
	}
	for _, name := range []string{"read", "grep", "web_search", "new_subagent"} {
		if refreshesFinalReport(name) {
			t.Fatalf("%s should not refresh final report", name)
		}
	}
}
