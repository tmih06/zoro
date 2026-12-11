package prompt

import (
	"strings"
	"testing"
)

func TestPromptBuildAndSkills(t *testing.T) {
	p := BuildSystemPrompt(PromptOptions{})
	for _, want := range []string{"YOU ARE THE ROOT AGENT", "vulnerabilities/sql_injection", "AUTHORIZED TARGETS:", "operator names the target"} {
		if !strings.Contains(p, want) {
			t.Errorf("prompt missing %q", want)
		}
	}
	if strings.Contains(p, "__ZORO_") {
		t.Fatal("unresolved prompt placeholder")
	}
	body, ok := LoadSkillBody("sql-injection")
	if !ok || !strings.Contains(body, "SQL") {
		t.Fatalf("hyphenated skill load failed: ok=%v", ok)
	}
	if _, ok := LoadSkillBody("vulnerabilities/xss"); !ok {
		t.Fatal("category skill load failed")
	}
	if len(ListSkills()) < 75 {
		t.Fatalf("skill count: %d", len(ListSkills()))
	}
}
