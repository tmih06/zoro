package zoro

import "testing"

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
	for _, name := range []string{"write", "edit", "bash", "codemode"} {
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
