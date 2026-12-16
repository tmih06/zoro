package zoro

import "testing"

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
