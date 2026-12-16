package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/tmih06/zoro/internal/scope"
)

func TestScopeForTargetFiltersEgress(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "egress"), 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(name, host string) {
		t.Helper()
		payload := fmt.Sprintf(`{"id":%q,"host":%q,"purpose":"proxy","agent":"root","createdAt":"2026-01-01T00:00:00.000Z"}`, name, host)
		if err := os.WriteFile(filepath.Join(root, "egress", name+".json"), []byte(payload), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("egr-public", "Proxy.Example.com")
	write("egr-internal", "169.254.169.254")

	st := NewStore(root)
	sc := st.ScopeForTarget("example.com")
	if violations := sc.CommandViolations("curl https://proxy.example.com"); len(violations) != 0 {
		t.Fatalf("valid native egress not allowed: %v", violations)
	}
	if violations := sc.CommandViolations("curl https://169.254.169.254"); len(violations) != 1 {
		t.Fatalf("internal native egress must stay blocked: %v", violations)
	}
	if violations := sc.CommandViolations("curl https://api.example.com"); len(violations) != 0 {
		t.Fatalf("target subdomain not allowed: %v", violations)
	}
	if violations := sc.CommandViolations("curl https://evil.example"); len(violations) != 1 {
		t.Fatalf("out-of-scope host must violate: %v", violations)
	}
}

func TestScopeForTargetWithoutTargetIsInactive(t *testing.T) {
	st := NewStore(t.TempDir())
	if violations := st.ScopeForTarget("").CommandViolations("curl https://anything.example"); len(violations) != 0 {
		t.Fatalf("inactive scope should fail open before a target is bound: %v", violations)
	}
	if !scope.IsPublicEgressHost("proxy.example.com") || !scope.IsPublicEgressHost("8.8.8.8") {
		t.Fatal("public hosts refused")
	}
	if scope.IsPublicEgressHost("169.254.169.254") || scope.IsPublicEgressHost("db.internal") || scope.IsPublicEgressHost("192.168.1.5") {
		t.Fatal("internal hosts must be refused")
	}
}
