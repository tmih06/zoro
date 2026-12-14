package zoro

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/tmih06/zoro/internal/scope"
	"github.com/tmih06/zoro/internal/session"
)

// guardToolCall is the always-on tool boundary for the zoro harness. Ordinary
// ompig-slim tools remain normal; zoro only blocks unsafe URL/shell work and
// out-of-scope egress while a scan is bound.
func guardToolCall(b session.BoundScope, toolName string, input map[string]any) (bool, string) {
	if toolName == "read" {
		path, _ := input["path"].(string)
		lowerPath := strings.ToLower(strings.TrimSpace(path))
		if strings.HasPrefix(lowerPath, "http://") || strings.HasPrefix(lowerPath, "https://") || strings.HasPrefix(lowerPath, "www.") {
			if scope.BlockedFetchURL(path) {
				return true, "Blocked: URL resolves to a restricted metadata/internal address."
			}
			return true, "Zoro blocks the native read URL branch because it is not SSRF-guarded. Use deferred fetch_url for external documentation/intel, bash+curl for target requests, and read for local files/directories."
		}
	}
	if toolName != "bash" {
		return false, ""
	}
	cmd, _ := input["command"].(string)
	if reason := dangerousCommandReason(cmd); reason != "" {
		return true, "Blocked by scan safety guardrail: " + reason
	}
	if bound, err := b.Scope.Store.BoundScan(); err == nil && bound.Live() {
		if violations := bound.Scope().CommandViolations(cmd); len(violations) > 0 {
			return true, fmt.Sprintf("Bash command references out-of-scope host(s): %s. Scope is the scan target(s) plus register_egress-declared infrastructure — declare the endpoint with register_egress if it is legitimate infra.", strings.Join(violations, ", "))
		}
	}
	return false, ""
}

var dangerousCommands = []struct {
	Pattern *regexp.Regexp
	Reason  string
}{
	{regexp.MustCompile(`\brm\s+(-[a-zA-Z]*f[a-zA-Z]*\s+(-[a-zA-Z]*r[a-zA-Z]*)?|(-[a-zA-Z]*r[a-zA-Z]*\s+)?-[a-zA-Z]*f[a-zA-Z]*)\s+(?:--\s+)?/(\s|$|\*|etc|boot|bin|sbin|usr|lib|var|dev|proc|sys|root|home)`),
		"Recursive forced deletion of system-critical paths"},
	{regexp.MustCompile(`\bdd\b.*\bof\s*=\s*/dev/`), "Direct write to block device"},
	{regexp.MustCompile(`\bmkfs\b`), "Filesystem format command"},
	{regexp.MustCompile(`>\s*/dev/[sh]d[a-z]`), "Redirect to block device"},
	{regexp.MustCompile(`:\(\)\{\s*:\|\s*:&\s*\}\s*;`), "Fork bomb"},
	{regexp.MustCompile(`\b(shutdown|poweroff|halt)\b(\s|$)`), "System shutdown/halt"},
	{regexp.MustCompile(`\bcurl\b.*\$\(env\)`), "Environment variable exfiltration via curl"},
	{regexp.MustCompile(`\bcurl\b.*\$\(cat\s+/etc/(passwd|shadow)`), "Credential exfiltration via curl"},
	{regexp.MustCompile(`\bbase64\s+(-d|--decode)\b.*\|\s*(ba)?sh\b`), "Base64 decode-and-pipe to shell"},
}

func dangerousCommandReason(cmd string) string {
	for _, d := range dangerousCommands {
		if d.Pattern.MatchString(cmd) {
			return d.Reason
		}
	}
	return ""
}
