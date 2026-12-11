package zoro

// Mode guardrails — Go port of the omp-strix tool_call hook (src/index.ts)
// and bash-tool.ts commandScopeViolations. In zoro the harness already runs
// inside the container, so the guard is about mode discipline (which tools
// may run, scoped egress, destructive commands), not docker routing.

import (
	"regexp"
	"strings"
)

// SandboxAgents are the only specialist types spawnable in pentest mode.
var SandboxAgents = map[string]bool{
	"pentest-recon":     true,
	"pentest-hunter":    true,
	"pentest-validator": true,
	"pentest-reporter":  true,
	"pentest-privesc":   true,
	"pentest-pivot":     true,
}

// orchestrationTools stay active in the root session while pentest mode is
// on (harness machinery, not host access — everything is in-container).
var orchestrationTools = []string{
	"bash", "Agent", "get_subagent_result", "steer_subagent", "todo",
}

// dangerousCommands block destructive/exfiltrating commands even inside the
// container — a pentest agent should never need them.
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

var (
	schemeHostOnlyRe = regexp.MustCompile(`[a-z][a-z0-9+.-]*://([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`)
	standaloneIPRe   = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
)

// CommandScopeViolations returns literal network destinations in a command
// outside the scan's allowed egress (target hosts + registered endpoints).
// Only scheme://host literals and standalone IPs count (bare dotted words
// are often source filenames); loopback literals are always allowed (local
// forwarders such as socat/tor are not targets).
func CommandScopeViolations(command string, store *Store, scan *ActiveScan) []string {
	if scan == nil || scan.Target == "" {
		return nil
	}
	allowed := store.ScopeHosts(scan)
	lower := strings.ToLower(command)
	var violations []string
	add := func(host string) {
		host = NormalizeHost(host)
		if host == "" || IsLocalLiteral(host) || HostAllowed(host, allowed) {
			return
		}
		violations = append(violations, host)
	}
	for _, m := range schemeHostOnlyRe.FindAllStringSubmatch(lower, -1) {
		add(m[1])
	}
	// Standalone IPs: the char before must not be alnum/dot/slash (so
	// 1.2.3.4 inside a longer token or filename suffix doesn't count), and
	// the char after must not be alnum/dot/slash either.
	for _, loc := range standaloneIPRe.FindAllStringIndex(lower, -1) {
		if loc[0] > 0 {
			prev := lower[loc[0]-1]
			if prev == '.' || prev == '/' || (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') {
				continue
			}
		}
		if loc[1] < len(lower) {
			next := lower[loc[1]]
			if next == '.' || next == '/' || (next >= 'a' && next <= 'z') || (next >= '0' && next <= '9') {
				continue
			}
		}
		add(lower[loc[0]:loc[1]])
	}
	return violations
}
