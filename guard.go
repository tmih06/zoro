package zoro

// Mode guardrails — the tool_call hook and egress-scope checks. In zoro
// the harness already runs inside the container, so the guard is about mode
// discipline (which tools may run, scoped egress, destructive commands),
// not docker routing.

import "regexp"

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

// CommandScopeViolations returns literal network destinations in a command
// outside the scan's allowed egress (delegates to the Scope module).
func CommandScopeViolations(command string, store *Store, scan *ActiveScan) []string {
	if scan == nil || scan.Target == "" {
		return nil
	}
	return store.ScopeFor(scan).CommandViolations(command)
}
