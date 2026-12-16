package zoro

import (
	"fmt"
	"regexp"
	"strings"
	"sync"

	"github.com/tmih06/zoro/internal/scope"
)

// guardToolCall is the always-on tool boundary for the zoro harness. Ordinary
// ompig-slim tools remain normal; zoro only blocks unsafe URL/shell work and
// out-of-scope egress once a structured scan target is seen in this session.
func guardToolCall(w Workspace, toolName string, input map[string]any) (bool, string) {
	if toolName == "read" {
		path, _ := input["path"].(string)
		lowerPath := strings.ToLower(strings.TrimSpace(path))
		if strings.HasPrefix(lowerPath, "http://") || strings.HasPrefix(lowerPath, "https://") || strings.HasPrefix(lowerPath, "www.") {
			if scope.BlockedFetchURL(path) {
				return true, "Blocked: URL resolves to a restricted metadata/internal address."
			}
			return true, "Zoro blocks the native read URL branch because it is not SSRF-guarded. Use `zoro-tool fetch` for external documentation/intel, bash+curl for target requests, and read for local files/directories."
		}
	}
	if toolName != "bash" {
		return false, ""
	}
	cmd, _ := input["command"].(string)
	return guardShellCommand(w, cmd, "Bash command")
}

var workspaceTargets sync.Map // workspace root -> first structured scan target (session memory only)

func boundWorkspaceTarget(root string) string {
	if value, ok := workspaceTargets.Load(root); ok {
		target, _ := value.(string)
		return target
	}
	return ""
}

func bindWorkspaceTarget(root, target string) string {
	value, _ := workspaceTargets.LoadOrStore(root, target)
	bound, _ := value.(string)
	return bound
}

func guardShellCommand(w Workspace, cmd, label string) (bool, string) {
	if reason := dangerousCommandReason(cmd); reason != "" {
		return true, "Blocked by scan safety guardrail: " + reason
	}
	if hosts := restrictedCommandHosts(cmd); len(hosts) > 0 {
		return true, fmt.Sprintf("Blocked by scan safety guardrail: %s references restricted metadata/internal host(s): %s.", label, strings.Join(hosts, ", "))
	}
	target := boundWorkspaceTarget(w.Root)
	scanTarget := zoroScanTarget(cmd)
	if scanTarget != "" {
		if target == "" {
			target = bindWorkspaceTarget(w.Root, scanTarget)
		} else if !w.Store.ScopeForTarget(target).Permits(scanTarget) {
			return true, fmt.Sprintf("scan target is outside this session's authorized scope (%s); use the authorized target or start a new session for a different target", target)
		}
	}
	if target != "" && !zoroFetchCommand(cmd) {
		if violations := w.Store.ScopeForTarget(target).CommandViolations(cmd); len(violations) > 0 {
			return true, fmt.Sprintf("%s references out-of-scope host(s): %s. Scope is the scan target(s) plus public egress infrastructure declared in scan egress JSON.", label, strings.Join(violations, ", "))
		}
	}
	return false, ""
}

var restrictedHosts = map[string]bool{
	"169.254.169.254":          true,
	"metadata.google.internal": true,
	"100.100.2.136":            true,
}

func restrictedCommandHosts(cmd string) []string {
	var out []string
	for _, raw := range scope.HostsInCommand(cmd) {
		host := scope.NormalizeHost(raw)
		if restrictedHosts[host] {
			out = append(out, host)
		}
	}
	return out
}

// zoroScanTarget extracts the explicit target from `zoro-tool scan MODE TARGET`.
// The first structured scan target becomes this session's scope boundary.
func zoroScanTarget(cmd string) string {
	tokens, safe := simpleShellTokens(cmd)
	if !safe || len(tokens) < 4 || tokens[0] != "zoro-tool" || tokens[1] != "scan" {
		return ""
	}
	switch tokens[2] {
	case "nmap", "nuclei", "recon-sweep":
	default:
		return ""
	}
	if strings.HasPrefix(tokens[3], "-") {
		return ""
	}
	return scope.NormalizeHost(tokens[3])
}

// zoroFetchCommand recognizes one quoted `zoro-tool fetch URL` invocation.
// That helper is SSRF-guarded itself and intentionally allowed to retrieve
// out-of-scope documentation; chained shell commands still go through the
// normal scope check.
func zoroFetchCommand(cmd string) bool {
	tokens, safe := simpleShellTokens(cmd)
	return safe && len(tokens) >= 3 && tokens[0] == "zoro-tool" && tokens[1] == "fetch"
}

func simpleShellTokens(cmd string) ([]string, bool) {
	var out []string
	var tok strings.Builder
	var quote rune
	escaped := false
	flush := func() {
		if tok.Len() > 0 {
			out = append(out, tok.String())
			tok.Reset()
		}
	}
	for _, r := range cmd {
		if escaped {
			tok.WriteRune(r)
			escaped = false
			continue
		}
		if r == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if r == quote {
				quote = 0
				continue
			}
			tok.WriteRune(r)
			continue
		}
		switch r {
		case '\'', '"':
			quote = r
		case ' ', '\t', '\n', '\r':
			flush()
		case ';', '&', '|', '<', '>', '(', ')', '`', '$':
			return nil, false
		default:
			tok.WriteRune(r)
		}
	}
	if escaped || quote != 0 {
		return nil, false
	}
	flush()
	return out, true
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
