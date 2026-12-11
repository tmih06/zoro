package zoro

// Host-scope policy module — one home for: host extraction (command literals,
// prose mentions, fetch URLs), normalization, private/metadata host
// classification, the allowed set, and verdicts.
//
// The three extractions genuinely differ and are intentionally NOT unified
// into one regex; they share normalization + classification underneath:
//   - HostsInCommand: scheme://host literals + standalone IPs (bash guard)
//   - HostsInProse:   bare dotted words in prose (plan scope check)
//   - BlockedFetchURL: anchored prefix patterns (fetch_url SSRF guard)

import (
	"regexp"
	"strconv"
	"strings"
)

// --- normalization (moved verbatim) -------------------------------------------

var scopeSchemeRe = regexp.MustCompile(`^[a-z][a-z0-9+.-]*://`)

// NormalizeHost strips scheme, userinfo, port, and path from a target token.
func NormalizeHost(token string) string {
	h := strings.ToLower(strings.TrimSpace(token))
	h = scopeSchemeRe.ReplaceAllString(h, "")
	if at := strings.LastIndex(h, "@"); at >= 0 {
		h = h[at+1:]
	}
	if i := strings.Index(h, "/"); i >= 0 {
		h = h[:i]
	}
	h = regexp.MustCompile(`:\d+$`).ReplaceAllString(h, "")
	h = strings.Trim(h, ".")
	return h
}

// HostAllowed is symmetric label-boundary containment: example.com ↔ sub.example.com.
func HostAllowed(host string, allowed []string) bool {
	for _, t := range allowed {
		if host == t || strings.HasSuffix(host, "."+t) || strings.HasSuffix(t, "."+host) {
			return true
		}
	}
	return false
}

var localLiteralRe = regexp.MustCompile(`^127(?:\.\d{1,3}){3}$`)

// IsLocalLiteral reports loopback/unspecified literals (local forwarders, never targets).
func IsLocalLiteral(host string) bool {
	return localLiteralRe.MatchString(host) || host == "0.0.0.0"
}

var (
	internalSuffixRe = regexp.MustCompile(`\.(internal|local|lan|corp|home|private|svc|cluster)$`)
	dottedHostRe     = regexp.MustCompile(`^[a-z0-9-]+(\.[a-z0-9-]+)+$`)
)

// IsPublicEgressHost reports whether a host may be registered as egress
// infrastructure — never an internal/metadata address.
func IsPublicEgressHost(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		var oct [4]int
		isIP := true
		for i, p := range parts {
			n, err := strconv.Atoi(p)
			if err != nil || n < 0 || n > 255 {
				isIP = false
				break
			}
			oct[i] = n
		}
		if isIP {
			a, b := oct[0], oct[1]
			if a == 0 || a == 10 || a == 127 || a >= 224 {
				return false
			}
			if a == 169 && b == 254 {
				return false // link-local — cloud metadata lives here
			}
			if a == 100 && b >= 64 && b <= 127 {
				return false // CGNAT
			}
			if a == 172 && b >= 16 && b <= 31 {
				return false
			}
			if a == 192 && b == 168 {
				return false
			}
			if a == 198 && (b == 18 || b == 19) {
				return false
			}
			return true
		}
	}
	if !dottedHostRe.MatchString(host) {
		return false
	}
	return !internalSuffixRe.MatchString(host)
}

// --- extraction ---------------------------------------------------------------

var (
	schemeHostOnlyRe = regexp.MustCompile(`[a-z][a-z0-9+.-]*://([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`)
	standaloneIPRe   = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`)
	proseHostRe      = regexp.MustCompile(`(?i)\b(?:https?://)?([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\b`)
)

// HostsInCommand extracts literal network destinations from a shell command:
// scheme://host literals plus standalone IPs whose neighbouring characters
// are not alnum/dot/slash (so IPs inside longer tokens don't count).
// Occurrence order: all scheme hosts first, then standalone IPs.
func HostsInCommand(command string) []string {
	lower := strings.ToLower(command)
	var out []string
	for _, m := range schemeHostOnlyRe.FindAllStringSubmatch(lower, -1) {
		out = append(out, m[1])
	}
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
		out = append(out, lower[loc[0]:loc[1]])
	}
	return out
}

// HostsInProse extracts bare dotted words (hosts, IPs, filenames like
// package.json) from prose. Duplicates kept, occurrence order.
func HostsInProse(text string) []string {
	var out []string
	for _, m := range proseHostRe.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	return out
}

// --- fetch URL blocking (moved verbatim) --------------------------------------

var blockedFetchPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)^https?://169\.254\.169\.254`),
	regexp.MustCompile(`(?i)^https?://metadata\.google\.internal`),
	regexp.MustCompile(`(?i)^https?://100\.100\.2\.136`),
	regexp.MustCompile(`(?i)^https?://(10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.0\.0\.0|localhost|\[::1\])`),
}

// BlockedFetchURL reports whether a URL is a metadata/internal literal the
// fetch tool must never request. Anchored-prefix semantics preserved.
func BlockedFetchURL(rawURL string) bool {
	for _, pat := range blockedFetchPatterns {
		if pat.MatchString(rawURL) {
			return true
		}
	}
	return false
}

// --- Scope ---------------------------------------------------------------------

// Scope is the allowed-egress verdict for one scan: target hosts plus
// registered egress endpoints. active is false when the target produced no
// host token (guard then fails open, as before).
type Scope struct {
	allowed []string
	active  bool
}

// NewScope tokenizes and normalizes the target, then appends egress hosts
// raw (as ScopeHosts did).
func NewScope(target string, egressHosts []string) Scope {
	var allowed []string
	active := false
	if strings.TrimSpace(target) != "" {
		for _, tok := range strings.FieldsFunc(target, func(r rune) bool { return r == ' ' || r == ',' || r == '\t' || r == '\n' }) {
			if h := NormalizeHost(tok); h != "" {
				allowed = append(allowed, h)
				active = true
			}
		}
	}
	allowed = append(allowed, egressHosts...)
	return Scope{allowed: allowed, active: active}
}

// Allowed returns the allowed hosts (target-then-egress order).
func (s Scope) Allowed() []string {
	out := make([]string, len(s.allowed))
	copy(out, s.allowed)
	return out
}

// Allows reports symmetric label-boundary containment (no local exemption).
func (s Scope) Allows(host string) bool {
	return HostAllowed(NormalizeHost(host), s.allowed)
}

// Permits reports Allows or local-literal (the guard/plan test).
func (s Scope) Permits(host string) bool {
	h := NormalizeHost(host)
	return IsLocalLiteral(h) || HostAllowed(h, s.allowed)
}

// CommandViolations returns out-of-scope literal destinations in a shell
// command. Nil when the scope is inactive (fail-open preserved).
func (s Scope) CommandViolations(command string) []string {
	if !s.active {
		return nil
	}
	var violations []string
	for _, host := range HostsInCommand(command) {
		host = NormalizeHost(host)
		if host == "" || IsLocalLiteral(host) || HostAllowed(host, s.allowed) {
			continue
		}
		violations = append(violations, host)
	}
	return violations
}

// ProseViolations returns out-of-scope host mentions in prose. No active
// gate (plan behavior preserved); duplicates kept.
func (s Scope) ProseViolations(text string) []string {
	var violations []string
	for _, host := range HostsInProse(text) {
		host = NormalizeHost(host)
		if !IsLocalLiteral(host) && !HostAllowed(host, s.allowed) {
			violations = append(violations, host)
		}
	}
	return violations
}

// ScopeFor builds the Scope for a scan from this store (migration adapter;
// the Scan refactor replaces it with (*Scan).Scope()).
func (s *Store) ScopeFor(scan *ActiveScan) Scope {
	var egress []string
	if s.scanPath != "" {
		for _, e := range s.ListEgress() {
			egress = append(egress, e.Host)
		}
	}
	target := ""
	if scan != nil {
		target = scan.Target
	}
	return NewScope(target, egress)
}
