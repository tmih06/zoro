package evidence

// Evidence owns only the proof vocabulary used by automatic final-report
// assembly: findings notes containing concrete exploit proof must be filed or
// disclosed as unfinished gaps. Report validation is intentionally guidance-
// based; zoro does not capture raw tool output or gate report files.

import "regexp"

var proofMarkerRe = regexp.MustCompile(`(?i)\b(uid=|gid=|root:|/etc/passwd|/etc/shadow|union select|information_schema|@@version|interactsh|oast|callback received|169\.254\.169\.254|password hash|nt authority\\)\b`)

// HasProofMarker reports concrete exploit proof in text.
func HasProofMarker(text string) bool { return proofMarkerRe.MatchString(text) }
