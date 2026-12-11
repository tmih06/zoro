// Package params holds the small shared helpers every other module needs:
// param-map accessors, time/ID formatting, and rune truncation. Leaf package
// (imports nothing internal) so any module may depend on it.
package params

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Str reads a string param (non-strings via fmt.Sprint, like the host JSON).
func Str(params map[string]any, key string) string {
	v, ok := params[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}

// StrOrNil returns a trimmed-or-nil string pointer for optional params.
func StrOrNil(params map[string]any, key string) *string {
	s := TrimSpaceStr(Str(params, key))
	if s == "" {
		return nil
	}
	return &s
}

// TrimSpaceStr is strings.TrimSpace (re-exported to avoid an import cycle
// of convenience in callers — kept local to avoid extra imports).
func TrimSpaceStr(s string) string {
	start := 0
	for start < len(s) && isSpaceByte(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isSpaceByte(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isSpaceByte(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

// StrList reads a string-list param.
func StrList(params map[string]any, key string) []string {
	v, ok := params[key]
	if !ok {
		return nil
	}
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			out = append(out, fmt.Sprint(x))
		}
		return out
	case string:
		if TrimSpaceStr(t) != "" {
			return []string{t}
		}
	case []string:
		return t
	}
	return nil
}

// Num reads a numeric param with a default.
func Num(params map[string]any, key string, def float64) float64 {
	if v, ok := params[key].(float64); ok {
		return v
	}
	return def
}

// Bool reads a boolean param.
func Bool(params map[string]any, key string) bool {
	b, _ := params[key].(bool)
	return b
}

// TruncateRunes caps s at n runes.
func TruncateRunes(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n])
	}
	return s
}

// Base36 renders n in base36 (filename-safe timestamps/ids).
func Base36(n int64) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if n == 0 {
		return "0"
	}
	var out []byte
	for n > 0 {
		out = append([]byte{digits[n%36]}, out...)
		n /= 36
	}
	return string(out)
}

// IsoNow is the canonical UTC timestamp format used on disk.
func IsoNow() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

// NowMilli is the current Unix time in milliseconds.
func NowMilli() int64 { return time.Now().UnixMilli() }

// RandHex returns n random bytes hex-encoded.
func RandHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// --- finding keys -----------------------------------------------------------

var (
	numSegRe  = regexp.MustCompile(`/(\d+)`)
	uuidSegRe = regexp.MustCompile(`/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	oidSegRe  = regexp.MustCompile(`/[0-9a-f]{24}`)
)

// NormalizePath replaces numeric/UUID path segments with {id}/{uuid}/{oid}.
// UUID/OID segments are rewritten before numeric ones (the TS applied the
// numeric rule first, which mangled UUIDs starting with digits).
func NormalizePath(path string) string {
	p := numSegRe.ReplaceAllString(oidSegRe.ReplaceAllString(uuidSegRe.ReplaceAllString(path, "/{uuid}"), "/{oid}"), "/{id}")
	return p
}

// FindingKey is the canonical dedup key: method + normalized path + param + CWE.
func FindingKey(method, endpoint, param, cwe string) string {
	m := strings.ToUpper(strings.TrimSpace(method))
	if m == "" {
		m = "GET"
	}
	p := NormalizePath(strings.ToLower(strings.TrimSpace(endpoint)))
	return strings.TrimSpace(fmt.Sprintf("%s %s %s %s", m, p,
		strings.ToLower(strings.TrimSpace(param)), strings.ToUpper(strings.TrimSpace(cwe))))
}

// JaccardSimilarity is token-set Jaccard similarity for fuzzy title dedup.
func JaccardSimilarity(a, b string) float64 {
	sa := tokenSet(a)
	sb := tokenSet(b)
	inter := 0
	for t := range sa {
		if sb[t] {
			inter++
		}
	}
	union := len(sa) + len(sb) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func tokenSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, t := range strings.Fields(strings.ToLower(s)) {
		if t != "" {
			out[t] = true
		}
	}
	return out
}
