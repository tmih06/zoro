package evidence

// Evidence module — owns the capture→grounding loop and the proof
// vocabulary in one place: tool-result capture, binary capture, retention
// (newest 50 files, lexicographic), evidence grounding (verbatim 20-char
// excerpt in the newest 20 captures), and the proof regex predicates shared
// by report claim checks and the finish_scan gate.

import (
	"fmt"
	"github.com/tmih06/zoro/internal/params"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	rawOutputDirName     = "raw-output"
	maxEvidenceFiles     = 50
	groundingRecentFiles = 20
	groundingExcerptLen  = 20
)

// EvidenceStore is the capture/grounding seam.
type EvidenceStore interface {
	// CaptureToolResult saves a hook tool-result payload; returns saved path or "".
	CaptureToolResult(data map[string]any) string
	// CaptureBinary saves raw binary output; returns saved path or "".
	CaptureBinary(raw string) string
	// IsGrounded reports whether evidence quotes a captured output verbatim.
	IsGrounded(evidence string) bool
}

type fileEvidence struct {
	dir        string // <scanPath>/raw-output; "" means disabled
	nowMilli   func() int64
	randSuffix func() string
}

type disabledEvidence struct{}

func (disabledEvidence) CaptureToolResult(map[string]any) string { return "" }
func (disabledEvidence) CaptureBinary(string) string             { return "" }
func (disabledEvidence) IsGrounded(string) bool                  { return true }

// NewEvidenceStore returns a dir-backed store for a scan path ("" = disabled).
func NewEvidenceStore(scanPath string) EvidenceStore {
	if scanPath == "" {
		return disabledEvidence{}
	}
	return &fileEvidence{
		dir:        filepath.Join(scanPath, rawOutputDirName),
		nowMilli:   func() int64 { return time.Now().UnixMilli() },
		randSuffix: func() string { return params.RandHex(3) },
	}
}

// EvidenceForScanDir adapts a scan dir to the evidence seam ("" = disabled).
func EvidenceForScanDir(dir string) EvidenceStore {
	return NewEvidenceStore(dir)
}

var captureToolNames = map[string]bool{"bash": true, "scan": true, "python": true, "terminal": true}

func (e *fileEvidence) CaptureToolResult(data map[string]any) string {
	toolName, _ := data["toolName"].(string)
	if !captureToolNames[toolName] {
		return ""
	}
	text := toolResultText(data)
	if strings.TrimSpace(text) == "" {
		return ""
	}
	name := fmt.Sprintf("%s-%s-%s.txt", params.Base36(e.nowMilli()), toolName, e.randSuffix())
	path, err := e.write(name, []byte(text))
	if err != nil {
		return ""
	}
	e.prune()
	return path
}

func (e *fileEvidence) CaptureBinary(raw string) string {
	name := fmt.Sprintf("cmd-%s.bin", params.Base36(e.nowMilli()))
	path, err := e.write(name, []byte(raw))
	if err != nil {
		return ""
	}
	e.prune()
	return path
}

func (e *fileEvidence) write(name string, data []byte) (string, error) {
	if err := os.MkdirAll(e.dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(e.dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (e *fileEvidence) prune() {
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		return
	}
	var names []string
	for _, en := range entries {
		if !en.IsDir() {
			names = append(names, en.Name())
		}
	}
	sort.Strings(names)
	for len(names) > maxEvidenceFiles {
		_ = os.Remove(filepath.Join(e.dir, names[0]))
		names = names[1:]
	}
}

func (e *fileEvidence) IsGrounded(evidence string) bool {
	entries, err := os.ReadDir(e.dir)
	if err != nil {
		return true // no outputs yet — can't verify
	}
	var files []string
	for _, en := range entries {
		if !en.IsDir() {
			files = append(files, en.Name())
		}
	}
	sort.Strings(files)
	if len(files) > groundingRecentFiles {
		files = files[len(files)-groundingRecentFiles:]
	}
	for _, name := range files {
		data, err := os.ReadFile(filepath.Join(e.dir, name))
		if err != nil {
			continue
		}
		content := string(data)
		for i := 0; i+groundingExcerptLen <= len(evidence); i++ {
			if strings.Contains(content, evidence[i:i+groundingExcerptLen]) {
				return true
			}
		}
	}
	return false
}

// toolResultText extracts display text from a tool_result hook payload.
func toolResultText(data map[string]any) string {
	var parts []string
	var walk func(v any, depth int)
	walk = func(v any, depth int) {
		if depth > 6 {
			return
		}
		switch t := v.(type) {
		case string:
			parts = append(parts, t)
		case []any:
			for _, x := range t {
				walk(x, depth+1)
			}
		case map[string]any:
			for _, k := range []string{"text", "content", "output", "result"} {
				if x, ok := t[k]; ok {
					walk(x, depth+1)
				}
			}
		}
	}
	for _, k := range []string{"content", "result", "output"} {
		if v, ok := data[k]; ok {
			walk(v, 0)
		}
	}
	return strings.Join(parts, "\n")
}

// --- proof vocabulary (patterns moved verbatim; overlaps are intentional) -----

var (
	proofMarkerRe     = regexp.MustCompile(`(?i)\b(uid=|gid=|root:|/etc/passwd|/etc/shadow|union select|information_schema|@@version|interactsh|oast|callback received|169\.254\.169\.254|password hash|nt authority\\)\b`)
	impactIntegrityRe = regexp.MustCompile(`(?i)\b(modified|deleted|created|wrote|overwrit|escalat\w*|takeover|password changed|state change|inserted|updated)\b`)
	impactAvailRe     = regexp.MustCompile(`(?i)\b(crash|crashed|outage|shutdown|denial|exhaust\w*|rce|command execution|code execution|unresponsive|oom)\b`)
	impactConfRe      = regexp.MustCompile(`(?i)\b(extract\w*|dump\w*|exfiltrat\w*|/etc/passwd|/etc/shadow|password hash|credential|token|secret|union select|information_schema|@@version|uid=|root:|169\.254\.169\.254|metadata\.google|interactsh|oast|callback received)\b`)
	sqliNativeRe      = regexp.MustCompile(`(?i)\b(sql|union select|information_schema|@@version|select .* from|sqlmap|syntax error|mysql|postgres|sqlite|ora-\d+|odbc|jdbc|query)\b`)
	rceTranscriptRe   = regexp.MustCompile(`(?i)\b(uid=|gid=|/bin/(ba)?sh|uname -a|whoami|id;|command execution|rce)\b`)

	fabricationPatterns = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bsimulat(ed|ion|e)\b`),
		regexp.MustCompile(`(?i)\bfor demonstration purposes?\b`),
		regexp.MustCompile(`(?i)\bhypothetic(al|ally)\b`),
		regexp.MustCompile(`(?i)\bmock(ed|ing)?\b`),
		regexp.MustCompile(`(?i)\bassuming (we have |already )?(admin|root|authenticated) access\b`),
		regexp.MustCompile(`(?i)\bwould (probably|likely) (work|succeed|execute)\b`),
		regexp.MustCompile(`(?i)\bif this were vulnerable\b`),
	}
)

// HasProofMarker reports concrete exploit proof in text (finish_scan gate).
func HasProofMarker(text string) bool { return proofMarkerRe.MatchString(text) }

// HasImpactIntegrity reports demonstrated state-change vocabulary.
func HasImpactIntegrity(text string) bool { return impactIntegrityRe.MatchString(text) }

// HasImpactAvailability reports demonstrated service-impact vocabulary.
func HasImpactAvailability(text string) bool { return impactAvailRe.MatchString(text) }

// HasImpactConfidentiality reports extracted-data vocabulary.
func HasImpactConfidentiality(text string) bool { return impactConfRe.MatchString(text) }

// HasRCETranscript reports command-execution transcript vocabulary.
func HasRCETranscript(text string) bool { return rceTranscriptRe.MatchString(text) }

// HasSQLiNative reports SQL-native proof vocabulary.
func HasSQLiNative(text string) bool { return sqliNativeRe.MatchString(text) }

// FabricationPattern returns the matched simulation/hypothetical pattern
// source (used verbatim in the user-visible error), if any.
func FabricationPattern(text string) (string, bool) {
	for _, pat := range fabricationPatterns {
		if pat.MatchString(text) {
			return pat.String(), true
		}
	}
	return "", false
}
