package zoro

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testEvidence(t *testing.T, now *int64, seq *int64) *fileEvidence {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "raw-output")
	return &fileEvidence{
		dir: dir,
		nowMilli: func() int64 {
			*now++
			return *now
		},
		randSuffix: func() string {
			*seq++
			return fmt.Sprintf("%03d", *seq)
		},
	}
}

func TestEvidenceCaptureAndGrounding(t *testing.T) {
	var now, seq int64
	ev := testEvidence(t, &now, &seq)
	data := map[string]any{"toolName": "bash", "content": "uid=1000(agent) gid=1000(agent) groups=1000(agent)"}
	path := ev.CaptureToolResult(data)
	if path == "" {
		t.Fatal("capture returned empty path")
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("captured file: %v", err)
	}
	if info, err := os.Stat(ev.dir); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode = %v err=%v", info.Mode(), err)
	}
	if !ev.IsGrounded("xx uid=1000(agent) gid=1000 yy") {
		t.Fatal("verbatim window must ground")
	}
	if ev.IsGrounded("completely paraphrased finding text") {
		t.Fatal("paraphrase must not ground")
	}
	if ev.IsGrounded("short") {
		t.Fatal("short evidence cannot ground when dir exists")
	}
	// Filtered tools and empty text are skipped.
	if ev.CaptureToolResult(map[string]any{"toolName": "read", "content": "uid=1000(agent) gid=1000"}) != "" {
		t.Fatal("read tool must be filtered")
	}
	if ev.CaptureToolResult(map[string]any{"toolName": "bash", "content": "   "}) != "" {
		t.Fatal("empty text must be skipped")
	}
}

func TestEvidenceRetention(t *testing.T) {
	var now, seq int64
	ev := testEvidence(t, &now, &seq)
	for i := 0; i < 55; i++ {
		ev.CaptureToolResult(map[string]any{"toolName": "bash", "content": fmt.Sprintf("unique content %d abcdefghij", i)})
	}
	entries, _ := os.ReadDir(ev.dir)
	if len(entries) != 50 {
		t.Fatalf("retention = %d files, want 50", len(entries))
	}
	// Binary capture also prunes to the same cap.
	ev.CaptureBinary("bin")
	entries, _ = os.ReadDir(ev.dir)
	if len(entries) != 50 {
		t.Fatalf("after binary retention = %d, want 50", len(entries))
	}
}

func TestEvidenceGroundingWindows(t *testing.T) {
	var now, seq int64
	ev := testEvidence(t, &now, &seq)
	// Missing dir -> true (can't verify).
	missing := NewEvidenceStore(filepath.Join(t.TempDir(), "nope"))
	if !missing.IsGrounded("anything at all here ok") {
		t.Fatal("missing dir must pass")
	}
	// Existing empty dir -> false (pinned quirk).
	emptyDir := filepath.Join(t.TempDir(), "raw-output")
	os.MkdirAll(emptyDir, 0o700)
	empty := NewEvidenceStore(filepath.Dir(emptyDir))
	if empty.IsGrounded("anything at all here ok") {
		t.Fatal("empty dir must not ground")
	}
	// Newest-20 window: evidence only in oldest capture does not ground.
	for i := 0; i < 25; i++ {
		marker := "NEUTRAL"
		if i == 0 {
			marker = "OLDESTONLYMARKER"
		}
		ev.CaptureToolResult(map[string]any{"toolName": "bash", "content": fmt.Sprintf("%s filler-%d-abcdefghij", marker, i)})
	}
	if ev.IsGrounded("xx OLDESTONLYMARKER filler-0 yy") {
		t.Fatal("oldest-window evidence must not ground")
	}
	if !ev.IsGrounded("xx NEUTRAL filler-24-abcdefghij yy") {
		t.Fatal("newest evidence must ground")
	}
}

func TestProofVocabularyDistinctions(t *testing.T) {
	if !HasProofMarker("got uid=0(root)") || !HasProofMarker("NT AUTHORITY\\SYSTEM") {
		t.Fatal("proof marker misses")
	}
	// union select: proof + confidentiality + sqli-native, NOT rce transcript.
	s := "union select password from users"
	if !HasProofMarker(s) || !HasImpactConfidentiality(s) || !HasSQLiNative(s) {
		t.Fatal("union select vocabulary")
	}
	if HasRCETranscript(s) {
		t.Fatal("union select must not hit rce transcript")
	}
	// Command-transcript vocabulary via the id; alternative (the /bin/...
	// alternative needs a preceding word char to satisfy \b — pinned).
	if !HasRCETranscript("ran: id; whoami") {
		t.Fatal("rce transcript vocabulary")
	}
	pat, ok := FabricationPattern("this was simulated for the demo")
	if !ok || !strings.Contains(pat, "simulat") {
		t.Fatalf("fabrication pattern = %q %v", pat, ok)
	}
	if _, ok := FabricationPattern("real exploit, reproduced twice"); ok {
		t.Fatal("real evidence flagged as fabrication")
	}
}

func TestBoundOutputWithEvidenceSaver(t *testing.T) {
	// Disabled saver: binary preview without saved path.
	text, saved := BoundOutput("a\x00b", false, 60, binarySaverForScan(nil))
	if saved != "" || !strings.Contains(text, "BINARY OUTPUT") {
		t.Fatalf("disabled saver: %q %q", text, saved)
	}
	// Enabled saver: file written via evidence capture.
	_, bound := newBoundScan(t)
	text, saved = BoundOutput("x\x00y", false, 60, binarySaverForScan(bound))
	if saved == "" {
		t.Fatalf("enabled saver: text=%q saved empty", text)
	}
	if _, err := os.Stat(saved); err != nil {
		t.Fatalf("saved file: %v", err)
	}
	if !strings.Contains(text, ", saved to "+saved) {
		t.Fatalf("preview missing saved path: %q", text)
	}
}
