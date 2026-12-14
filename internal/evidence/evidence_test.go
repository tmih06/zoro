package evidence

import "testing"

func TestProofMarker(t *testing.T) {
	for _, text := range []string{
		"got uid=0(root)",
		"NT AUTHORITY\\SYSTEM",
		"union select password from users",
		"callback received on interactsh listener",
	} {
		if !HasProofMarker(text) {
			t.Fatalf("proof marker missed %q", text)
		}
	}
	for _, text := range []string{"login returned 200", "hypothesis only", "service fingerprinted"} {
		if HasProofMarker(text) {
			t.Fatalf("proof marker false positive for %q", text)
		}
	}
}
