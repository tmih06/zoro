package tools

import (
	"testing"
)

func TestTOTP_RFC4226(t *testing.T) {
	// ASCII secret "12345678901234567890" in base32; HOTP counter 0 -> 755224.
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	if got := totpAt(secret, 0, 6); got != "755224" {
		t.Fatalf("totp counter0 = %s, want 755224", got)
	}
	if got := totpAt(secret, 1, 6); got != "287082" {
		t.Fatalf("totp counter1 = %s, want 287082", got)
	}
	code := GenerateTOTP(secret, 30, 6)
	if len(code) != 6 {
		t.Fatalf("GenerateTOTP shape: %q", code)
	}
}
