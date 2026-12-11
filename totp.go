package zoro

// Zero-dependency TOTP generator — Go port of omp-strix src/totp.ts.
// HMAC-SHA1 over a base32-decoded secret (RFC 6238).

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
)

const base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

func base32Decode(input string) []byte {
	cleaned := strings.ToUpper(strings.TrimRight(input, "="))
	cleaned = strings.ReplaceAll(cleaned, " ", "")
	cleaned = strings.ReplaceAll(cleaned, "\t", "")
	cleaned = strings.ReplaceAll(cleaned, "\n", "")
	var out []byte
	var bits, value uint
	for _, c := range cleaned {
		idx := strings.IndexRune(base32Alphabet, c)
		if idx < 0 {
			continue
		}
		value = (value << 5) | uint(idx)
		bits += 5
		if bits >= 8 {
			out = append(out, byte((value>>(bits-8))&0xff))
			bits -= 8
		}
	}
	return out
}

// GenerateTOTP returns the current TOTP token for a base32 secret.
func GenerateTOTP(secret string, timeStep int, digits int) string {
	if timeStep <= 0 {
		timeStep = 30
	}
	return totpAt(secret, uint64(time.Now().Unix()/int64(timeStep)), digits)
}

func totpAt(secret string, counter uint64, digits int) string {
	if digits <= 0 {
		digits = 6
	}
	key := base32Decode(secret)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset])&0x7f)<<24 | (uint32(sum[offset+1])&0xff)<<16 |
		(uint32(sum[offset+2])&0xff)<<8 | (uint32(sum[offset+3]) & 0xff)
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf(fmt.Sprintf("%%0%dd", digits), code%mod)
}
