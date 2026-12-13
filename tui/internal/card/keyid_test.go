package card

import (
	"bytes"
	"crypto/fips140"
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

// The identifier of a key is 20 bytes: the SHA-1 of the public part, and under GODEBUG=fips140=only (where SHA-1 stops the program) the first 20 bytes of its SHA-256.
func TestKeyIDOf(t *testing.T) {
	got := keyIDOf([]byte("abc"))
	if len(got) != 20 {
		t.Fatalf("%d bytes", len(got))
	}
	want := "a9993e364706816aba3e25717850c26c9cd0d89d" // SHA-1 of "abc"
	if fips140.Enforced() {
		sum := sha256.Sum256([]byte("abc"))
		want = hex.EncodeToString(sum[:20])
	}
	if hex.EncodeToString(got) != want {
		t.Errorf("%x, want %s (fips140 enforced: %v)", got, want, fips140.Enforced())
	}
	if bytes.Equal(keyIDOf([]byte("abd")), got) {
		t.Error("two keys have the same identifier")
	}
}
