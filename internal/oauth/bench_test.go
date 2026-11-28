package oauth

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
	"testing"
	"time"
)

func BenchmarkVerifyJWT(b *testing.B) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	now := time.Now()
	tok := sign(b, key, "RS256", map[string]any{"iss": "me", "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := VerifyJWT(tok, &key.PublicKey, now, Expect{}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkTokensIssueLookup(b *testing.B) {
	ts := NewTokens()
	now := time.Now()
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		tok, _ := ts.Issue("me", "s", now)
		if _, _, ok := ts.Lookup(tok, now); !ok {
			b.Fatal("lost")
		}
	}
}

// The table is full and every token is live: what Issue costs then, under the lock that Lookup takes too (the review of 2026-11-22, finding 4). The cost grows with the number of
// issuers (each configured client that asks for tokens is one), not with the number of tokens.
func BenchmarkTokensIssueAtFullTable(b *testing.B) {
	for _, issuers := range []int{101, 1000, maxTokens} {
		b.Run(fmt.Sprintf("issuers=%d", issuers), func(b *testing.B) {
			ts := NewTokens()
			now := time.Now()
			name := make([]string, issuers)
			for i := range name {
				name[i] = fmt.Sprintf("c%d", i)
			}
			for i := 0; i < maxTokens; i++ {
				ts.Issue(name[i%issuers], "s", now)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				ts.Issue(name[i%issuers], "s", now)
			}
		})
	}
}
