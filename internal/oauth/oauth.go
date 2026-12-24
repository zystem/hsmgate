// Package oauth is what the faces with a token endpoint share: the check of a JWT signed by a client (RS256; PS256 where a face asks for it), the table of access tokens a service gives, and the reading
// of a public key of a credential. A face decides what an issuer is and what a token may do.
package oauth

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// tokenTTL is short on purpose: the tokens live in memory, so a restart ends them all, and a client library that caches its token (the Azure Go one does) goes on sending a dead
	// token until it has less than five minutes left. With ten minutes such a client is back after five at most. Five or less would make that library cache nothing.
	tokenTTL     = 10 * time.Minute
	maxTokens    = 10000 // in the table
	maxPerIssuer = 100   // live tokens of one issuer
	maxJWTLife   = 24 * time.Hour
	skew         = 5 * time.Minute
)

var (
	ErrJWT      = errors.New("the token is not valid")
	ErrExpired  = errors.New("the token has expired")
	ErrAudience = errors.New("the token is for another audience")
	ErrSubject  = errors.New("the subject of the token is not its issuer")
)

// Audience is the "aud" claim: a string or a list of strings (RFC 7519 section 4.1.3).
type Audience []string

func (a *Audience) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		*a = Audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

type Claims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud Audience `json:"aud"`
	Iat int64    `json:"iat"`
	Nbf int64    `json:"nbf"`
	Exp int64    `json:"exp"`
}

// Subject says what the "sub" claim of a token must be.
type Subject int

const (
	// SubjectAny: not checked (what a token without a claim "sub" is).
	SubjectAny Subject = iota
	// SubjectOptional: absent, or the issuer itself (a token for another subject is a request to act for someone else, which the service does not do).
	SubjectOptional
	// SubjectIssuer: present and equal to the issuer (RFC 7523 section 3 for the authentication of a client).
	SubjectIssuer
)

// Expect is what a face asks of a token besides the signature and the dates. Audiences: when not empty, the token must name one of them in "aud" (an exact match, no
// normalisation); empty: not checked. The audience is the part of a token that says for whom it was made: without it a token made for one service is good for every
// service that trusts the same issuer.
type Expect struct {
	Audiences []string
	Sub       Subject
	// PS256: also take RSASSA-PSS with SHA-256 (RFC 7518 section 3.5), as the Azure client libraries sign a client assertion with a certificate. RS256 is always taken; nothing
	// else is.
	PS256 bool
}

// PeekIssuer reads the issuer of a token without trusting it (to find the key to check it with).
func PeekIssuer(tok string) (string, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var c Claims
	if json.Unmarshal(raw, &c) != nil || c.Iss == "" {
		return "", false
	}
	return c.Iss, true
}

// VerifyJWT checks a token against the public key of its issuer: RS256 (and PS256 when exp asks for it, nothing else), within its life, issued no later than now (plus the skew),
// and what is asked in exp (the audience and the subject). The time of issue is "iat", or "nbf" when there is no "iat" (the Azure libraries write "nbf" and no "iat"); a token with
// neither is refused, since its life cannot be bounded; a token whose "nbf" is still ahead (plus the skew) is not valid yet.
func VerifyJWT(tok string, pub *rsa.PublicKey, now time.Time, exp Expect) (Claims, error) {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return Claims{}, ErrJWT
	}
	alg, ok := jwtAlgorithm(parts[0], exp)
	if !ok {
		return Claims{}, ErrJWT
	}
	if !validSignature(alg, parts, pub) {
		return Claims{}, ErrJWT
	}
	c, ok := jwtClaims(parts[1])
	if !ok {
		return Claims{}, ErrJWT
	}
	if err := checkLife(c, now); err != nil {
		return Claims{}, err
	}
	if err := exp.judge(c); err != nil {
		return c, err
	}
	return c, nil
}

// jwtAlgorithm reads the algorithm of the header of a token, and says whether it is one that is taken: never "none", never a symmetric algorithm.
func jwtAlgorithm(header string, exp Expect) (string, bool) {
	hdr, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return "", false
	}
	var h struct {
		Alg string `json:"alg"`
	}
	if json.Unmarshal(hdr, &h) != nil || (h.Alg != "RS256" && (h.Alg != "PS256" || !exp.PS256)) {
		return "", false
	}
	return h.Alg, true
}

// validSignature says whether the signature of the token (parts[2], over parts[0] and parts[1]) is good for the key.
func validSignature(alg string, parts []string, pub *rsa.PublicKey) bool {
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if alg == "PS256" {
		return rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}
	return rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) == nil
}

// jwtClaims reads the claims of the payload of a token.
func jwtClaims(payload string) (Claims, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Claims{}, false
	}
	var c Claims
	if json.Unmarshal(raw, &c) != nil {
		return Claims{}, false
	}
	return c, true
}

// checkLife checks the dates of a token: not ended (ErrExpired), not ahead of its time, issued no later than now, and living no longer than maxJWTLife.
func checkLife(c Claims, now time.Time) error {
	issued := c.Iat
	if issued == 0 {
		issued = c.Nbf
	}
	end, iat := time.Unix(c.Exp, 0), time.Unix(issued, 0)
	if c.Exp == 0 || !now.Before(end.Add(skew)) {
		return ErrExpired
	}
	if c.Nbf != 0 && time.Unix(c.Nbf, 0).After(now.Add(skew)) {
		return ErrJWT
	}
	if iat.After(now.Add(skew)) || end.Sub(iat) > maxJWTLife || end.Before(iat) {
		return ErrJWT
	}
	return nil
}

// judge checks the audience and the subject of the claims against what is asked.
func (exp Expect) judge(c Claims) error {
	if len(exp.Audiences) > 0 && !c.Aud.hasAny(exp.Audiences) {
		return ErrAudience
	}
	switch exp.Sub {
	case SubjectOptional:
		if c.Sub != "" && c.Sub != c.Iss {
			return ErrSubject
		}
	case SubjectIssuer:
		if c.Sub == "" || c.Sub != c.Iss {
			return ErrSubject
		}
	}
	return nil
}

func (a Audience) hasAny(want []string) bool {
	for _, have := range a {
		for _, w := range want {
			if have == w {
				return true
			}
		}
	}
	return false
}

type tokenInfo struct {
	issuer  string
	stamp   string
	expires time.Time
}

// Stamp is a short name of a credential as it is now: the client it belongs to, the issuer (or client id) and the material that proves it (the public key, or the secret).
// A face writes it into every access token it gives and compares it again at every call, so that a token does not outlive the credential it was given for: a new key or secret,
// another client behind the same issuer, are another stamp. The material is hashed with its length, so that two different splits of the same bytes are not the same stamp.
// The audiences are the values of "aud" that the assertion of the token had to name, where it is one: a token given under another list is not good.
func Stamp(client, issuer string, material []byte, audiences ...string) string {
	h := sha256.New()
	parts := [][]byte{[]byte("hsmgate/credential/v1"), []byte(client), []byte(issuer), material}
	set := slices.Clone(audiences) // the order of a list and a value written twice change nothing
	slices.Sort(set)
	for _, a := range slices.Compact(set) {
		parts = append(parts, []byte(a))
	}
	for _, p := range parts {
		_, _ = fmt.Fprintf(h, "%d:", len(p)) // a hash never fails to take bytes
		h.Write(p)
	}
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}

// Tokens are the access tokens this service has given: opaque, random, in memory only (a restart ends them; a client then asks again).
//
// The table is bounded twice, and neither bound lets one client end the sessions of the others: an issuer holds at most maxPerIssuer live tokens (asking for another gives up
// its own oldest), and the whole table holds at most maxTokens (when it is full of live tokens the oldest token of the issuer that holds the most is given up). A token that
// is given up is a client that asks again; a table that was emptied at its limit (what this did before) was every client asking again at once.
type Tokens struct {
	mu sync.Mutex
	// live tokens that were given up for a new one, by the bound that was met; for the metrics
	atClientLimit, atTableFull uint64
	m                          map[string]tokenInfo
	q                          map[string][]string // per issuer, the tokens in the order they were given; they all live as long, so the expired ones are always the first
}

func NewTokens() *Tokens { return &Tokens{m: map[string]tokenInfo{}, q: map[string][]string{}} }

// Evicted counts the live tokens that were given up for a new one since the start: because their issuer held its limit, and because the table was full.
func (t *Tokens) Evicted() (clientLimit, tableFull uint64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.atClientLimit, t.atTableFull
}

// live drops the expired tokens at the front of the queue of an issuer.
func (t *Tokens) live(issuer string, now time.Time) []string {
	q := t.q[issuer]
	for len(q) > 0 {
		v, ok := t.m[q[0]]
		if ok && now.Before(v.expires) {
			break
		}
		delete(t.m, q[0])
		q = q[1:]
	}
	if len(q) == 0 {
		delete(t.q, issuer)
		return nil
	}
	t.q[issuer] = q
	return q
}

// dropOldest gives up the oldest token of an issuer.
func (t *Tokens) dropOldest(issuer string) {
	q := t.q[issuer]
	if len(q) == 0 {
		return
	}
	delete(t.m, q[0])
	if q = q[1:]; len(q) == 0 {
		delete(t.q, issuer)
	} else {
		t.q[issuer] = q
	}
}

// Issue gives a token to an issuer whose credential has the stamp.
func (t *Tokens) Issue(issuer, stamp string, now time.Time) (string, time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.live(issuer, now)) >= maxPerIssuer {
		t.dropOldest(issuer)
		t.atClientLimit++
	}
	if len(t.m) >= maxTokens {
		for iss := range t.q { // the expired of every issuer
			t.live(iss, now)
		}
		if len(t.m) >= maxTokens { // still full of live tokens: the issuer that holds the most gives one up
			most, n := "", 0
			for iss, q := range t.q {
				if len(q) > n || (len(q) == n && iss < most) {
					most, n = iss, len(q)
				}
			}
			t.dropOldest(most)
			t.atTableFull++
		}
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("oauth: no randomness: " + err.Error())
	}
	tok := "hg." + strings.TrimRight(base64.RawURLEncoding.EncodeToString(b), "=")
	exp := now.Add(tokenTTL)
	t.m[tok] = tokenInfo{issuer: issuer, stamp: stamp, expires: exp}
	t.q[issuer] = append(t.q[issuer], tok)
	return tok, exp
}

// Lookup gives the issuer of a token and the stamp of the credential it was given for; the caller compares the stamp with the one of the credential now.
func (t *Tokens) Lookup(tok string, now time.Time) (issuer, stamp string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v, ok := t.m[tok]
	if !ok {
		return "", "", false
	}
	if !now.Before(v.expires) {
		delete(t.m, tok) // its place in the queue goes when it comes to the front
		return "", "", false
	}
	return v.issuer, v.stamp, true
}

// ReadRSAPublic reads a PEM file with an RSA public key (PKIX or PKCS#1) or a certificate, of 2048 bits or more.
func ReadRSAPublic(path string) (*rsa.PublicKey, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- the path is from the configuration; it holds a public key
	if err != nil {
		return nil, err
	}
	return ParseRSAPublic(b)
}

// ParseRSAPublic reads the text of a PEM file (at most 16 KiB) with an RSA public key (PKIX or PKCS#1) or a certificate, of 2048 bits or more.
func ParseRSAPublic(b []byte) (*rsa.PublicKey, error) {
	var err error
	if len(b) > 16<<10 {
		return nil, errors.New("the file is too large")
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, errors.New("the file holds no PEM block")
	}
	var pub *rsa.PublicKey
	switch blk.Type {
	case "PUBLIC KEY":
		k, err := x509.ParsePKIXPublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pub, _ = k.(*rsa.PublicKey)
	case "RSA PUBLIC KEY":
		pub, err = x509.ParsePKCS1PublicKey(blk.Bytes)
		if err != nil {
			return nil, err
		}
	case "CERTIFICATE":
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, err
		}
		pub, _ = c.PublicKey.(*rsa.PublicKey)
	}
	if pub == nil || pub.N.BitLen() < 2048 {
		return nil, fmt.Errorf("an RSA public key of 2048 bits or more is needed")
	}
	return pub, nil
}
