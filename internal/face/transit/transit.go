// Package transit is the Vault/OpenBao Transit face: encrypt, decrypt, rewrap, keys/<name>, and the few calls that existing clients make around them
// (sys/health, auth/token/lookup-self and renew-self). It must not break OpenBao's seal `transit`: that sends {"plaintext": base64} to encrypt/<key> and
// {"ciphertext": "vault:v1:..."} to decrypt/<key>, with no context, and reads data.ciphertext / data.plaintext. A token it presents is ignored.
package transit

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/zystem/hsmgate/internal/audit"
	"github.com/zystem/hsmgate/internal/backend"
	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/gate"
	"github.com/zystem/hsmgate/internal/keyops"
	"github.com/zystem/hsmgate/internal/peer"
	"github.com/zystem/hsmgate/internal/policy"
	"github.com/zystem/hsmgate/internal/scheme/ecies"
)

// Identify names the client of a request, or says there is none. The server wires it to the verified client certificate.
type Identify func(*http.Request) (string, bool)

type Face struct {
	Cfg      *config.Config
	Tokens   map[string]backend.Token
	Policy   *policy.Policy
	Audit    *audit.Log
	Identify Identify
	// Version is the version of the program. GET sys/health tells it to a client that showed a certificate the service verified, and to no one else ("hsmgate"); empty: never told.
	Version string

	mu    sync.RWMutex
	gate  *gate.Gate // the line to the tokens, shared with the other face; nil: no bound
	track *tracker   // requests of this generation that are in flight
}

// tracker counts the requests of one generation, so that a reload can tell when the tokens it dropped are no longer in use.
type tracker struct{ wg sync.WaitGroup }

// Limit sets the line to the tokens. The same Gate may be given to another face.
func (f *Face) Limit(g *gate.Gate) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gate = g
}

// Gate is the line to the tokens (nil if none was set).
func (f *Face) Gate() *gate.Gate {
	f.mu.RLock()
	defer f.mu.RUnlock()
	return f.gate
}

// Reload replaces the whole generation (configuration, tokens, policy and how clients are identified) at once for the requests that come after;
// one in flight finishes with the generation it began with.
// It returns a function that waits until every request that began with the previous generation is done.
func (f *Face) Reload(cfg *config.Config, tokens map[string]backend.Token, pol *policy.Policy, id Identify) (waitOld func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	old := f.track
	f.Cfg, f.Tokens, f.Policy, f.Identify = cfg, tokens, pol, id
	f.track = &tracker{}
	if old == nil {
		return func() {}
	}
	return old.wg.Wait
}

func (f *Face) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.RLock()
	missing := f.track == nil
	f.mu.RUnlock()
	if missing {
		f.mu.Lock()
		if f.track == nil {
			f.track = &tracker{}
		}
		f.mu.Unlock()
	}
	f.mu.RLock()
	g := &Face{Cfg: f.Cfg, Tokens: f.Tokens, Policy: f.Policy, Audit: f.Audit, Identify: f.Identify, Version: f.Version, gate: f.gate}
	t := f.track
	if t != nil {
		t.wg.Add(1) // under the read lock: Reload swaps the tracker under the write lock, so no request joins a generation that is being waited for
	}
	f.mu.RUnlock()
	if t != nil {
		defer t.wg.Done()
	}
	g.serve(w, r)
}

const (
	face       = "transit"
	maxContext = 1024 // the context is written to the audit: keep a line small
)

// acquire waits for a turn at the tokens; false means the caller was told to come back later.
func (f *Face) acquire(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	release, ok = f.gate.Take(r.Context())
	if !ok {
		w.Header().Set("Retry-After", "2")
		fail(w, 503, "busy", true)
	}
	return release, ok
}

// tcall is one request to a key of the face: what the answers need.
type tcall struct {
	f       *Face
	w       http.ResponseWriter
	r       *http.Request
	client  string
	name    string
	op      string
	ev      audit.Event
	release func()
}

// done refuses a call: a refusal is written down as well as can be; it has nothing to withhold.
func (c *tcall) done(status int, result string, msg string, retry bool) {
	c.ev.Result = result
	_ = c.f.Audit.Write(c.ev) // the call is refused either way; the log counts a failed line itself
	fail(c.w, status, msg, retry)
}

// succeed answers only after the line that says so is written: with no log, nothing leaves.
func (c *tcall) succeed(payload any) {
	c.ev.Result = "ok"
	if err := c.f.Audit.Write(c.ev); err != nil {
		c.w.Header().Set("Retry-After", "5")
		fail(c.w, 503, "audit log unavailable", true)
		return
	}
	reply(c.w, 200, payload)
}

// health answers /v1/sys/health.
func (f *Face) health(w http.ResponseWriter, r *http.Request) {
	// The version is told to a peer with a verified client certificate only: when a client of the configuration may come without one (`no_cert`), the handshake lets such a peer
	// reach this handler, and the exact version would tell it which known flaws apply. Everyone else gets the fixed word that clients of OpenBao accept.
	version := "hsmgate"
	if f.Version != "" && r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		version = f.Version
	}
	reply(w, 200, map[string]any{"initialized": true, "sealed": false, "standby": false, "version": version})
}

// tokenSelf answers the lookup and the renewal of a token.
func (f *Face) tokenSelf(w http.ResponseWriter, r *http.Request) {
	// a token is never an authentication here; a client the policy knows gets a token that never expires, so that nothing tries to renew it.
	// A certificate the policy does not know is refused here, so that such a client fails at its start and not at its first key.
	if _, ok := f.Identify(r); !ok {
		_ = f.Audit.Write(audit.Event{TLSGroup: peer.TLSGroup(r), RequestID: requestID(r), Face: face, Op: "token-lookup", Result: "unauthenticated"}) // the call is refused either way; the log counts a failed line itself
		fail(w, 403, "permission denied", false)
		return
	}
	reply(w, 200, map[string]any{"data": map[string]any{"id": "hsmgate", "ttl": 0, "creation_ttl": 0, "renewable": false, "policies": []string{}},
		"auth": map[string]any{"client_token": "hsmgate", "lease_duration": 2764800, "renewable": false}})
}

func (f *Face) serve(w http.ResponseWriter, r *http.Request) {
	prefix := "/v1/" + f.Cfg.Transit.Mount + "/"
	path := r.URL.Path
	switch {
	case path == "/v1/sys/health":
		f.health(w, r)
		return
	case path == "/v1/auth/token/lookup-self" || path == "/v1/auth/token/renew-self":
		f.tokenSelf(w, r)
		return
	case !strings.HasPrefix(path, prefix):
		fail(w, 404, "unsupported path", false)
		return
	}
	client, ok := f.Identify(r)
	rid := requestID(r)
	w.Header().Set("X-Request-Id", rid)
	parts := strings.Split(strings.TrimPrefix(path, prefix), "/")
	if len(parts) != 2 {
		fail(w, 404, "unsupported path", false)
		return
	}
	op, name := parts[0], parts[1]
	c := &tcall{f: f, w: w, r: r, client: client, name: name, op: op,
		ev: audit.Event{TLSGroup: peer.TLSGroup(r), RequestID: rid, Client: client, Face: face, Key: name, Op: op}}
	if !ok {
		c.ev.Client, c.ev.Key, c.ev.Op = "", "", "unknown" // the path is the peer's, and with no certificate nobody is known: a long or odd name must not reach the log
		c.done(403, "unauthenticated", "permission denied", false)
		return
	}
	key, known := f.Cfg.Keys[name]
	// a key the client has no grant for looks the same as one that does not exist
	if !known || !f.Policy.Allowed(client, name) {
		c.done(403, "forbidden", "permission denied", false)
		return
	}
	isOp, isKeys := callKind(op, r.Method)
	if !isOp && !isKeys {
		c.done(404, "unsupported", "unsupported path", false)
		return
	}
	c.admit(key, isKeys)
}

// callKind says whether a path and a method name a sealing call or the information of a key.
func callKind(op, method string) (isOp, isKeys bool) {
	isOp = (op == "encrypt" || op == "decrypt" || op == "rewrap") && (method == http.MethodPut || method == http.MethodPost)
	isKeys = op == "keys" && method == http.MethodGet
	return isOp, isKeys
}

// admit runs a call of a known key and a known kind: the audit log, the policy, a turn at the tokens.
func (c *tcall) admit(key config.Key, isKeys bool) {
	f := c.f
	// fail closed: with no way to write the decision down nothing is done (a probe line says when the log works again)
	if !f.Audit.Healthy() && f.Audit.Write(audit.Event{RequestID: c.ev.RequestID, Face: face, Op: "audit-probe", Result: "probe"}) != nil {
		c.w.Header().Set("Retry-After", "5")
		fail(c.w, 503, "audit log unavailable", true)
		return
	}
	decision := f.Policy.Check(c.client, c.name, c.op)
	if isKeys {
		decision = f.Policy.CheckMeta(c.client, c.name) // key information has a small budget of its own
	}
	switch decision {
	case policy.Forbidden:
		c.done(403, "forbidden", "permission denied", false)
		return
	case policy.Throttled:
		c.w.Header().Set("Retry-After", "5")
		c.done(429, "throttled", "rate limit exceeded", true)
		return
	}
	release, got := f.acquire(c.w, c.r)
	if !got {
		c.ev.Result = "busy"
		_ = f.Audit.Write(c.ev) // the call is refused either way; the log counts a failed line itself
		return
	}
	defer release()
	if isKeys {
		f.keyInfo(c.w, c.name, key, c.succeed)
		return
	}
	c.data(key)
}

// sealBody is the body of encrypt, decrypt and rewrap.
type sealBody struct {
	Plaintext  *string `json:"plaintext"`
	Ciphertext *string `json:"ciphertext"`
	Context    *string `json:"context"`
}

// badBody answers a body that cannot be read.
func (c *tcall) badBody(err error) {
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		c.done(413, "too_large", "request body too large", false)
		return
	}
	c.done(400, "bad_request", "invalid request body", false)
}

// readBody reads the one JSON value of the body; false means the call was answered.
func (c *tcall) readBody(max int) (sealBody, bool) {
	var body sealBody
	dec := json.NewDecoder(http.MaxBytesReader(c.w, c.r.Body, int64(4*max+4096)))
	if err := dec.Decode(&body); err != nil {
		c.badBody(err)
		return body, false
	}
	// nothing but whitespace may follow the one JSON value
	if _, err := dec.Token(); err != io.EOF {
		c.badBody(err)
		return body, false
	}
	return body, true
}

// data runs encrypt, decrypt and rewrap.
func (c *tcall) data(key config.Key) {
	max := key.MaxBytes
	if max == 0 {
		max = config.DefaultMaxBytes
	}
	body, ok := c.readBody(max)
	if !ok {
		return
	}
	aad, msg, forbidden := c.f.aadOf(c.client, c.name, key, body.Context)
	if key.AAD.Mode == "context" && utf8.Valid(aad) {
		c.ev.Context = string(aad) // public by rule; a refused context is written down too
	}
	if forbidden {
		c.done(403, "forbidden_context", "permission denied", false)
		return
	}
	if msg != "" {
		c.done(400, "bad_context", msg, false)
		return
	}
	switch c.op {
	case "encrypt":
		c.encrypt(key, body.Plaintext, aad, max)
	case "decrypt", "rewrap":
		c.reopen(key, body.Ciphertext, aad, max)
	}
}

func (c *tcall) encrypt(key config.Key, plaintext *string, aad []byte, max int) {
	if plaintext == nil {
		c.done(400, "bad_request", "missing plaintext", false)
		return
	}
	plain, err := base64.StdEncoding.DecodeString(*plaintext)
	if err != nil {
		c.done(400, "bad_request", "failed to base64-decode plaintext", false)
		return
	}
	if len(plain) == 0 || len(plain) > max {
		c.done(400, "bad_request", "invalid plaintext", false)
		return
	}
	c.sealed(key, plain, aad)
}

// sealed seals plain and answers with the ciphertext.
func (c *tcall) sealed(key config.Key, plain, aad []byte) {
	ct, ver, err := c.f.seal(key, plain, aad)
	if err != nil {
		c.f.failTokenErr(c.done, err)
		return
	}
	c.succeed(map[string]any{"data": map[string]any{"ciphertext": ct, "key_version": ver}})
}

// reopen runs decrypt, and rewrap: the same, and the plaintext sealed again with the latest version.
func (c *tcall) reopen(key config.Key, ciphertext *string, aad []byte, max int) {
	if ciphertext == nil {
		c.done(400, "bad_request", "missing ciphertext", false)
		return
	}
	if len(*ciphertext) > 3*max+1024 { // the sealed text of max bytes is about 2.7 times as long in base64
		c.done(400, "too_large", "ciphertext too large for this key", false)
		return
	}
	plain, err := c.f.open(key, *ciphertext, aad)
	if err != nil {
		c.f.failTokenErr(c.done, err)
		return
	}
	defer wipe(plain)
	if len(plain) > max {
		c.done(400, "too_large", "invalid ciphertext: the data is larger than max_bytes of this key", false)
		return
	}
	if c.op == "decrypt" {
		c.succeed(map[string]any{"data": map[string]any{"plaintext": base64.StdEncoding.EncodeToString(plain)}})
		return
	}
	c.sealed(key, plain, aad)
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// aadOf returns the additional data; forbidden is true when the grant of this client does not cover the context (judged before the rules of the key, so that a client learns nothing about them).
func (f *Face) aadOf(client, name string, k config.Key, ctx *string) (aad []byte, msg string, forbidden bool) {
	if k.AAD.Mode == "fixed" {
		if ctx != nil && *ctx != "" {
			return nil, "this key takes no context", false
		}
		return []byte(k.FixedAAD(name)), "", false
	}
	if ctx == nil || *ctx == "" {
		return nil, "missing context", false
	}
	b, err := base64.StdEncoding.DecodeString(*ctx)
	if err == nil && len(b) > maxContext {
		return nil, "context is too long", false
	}
	if err != nil || len(b) == 0 {
		return nil, "failed to base64-decode context", false
	}
	if !f.Policy.ContextOK(client, name, b) {
		return b, "", true
	}
	if !policy.ContextAllowed(k, b) {
		return nil, "context not allowed for this key", false
	}
	return b, "", false
}

// pointOf is the public key of a version, from the first holder that answers.
func (f *Face) pointOf(v config.Version) ([]byte, error) { return keyops.PointOf(f.Tokens, v) }

func (f *Face) seal(k config.Key, plain, aad []byte) (string, int, error) {
	ver := len(k.Versions)
	point, err := f.pointOf(k.Versions[ver-1])
	if err != nil {
		return "", 0, err
	}
	text, err := ecies.WrapSuite(f.Cfg.SealSuite, point, plain, aad)
	if err != nil {
		return "", 0, err
	}
	return "vault:v" + strconv.Itoa(ver) + ":" + base64.StdEncoding.EncodeToString([]byte(text)), ver, nil
}

var errBadCiphertext = errors.New("invalid ciphertext")

func (f *Face) open(k config.Key, ct string, aad []byte) ([]byte, error) {
	p := strings.Split(ct, ":")
	if len(p) != 3 || p[0] != "vault" || !strings.HasPrefix(p[1], "v") {
		return nil, errBadCiphertext
	}
	n, err := strconv.Atoi(p[1][1:])
	if err != nil || n < 1 || n > config.MaxVersions || n > len(k.Versions) {
		return nil, errBadCiphertext
	}
	text, err := base64.StdEncoding.DecodeString(p[2])
	if err != nil {
		return nil, errBadCiphertext
	}
	return keyops.Open(f.Tokens, k.Versions[n-1], string(text), aad)
}

func (f *Face) failTokenErr(done func(int, string, string, bool), err error) {
	switch {
	case errors.Is(err, backend.ErrLocked):
		done(503, "locked", "token locked", true)
	case errors.Is(err, backend.ErrUnavailable):
		done(503, "unavailable", "token unavailable", true)
	case errors.Is(err, errBadCiphertext), errors.Is(err, ecies.ErrDamaged), errors.Is(err, ecies.ErrWrongKey):
		done(400, "invalid_ciphertext", "invalid ciphertext: cannot be opened with this key", false)
	default:
		done(503, "unavailable", "internal error", true)
	}
}

func (f *Face) keyInfo(w http.ResponseWriter, name string, k config.Key, succeed func(any)) {
	keys := map[string]any{}
	for i, v := range k.Versions {
		if point, err := f.pointOf(v); err == nil {
			keys[strconv.Itoa(i+1)] = map[string]any{"public_key": base64.StdEncoding.EncodeToString(point), "fingerprint": ecies.Fingerprint(point)}
		}
	}
	// the state of the best holder of the latest version
	state := "absent"
	for _, h := range k.Versions[len(k.Versions)-1].Holders() {
		if st := f.Tokens[h.Token].State(); st == "ready" || state == "absent" {
			state = st
		}
	}
	succeed(map[string]any{"data": map[string]any{
		"name": name, "type": "ecdh-es-p256", "latest_version": len(k.Versions), "min_decryption_version": 1,
		"supports_encryption": true, "supports_decryption": true, "supports_derivation": k.AAD.Mode == "context",
		"supports_signing": false, "keys": keys, "token_state": state,
	}})
}

func requestID(r *http.Request) string {
	if id := r.Header.Get("X-Request-Id"); id != "" && len(id) <= 64 && safeID(id) {
		return id
	}
	b := make([]byte, 8)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) // the client may have gone; nobody to tell
}

func fail(w http.ResponseWriter, status int, msg string, retry bool) {
	w.Header().Set("X-Hsmgate-Retryable", strconv.FormatBool(retry))
	reply(w, status, map[string]any{"errors": []string{msg}})
}

func safeID(s string) bool {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}
