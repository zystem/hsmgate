package main

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// T is one test. check records a failure and goes on; must records it and stops.
type T struct {
	fx       *fixture
	r        *runner
	failures []string
	log      strings.Builder
}

type fatal struct{}

func (t *T) logf(f string, a ...any) { fmt.Fprintf(&t.log, f+"\n", a...) }

func (t *T) check(ok bool, f string, a ...any) {
	if !ok {
		t.failures = append(t.failures, fmt.Sprintf(f, a...))
	}
}

func (t *T) must(ok bool, f string, a ...any) {
	if !ok {
		t.check(false, f, a...)
		panic(fatal{})
	}
}

func (t *T) noErr(err error, what string) {
	t.must(err == nil, "%s: %v", what, err)
}

type testcase struct {
	class, name string
	fn          func(t *T)
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// vectorKey says which key of the fixture stands for the additional data of a
// vector: the context of the key "vec", or the constant of the key "vec-fixed".
func vectorKey(aad string) (key, ctx string) {
	if strings.HasPrefix(aad, "cinim/dek/") {
		return "vec", aad
	}
	return "vec-fixed", ""
}

const plain32 = "0123456789abcdef0123456789abcdef"

var reqID = regexp.MustCompile(`^[0-9a-f]{16}$`)

// status checks the answer: status, retry header and the exact words of the first error.
func (t *T) status(r reply, want int, errWords string, what string) {
	t.check(r.status == want, "%s: status %d, want %d (%s)", what, r.status, want, trim(r.raw))
	if errWords != "" {
		t.check(strings.Contains(r.errors(), errWords), "%s: errors %q, want it to contain %q", what, r.errors(), errWords)
	}
}

func trim(s string) string {
	if len(s) > 200 {
		return s[:200] + "..."
	}
	return s
}

func (t *T) encrypt(c *clientConn, key string, plain string, ctx string, hdr map[string]string) reply {
	body := map[string]any{"plaintext": b64(plain)}
	if ctx != "" {
		body["context"] = b64(ctx)
	}
	r, err := c.op(http.MethodPut, "encrypt", key, body, hdr)
	t.noErr(err, "encrypt "+key)
	return r
}

func (t *T) decrypt(c *clientConn, key, ct, ctx string) reply {
	body := map[string]any{"ciphertext": ct}
	if ctx != "" {
		body["context"] = b64(ctx)
	}
	r, err := c.op(http.MethodPut, "decrypt", key, body, nil)
	t.noErr(err, "decrypt "+key)
	return r
}

func (t *T) auditLine(id string) map[string]any { return t.auditLineIn(t.fx.audit, id) }

func (t *T) auditLineIn(path, id string) map[string]any {
	f, err := os.Open(path) // #nosec G304 -- the audit file of the fixture
	t.noErr(err, "open the audit log")
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var found map[string]any
	for sc.Scan() {
		var m map[string]any
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			t.check(false, "a line of the audit log is not JSON: %s", trim(sc.Text()))
			continue
		}
		if m["request_id"] == id {
			found = m
		}
	}
	t.must(found != nil, "no audit line with request_id %q (the line must be written before the answer)", id)
	return found
}

func suite() []testcase {
	return append(transitSuite(), kmsSuite()...)
}

func transitSuite() []testcase {
	return []testcase{
		{"tls", "no-client-certificate-is-refused", func(t *T) {
			c := newClient(t.fx, nil, t.fx.pool, 0)
			_, err := c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.check(err != nil, "a client without a certificate got an answer")
		}},
		{"tls", "no-alpn-is-refused", func(t *T) {
			c := newClientProtos(t.fx, []tls.Certificate{t.fx.certs["demo"]}, t.fx.pool, nil)
			_, err := c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.check(err != nil, "a client that offers no ALPN protocol got an answer")
		}},
		{"tls", "an-alpn-list-with-nothing-we-speak-is-refused", func(t *T) {
			c := newClientProtos(t.fx, []tls.Certificate{t.fx.certs["demo"]}, t.fx.pool, []string{"hsmgate-nonesuch"})
			_, err := c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.check(err != nil, "a client that offers only an unknown ALPN protocol got an answer")
		}},
		{"tls", "http-1.1-and-h2-are-served", func(t *T) {
			c := newClientProtos(t.fx, []tls.Certificate{t.fx.certs["demo"]}, t.fx.pool, []string{"http/1.1"})
			r, err := c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.noErr(err, "http/1.1")
			t.status(r, 200, "", "ALPN http/1.1")
			c = newClientProtos(t.fx, []tls.Certificate{t.fx.certs["demo"]}, t.fx.pool, []string{"h2", "http/1.1"})
			c.hc.Transport.(*http.Transport).ForceAttemptHTTP2 = true
			r, err = c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.noErr(err, "h2")
			t.status(r, 200, "", "ALPN h2 offered with http/1.1")
		}},
		{"tls", "tls-1.2-is-refused", func(t *T) {
			c := newClient(t.fx, []tls.Certificate{t.fx.certs["demo"]}, t.fx.pool, tls.VersionTLS12)
			_, err := c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.check(err != nil, "a TLS 1.2 client got an answer")
		}},
		{"tls", "certificate-of-another-ca-is-refused", func(t *T) {
			ca, key, err := newCA("another CA")
			t.noErr(err, "make a CA")
			pair, _, _, err := issue(ca, key, "demo", false, 99)
			t.noErr(err, "issue")
			c := newClient(t.fx, []tls.Certificate{pair}, t.fx.pool, 0)
			_, err = c.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.check(err != nil, "a certificate of another CA, with the name of a client, got an answer")
		}},
		{"transit", "health", func(t *T) {
			r, err := t.fx.client("demo").do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.noErr(err, "health")
			t.status(r, 200, "", "health")
			t.check(r.json["initialized"] == true && r.json["sealed"] == false && r.json["standby"] == false, "health body: %s", r.raw)
			v, _ := r.json["version"].(string)
			t.check(v != "", "health has no version: %s", r.raw)
		}},
		{"transit", "lookup-self", func(t *T) {
			r, err := t.fx.client("demo").do(http.MethodGet, "/v1/auth/token/lookup-self", nil, nil)
			t.noErr(err, "lookup-self")
			t.status(r, 200, "", "lookup-self of a known client")
			t.check(r.data()["ttl"] == float64(0) && r.data()["creation_ttl"] == float64(0), "ttl and creation_ttl must be 0: %s", r.raw)
			r, err = t.fx.client("stranger").do(http.MethodGet, "/v1/auth/token/lookup-self", nil, nil)
			t.noErr(err, "lookup-self")
			t.status(r, 403, "", "lookup-self of a client the policy does not know")
		}},
		{"transit", "roundtrip-fixed-key", func(t *T) {
			c := t.fx.client("demo")
			r := t.encrypt(c, "demo", plain32, "", nil)
			t.status(r, 200, "", "encrypt")
			ct, _ := r.data()["ciphertext"].(string)
			t.check(strings.HasPrefix(ct, "vault:v1:"), "ciphertext %q does not begin with vault:v1:", trim(ct))
			t.check(len(ct) == 441, "the ciphertext of a 32-byte data key is %d characters, want 441", len(ct))
			t.check(r.data()["key_version"] == float64(1), "key_version: %v", r.data()["key_version"])
			d := t.decrypt(c, "demo", ct, "")
			t.status(d, 200, "", "decrypt")
			t.check(d.data()["plaintext"] == b64(plain32), "the plaintext is not what was sealed: %s", d.raw)
			r2 := t.encrypt(c, "demo", plain32, "", nil)
			ct2, _ := r2.data()["ciphertext"].(string)
			t.check(ct2 != ct, "two sealings of the same data gave the same text")
		}},
		{"transit", "post-is-the-same-as-put", func(t *T) {
			c := t.fx.client("demo")
			r, err := c.op(http.MethodPost, "encrypt", "demo", map[string]any{"plaintext": b64(plain32)}, nil)
			t.noErr(err, "encrypt")
			t.status(r, 200, "", "POST encrypt")
		}},
		{"transit", "unknown-json-fields-are-ignored", func(t *T) {
			r, err := t.fx.client("demo").op(http.MethodPut, "encrypt", "demo", map[string]any{"plaintext": b64("x"), "bogus": 1}, nil)
			t.noErr(err, "encrypt")
			t.status(r, 200, "", "an unknown field")
		}},
		{"transit", "fixed-key-takes-no-context", func(t *T) {
			r := t.encrypt(t.fx.client("demo"), "demo", plain32, "demo/a", nil)
			t.status(r, 400, "this key takes no context", "context on a fixed key")
			t.check(r.hdr.Get("X-Hsmgate-Retryable") == "false", "X-Hsmgate-Retryable: %q, want false", r.hdr.Get("X-Hsmgate-Retryable"))
		}},
		{"transit", "context-key", func(t *T) {
			c := t.fx.client("demo")
			t.status(t.encrypt(c, "demo-ctx", plain32, "", nil), 400, "missing context", "no context")
			t.status(t.encrypt(c, "demo-ctx", plain32, "other/a", nil), 400, "context not allowed for this key", "context outside allow")
			t.status(t.encrypt(c, "demo-ctx", plain32, "demo/"+strings.Repeat("x", 1100), nil), 400, "", "context longer than 1024 bytes")
			r := t.encrypt(c, "demo-ctx", plain32, "demo/a", nil)
			t.status(r, 200, "", "encrypt with a context")
			ct, _ := r.data()["ciphertext"].(string)
			t.status(t.decrypt(c, "demo-ctx", ct, "demo/b"), 400, "invalid ciphertext: cannot be opened with this key", "another context")
			t.status(t.decrypt(c, "demo-ctx", ct, ""), 400, "missing context", "decrypt without context")
			d := t.decrypt(c, "demo-ctx", ct, "demo/a")
			t.status(d, 200, "", "decrypt with the same context")
			t.check(d.data()["plaintext"] == b64(plain32), "plaintext differs")
		}},
		{"transit", "text-of-another-key-or-damaged", func(t *T) {
			c := t.fx.client("demo")
			r := t.encrypt(c, "demo", plain32, "", nil)
			ct, _ := r.data()["ciphertext"].(string)
			// sealed under demo, offered to the key small (same token key, other name and aad): must not open
			t.status(t.decrypt(c, "small", ct, ""), 400, "invalid ciphertext: cannot be opened with this key", "text of another key")
			dmg := ct[:len(ct)-4] + "AAAA"
			t.status(t.decrypt(c, "demo", dmg, ""), 400, "invalid ciphertext: cannot be opened with this key", "a damaged text")
			t.status(t.decrypt(c, "demo", "vault:v9:"+strings.TrimPrefix(ct, "vault:v1:"), ""), 400, "invalid ciphertext: cannot be opened with this key", "a version that does not exist")
			t.status(t.decrypt(c, "demo", "not a ciphertext", ""), 400, "", "not a ciphertext")
		}},
		{"transit", "bad-bodies", func(t *T) {
			c := t.fx.client("demo")
			r, err := c.do(http.MethodPut, "/v1/transit/encrypt/demo", []byte(`{"plaintext":"AA=="}x`), nil)
			t.noErr(err, "garbage")
			t.status(r, 400, "", "trailing garbage after the JSON value")
			r, err = c.do(http.MethodPut, "/v1/transit/encrypt/demo", []byte(`{`), nil)
			t.noErr(err, "bad json")
			t.status(r, 400, "invalid request body", "invalid JSON")
			r, err = c.do(http.MethodPut, "/v1/transit/encrypt/demo", []byte(`{}`), nil)
			t.noErr(err, "no plaintext")
			t.status(r, 400, "missing plaintext", "no plaintext")
			r, err = c.do(http.MethodPut, "/v1/transit/encrypt/demo", []byte(`{"plaintext":"!!!"}`), nil)
			t.noErr(err, "bad base64")
			t.status(r, 400, "failed to base64-decode plaintext", "bad base64")
			r, err = c.do(http.MethodPut, "/v1/transit/encrypt/demo", []byte(`{"plaintext":"`+strings.Repeat("A", 40000)+`"}`), nil)
			t.noErr(err, "too large")
			t.status(r, 413, "request body too large", "a body over 4 x max_bytes + 4096")
		}},
		{"transit", "size-limit-of-the-key", func(t *T) {
			c := t.fx.client("demo")
			r := t.encrypt(c, "small", strings.Repeat("a", 16), "", nil)
			t.status(r, 200, "", "16 bytes, the limit of the key")
			ct, _ := r.data()["ciphertext"].(string)
			t.status(t.decrypt(c, "small", ct, ""), 200, "", "decrypt 16 bytes")
			r = t.encrypt(c, "small", strings.Repeat("a", 17), "", nil)
			t.status(r, 400, "", "17 bytes, over the limit of the key")
			t.check(r.errors() != "", "an answer of 400 has no message: %s", r.raw)
		}},
		{"transit", "deny-by-default", func(t *T) {
			d := t.fx.client("demo")
			t.status(t.encrypt(d, "nokey", plain32, "", nil), 403, "permission denied", "a key that does not exist")
			rd := t.fx.client("reader")
			t.status(t.encrypt(rd, "demo", plain32, "", nil), 403, "permission denied", "an operation the client has no grant for")
			t.status(t.encrypt(rd, "demo-ctx", plain32, "demo/a", nil), 403, "permission denied", "a key the client has no grant for")
			st := t.fx.client("stranger")
			r := t.encrypt(st, "demo", plain32, "", nil)
			t.status(r, 403, "permission denied", "a certificate of the CA that the policy does not know")
			t.check(r.hdr.Get("X-Hsmgate-Retryable") == "false", "X-Hsmgate-Retryable on 403: %q", r.hdr.Get("X-Hsmgate-Retryable"))
			enc := t.encrypt(d, "demo", plain32, "", nil)
			ct, _ := enc.data()["ciphertext"].(string)
			t.status(t.decrypt(rd, "demo", ct, ""), 200, "", "a client with decrypt only may decrypt")
			rw, err := rd.op(http.MethodPut, "rewrap", "demo", map[string]any{"ciphertext": ct}, nil)
			t.noErr(err, "rewrap")
			t.status(rw, 403, "permission denied", "rewrap without the grant")
		}},
		{"transit", "unsupported-paths", func(t *T) {
			r, err := t.fx.client("demo").do(http.MethodPut, "/v1/transit/datakey/plaintext/demo", []byte(`{}`), nil)
			t.noErr(err, "datakey")
			t.status(r, 404, "unsupported path", "datakey")
		}},
		{"transit", "rewrap", func(t *T) {
			c := t.fx.client("demo")
			r := t.encrypt(c, "demo-ctx", plain32, "demo/a", nil)
			ct, _ := r.data()["ciphertext"].(string)
			rw, err := c.op(http.MethodPut, "rewrap", "demo-ctx", map[string]any{"ciphertext": ct, "context": b64("demo/a")}, nil)
			t.noErr(err, "rewrap")
			t.status(rw, 200, "", "rewrap")
			nct, _ := rw.data()["ciphertext"].(string)
			t.check(strings.HasPrefix(nct, "vault:v1:") && nct != ct, "rewrap gave %q", trim(nct))
			d := t.decrypt(c, "demo-ctx", nct, "demo/a")
			t.status(d, 200, "", "decrypt a rewrapped text")
			t.check(d.data()["plaintext"] == b64(plain32), "plaintext differs after rewrap")
		}},
		{"transit", "key-information", func(t *T) {
			c := t.fx.client("demo")
			r, err := c.do(http.MethodGet, "/v1/transit/keys/demo", nil, nil)
			t.noErr(err, "keys")
			t.status(r, 200, "", "key information")
			d := r.data()
			t.check(d["name"] == "demo" && d["type"] == "ecdh-es-p256", "name/type: %v %v", d["name"], d["type"])
			t.check(d["latest_version"] == float64(1) && d["min_decryption_version"] == float64(1), "versions: %v %v", d["latest_version"], d["min_decryption_version"])
			t.check(d["supports_encryption"] == true && d["supports_decryption"] == true && d["supports_signing"] == false, "supports: %s", r.raw)
			t.check(d["supports_derivation"] == false, "supports_derivation of a fixed key: %v", d["supports_derivation"])
			t.check(d["token_state"] == "ready", "token_state: %v", d["token_state"])
			ks, _ := d["keys"].(map[string]any)
			k1, _ := ks["1"].(map[string]any)
			pk, _ := k1["public_key"].(string)
			raw, err := base64.StdEncoding.DecodeString(pk)
			t.check(err == nil && len(raw) == 65 && raw[0] == 4, "public_key is not a 65-byte uncompressed point: %q", pk)
			fp, _ := k1["fingerprint"].(string)
			t.check(len(fp) == 64, "fingerprint: %q", fp)
			rc, err := c.do(http.MethodGet, "/v1/transit/keys/demo-ctx", nil, nil)
			t.noErr(err, "keys")
			t.check(rc.data()["supports_derivation"] == true, "supports_derivation of a context key: %s", rc.raw)
			rn, err := c.do(http.MethodGet, "/v1/transit/keys/nokey", nil, nil)
			t.noErr(err, "keys")
			t.status(rn, 403, "permission denied", "key information of an unknown key")
		}},
		{"transit", "request-id", func(t *T) {
			c := t.fx.client("demo")
			r := t.encrypt(c, "demo", "x", "", map[string]string{"X-Request-Id": "conf-id_1.a"})
			t.check(r.hdr.Get("X-Request-Id") == "conf-id_1.a", "a safe X-Request-Id is returned: %q", r.hdr.Get("X-Request-Id"))
			r = t.encrypt(c, "demo", "x", "", map[string]string{"X-Request-Id": "bad id!"})
			t.check(r.hdr.Get("X-Request-Id") != "" && r.hdr.Get("X-Request-Id") != "bad id!", "an unsafe X-Request-Id was returned: %q", r.hdr.Get("X-Request-Id"))
			r = t.encrypt(c, "demo", "x", "", nil)
			t.check(reqID.MatchString(r.hdr.Get("X-Request-Id")), "a random request id has 16 hex digits: %q", r.hdr.Get("X-Request-Id"))
		}},
		{"transit", "rate-limit", func(t *T) {
			c := t.fx.client("limited")
			for i := 1; i <= 3; i++ {
				t.status(t.encrypt(c, "demo", "x", "", nil), 200, "", fmt.Sprintf("call %d of 3", i))
			}
			r := t.encrypt(c, "demo", "x", "", nil)
			t.status(r, 429, "rate limit exceeded", "the fourth call in a minute")
			t.check(r.hdr.Get("X-Hsmgate-Retryable") == "true", "X-Hsmgate-Retryable on 429: %q", r.hdr.Get("X-Hsmgate-Retryable"))
			t.check(r.hdr.Get("Retry-After") != "", "no Retry-After on 429")
		}},
		{"vectors", "valid-texts-of-ecies2-open", func(t *T) {
			c := t.fx.client("demo")
			for _, v := range t.fx.vectors.Valid {
				key, ctx := vectorKey(v.AAD)
				d := t.decrypt(c, key, "vault:v1:"+b64(v.Wrapped), ctx)
				if t.fx.fips && strings.HasPrefix(v.Wrapped, "ecies4.") {
					// XChaCha20-Poly1305 is not approved: in FIPS mode that text is refused like a damaged one
					t.check(d.status == 400 && strings.Contains(d.errors(), "invalid ciphertext: cannot be opened with this key"), "vector %s in FIPS mode must be refused: %d %s", v.Name, d.status, trim(d.raw))
					continue
				}
				want, err := hex.DecodeString(v.PlainHex)
				t.noErr(err, "vector "+v.Name)
				t.check(d.status == 200 && d.data()["plaintext"] == base64.StdEncoding.EncodeToString(want), "vector %s: %d %s", v.Name, d.status, trim(d.raw))
			}
		}},
		{"vectors", "invalid-texts-of-ecies2-are-refused", func(t *T) {
			c := t.fx.client("demo")
			for _, v := range t.fx.vectors.Invalid {
				key, ctx := vectorKey(v.AAD)
				d := t.decrypt(c, key, "vault:v1:"+b64(v.Wrapped), ctx)
				t.check(d.status == 400 && strings.Contains(d.errors(), "invalid ciphertext: cannot be opened with this key"), "vector %s (%s): %d %s", v.Name, v.Error, d.status, trim(d.raw))
			}
		}},
		{"vectors", "public-key-of-the-test-key", func(t *T) {
			r, err := t.fx.client("demo").do(http.MethodGet, "/v1/transit/keys/vec", nil, nil)
			t.noErr(err, "keys")
			ks, _ := r.data()["keys"].(map[string]any)
			k1, _ := ks["1"].(map[string]any)
			pk, _ := k1["public_key"].(string)
			raw, _ := base64.StdEncoding.DecodeString(pk)
			t.check(hex.EncodeToString(raw) == t.fx.vectors.Master.PublicHex, "public key %x, want %s", raw, t.fx.vectors.Master.PublicHex)
			t.check(k1["fingerprint"] == t.fx.vectors.Master.Fingerprint, "fingerprint %v, want %s", k1["fingerprint"], t.fx.vectors.Master.Fingerprint)
		}},
		{"audit", "a-line-for-every-decision", func(t *T) {
			c := t.fx.client("demo")
			t.encrypt(c, "demo", "x", "", map[string]string{"X-Request-Id": "audit-ok"})
			t.encrypt(c, "demo-ctx", "x", "other/a", map[string]string{"X-Request-Id": "audit-badctx"})
			t.encrypt(c, "nokey", "x", "", map[string]string{"X-Request-Id": "audit-forbidden"})
			for _, w := range []struct{ id, key, result string }{
				{"audit-ok", "demo", "ok"}, {"audit-badctx", "demo-ctx", "bad_context"}, {"audit-forbidden", "nokey", "forbidden"},
			} {
				m := t.auditLine(w.id)
				t.check(m["client"] == "demo" && m["face"] == "transit" && m["key"] == w.key && m["op"] == "encrypt" && m["result"] == w.result,
					"audit line of %s: %v", w.id, m)
				ts, _ := m["time"].(string)
				_, err := time.Parse(time.RFC3339Nano, ts)
				t.check(err == nil, "audit time %q is not RFC 3339", ts)
				tg, _ := m["tls_group"].(string)
				t.check(tg != "", "audit line has no tls_group: %v", m)
			}
		}},
		{"audit", "unwritable-log-refuses-and-withholds-the-answer", func(t *T) {
			v, err := t.fx.variant("nolog", func(text string, v variant) string { return strings.Replace(text, v.audit, "/dev/full", 1) })
			t.noErr(err, "make the configuration")
			p, err := launch(t.r.bin, v.cfgPath, t.fx.dir+"/nolog.log", v.port, v.admin)
			t.noErr(err, "start an instance whose audit log cannot be written")
			defer p.stop()
			c := t.fx.client("demo")
			c.port = v.port
			r := t.encrypt(c, "demo", plain32, "", nil)
			t.status(r, 503, "audit log unavailable", "a call while the audit line cannot be written")
			t.check(r.hdr.Get("X-Hsmgate-Retryable") == "true", "X-Hsmgate-Retryable on 503: %q", r.hdr.Get("X-Hsmgate-Retryable"))
			t.check(!strings.Contains(r.raw, "ciphertext") && !strings.Contains(r.raw, "vault:"), "the answer holds data although the line was not written: %s", trim(r.raw))
		}},
		{"tls", "x25519-only-client", func(t *T) {
			c := newClientCurves(t.fx, []tls.Certificate{t.fx.certs["demo"]}, t.fx.pool, 0, []tls.CurveID{tls.X25519})
			if t.fx.fips {
				// X25519 alone is not offered in FIPS mode: the handshake fails
				_, err := c.do(http.MethodGet, "/v1/sys/health", nil, nil)
				t.check(err != nil, "a client that offers X25519 only got an answer from the FIPS build")
				return
			}
			r := t.encrypt(c, "demo", plain32, "", map[string]string{"X-Request-Id": "tls-classical"})
			t.status(r, 200, "", "a client that offers X25519 only")
			t.check(t.auditLine("tls-classical")["tls_group"] == "X25519", "tls_group: %v", t.auditLine("tls-classical")["tls_group"])
		}},
		{"tls", "require-post-quantum", func(t *T) {
			v, err := t.fx.variant("pq", func(text string, _ variant) string {
				return strings.Replace(text, "ca.pem\naudit:", "ca.pem\n  require_post_quantum: true\naudit:", 1)
			})
			t.noErr(err, "make the configuration")
			p, err := launch(t.r.bin, v.cfgPath, t.fx.dir+"/pq.log", v.port, v.admin)
			t.noErr(err, "start an instance with tls.require_post_quantum")
			defer p.stop()
			demo := []tls.Certificate{t.fx.certs["demo"]}
			classical := newClientCurves(t.fx, demo, t.fx.pool, 0, []tls.CurveID{tls.X25519, tls.CurveP256})
			classical.port = v.port
			_, err = classical.do(http.MethodGet, "/v1/sys/health", nil, nil)
			t.check(err != nil, "a client that offers no hybrid key exchange got an answer")
			hybrid := newClientCurves(t.fx, demo, t.fx.pool, 0, []tls.CurveID{tls.X25519MLKEM768})
			hybrid.port = v.port
			r := t.encrypt(hybrid, "demo", plain32, "", map[string]string{"X-Request-Id": "pq-hybrid"})
			t.status(r, 200, "", "a client that offers X25519MLKEM768")
			line := t.auditLineIn(v.audit, "pq-hybrid")
			t.check(line["tls_group"] == "X25519MLKEM768", "tls_group: %v", line["tls_group"])
		}},
		{"admin", "status-and-no-metrics", func(t *T) {
			r, err := adminGet(t.fx.admin, "/status")
			t.noErr(err, "admin status")
			t.status(r, 200, "", "/status")
			t.check(r.json["soft"] == "ready", "the soft token is not ready: %s", r.raw)
			m, err := adminGet(t.fx.admin, "/metrics")
			t.noErr(err, "admin metrics")
			t.check(m.status == 404, "/metrics without metrics.enabled: %d", m.status)
		}},
		{"config", "check-accepts-the-fixture", func(t *T) { t.checkConfig(t.fx.cfg, true) }},
		{"config", "check-refuses-an-unknown-field", func(t *T) { t.checkConfig("bogus_setting: 1\n"+t.fx.cfg, false) }},
		{"config", "check-refuses-an-unknown-nested-field", func(t *T) {
			t.checkConfig(strings.Replace(t.fx.cfg, "aad: {mode: fixed}, max_bytes: 16", "aad: {mode: fixed}, max_bytes: 16, bogus: 1", 1), false)
		}},
		{"config", "check-refuses-two-clients-with-one-identity", func(t *T) {
			t.checkConfig(t.fx.cfg+"  - name: twin\n    identity: {cn: demo}\n    keys:\n      demo: {ops: [encrypt]}\n", false)
		}},
		{"config", "check-refuses-a-context-key-without-allow", func(t *T) {
			t.checkConfig(strings.Replace(t.fx.cfg, `aad: {mode: context, allow: ["demo/"]}`, `aad: {mode: context}`, 1), false)
		}},
		{"config", "check-refuses-a-duplicate-key-name", func(t *T) {
			t.checkConfig(strings.Replace(t.fx.cfg, "keys:\n  demo:", "keys:\n  demo-ctx: {versions: [{token: soft, label: m1}], aad: {mode: fixed}}\n  demo:", 1), false)
		}},
		{"reload", "rotation-adds-a-version-and-old-texts-open", func(t *T) {
			c := t.fx.client("demo")
			old := t.encrypt(c, "rot", plain32, "", nil)
			t.status(old, 200, "", "encrypt under version 1")
			oldCT, _ := old.data()["ciphertext"].(string)
			t.check(strings.HasPrefix(oldCT, "vault:v1:"), "before the rotation: %q", trim(oldCT))
			rotated := strings.Replace(t.fx.cfg, "rot: {versions: [{token: soft, label: m1}]", "rot: {versions: [{token: soft, label: m1}, {token: soft, label: m2}]", 1)
			t.noErr(t.fx.writeConfig(rotated), "write the rotated configuration")
			t.r.hup(t)
			var nw reply
			t.waitStatus(func() reply {
				nw = t.encrypt(c, "rot", plain32, "", nil)
				if ct, _ := nw.data()["ciphertext"].(string); !strings.HasPrefix(ct, "vault:v2:") {
					return reply{status: 599, raw: nw.raw}
				}
				return nw
			}, 200, "encrypt under version 2 after the reload")
			newCT, _ := nw.data()["ciphertext"].(string)
			t.check(nw.data()["key_version"] == float64(2), "key_version after the rotation: %v", nw.data()["key_version"])
			d := t.decrypt(c, "rot", oldCT, "")
			t.status(d, 200, "", "a text of version 1 after the rotation")
			t.check(d.data()["plaintext"] == b64(plain32), "version 1 plaintext differs")
			d = t.decrypt(c, "rot", newCT, "")
			t.status(d, 200, "", "a text of version 2")
			rw, err := c.op(http.MethodPut, "rewrap", "rot", map[string]any{"ciphertext": oldCT}, nil)
			t.noErr(err, "rewrap")
			t.status(rw, 200, "", "rewrap of a version 1 text")
			rct, _ := rw.data()["ciphertext"].(string)
			t.check(strings.HasPrefix(rct, "vault:v2:") && rw.data()["key_version"] == float64(2), "rewrap to the latest: %q %v", trim(rct), rw.data()["key_version"])
			t.status(t.decrypt(c, "rot", rct, ""), 200, "", "the rewrapped text")
			ki, err := c.do(http.MethodGet, "/v1/transit/keys/rot", nil, nil)
			t.noErr(err, "keys")
			ks, _ := ki.data()["keys"].(map[string]any)
			t.check(ki.data()["latest_version"] == float64(2) && ks["1"] != nil && ks["2"] != nil, "key information after the rotation: %s", ki.raw)
			t.noErr(t.fx.writeConfig(t.fx.cfg), "restore the configuration")
			t.r.hup(t)
			t.waitStatus(func() reply {
				r := t.encrypt(c, "rot", plain32, "", nil)
				if ct, _ := r.data()["ciphertext"].(string); !strings.HasPrefix(ct, "vault:v1:") {
					return reply{status: 599, raw: r.raw}
				}
				return r
			}, 200, "back to version 1 after the file is restored")
		}},
		{"reload", "sighup-takes-a-new-file-whole-or-not-at-all", func(t *T) {
			st := t.fx.client("stranger")
			t.status(t.encrypt(st, "demo", "x", "", nil), 403, "permission denied", "before the reload")
			t.noErr(t.fx.writeConfig(t.fx.cfg+strangerClient), "write the configuration")
			t.r.hup(t)
			t.waitStatus(func() reply { return t.encrypt(st, "demo", "x", "", nil) }, 200, "the new client after a reload")
			// a refused file leaves the old one running
			t.noErr(t.fx.writeConfig("bogus_setting: 1\n"+t.fx.cfg), "write a bad configuration")
			t.r.hup(t)
			time.Sleep(time.Second)
			t.status(t.encrypt(st, "demo", "x", "", nil), 200, "", "the old policy after a refused reload")
			t.status(t.encrypt(t.fx.client("demo"), "demo", "x", "", nil), 200, "", "the service after a refused reload")
			// and back
			t.noErr(t.fx.writeConfig(t.fx.cfg), "restore the configuration")
			t.r.hup(t)
			t.waitStatus(func() reply { return t.encrypt(st, "demo", "x", "", nil) }, 403, "the client removed after a reload")
		}},
	}
}

// waitStatus tries until the call gives the status (a reload is asynchronous), up to 10 seconds.
func (t *T) waitStatus(call func() reply, want int, what string) {
	var last reply
	for i := 0; i < 50; i++ {
		last = call()
		if last.status == want {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.check(false, "%s: status %d after 10 s, want %d (%s)", what, last.status, want, trim(last.raw))
}

// checkConfig writes a configuration next to the fixture and runs "check" on it.
func (t *T) checkConfig(text string, wantOK bool) {
	path := t.fx.dir + "/check.yaml"
	t.noErr(os.WriteFile(path, []byte(text), 0o600), "write a configuration")
	cmd := exec.Command(t.r.bin, "check", "-config", path) // #nosec G204 -- the program under test, given by the user of the suite
	out, err := cmd.CombinedOutput()
	t.logf("check output: %s", trim(string(out)))
	if wantOK {
		t.check(err == nil, "check refused a good configuration: %v: %s", err, trim(string(out)))
		return
	}
	ee, isExit := err.(*exec.ExitError)
	t.check(isExit && ee.ExitCode() != 0, "check accepted a bad configuration (exit status 0)")
}
