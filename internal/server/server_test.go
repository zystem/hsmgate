package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/sigv4"
)

type ident struct {
	cert tls.Certificate
	pem  []byte
	x    *x509.Certificate
}

func mk(t *testing.T, cn string, ca *ident, isCA, server bool) ident {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true, IsCA: isCA,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	} else if !isCA {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	parent, pk := tpl, k
	if ca != nil {
		parent, pk = ca.x, ca.cert.PrivateKey.(*ecdsa.PrivateKey)
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, pk)
	if err != nil {
		t.Fatal(err)
	}
	x, _ := x509.ParseCertificate(der)
	return ident{tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), x}
}

func writeKeyPEM(t *testing.T, path string, id ident) {
	b, _ := x509.MarshalECPrivateKey(id.cert.PrivateKey.(*ecdsa.PrivateKey))
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestMutualTLSAndIdentity(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	good := mk(t, "openbao", &ca, false, false)
	stranger := mk(t, "nobody", &ca, false, false) // valid certificate, unknown to the policy
	otherCA := mk(t, "other-ca", nil, true, false)
	foreign := mk(t, "openbao", &otherCA, false, false)
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "srv.pem"), srvCert.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	writeKeyPEM(t, filepath.Join(dir, "srv.key"), srvCert)
	if err := os.WriteFile(filepath.Join(dir, "k1"), []byte(strings.Repeat("11", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Listen: "127.0.0.1:0",
		TLS:    config.TLS{Cert: filepath.Join(dir, "srv.pem"), Key: filepath.Join(dir, "srv.key"), ClientCA: filepath.Join(dir, "ca.pem")},
		Tokens: []config.Token{{Name: "soft", Type: "soft", Keys: map[string]string{"m": filepath.Join(dir, "k1")}}},
		Keys:   map[string]config.Key{"bao-seal": {Versions: []config.Version{{Token: "soft", Label: "m"}}, AAD: config.AAD{Mode: "fixed"}}},
		Clients: []config.Client{{Name: "openbao", Identity: config.Identity{CN: "openbao"},
			Keys: map[string]config.Grant{"bao-seal": {Ops: []string{"encrypt", "decrypt"}}}}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	audit := &bytes.Buffer{}
	s, err := New(cfg, audit)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = s.Serve(l) }()        // ends with the server
	defer func() { _ = s.HTTP.Close() }() // clean-up at the end of the test
	pool := x509.NewCertPool()
	pool.AddCert(ca.x)
	call := func(c *tls.Certificate, maxV uint16) (int, error) {
		tc := &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool, MaxVersion: maxV}
		if c != nil {
			tc.Certificates = []tls.Certificate{*c}
		}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tc}}
		req, _ := http.NewRequest("PUT", "https://"+l.Addr().String()+"/v1/transit/encrypt/bao-seal", strings.NewReader(`{"plaintext":"`+base64.StdEncoding.EncodeToString([]byte("k"))+`"}`))
		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close() // clean-up; the test is over with it
		return resp.StatusCode, nil
	}
	if st, err := call(&good.cert, 0); err != nil || st != 200 {
		t.Fatalf("good client: %d %v", st, err)
	}
	if st, err := call(&stranger.cert, 0); err != nil || st != 403 {
		t.Errorf("unknown identity: %d %v", st, err)
	}
	if _, err := call(nil, 0); err == nil {
		t.Error("no client certificate was accepted")
	}
	if _, err := call(&foreign.cert, 0); err == nil {
		t.Error("a certificate of another CA was accepted")
	}
	if _, err := call(&good.cert, tls.VersionTLS12); err == nil {
		t.Error("TLS 1.2 was accepted")
	}
	// ALPN is required: a client that offers none is refused, one that offers only what the service does not speak is refused, http/1.1 and h2 are served
	alpn := func(protos []string, h2 bool) (int, error) {
		tc := &tls.Config{NextProtos: protos, RootCAs: pool, Certificates: []tls.Certificate{good.cert}}
		cl := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: h2}}
		defer cl.CloseIdleConnections()
		req, _ := http.NewRequest("PUT", "https://"+l.Addr().String()+"/v1/transit/encrypt/bao-seal", strings.NewReader(`{"plaintext":"`+base64.StdEncoding.EncodeToString([]byte("k"))+`"}`))
		resp, err := cl.Do(req)
		if err != nil {
			return 0, err
		}
		_ = resp.Body.Close() // clean-up; the test is over with it
		return resp.StatusCode, nil
	}
	if _, err := alpn(nil, false); err == nil {
		t.Error("a client that offers no ALPN protocol was served")
	}
	if _, err := alpn([]string{"hsmgate-nonesuch"}, false); err == nil || !strings.Contains(err.Error(), "no application protocol") {
		t.Errorf("a client that offers only an unknown protocol: %v", err)
	}
	if st, err := alpn([]string{"http/1.1"}, false); err != nil || st != 200 {
		t.Errorf("http/1.1: %d %v", st, err)
	}
	if st, err := alpn([]string{"h2", "http/1.1"}, true); err != nil || st != 200 {
		t.Errorf("h2: %d %v", st, err)
	}

	// a reload without a restart: the stranger is added to the policy
	cfg2 := *cfg
	cfg2.Clients = append(append([]config.Client{}, cfg.Clients...), config.Client{Name: "nobody", Identity: config.Identity{CN: "nobody"},
		Keys: map[string]config.Grant{"bao-seal": {Ops: []string{"encrypt"}}}})
	if err := s.Reload(&cfg2); err != nil {
		t.Fatal(err)
	}
	if st, err := call(&stranger.cert, 0); err != nil || st != 200 {
		t.Errorf("after the reload: %d %v", st, err)
	}
	// a configuration that names a token that does not exist is refused and changes nothing
	bad := cfg2
	bad.Tokens = nil
	if err := s.Reload(&bad); err == nil {
		t.Error("a broken reload was accepted")
	}
	if st, err := call(&good.cert, 0); err != nil || st != 200 {
		t.Errorf("after the refused reload: %d %v", st, err)
	}
	// a replica that holds another key is refused
	other := filepath.Join(dir, "k2")
	if err := os.WriteFile(other, []byte(strings.Repeat("22", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg3 := cfg2
	cfg3.Tokens = append(append([]config.Token{}, cfg.Tokens...), config.Token{Name: "spare", Type: "soft", Keys: map[string]string{"m": other}})
	cfg3.Keys = map[string]config.Key{"bao-seal": {AAD: config.AAD{Mode: "fixed"}, Versions: []config.Version{{Token: "soft", Label: "m", Replicas: []config.Replica{{Token: "spare", Label: "m"}}}}}}
	if err := s.Reload(&cfg3); err == nil || !strings.Contains(err.Error(), "different key") {
		t.Errorf("replica with another key: %v", err)
	}
}

func TestInsecureOnlyOnLoopback(t *testing.T) {
	cfg := &config.Config{Listen: "0.0.0.0:8443", InsecureLoopbackClient: "x"}
	if _, err := New(cfg, &bytes.Buffer{}); err == nil {
		t.Error("plain HTTP on a non-loopback address was allowed")
	}
}

func baseConfig(t *testing.T, dir string, ca, srv ident) *config.Config {
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), ca.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "srv.pem"), srv.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	writeKeyPEM(t, filepath.Join(dir, "srv.key"), srv)
	if err := os.WriteFile(filepath.Join(dir, "k1"), []byte(strings.Repeat("11", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Listen: "127.0.0.1:0",
		TLS:    config.TLS{Cert: filepath.Join(dir, "srv.pem"), Key: filepath.Join(dir, "srv.key"), ClientCA: filepath.Join(dir, "ca.pem")},
		Tokens: []config.Token{{Name: "soft", Type: "soft", Keys: map[string]string{"m": filepath.Join(dir, "k1")}}},
		Keys:   map[string]config.Key{"bao-seal": {Versions: []config.Version{{Token: "soft", Label: "m"}}, AAD: config.AAD{Mode: "fixed"}}},
		Clients: []config.Client{{Name: "openbao", Identity: config.Identity{CN: "openbao"},
			Keys: map[string]config.Grant{"bao-seal": {Ops: []string{"encrypt", "decrypt"}}}}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// Replacing the CA ends access on connections that are already open: the chain is judged again at every request.
func TestReplacedCAEndsAnOpenConnection(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	good := mk(t, "openbao", &ca, false, false)
	cfg := baseConfig(t, dir, ca, srvCert)
	s, err := New(cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = s.Serve(l) }()        // ends with the server
	defer func() { _ = s.HTTP.Close() }() // clean-up at the end of the test
	pool := x509.NewCertPool()
	pool.AddCert(ca.x)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool, Certificates: []tls.Certificate{good.cert}}}} // keep-alive: one connection
	reused := false
	call := func() int {
		req, _ := http.NewRequest("GET", "https://"+l.Addr().String()+"/v1/transit/keys/bao-seal", nil)
		req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) { reused = i.Reused }}))
		resp, err := cl.Do(req)
		if err != nil {
			return -1 // the handshake itself was refused: access has ended as well, but not by the check under test
		}
		_, _ = io.Copy(io.Discard, resp.Body) // read to the end, or the connection is not kept
		_ = resp.Body.Close()                 // clean-up; the test is over with it
		return resp.StatusCode
	}
	if st := call(); st != 200 {
		t.Fatalf("before: %d", st)
	}
	other := mk(t, "other-ca", nil, true, false)
	if err := os.WriteFile(cfg.TLS.ClientCA, other.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if st := call(); st != 403 || !reused {
		t.Errorf("the open connection: status %d, reused=%v (want 403 on the same connection)", st, reused)
	}
}

// A reload that fails changes nothing: the tokens and the policy of the running generation stay the same objects.
func TestRefusedReloadChangesNothing(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	cfg := baseConfig(t, dir, ca, srvCert)
	s, err := New(cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	before := s.Tokens()["soft"]
	bad := *cfg
	bad.TLS.ClientCA = filepath.Join(dir, "missing.pem")
	if err := s.Reload(&bad); err == nil {
		t.Fatal("accepted")
	}
	if s.Tokens()["soft"] != before || s.gen.cfg != cfg {
		t.Error("a refused reload replaced the generation")
	}
	moved := *cfg
	moved.Listen = "127.0.0.1:9"
	if err := s.Reload(&moved); err == nil {
		t.Error("a change of the listen address was applied without a restart")
	}
	// a pinned fingerprint that the holder does not have is refused
	pinned := *cfg
	pinned.Keys = map[string]config.Key{"bao-seal": {AAD: config.AAD{Mode: "fixed"}, Versions: []config.Version{{Token: "soft", Label: "m", Fingerprint: strings.Repeat("ab", 32)}}}}
	if err := s.Reload(&pinned); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("pin: %v", err)
	}
}

// audit.sync is a setting of the open file: a reload that changes it is refused with a word about the restart.
func TestReloadRefusesAChangeOfAuditSync(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	cfg := baseConfig(t, dir, ca, srvCert)
	cfg.Audit.File = filepath.Join(dir, "audit.log")
	s, err := New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	same := *cfg
	if err := s.Reload(&same); err != nil {
		t.Fatalf("a reload that changes nothing: %v", err)
	}
	synced := *cfg
	synced.Audit.Sync = true
	if err := s.Reload(&synced); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Errorf("a change of audit.sync was applied without a restart: %v", err)
	}
}

// What is set up when the process starts cannot be changed by a reload, in either direction (the review of 2026-11-21, finding 5): the profiles and the metrics are refused with a
// word about the restart, so that "accepted" never means "applied" for them.
func TestReloadRefusesTheProfilesAndTheMetrics(t *testing.T) {
	for name, start := range map[string]func(*config.Config){
		"off at start": func(*config.Config) {},
		"on at start":  func(c *config.Config) { c.Debug.Pprof = true; c.Metrics.Enabled = true; c.Metrics.Detail = "basic" },
	} {
		dir := t.TempDir()
		ca := mk(t, "ca", nil, true, false)
		srvCert := mk(t, "hsmgate", &ca, false, true)
		cfg := baseConfig(t, dir, ca, srvCert)
		cfg.AdminSocket = filepath.Join(dir, "admin.sock")
		start(cfg)
		s, err := New(cfg, &bytes.Buffer{})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		same := *cfg
		if err := s.Reload(&same); err != nil {
			t.Fatalf("%s: a reload that changes nothing was refused: %v", name, err)
		}
		for what, change := range map[string]func(*config.Config){
			"pprof":           func(c *config.Config) { c.Debug.Pprof = !c.Debug.Pprof },
			"metrics enabled": func(c *config.Config) { c.Metrics.Enabled = !c.Metrics.Enabled },
			"metrics detail":  func(c *config.Config) { c.Metrics.Detail = "full" },
		} {
			c := *s.gen.cfg
			change(&c)
			if what == "metrics detail" && c.Metrics.Detail == s.gen.cfg.Metrics.Detail {
				continue
			}
			if err := s.Reload(&c); err == nil || !strings.Contains(err.Error(), "restart") {
				t.Errorf("%s, %s: the change was not refused with a word about the restart: %v", name, what, err)
			}
		}
	}
}

// Both faces on one listener, behind the same mutual TLS: Transit by path, the other by its target header; credentials are read from files and change with a reload.
func TestTheSecondFaceOnTheSameListener(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	good := mk(t, "openbao", &ca, false, false)
	cfg := baseConfig(t, dir, ca, srvCert)
	secretFile := filepath.Join(dir, "sigv4-secret")
	if err := os.WriteFile(secretFile, []byte("a-secret-for-signing-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.KMSJSON.Enabled = true
	cfg.Keys["bao-seal"] = config.Key{KMSJSON: true, AAD: config.AAD{Mode: "fixed"}, Versions: cfg.Keys["bao-seal"].Versions}
	cfg.Clients[0].SigV4 = &config.SigV4{AccessKeyID: "AKIDOPENBAOOPENBAO", SecretFile: secretFile}
	cfg.Clients[0].Keys["bao-seal"] = config.Grant{Ops: []string{"encrypt", "decrypt", "derive"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = s.Serve(l) }()        // ends with the server
	defer func() { _ = s.HTTP.Close() }() // clean-up at the end of the test
	pool := x509.NewCertPool()
	pool.AddCert(ca.x)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool, Certificates: []tls.Certificate{good.cert}}}}
	base := "https://" + l.Addr().String()
	kms := func(op, body string, secret string) (int, string) {
		req, _ := http.NewRequest("POST", base+"/", strings.NewReader(body))
		req.Header.Set("X-Amz-Target", "TrentService."+op)
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		sigv4.Sign(req, []byte(body), "AKIDOPENBAOOPENBAO", []byte(secret), "local", "kms", time.Now())
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }() // clean-up at the end of the test
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	secret := "a-secret-for-signing-0123456789"
	st, out := kms("GetPublicKey", `{"KeyId":"bao-seal"}`, secret)
	if st != 200 || !strings.Contains(out, `"KeyUsage":"KEY_AGREEMENT"`) {
		t.Fatalf("GetPublicKey: %d %s", st, out)
	}
	// and Transit is served on the same port
	req, _ := http.NewRequest("PUT", base+"/v1/transit/encrypt/bao-seal", strings.NewReader(`{"plaintext":"`+base64.StdEncoding.EncodeToString([]byte("k"))+`"}`))
	if resp, err := cl.Do(req); err != nil || resp.StatusCode != 200 {
		t.Errorf("Transit next to it: %v", err)
	}
	// the secret is read when the generation is made: a new file content changes who can sign, at the reload
	if err := os.WriteFile(secretFile, []byte("another-secret-for-signing-9876543210\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if st, _ := kms("GetPublicKey", `{"KeyId":"bao-seal"}`, secret); st != 200 {
		t.Errorf("before the reload the old secret still works: %d", st)
	}
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if st, out := kms("GetPublicKey", `{"KeyId":"bao-seal"}`, secret); st != 400 || !strings.Contains(out, "InvalidSignatureException") {
		t.Errorf("after the reload the old secret: %d %s", st, out)
	}
	if st, _ := kms("GetPublicKey", `{"KeyId":"bao-seal"}`, "another-secret-for-signing-9876543210"); st != 200 {
		t.Errorf("after the reload the new secret: %d", st)
	}
	// a secret file that others can read stops the reload, and nothing changes
	if err := os.Chmod(secretFile, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := s.Reload(cfg); err == nil {
		t.Error("a world-readable secret file was accepted")
	}
	// the face cannot be switched on or off by a reload
	off := *cfg
	off.KMSJSON.Enabled = false
	if err := s.Reload(&off); err == nil {
		t.Error("kmsjson.enabled changed in a reload")
	}
}

// A client that cannot show a certificate (no_cert): the signature alone, from a listed address, for sealing keys only. The Transit face and every other client still need a certificate.
func TestClientWithoutACertificate(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	good := mk(t, "openbao", &ca, false, false)
	cfg := baseConfig(t, dir, ca, srvCert)
	secretFile := filepath.Join(dir, "sdk-secret")
	if err := os.WriteFile(secretFile, []byte("a-long-secret-for-the-sdk-client-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.KMSJSON.Enabled = true
	if err := os.WriteFile(filepath.Join(dir, "k2"), []byte(strings.Repeat("22", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Tokens[0].Keys["m2"] = filepath.Join(dir, "k2") // every key of the configuration has a private key of its own
	cfg.Keys["seal"] = config.Key{KMSJSON: true, KMSJSONUsage: config.UsageEncryptDecrypt, AAD: config.AAD{Mode: "fixed"}, Versions: []config.Version{{Token: "soft", Label: "m2"}}}
	cfg.Clients = append(cfg.Clients, config.Client{Name: "sdk", Keys: map[string]config.Grant{"seal": {Ops: []string{"encrypt", "decrypt"}}},
		SigV4: &config.SigV4{AccessKeyID: "AKIDSDKSDKSDKSDK00", SecretFile: secretFile, NoCert: true, AllowFrom: []string{"127.0.0.0/8"}}})
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	s, err := New(cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = s.Serve(l) }()        // ends with the server
	defer func() { _ = s.HTTP.Close() }() // clean-up at the end of the test
	pool := x509.NewCertPool()
	pool.AddCert(ca.x)
	bare := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool}}}
	withCert := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool, Certificates: []tls.Certificate{good.cert}}}}
	base := "https://" + l.Addr().String()
	kms := func(cl *http.Client, akid, secret, op, body string) (int, string) {
		req, _ := http.NewRequest("POST", base+"/", strings.NewReader(body))
		req.Header.Set("X-Amz-Target", "TrentService."+op)
		req.Header.Set("Content-Type", "application/x-amz-json-1.1")
		sigv4.Sign(req, []byte(body), akid, []byte(secret), "local", "kms", time.Now())
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }() // clean-up at the end of the test
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	secret := "a-long-secret-for-the-sdk-client-0123456789"
	pt := base64.StdEncoding.EncodeToString([]byte("hello"))
	st, out := kms(bare, "AKIDSDKSDKSDKSDK00", secret, "Encrypt", `{"KeyId":"seal","Plaintext":"`+pt+`"}`)
	if st != 200 || !strings.Contains(out, "CiphertextBlob") {
		t.Fatalf("a client without a certificate: %d %s", st, out)
	}
	var enc struct{ CiphertextBlob string }
	if err := json.Unmarshal([]byte(out), &enc); err != nil {
		t.Fatal(err)
	}
	if st, out := kms(bare, "AKIDSDKSDKSDKSDK00", secret, "Decrypt", `{"CiphertextBlob":"`+enc.CiphertextBlob+`"}`); st != 200 || !strings.Contains(out, pt) {
		t.Errorf("Decrypt: %d %s", st, out)
	}
	// the other client's credential is not good without its certificate, and Transit needs the certificate
	if st, _ := kms(bare, "AKIDSDKSDKSDKSDK00", "wrong-secret-wrong-secret-wrong-secret", "Encrypt", `{"KeyId":"seal","Plaintext":"`+pt+`"}`); st != 400 {
		t.Errorf("a wrong secret: %d", st)
	}
	req, _ := http.NewRequest("PUT", base+"/v1/transit/encrypt/bao-seal", strings.NewReader(`{"plaintext":"`+pt+`"}`))
	if resp, err := bare.Do(req); err != nil || resp.StatusCode != 403 {
		t.Errorf("Transit without a certificate: %v %v", resp, err)
	}
	if st, _ := kms(withCert, "AKIDSDKSDKSDKSDK00", secret, "Encrypt", `{"KeyId":"seal","Plaintext":"`+pt+`"}`); st != 403 {
		t.Errorf("a certificate of one client with the credential of another: %d", st)
	}
	// the address list is judged at the reload
	cfg.Clients[len(cfg.Clients)-1].SigV4.AllowFrom = []string{"10.0.0.0/8"}
	if err := s.Reload(cfg); err != nil {
		t.Fatal(err)
	}
	if st, out := kms(bare, "AKIDSDKSDKSDKSDK00", secret, "Encrypt", `{"KeyId":"seal","Plaintext":"`+pt+`"}`); st != 403 || !strings.Contains(out, "AccessDenied") {
		t.Errorf("from another address: %d %s", st, out)
	}
}

// The audit of 2026-10-21 (CR-01): the same key in two files (a copy, under other labels) is not seen by the configuration alone; the service compares the public keys when it starts.
func TestACopyOfAKeyIsRefusedWhenTheFaceIsInUse(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	cfg := baseConfig(t, dir, ca, srvCert)
	if err := os.WriteFile(filepath.Join(dir, "copy"), []byte(strings.Repeat("11", 32)), 0o600); err != nil {
		t.Fatal(err)
	} // the content of k1
	cfg.Tokens[0].Keys["m2"] = filepath.Join(dir, "copy")
	cfg.Keys["other"] = config.Key{Versions: []config.Version{{Token: "soft", Label: "m2"}}, AAD: config.AAD{Mode: "fixed"}}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("without the face the freedom stays: %v", err)
	}
	if s, err := New(cfg, &bytes.Buffer{}); err != nil {
		t.Fatalf("without the face a copy is accepted: %v", err)
	} else {
		s.Close()
	}
	cfg.KMSJSON.Enabled = true
	cfg.Keys["bao-seal"] = config.Key{KMSJSON: true, AAD: config.AAD{Mode: "fixed"}, Versions: cfg.Keys["bao-seal"].Versions}
	cfg.Clients[0].SigV4 = &config.SigV4{AccessKeyID: "AKIDOPENBAOOPENBAO", SecretFile: filepath.Join(dir, "x")}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the configuration alone cannot see a copy: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x"), []byte("a-secret-for-signing-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(cfg, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "same public key") {
		t.Errorf("a copy of a key was accepted with the face in use: %v", err)
	}
}
