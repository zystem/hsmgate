package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// issueClient makes a client certificate with the common name cn under the CA of p, and writes it over the files of the client of p.
func (p *pki) issueClient(t *testing.T, cn string, serial int64) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tm := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	d, err := x509.CreateCertificate(rand.Reader, tm, p.ca, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalECPrivateKey(k)
	if err := os.WriteFile(p.clientCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p.clientK, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		t.Fatal(err)
	}
	// the same second and the same size would look like no change: move the time of the files on
	later := time.Now().Add(time.Duration(serial) * time.Minute)
	_ = os.Chtimes(p.clientCert, later, later)
	_ = os.Chtimes(p.clientK, later, later)
}

// echo is a service that answers every call with the common name of the client certificate it saw, and serves the certificate that serve points to.
type echo struct {
	srv   *httptest.Server
	last  atomic.Value // string
	serve atomic.Pointer[tls.Certificate]
}

func newEcho(t *testing.T, serverPKI *pki, clientCAs ...*pki) *echo {
	t.Helper()
	e := &echo{}
	e.serve.Store(&serverPKI.serverCert)
	e.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.last.Store(r.TLS.PeerCertificates[0].Subject.CommonName)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":{"ciphertext":"vault:v1:AAAA"}}`))
	}))
	pool := x509.NewCertPool()
	for _, c := range clientCAs {
		pool.AddCert(c.ca)
	}
	// the certificate is chosen at each handshake (GetConfigForClient: with no name in the hello, GetCertificate is not asked when Certificates is filled, and httptest fills it)
	e.srv.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		return &tls.Config{Certificates: []tls.Certificate{*e.serve.Load()}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13}, nil
	}}
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

func (e *echo) seenBy(t *testing.T, c *Client) string {
	t.Helper()
	if _, err := c.Encrypt(context.Background(), "x|", []byte("a")); err != nil {
		t.Fatalf("call: %v", err)
	}
	return e.last.Load().(string)
}

func TestARenewedClientCertificateIsUsedWithoutARestart(t *testing.T) {
	p := newPKI(t)
	p.issueClient(t, "one", 10)
	e := newEcho(t, p, p)
	cfg := Config{URL: e.srv.URL, Key: "k1", CAFile: p.caFile, CertFile: p.clientCert, KeyFile: p.clientK, Tries: 1}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if got := e.seenBy(t, c); got != "one" {
		t.Fatalf("the service saw %q, want one", got)
	}
	p.issueClient(t, "two", 20) // cert-manager writes the new files
	c.Close()                   // the next connection is a new handshake (an idle one would live on for up to a minute)
	if got := e.seenBy(t, c); got != "two" {
		t.Fatalf("after the renewal the service saw %q, want two", got)
	}
	// a replacement that is half written: the last good certificate stays in use and calls go on
	if err := os.WriteFile(p.clientCert, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	later := time.Now().Add(time.Hour)
	_ = os.Chtimes(p.clientCert, later, later)
	c.Close()
	if got := e.seenBy(t, c); got != "two" {
		t.Fatalf("with a bad new file the service saw %q, want two", got)
	}
}

func TestAReplacedCAFileIsUsedWithoutARestart(t *testing.T) {
	old, renewed := newPKI(t), newPKI(t)
	old.issueClient(t, "app", 10)
	e := newEcho(t, old, old) // the service shows a certificate of the old CA
	cfg := Config{URL: e.srv.URL, Key: "k1", CAFile: old.caFile, CertFile: old.clientCert, KeyFile: old.clientK, Tries: 1}
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c.recheck = 0 // look at the file at every call
	defer c.Close()
	if got := e.seenBy(t, c); got != "app" {
		t.Fatalf("saw %q", got)
	}
	// the service changes to a certificate of the new CA: the client, which trusts the old one only, refuses it
	e.serve.Store(&renewed.serverCert)
	c.Close()
	if _, err := c.Encrypt(context.Background(), "x|", []byte("a")); err == nil {
		t.Fatal("a certificate of a CA that the client does not trust was accepted")
	}
	// a bad file keeps the old CA (the call fails as before, it does not break differently)
	if err := os.WriteFile(old.caFile, []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := time.Now().Add(time.Hour)
	_ = os.Chtimes(old.caFile, bad, bad)
	if _, err := c.Encrypt(context.Background(), "x|", []byte("a")); err == nil {
		t.Fatal("a junk CA file made the call work")
	}
	// the CA file holds the new CA (and the old): the same client, with no restart, now trusts the service
	if err := os.WriteFile(old.caFile, append(append([]byte{}, renewed.caPEM...), old.caPEM...), 0o600); err != nil {
		t.Fatal(err)
	}
	good := time.Now().Add(2 * time.Hour)
	_ = os.Chtimes(old.caFile, good, good)
	if got := e.seenBy(t, c); got != "app" {
		t.Fatalf("after the CA file was replaced the service saw %q", got)
	}
}

func TestRewrapSealsAgainWithTheSameContext(t *testing.T) {
	p := newPKI(t)
	f := newFake(t, p)
	c, _ := New(p.config(f))
	defer c.Close()
	ctx := context.Background()
	ct, err := c.Encrypt(ctx, "a|", []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	re, err := c.Rewrap(ctx, "a|", ct)
	if err != nil || !strings.HasPrefix(re, "vault:v2:") {
		t.Fatalf("Rewrap: %q %v", re, err)
	}
	// the stand-in opens a v1 text only; what matters here is that the context is checked and the refusal is final
	if _, err := c.Rewrap(ctx, "b|", ct); err == nil || Transient(err) {
		t.Fatalf("a wrong context: %v", err)
	}
}

func TestCloseCanBeCalledTwiceAndTheClientIsSafeForManyGoroutines(t *testing.T) {
	p := newPKI(t)
	f := newFake(t, p)
	c, _ := New(p.config(f))
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func() {
			_, err := c.Encrypt(context.Background(), "a|", []byte("x"))
			done <- err
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Error(err)
		}
	}
	c.Close()
	c.Close()
}
