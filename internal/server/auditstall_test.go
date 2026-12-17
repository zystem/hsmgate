package server

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zystem/hsmgate/internal/audit"
	"github.com/zystem/hsmgate/internal/config"
)

// stallWriter is an audit destination that can stop taking lines, as a reader of standard output that hangs: while it is closed a Write waits until it opens.
type stallWriter struct {
	mu   sync.Mutex
	open chan struct{} // closed while the gate is open
	buf  bytes.Buffer
}

func newStallWriter() *stallWriter {
	g := &stallWriter{open: make(chan struct{})}
	close(g.open)
	return g
}

func (g *stallWriter) stall() {
	g.mu.Lock()
	g.open = make(chan struct{})
	g.mu.Unlock()
}

func (g *stallWriter) resume() {
	g.mu.Lock()
	close(g.open)
	g.mu.Unlock()
}

func (g *stallWriter) Write(p []byte) (int, error) {
	g.mu.Lock()
	ch := g.open
	g.mu.Unlock()
	<-ch
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

// A reader of the audit that stops reading (a log collector on standard output that hangs) makes the calls fail with 503 after audit.write_timeout_seconds, instead of
// hanging them; the calls that come while the line is stuck fail at once; when the reader goes on, the service answers again. Up to 0.12.1 the calls hung.
func TestAStalledAuditReaderRefusesTheCallsInsteadOfHangingThem(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	good := mk(t, "openbao", &ca, false, false)
	cfg := baseConfig(t, dir, ca, srvCert)
	cfg.Audit.WriteTimeoutSeconds = 1

	g := newStallWriter()
	s, err := New(cfg, g)
	if err != nil {
		t.Fatal(err)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	go func() { _ = s.Serve(l) }()        // ends with the server
	defer func() { _ = s.HTTP.Close() }() // clean-up at the end of the test
	pool := x509.NewCertPool()
	pool.AddCert(ca.x)
	cl := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{NextProtos: []string{"http/1.1"}, RootCAs: pool, Certificates: []tls.Certificate{good.cert}}}}
	call := func() (int, time.Duration) {
		start := time.Now()
		req, _ := http.NewRequest("PUT", "https://"+l.Addr().String()+"/v1/transit/encrypt/bao-seal", strings.NewReader(`{"plaintext":"`+base64.StdEncoding.EncodeToString([]byte("k"))+`"}`))
		resp, err := cl.Do(req)
		if err != nil {
			t.Fatalf("the call did not get an answer: %v", err)
		}
		_ = resp.Body.Close() // clean-up; the test is over with it
		return resp.StatusCode, time.Since(start)
	}

	if st, _ := call(); st != 200 {
		t.Fatalf("with a reader: %d", st)
	}

	g.stall()
	st, d := call()
	if st != 503 {
		t.Fatalf("a call whose line could not be written was answered %d", st)
	}
	if d < time.Second || d > 4*time.Second {
		t.Errorf("the first call waited %v, want about the limit of 1s", d)
	}
	st, d = call()
	if st != 503 || d > 500*time.Millisecond {
		t.Errorf("while the line is stuck the next call got %d after %v, want 503 at once", st, d)
	}

	g.resume()
	deadline := time.Now().Add(5 * time.Second)
	for !s.audit.Healthy() {
		if time.Now().After(deadline) {
			t.Fatal("the audit did not recover after the reader went on")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st, _ := call(); st != 200 {
		t.Errorf("after the reader went on: %d", st)
	}
	g.mu.Lock()
	lines := strings.Count(g.buf.String(), "\n")
	g.mu.Unlock()
	// the first call, the line that was stuck (written late), the call after; the call refused at once wrote nothing
	if lines != 3 {
		t.Errorf("%d audit lines, want 3:\n%s", lines, g.buf.String())
	}
}

// audit.write_timeout_seconds is set when the process starts: a reload that changes it is refused with a word about the restart.
func TestReloadRefusesAChangeOfTheAuditTimeLimit(t *testing.T) {
	dir := t.TempDir()
	ca := mk(t, "ca", nil, true, false)
	srvCert := mk(t, "hsmgate", &ca, false, true)
	cfg := baseConfig(t, dir, ca, srvCert)
	s, err := New(cfg, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	changed := *cfg
	changed.Audit.WriteTimeoutSeconds = 3
	if err := s.Reload(&changed); err == nil || !strings.Contains(err.Error(), "restart") {
		t.Errorf("a change of audit.write_timeout_seconds was applied without a restart: %v", err)
	}
}

// A line that timed out and was written later is told on standard error, with its request; a late failure too.
func TestALateAuditLineIsTold(t *testing.T) {
	var warn bytes.Buffer
	l := newAuditLog(&config.Config{}, &bytes.Buffer{}, &warn)
	l.Late(audit.Event{RequestID: "r-1"}, 2500*time.Millisecond, nil)
	if !strings.Contains(warn.String(), "request r-1 was written late, after 2.5s") {
		t.Errorf("warn: %q", warn.String())
	}
}
