package main

import (
	"bytes"
	"log"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/server"
)

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}
func (l *lockedBuf) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }

// pingRig is a service made by `hsmgate dev`, the files of its client, and a function that runs `hsmgate ping` with flags (and returns the status).
type pingRig struct {
	addr, ca, cert, key string
	logged              *lockedBuf
	stderr              *bytes.Buffer
}

func newPingRig(t *testing.T) *pingRig {
	dir := t.TempDir()
	cfgPath, err := devSetup(dir, "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.New(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &pingRig{logged: &lockedBuf{}, stderr: &bytes.Buffer{}}
	s.HTTP.ErrorLog = log.New(r.logged, "", 0) // no filter: what the service would write
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(l) }() // ends with the server
	t.Cleanup(s.Close)
	r.addr = l.Addr().String()
	files := filepath.Join(dir, "clients")
	r.ca, r.cert, r.key = filepath.Join(files, "ca.pem"), filepath.Join(files, "demo.pem"), filepath.Join(files, "demo.key")
	return r
}

func (r *pingRig) ping(args ...string) int { r.stderr.Reset(); return runPing(args, r.stderr) }

// `hsmgate ping` with a certificate makes the whole handshake and leaves nothing in the log of the service (not even without the filter of the server).
func TestPing(t *testing.T) {
	r := newPingRig(t)
	if rc := r.ping("-addr", r.addr, "-cert", r.cert, "-key", r.key, "-ca", r.ca, "-name", "localhost"); rc != 0 {
		t.Fatalf("a TLS ping failed (%d): %s", rc, r.stderr.String())
	}
	time.Sleep(200 * time.Millisecond)
	if got := r.logged.String(); got != "" {
		t.Errorf("a TLS ping wrote to the log of the service: %q", got)
	}
}

// The name of the service must be right, and a certificate of another CA is refused.
func TestPingRefusesAWrongNameAndAnotherCA(t *testing.T) {
	r := newPingRig(t)
	if rc := r.ping("-addr", r.addr, "-cert", r.cert, "-key", r.key, "-ca", r.ca, "-name", "not-the-service.example"); rc == 0 {
		t.Error("a certificate for another name was accepted")
	}
	// a client certificate of another CA: the service refuses it, and the ping says so
	other := t.TempDir()
	foreign := func(args ...string) {
		t.Helper()
		var e bytes.Buffer
		if rc := runCA(args, &e, &e); rc != 0 {
			t.Fatalf("ca %v: %s", args, e.String())
		}
	}
	foreign("init", "-dir", filepath.Join(other, "ca"))
	foreign("client", "-dir", filepath.Join(other, "ca"), "-out", other, "-cn", "x")
	if rc := r.ping("-addr", r.addr, "-cert", filepath.Join(other, "x.pem"), "-key", filepath.Join(other, "x.key"), "-ca", r.ca, "-name", "localhost"); rc == 0 {
		t.Error("a certificate of another CA was accepted")
	}
}

// -cert, -key, -ca go together; a plain TCP ping is the connect that the service used to log as "TLS handshake error ... EOF"; nothing listens: status 1.
func TestPlainPingAndItsFlags(t *testing.T) {
	r := newPingRig(t)
	if rc := r.ping("-addr", r.addr, "-cert", r.cert); rc != 2 {
		t.Errorf("a half of the TLS flags: status %d", rc)
	}
	// the plain ping is a TCP connect
	if rc := r.ping("-addr", r.addr); rc != 0 {
		t.Fatalf("TCP ping: %d %s", rc, r.stderr.String())
	}
	deadline := time.Now().Add(2 * time.Second)
	for !strings.Contains(r.logged.String(), "EOF") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if !strings.Contains(r.logged.String(), "TLS handshake error") {
		t.Logf("the bare connect was not logged here (it is what the filter hides): %q", r.logged.String())
	}
	if rc := r.ping("-addr", "127.0.0.1:1", "-timeout", "500ms"); rc != 1 {
		t.Errorf("nothing listens: status %d", rc)
	}
}
