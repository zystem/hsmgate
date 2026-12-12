//go:build integration

// The client against the real service: `hsmgate dev` is started from the program that HSMGATE_BIN names (CI builds it from the same commit), and the client seals and opens with it.
//
//	go build -o /tmp/hsmgate ../cmd/hsmgate   # from the root module
//	HSMGATE_BIN=/tmp/hsmgate go test -tags integration -count=1 ./...
//
// With no HSMGATE_BIN the test fails: a check that cannot run is not a check that passed.
package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// safeBuffer is the output of the service, read while the program still writes it.
type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *safeBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// freePort finds a port below 32768 (the kernel's own range starts there) that nobody listens on.
func freePort(t *testing.T) int {
	t.Helper()
	for p := 20000; p < 30000; p += 7 {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			l.Close()
			return p
		}
	}
	t.Fatal("no free port between 20000 and 30000")
	return 0
}

// startDev runs `hsmgate dev` and returns the settings of the client it made (the key "demo" has no context, "demo-ctx" needs one that begins with demo/).
func startDev(t *testing.T, key string) Config {
	t.Helper()
	bin := os.Getenv("HSMGATE_BIN")
	if bin == "" {
		t.Fatal("HSMGATE_BIN is not set: build ./cmd/hsmgate of the root module and name it")
	}
	dir := filepath.Join(t.TempDir(), "dev")
	addr := fmt.Sprintf("127.0.0.1:%d", freePort(t))
	out := &safeBuffer{}
	cmd := exec.Command(bin, "dev", "-listen", addr, "-dir", dir)
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	deadline := time.Now().Add(20 * time.Second)
	for !strings.Contains(out.String(), "In another terminal") {
		if time.Now().After(deadline) {
			t.Fatalf("hsmgate dev did not come up:\n%s", out.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return Config{URL: "https://" + addr, Key: key, CAFile: filepath.Join(dir, "clients", "ca.pem"),
		CertFile: filepath.Join(dir, "clients", "demo.pem"), KeyFile: filepath.Join(dir, "clients", "demo.key"), Wait: 50 * time.Millisecond}
}

func TestRealServiceSealsAndOpens(t *testing.T) {
	c, err := New(startDev(t, "demo"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	ct, err := c.Encrypt(ctx, "", []byte("a short secret"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(ct, "vault:v1:") || strings.Contains(ct, "short secret") {
		t.Fatalf("the ciphertext: %q", ct)
	}
	plain, err := c.Decrypt(ctx, "", ct)
	if err != nil || string(plain) != "a short secret" {
		t.Fatalf("Decrypt: %q %v", plain, err)
	}
}

func TestRealServiceChecksTheContext(t *testing.T) {
	cfg := startDev(t, "demo-ctx")
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	ct, err := c.Encrypt(ctx, "demo/a", []byte("bound to a"))
	if err != nil {
		t.Fatal(err)
	}
	if plain, err := c.Decrypt(ctx, "demo/a", ct); err != nil || string(plain) != "bound to a" {
		t.Fatalf("the same context: %q %v", plain, err)
	}
	// another context under the allowed prefix: the service refuses, and waiting does not cure it
	_, err = c.Decrypt(ctx, "demo/b", ct)
	var e *Error
	if !errors.As(err, &e) || e.Status < 400 || e.Status >= 500 || e.Retryable || Transient(err) {
		t.Fatalf("another context: %v", err)
	}
	// a context outside the prefix is refused by the policy
	if _, err := c.Encrypt(ctx, "other/x", []byte("x")); !errors.As(err, &e) || e.Status < 400 || e.Status >= 500 || e.Retryable {
		t.Fatalf("a context outside the policy: %v", err)
	}
}

func TestRealServiceDownIsTransient(t *testing.T) {
	cfg := startDev(t, "demo")
	cfg.URL = fmt.Sprintf("https://127.0.0.1:%d", freePort(t)) // nobody listens there
	cfg.Tries = 2
	c, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, err = c.Encrypt(context.Background(), "", []byte("x"))
	if !Transient(err) {
		t.Fatalf("a service that is down: not transient: %v", err)
	}
}

func TestRealServiceRewraps(t *testing.T) {
	c, err := New(startDev(t, "demo-ctx"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	ct, err := c.Encrypt(ctx, "demo/a", []byte("rotate me"))
	if err != nil {
		t.Fatal(err)
	}
	re, err := c.Rewrap(ctx, "demo/a", ct)
	if err != nil || !strings.HasPrefix(re, "vault:v1:") || re == ct {
		// one version of the key only: the text is sealed again (a new random part), still under v1
		t.Fatalf("Rewrap: %q %v (was %q)", re, err, ct)
	}
	if plain, err := c.Decrypt(ctx, "demo/a", re); err != nil || string(plain) != "rotate me" {
		t.Fatalf("the rewrapped text: %q %v", plain, err)
	}
	var e *Error
	if _, err := c.Rewrap(ctx, "demo/b", ct); !errors.As(err, &e) || e.Retryable {
		t.Fatalf("a wrong context: %v", err)
	}
}

func TestRealServiceKeyInfoAndHealth(t *testing.T) {
	c, err := New(startDev(t, "demo"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()
	info, err := c.KeyInfo(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if info.Name != "demo" || info.LatestVersion != 1 || info.TokenState != "ready" || len(info.Fingerprints[1]) != 64 {
		t.Fatalf("KeyInfo: %+v", info)
	}
	if err := c.Health(ctx); err != nil {
		t.Fatalf("Health: %v", err)
	}
}
