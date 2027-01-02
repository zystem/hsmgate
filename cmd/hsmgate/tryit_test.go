package main

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zystem/hsmgate/internal/config"
	"github.com/zystem/hsmgate/internal/server"
)

// tryRig is the service that `hsmgate dev` makes, the flags of a client of it, and the text of README.md.
type tryRig struct {
	t      *testing.T
	conn   []string
	readme []byte
}

func newTryRig(t *testing.T) *tryRig {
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
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = s.Serve(l) }() // ends with the server
	t.Cleanup(s.Close)
	files := filepath.Join(dir, "clients")
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	return &tryRig{t: t, readme: readme,
		conn: []string{"-addr", "https://" + l.Addr().String(), "-ca", filepath.Join(files, "ca.pem"), "-cert", filepath.Join(files, "demo.pem"), "-keyfile", filepath.Join(files, "demo.key")}}
}

func (r *tryRig) args(args []string) []string { return append(append([]string{}, r.conn...), args...) }

func (r *tryRig) encrypt(stdin string, args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = runEncrypt(r.args(args), bytes.NewReader([]byte(stdin)), &o, &e)
	return code, o.String(), e.String()
}

func (r *tryRig) decrypt(stdin string, args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = runDecrypt(r.args(args), bytes.NewReader([]byte(stdin)), &o, &e)
	return code, o.String(), e.String()
}

// shown fails the test when README.md does not show the text.
func (r *tryRig) shown(what string) {
	r.t.Helper()
	if !strings.Contains(string(r.readme), what) {
		r.t.Errorf("README.md does not show %q", what)
	}
}

// The commands of "Try it in a minute" in README.md are run here against the service that `hsmgate dev` makes, and what they print is what the README shows:
// each line of output that the README shows must be what the command printed, and must be in the README. A change of a message fails this test until the README follows.
func TestTryItOutputsAreWhatTheReadmeShows(t *testing.T) {
	r := newTryRig(t)
	// echo 'my secret' | hsmgate encrypt > sealed.txt
	code, sealed, msg := r.encrypt("my secret\n", "-transit-key", "demo")
	if code != 0 || !strings.HasPrefix(sealed, "vault:v1:ZWNpZXMy") {
		t.Fatalf("encrypt: %d %q %q", code, sealed, msg)
	}
	r.shown("vault:v1:ZWNpZXMy")
	if line := strings.TrimSpace(msg); line != `sealed under version 1 of key "demo" with context ""` {
		t.Errorf("encrypt says %q", line)
	} else {
		r.shown(line)
	}
	// hsmgate decrypt < sealed.txt
	code, plain, msg := r.decrypt(sealed, "-transit-key", "demo")
	if code != 0 || strings.TrimSpace(plain) != "my secret" {
		t.Fatalf("decrypt: %d %q %q", code, plain, msg)
	}
	r.shown("my secret")
}

// The key with a context: the right one opens, another does not.
func TestTryItContextOutputsAreWhatTheReadmeShows(t *testing.T) {
	r := newTryRig(t)
	code, c, msg := r.encrypt("x\n", "-transit-key", "demo-ctx", "-context", "demo/a")
	if code != 0 {
		t.Fatalf("encrypt with a context: %d %q", code, msg)
	}
	if line := strings.TrimSpace(msg); line != `sealed under version 1 of key "demo-ctx" with context "demo/a"` {
		t.Errorf("encrypt with a context says %q", line)
	} else {
		r.shown(line)
	}
	code, _, msg = r.decrypt(c, "-transit-key", "demo-ctx", "-context", "demo/b")
	want := `hsmgate decrypt: the ciphertext cannot be opened with key "demo-ctx" and context "demo/b": it was sealed with another key or another context, or it is damaged`
	if code == 0 || strings.TrimSpace(msg) != want {
		t.Errorf("a wrong context: %d %q", code, msg)
	} else {
		r.shown(want)
	}
}
