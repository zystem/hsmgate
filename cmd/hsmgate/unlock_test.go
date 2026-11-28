package main

import (
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// An unlock that the service takes ends with the status 0, one that it refuses with 1: a script tells them apart by it.
func TestUnlockExitStatus(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "a.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusOK
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte("{\"state\":\"ready\"}\n"))
	})}
	go srv.Serve(l)
	defer srv.Close()
	cfg := filepath.Join(dir, "c.yaml")
	os.WriteFile(filepath.Join(dir, "k"), []byte(strings.Repeat("11", 32)), 0o600)
	os.WriteFile(cfg, []byte("listen: 127.0.0.1:0\ninsecure_loopback_client: t\nadmin_socket: "+sock+"\naudit: {file: "+filepath.Join(dir, "a.log")+"}\n"+
		"tokens: [{name: soft, type: soft, keys: {m: "+filepath.Join(dir, "k")+"}}]\n"+
		"keys: {k: {versions: [{token: soft, label: m}], aad: {mode: fixed}}}\n"+
		"clients: [{name: t, identity: {cn: t}, keys: {k: {ops: [encrypt]}}}]\n"), 0o600)
	run := func() (string, error) {
		cmd := exec.Command(os.Args[0], "unlock", "-config", cfg, "-token", "card", "-pin-stdin")
		cmd.Env = append(os.Environ(), "HSMGATE_RUN_MAIN=1")
		cmd.Stdin = strings.NewReader("123456\n")
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run(); err != nil || strings.Contains(out, "<nil>") {
		t.Errorf("an unlock that was taken: %v %q", err, out)
	}
	status = http.StatusForbidden
	if out, err := run(); err == nil {
		t.Errorf("a refused unlock ended with the status 0: %q", out)
	}
}
