package main

import (
	"bufio"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The test binary runs main() when asked to, so that a real process can be sent a real signal.
func TestMain(m *testing.M) {
	if os.Getenv("HSMGATE_RUN_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// A stop requested by SIGTERM (what systemd and Docker send) is a clean exit: code 0, and the tokens are logged out first.
func TestSIGTERMIsACleanStop(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(filepath.Join(dir, "k"), []byte(strings.Repeat("11", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:0\ninsecure_loopback_client: t\naudit: {file: "+filepath.Join(dir, "a.log")+"}\n"+
		"tokens: [{name: soft, type: soft, keys: {m: "+filepath.Join(dir, "k")+"}}]\n"+
		"keys: {k: {versions: [{token: soft, label: m}], aad: {mode: fixed}}}\n"+
		"clients: [{name: t, identity: {cn: t}, keys: {k: {ops: [encrypt]}}}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "serve", "-config", cfg)
	cmd.Env = append(os.Environ(), "HSMGATE_RUN_MAIN=1")
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	lines := make(chan string, 20)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	deadline := time.After(10 * time.Second)
	for ready := false; !ready; {
		select {
		case l := <-lines:
			ready = strings.Contains(l, "listening on")
		case <-deadline:
			_ = cmd.Process.Kill() // clean-up; the test is over with it
			t.Fatal("the service did not start")
		}
	}
	_ = cmd.Process.Signal(syscall.SIGTERM) // clean-up; the test is over with it
	// Read stderr to its end before Wait: Wait closes the pipe, and what is not read yet is lost.
	var out []string
	stuck := time.After(10 * time.Second)
	for open := true; open; {
		select {
		case l, ok := <-lines:
			if open = ok; ok {
				out = append(out, l)
			}
		case <-stuck:
			_ = cmd.Process.Kill() // clean-up; the test is over with it
			t.Fatal("the service did not stop")
		}
	}
	if err := cmd.Wait(); err != nil {
		t.Fatalf("exit: %v\n%s", err, strings.Join(out, "\n"))
	}
	if !strings.Contains(strings.Join(out, "\n"), "tokens logged out") || strings.Contains(strings.Join(out, "\n"), "Server closed") {
		t.Errorf("output: %q", out)
	}
}

// writeServiceConfig writes the configuration of a plain-mode service that logs its audit to logf, and the key file it needs; it returns the path of the configuration.
func writeServiceConfig(t *testing.T, dir, logf string) string {
	t.Helper()
	cfg := filepath.Join(dir, "c.yaml")
	if err := os.WriteFile(filepath.Join(dir, "k"), []byte(strings.Repeat("11", 32)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("listen: 127.0.0.1:0\ninsecure_loopback_client: t\naudit: {file: "+logf+"}\n"+
		"tokens: [{name: soft, type: soft, keys: {m: "+filepath.Join(dir, "k")+"}}]\n"+
		"keys: {k: {versions: [{token: soft, label: m}], aad: {mode: fixed}}}\n"+
		"clients: [{name: t, identity: {cn: t}, keys: {k: {ops: [encrypt]}}}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg
}

// startServe starts the test binary as `hsmgate serve` with the configuration and returns the process and the lines it writes to stderr. The service is killed at the end of the test.
func startServe(t *testing.T, cfg string) (*exec.Cmd, <-chan string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "serve", "-config", cfg)
	cmd.Env = append(os.Environ(), "HSMGATE_RUN_MAIN=1")
	stderr, _ := cmd.StderrPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }) // the service is stopped; its end is not the result
	lines := make(chan string, 50)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	return cmd, lines
}

// listeningAddr waits for the line "listening on ADDR" and returns the address.
func listeningAddr(t *testing.T, lines <-chan string) string {
	t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		select {
		case l := <-lines:
			if i := strings.Index(l, "listening on "); i >= 0 {
				return strings.TrimSpace(l[i+len("listening on "):])
			}
		case <-deadline:
			t.Fatal("the service did not start")
		}
	}
}

// waitForFile waits until a file exists at the path.
func waitForFile(t *testing.T, path string) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("no file at %s", path)
		}
	}
}

// SIGHUP makes the service open the audit file again: after logrotate renamed it, the lines go to a new file at the path, not to the renamed one. The signal is a real one,
// sent to a real process (the reload itself is refused in this plain mode, which does not matter: the file is reopened first).
func TestSIGHUPReopensTheAuditFile(t *testing.T) {
	dir := t.TempDir()
	logf := filepath.Join(dir, "a.log")
	cmd, lines := startServe(t, writeServiceConfig(t, dir, logf))
	addr := listeningAddr(t, lines)
	call := func() {
		t.Helper()
		resp, err := http.Post("http://"+addr+"/v1/transit/encrypt/k", "application/json", strings.NewReader(`{"plaintext":"aGVsbG8="}`))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close() // clean-up; the test is over with it
	}
	count := func(p string) int {
		b, _ := os.ReadFile(p)
		return strings.Count(string(b), "\n")
	}
	call()
	before := count(logf)
	if before == 0 {
		t.Fatal("the first call wrote no audit line")
	}
	if err := os.Rename(logf, logf+".1"); err != nil { // what logrotate does
		t.Fatal(err)
	}
	_ = cmd.Process.Signal(syscall.SIGHUP) // clean-up; the test is over with it
	waitForFile(t, logf)                   // the reopen creates the file at the path
	call()
	if count(logf) == 0 {
		t.Error("the line after the signal did not go to the new file")
	}
	if count(logf+".1") != before {
		t.Errorf("the renamed file grew: %d lines, was %d", count(logf+".1"), before)
	}
}
