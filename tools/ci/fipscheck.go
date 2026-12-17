package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/zystem/hsmgate/internal/say"
)

const fipsConfig = `listen: 127.0.0.1:18444
insecure_loopback_client: app
require_fips: true
tokens: [{name: soft, type: soft, keys: {m1: %s}}]
keys:
  seal: {versions: [{token: soft, label: m1}], aad: {mode: fixed}}
clients:
  - {name: app, identity: {cn: app}, keys: {seal: {ops: [encrypt, decrypt]}}}
`

// outcome is how a program that was started ended.
type outcome struct {
	exited bool // it ended by itself before the time was up
	code   int
	stderr string
}

// startFor starts a program and waits for it for at most limit; one that is still running then is asked to stop (SIGTERM, as timeout(1) does) and,
// if it does not, killed.
func startFor(name string, args []string, limit time.Duration) (outcome, error) {
	var errBuf bytes.Buffer
	cmd := exec.Command(name, args...) // #nosec G204 -- the binary under test, with its argument list
	cmd.Stderr = &errBuf
	if err := cmd.Start(); err != nil {
		return outcome{}, err
	}
	done := make(chan struct{})
	var waitErr error // written before done is closed, read after
	go func() { waitErr = cmd.Wait(); close(done) }()
	select {
	case <-done:
		return outcome{exited: true, code: exitCode(waitErr), stderr: errBuf.String()}, nil
	case <-time.After(limit):
	}
	_ = cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-done: // stopped; the status of a program we stopped is not the result
	case <-time.After(5 * time.Second):
		_ = cmd.Process.Kill()
		<-done
	}
	return outcome{stderr: errBuf.String()}, nil
}

func exitCode(err error) int {
	if err == nil {
		return 0
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode()
	}
	return -1
}

// fipscheck: ci fipscheck [-dir build] [-wait 3s]
//
// The usual binary must refuse to start under require_fips (it is not in FIPS 140-3 mode), and the FIPS binary must start and go on running.
func fipscheck(t *tool, args []string) error {
	fs := t.flags("fipscheck")
	dir := fs.String("dir", "build", "the directory of hsmgate and hsmgate-fips")
	wait := fs.Duration("wait", 3*time.Second, "how long the FIPS binary must go on running")
	if err := parse(fs, args); err != nil {
		return err
	}
	usual, fips := filepath.Join(*dir, "hsmgate"), filepath.Join(*dir, "hsmgate-fips")
	for _, f := range []string{usual, fips} {
		if err := os.Chmod(f, 0o755); err != nil { // the artifact download does not keep the execute bit
			return err
		}
	}
	work, err := os.MkdirTemp("", "fipscheck")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(work) }() // clean-up of a temporary path; a leftover is harmless
	key := filepath.Join(work, "k.hex")
	if err := os.WriteFile(key, []byte(strings.Repeat("07", 32)), 0o600); err != nil {
		return err
	}
	cfg := filepath.Join(work, "c.yaml")
	if err := os.WriteFile(cfg, []byte(fmt.Sprintf(fipsConfig, key)), 0o600); err != nil {
		return err
	}
	serve := []string{"serve", "-config", cfg}

	got, err := startFor(usual, serve, 20*time.Second)
	if err != nil {
		return err
	}
	if !got.exited || got.code == 0 {
		return fmt.Errorf("the usual binary started under require_fips")
	}
	if !strings.Contains(got.stderr, "not in FIPS 140-3 mode") {
		return fmt.Errorf("the usual binary was refused for another reason:\n%s", got.stderr)
	}
	say.Ln(t.stdout, "the usual binary refuses require_fips, as it should")

	got, err = startFor(fips, serve, *wait)
	if err != nil {
		return err
	}
	if got.exited && got.code != 0 {
		return fmt.Errorf("the FIPS binary stopped (status %d) under require_fips:\n%s", got.code, got.stderr)
	}
	if strings.Contains(got.stderr, "require_fips") {
		return fmt.Errorf("the FIPS binary complained about require_fips:\n%s", got.stderr)
	}
	say.Ln(t.stdout, "the FIPS binary starts under require_fips")
	return nil
}
