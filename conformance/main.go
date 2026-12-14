// conformance runs a black-box suite against a program that serves the hsmgate
// contract: hsmgate itself, or another implementation of it. It makes a fixture
// (certificates, keys, a configuration), starts the program with "serve -config",
// calls it over the network and the admin socket, reads its audit file, and writes
// the result as JUnit XML. The exit status is 0 only when every test passed.
package main

import (
	"errors"
	"flag"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

type runner struct {
	bin  string
	fx   *fixture
	main *proc
	kms  *proc // the instance that serves the KMS-JSON face
	kmsv variant
}

// hup sends SIGHUP to the main instance.
func (r *runner) hup(t *T) {
	t.noErr(r.main.cmd.Process.Signal(syscall.SIGHUP), "send SIGHUP")
}

func freePort() (int, error) {
	for i := 0; i < 200; i++ {
		p := 20000 + rand.IntN(10000) // #nosec G404 -- a port, not a secret; below 32768 on purpose
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err == nil {
			_ = l.Close()
			return p, nil
		}
	}
	return 0, errors.New("no free port in 20000-29999")
}

// proc is one started instance of the program under test.
type proc struct {
	cmd    *exec.Cmd
	exited chan error
}

// launch starts "bin serve -config cfg" and waits until it listens on port and its admin socket exists.
func launch(bin, cfg, logPath string, port int, admin string) (*proc, error) {
	logf, err := os.Create(logPath) // #nosec G304 -- in the fixture directory
	if err != nil {
		return nil, err
	}
	defer logf.Close()
	cmd := exec.Command(bin, "serve", "-config", cfg) // #nosec G204 -- the program under test
	cmd.Stdout, cmd.Stderr = logf, logf
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	p := &proc{cmd: cmd, exited: make(chan error, 1)}
	go func() { p.exited <- cmd.Wait() }()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-p.exited:
			p.exited = nil
			return nil, fmt.Errorf("the program under test stopped at start: %v (see %s)", err, logPath)
		default:
		}
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 200*time.Millisecond); err == nil {
			_ = c.Close()
			if _, err := os.Stat(admin); err == nil {
				return p, nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	p.stop()
	return nil, fmt.Errorf("the program under test did not listen on %d, with its admin socket, within 20 s (see %s)", port, logPath)
}

// stop ends the one process that was started: SIGTERM, and a kill if it is still there after 5 seconds.
func (p *proc) stop() {
	if p == nil || p.exited == nil {
		return
	}
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.exited:
	case <-time.After(5 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.exited
	}
	p.exited = nil
}

func version(bin string) string {
	out, err := exec.Command(bin, "version").Output() // #nosec G204 -- the program under test
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func main() {
	bin := flag.String("bin", "", "the program under test (required): it must accept `serve -config FILE` and `check -config FILE`")
	out := flag.String("junit", "conformance.xml", "the result file (JUnit XML)")
	vec := flag.String("vectors", "../testdata/vectors/ecies2.json", "the vectors of the sealed format ecies2")
	verify := flag.String("verify", "", "read this result file and exit 0 only if it is well-formed, counts what it holds and has no failure (no program is started)")
	fips := flag.Bool("fips", false, "the program is the FIPS build: its configuration gets require_fips: true, and what the FIPS 140-3 mode forbids (the ecies4 text, a client that offers X25519 only) must be refused; without the flag those are expected to be served")
	keep := flag.Bool("keep", false, "keep the fixture directory (certificates, keys, configuration, logs of the program)")
	flag.Parse()
	if *verify != "" {
		if err := verifyJUnit(*verify); err != nil {
			die(err)
		}
		fmt.Println("conformance: the result file is good:", *verify)
		return
	}
	if *bin == "" {
		fmt.Fprintln(os.Stderr, "conformance: -bin is required")
		os.Exit(2)
	}
	abs, err := filepath.Abs(*bin)
	if err != nil {
		die(err)
	}
	vectors, err := loadVectors(*vec)
	if err != nil {
		die(err)
	}
	dir, err := os.MkdirTemp("", "hc")
	if err != nil {
		die(err)
	}
	if !*keep {
		cleanup = func() { _ = os.RemoveAll(dir) }
	}
	defer cleanup()
	port, err := freePort()
	if err != nil {
		die(err)
	}
	fx, err := makeFixture(dir, port, vectors, *fips)
	if err != nil {
		die(err)
	}
	r := &runner{bin: abs, fx: fx}
	r.main, err = launch(abs, fx.cfgPath, filepath.Join(dir, "service.log"), port, fx.admin)
	if err != nil {
		die(err)
	}

	r.kmsv, err = fx.kmsVariant("kms", nil)
	if err != nil {
		r.main.stop()
		die(err)
	}
	r.kms, err = launch(abs, r.kmsv.cfgPath, filepath.Join(dir, "kms.log"), r.kmsv.port, r.kmsv.admin)
	if err != nil {
		r.main.stop()
		die(err)
	}

	started := time.Now()
	var results []result
	failed := 0
	for _, tc := range suite() {
		t := &T{fx: fx, r: r}
		t0 := time.Now()
		func() {
			defer func() {
				if p := recover(); p != nil {
					if _, ok := p.(fatal); !ok {
						t.check(false, "the test stopped: %v", p)
					}
				}
			}()
			tc.fn(t)
		}()
		res := result{class: tc.class, name: tc.name, dur: time.Since(t0), failures: t.failures, log: t.log.String()}
		results = append(results, res)
		status := "ok  "
		if len(t.failures) > 0 {
			status = "FAIL"
			failed++
		}
		fmt.Printf("%s %s/%s\n", status, tc.class, tc.name)
		for _, f := range t.failures {
			fmt.Printf("       %s\n", f)
		}
	}
	props := map[string]string{"program": abs, "version": version(abs), "port": itoa(port), "fips": fmt.Sprint(*fips)}
	if err := writeJUnit(*out, "hsmgate-conformance", props, time.Since(started), results); err != nil {
		die(err)
	}
	fmt.Printf("%d tests, %d failed; result in %s\n", len(results), failed, *out)
	if *keep {
		fmt.Printf("fixture kept in %s\n", dir)
	}
	r.kms.stop()
	r.main.stop()
	if failed > 0 {
		cleanup()
		os.Exit(1)
	}
}

// cleanup removes the fixture directory; die and the failing exit run it, because os.Exit skips defers.
var cleanup = func() {}

func die(err error) {
	fmt.Fprintln(os.Stderr, "conformance:", err)
	cleanup()
	os.Exit(2)
}
