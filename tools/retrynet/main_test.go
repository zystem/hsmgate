package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The command that is run is this test binary itself (TestHelper), which counts its runs in a file, prints what it is told and exits with a status.
func TestHelper(t *testing.T) {
	if os.Getenv("RETRYNET_HELPER") != "1" {
		return // not a test: it is the command that the tests below run and retry
	}
	counter := os.Getenv("RETRYNET_COUNTER")
	b, _ := os.ReadFile(counter)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	n++
	if err := os.WriteFile(counter, []byte(strconv.Itoa(n)), 0o600); err != nil {
		t.Fatal(err)
	}
	okFrom, _ := strconv.Atoi(os.Getenv("RETRYNET_OK_FROM")) // from this run on it works (0: never)
	if okFrom > 0 && n >= okFrom {
		os.Exit(0)
	}
	fmt.Println(os.Getenv("RETRYNET_SAY"))
	code, _ := strconv.Atoi(os.Getenv("RETRYNET_CODE"))
	os.Exit(code)
}

// try runs the helper under run() and returns the status, the number of runs and the waits that were asked for.
func try(t *testing.T, tries int, env ...string) (status, runs int, waits []time.Duration, out string) {
	t.Helper()
	counter := filepath.Join(t.TempDir(), "n")
	if err := os.WriteFile(counter, []byte("0"), 0o600); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("RETRYNET_HELPER", "1")
	t.Setenv("RETRYNET_COUNTER", counter)
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		t.Setenv(k, v)
	}
	var so, se bytes.Buffer
	status = run([]string{self, "-test.run=^TestHelper$"}, config{tries: tries, delay: 5 * time.Second}, &so, &se, func(d time.Duration) { waits = append(waits, d) })
	b, _ := os.ReadFile(counter)
	runs, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	return status, runs, waits, so.String() + se.String()
}

func TestGoodCommandRunsOnce(t *testing.T) {
	status, runs, _, _ := try(t, 4, "RETRYNET_OK_FROM=1")
	if status != 0 || runs != 1 {
		t.Fatalf("status %d, %d runs; want 0 and 1", status, runs)
	}
}

func TestNetworkFailsTwiceThenWorks(t *testing.T) {
	status, runs, waits, _ := try(t, 4, "RETRYNET_OK_FROM=3", "RETRYNET_CODE=1", `RETRYNET_SAY=read "https://proxy.golang.org/x": stream error: INTERNAL_ERROR`)
	if status != 0 || runs != 3 {
		t.Fatalf("status %d, %d runs; want 0 and 3", status, runs)
	}
	if len(waits) != 2 || waits[0] != 5*time.Second || waits[1] != 10*time.Second {
		t.Fatalf("waits %v; want 5s then 10s (doubled)", waits)
	}
}

func TestOtherFailureRunsOnceAndKeepsStatus(t *testing.T) {
	status, runs, waits, _ := try(t, 4, "RETRYNET_CODE=7", "RETRYNET_SAY=main.go:3: undefined: x")
	if status != 7 || runs != 1 || len(waits) != 0 {
		t.Fatalf("status %d, %d runs, waits %v; want 7, 1 and none", status, runs, waits)
	}
}

func TestNetworkAlwaysFailsGivesUpWithItsStatus(t *testing.T) {
	status, runs, _, out := try(t, 3, "RETRYNET_CODE=5", "RETRYNET_SAY=dial tcp: i/o timeout")
	if status != 5 || runs != 3 {
		t.Fatalf("status %d, %d runs; want 5 and 3", status, runs)
	}
	if !strings.Contains(out, "giving up") {
		t.Fatalf("it did not say that it gave up:\n%s", out)
	}
}

func TestCommandThatCannotStart(t *testing.T) {
	var so, se bytes.Buffer
	status := run([]string{"/nonexistent/command"}, config{tries: 3}, &so, &se, func(time.Duration) { t.Fatal("it waited") })
	if status != 127 {
		t.Fatalf("status %d; want 127", status)
	}
}

func TestNoCommandIsAMistake(t *testing.T) {
	// the binary of the tests is not the program, so the program is built to look at its own exit status
	bin := filepath.Join(t.TempDir(), "retrynet")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("cannot build the program: %v: %s", err, out)
	}
	err := exec.Command(bin).Run()
	ee, ok := err.(*exec.ExitError)
	if !ok || ee.ExitCode() != 2 {
		t.Fatalf("no command gave %v; want exit status 2", err)
	}
}
