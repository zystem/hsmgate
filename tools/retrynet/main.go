// Command retrynet runs a command and runs it again when it failed because the network failed, and only then.
//
//	go run ./tools/retrynet go mod download
//
// A failure that is not the network's (a compile error, a finding of a linter, a failed test) ends the command at once with its own exit status.
// A failure is the network's when what the command printed has one of the words of netPattern: the module proxy or the checksum database, a broken
// stream, a reset or timed out connection, a name that did not resolve, a 502 or 503 from a mirror. The command is run at most RETRY_TRIES times
// (default 4), with RETRY_DELAY seconds (default 5) before the second run, doubled before each next one.
//
// Used for what downloads with Go: `go mod download`, `go run tool@version`. Not for the tests of the program: a test must not be run again
// until it passes. apt, dnf and pip have their own retries (Acquire::Retries, retries=, --retries): use those.
package main

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/zystem/hsmgate/internal/say"
)

var netPattern = regexp.MustCompile(`proxy\.golang\.org|sum\.golang\.org|stream error|unexpected EOF|TLS handshake timeout|connection reset|connection refused|i/o timeout|dial tcp|Temporary failure in name resolution|Could not resolve|Connection timed out|Failed to fetch|Read timed out|ReadTimeoutError|Max retries exceeded|502 Bad Gateway|503 Service|Service Unavailable`)

// config is what the environment says: how many runs and how long to wait before the second.
type config struct {
	tries int
	delay time.Duration
}

func envInt(name string, def int) int {
	if v := os.Getenv(name); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	return def
}

// run runs the command until it works, fails for a reason that is not the network's, or the tries are used. It returns the exit status to use.
func run(args []string, c config, stdout, stderr io.Writer, sleep func(time.Duration)) int {
	delay := c.delay
	for n := 1; ; n++ {
		var buf bytes.Buffer
		cmd := exec.Command(args[0], args[1:]...) // #nosec G204 -- the command is what the caller asked to run
		cmd.Stdin = os.Stdin
		cmd.Stdout = io.MultiWriter(stdout, &buf)
		cmd.Stderr = io.MultiWriter(stdout, &buf) // as `2>&1 | tee` did: one stream
		err := cmd.Run()
		if err == nil {
			return 0
		}
		rc := 1
		if ee, ok := err.(*exec.ExitError); ok {
			if code := ee.ExitCode(); code > 0 {
				rc = code
			}
		} else {
			say.Ln(stderr, "retrynet:", err) // the command could not be started: not the network's fault
			return 127
		}
		if !netPattern.Match(buf.Bytes()) {
			return rc // not the network: no second run
		}
		if n >= c.tries {
			say.F(stderr, "retry-net: the network failed %d times, giving up\n", n)
			return rc
		}
		say.F(stderr, "retry-net: the network failed (run %d of %d), again in %ds: %s\n", n, c.tries, int(delay/time.Second), strings.Join(args, " "))
		sleep(delay)
		delay *= 2
	}
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: retrynet command [argument...]")
		os.Exit(2)
	}
	c := config{tries: envInt("RETRY_TRIES", 4), delay: time.Duration(envInt("RETRY_DELAY", 5)) * time.Second}
	os.Exit(run(os.Args[1:], c, os.Stdout, os.Stderr, time.Sleep))
}
