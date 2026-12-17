// Command ci holds the steps of the GitHub workflows that are more than one command: each step of a workflow calls one program with its arguments,
// and the logic is here, in Go, tested, instead of a block of shell in the YAML.
//
//	go run ./tools/ci <command> [flags]
//
//	coverage        the statement coverage of a profile must be at least -min percent
//	gotest          go test of every package of the module except those under /tools/
//	build           builds hsmgate, hsmgate-fips or hsmgate-setup the way the CI and the release do, and checks the file
//	fipscheck       the FIPS binary starts under require_fips and the usual one refuses to
//	fetch           downloads a file, checks its SHA-256, and takes one file out of a .tar.gz
//	helmcheck       lints and renders the chart with the variants of its values, and checks the result with kubeconform
//	imagevuln       govulncheck of the program inside a built image
//	dco             every commit of BASE..HEAD has a Signed-off-by line (a bot's commit is exempt)
//	benchsummary    the benchstat comparison with the last run, for the job summary
//	tee             runs a command with its output on the screen and in a file; the command's exit status is kept
//	soaksummary     the end of the soak log, for the job summary
//	soakissue       opens an issue when a scheduled soak run failed
//	releasepkg      the files of a release: copies, SHA-256 files, the deploy archive, the deb/rpm/AppImage, the chart
//	signfiles       cosign sign-blob of every file of a release
//	fuzz            runs every FuzzXxx of the module for a time each and writes the verdict as JUnit XML
//	attestfiles     downloads the build provenance of each release file as NAME.intoto.jsonl and verifies it
//	chartpush       pushes the chart to ghcr.io, signs it, and writes its digest to GITHUB_OUTPUT
//
// What Go can do itself it does (files, hashes, archives, ELF headers, HTTP, build information); only what it cannot runs as a program (go, git, docker,
// helm, cosign, gh, apt-get), always with an argument list and never through a shell. Where a setting must not be empty, the program stops with a message.
package main

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/zystem/hsmgate/internal/say"
)

// call is one program to run.
type call struct {
	dir    string
	env    []string // added to the environment of the program
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	name   string
	args   []string
}

// tool is what a command works with: its streams, the environment and the way to run a program (replaced in the tests).
type tool struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	lookPath       func(string) (string, error)
	run            func(call) error
}

func newTool() *tool {
	return &tool{stdout: os.Stdout, stderr: os.Stderr, getenv: os.Getenv, lookPath: exec.LookPath, run: realRun}
}

func realRun(c call) error {
	cmd := exec.Command(c.name, c.args...) // #nosec G204 -- fixed program names with an argument list, no shell
	cmd.Dir = c.dir
	cmd.Env = append(os.Environ(), c.env...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = c.stdin, c.stdout, c.stderr
	return cmd.Run()
}

// show runs a program with its output on ours.
func (t *tool) show(dir string, env []string, name string, args ...string) error {
	return t.run(call{dir: dir, env: env, stdout: t.stdout, stderr: t.stderr, name: name, args: args})
}

// output runs a program and returns its standard output (its standard error goes to ours).
func (t *tool) output(dir string, env []string, name string, args ...string) (string, error) {
	var out bytes.Buffer
	err := t.run(call{dir: dir, env: env, stdout: &out, stderr: t.stderr, name: name, args: args})
	return out.String(), err
}

// combined runs a program and returns what it printed, standard output and standard error together.
func (t *tool) combined(dir string, env []string, name string, args ...string) (string, error) {
	var out bytes.Buffer
	err := t.run(call{dir: dir, env: env, stdout: &out, stderr: &out, name: name, args: args})
	return out.String(), err
}

// quiet runs a program and drops what it prints.
func (t *tool) quiet(dir string, env []string, name string, args ...string) error {
	return t.run(call{dir: dir, env: env, stdout: io.Discard, stderr: io.Discard, name: name, args: args})
}

// need returns the value of an environment variable that must not be empty.
func (t *tool) need(name string) (string, error) {
	v := t.getenv(name)
	if v == "" {
		return "", fmt.Errorf("%s must be set and not empty", name)
	}
	return v, nil
}

// usageError is a mistake in the command line (exit status 2).
type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

// exitError carries the exit status of a program that was run for its status (tee).
type exitError struct{ code int }

func (e exitError) Error() string { return fmt.Sprintf("exit status %d", e.code) }

func (t *tool) flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(t.stderr)
	return fs
}

func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	return nil
}

var commands = map[string]func(*tool, []string) error{
	"coverage":     coverage,
	"gotest":       gotest,
	"build":        build,
	"fipscheck":    fipscheck,
	"fetch":        fetch,
	"helmcheck":    helmcheck,
	"imagevuln":    imagevuln,
	"dco":          dco,
	"benchsummary": benchsummary,
	"tee":          tee,
	"soaksummary":  soaksummary,
	"soakissue":    soakissue,
	"releasepkg":   releasepkg,
	"signfiles":    signfiles,
	"chartpush":    chartpush,
	"fuzz":         fuzz,
	"attestfiles":  attestfiles,
}

func usage(t *tool) {
	names := make([]string, 0, len(commands))
	for n := range commands {
		names = append(names, n)
	}
	sort.Strings(names)
	say.F(t.stderr, "usage: ci <command> [flags]\ncommands: %s\nSee the top of tools/ci/main.go.\n", strings.Join(names, ", "))
}

func realMain(args []string, t *tool) int {
	if len(args) == 0 || commands[args[0]] == nil {
		usage(t)
		return 2
	}
	err := commands[args[0]](t, args[1:])
	var ue usageError
	var ee exitError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ee):
		return ee.code
	case errors.As(err, &ue):
		return 2
	}
	say.Ln(t.stderr, "ci:", err)
	return 1
}

func main() { os.Exit(realMain(os.Args[1:], newTool())) }

// appendTo adds text to the end of a file (GITHUB_STEP_SUMMARY and GITHUB_OUTPUT are files that only grow).
func appendTo(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o644) // #nosec G302,G304 -- the file the runner names
	if err != nil {
		return err
	}
	if _, err := f.WriteString(text); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// firstLines keeps the first n lines of text (head -n).
func firstLines(text string, n int) string {
	lines := strings.SplitAfter(text, "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "")
}

// ensureGH installs the gh program when it is missing and apt-get can (the Go image has no gh); a failure is not an error here: the caller looks again.
func ensureGH(t *tool) {
	if _, err := t.lookPath("gh"); err == nil {
		return
	}
	if t.quiet("", nil, "apt-get", "update", "-qq") == nil {
		_ = t.quiet("", nil, "apt-get", "install", "-y", "-qq", "--no-install-recommends", "gh")
	}
}
