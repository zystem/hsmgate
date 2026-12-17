package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/zystem/hsmgate/internal/say"
)

// A fuzz target and the package it is in.
type fuzzTarget struct{ pkg, name string }

var (
	fuzzName = regexp.MustCompile(`^Fuzz[A-Za-z0-9_]*$`)
	okLine   = regexp.MustCompile(`^ok\s+(\S+)\s`)
)

// fuzzTargets reads the output of `go test -list '^Fuzz' ./...`: the names of the targets of a package come before its "ok  <package>" line.
func fuzzTargets(list string) []fuzzTarget {
	var out []fuzzTarget
	var names []string
	for _, line := range strings.Split(list, "\n") {
		line = strings.TrimSpace(line)
		if m := okLine.FindStringSubmatch(line); m != nil {
			for _, n := range names {
				out = append(out, fuzzTarget{m[1], n})
			}
			names = nil
		} else if fuzzName.MatchString(line) {
			names = append(names, line)
		}
	}
	return out
}

type junitSuites struct {
	XMLName xml.Name     `xml:"testsuites"`
	Suites  []junitSuite `xml:"testsuite"`
}

type junitSuite struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Time     string      `xml:"time,attr"`
	Cases    []junitCase `xml:"testcase"`
}

type junitCase struct {
	Name      string        `xml:"name,attr"`
	Classname string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitFailure `xml:"failure,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

// lastLines keeps the last n lines of text.
func lastLines(text string, n int) string {
	lines := strings.Split(strings.TrimRight(text, "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// fuzz: ci fuzz -time 60s -junit fuzz.xml
// Every FuzzXxx function of the module is run for -time, one after the other; a target that fails does not stop the others. The result is a JUnit XML file
// (the verdict that other programs read) and the exit status. A crash leaves its input in testdata/fuzz of the package: it is kept as an artifact and then
// goes into the repository as a regression case. The time that really ran is printed.
func fuzz(t *tool, args []string) error {
	fs := t.flags("fuzz")
	def := t.getenv("FUZZTIME") // the workflows pass the time as a setting, never inside the command line
	if def == "" {
		def = "60s"
	}
	dur := fs.String("time", def, "how long each target runs (a Go duration: 60s, 5m); FUZZTIME when not given")
	junit := fs.String("junit", "", "the JUnit XML file to write (required)")
	if err := parse(fs, args); err != nil {
		return err
	}
	d, err := time.ParseDuration(*dur)
	if err != nil || d < time.Second {
		return usageError{"-time must be a Go duration of one second or more"}
	}
	if *junit == "" {
		return usageError{"-junit is required: the verdict is the XML file"}
	}
	list, err := t.output("", nil, "go", "test", "-list", "^Fuzz", "./...")
	if err != nil {
		return fmt.Errorf("go test -list: %w", err)
	}
	targets := fuzzTargets(list)
	if len(targets) == 0 {
		return fmt.Errorf("no fuzz targets found")
	}
	suite := junitSuite{Name: "fuzz"}
	var total time.Duration
	for _, tg := range targets {
		start := time.Now()
		out, err := t.combined("", nil, "go", "test", "-run", "^$", "-fuzz", "^"+tg.name+"$", "-fuzztime", *dur, tg.pkg)
		el := time.Since(start)
		total += el
		c := junitCase{Name: tg.name, Classname: tg.pkg, Time: fmt.Sprintf("%.1f", el.Seconds())}
		if err != nil {
			c.Failure = &junitFailure{Message: "fuzz target failed: " + err.Error(), Text: lastLines(out, 40)}
			suite.Failures++
			say.F(t.stderr, "FAIL %s %s\n%s\n", tg.pkg, tg.name, lastLines(out, 40))
		} else {
			say.F(t.stdout, "ok   %s %s %.0fs\n", tg.pkg, tg.name, el.Seconds())
		}
		suite.Cases = append(suite.Cases, c)
	}
	suite.Tests = len(suite.Cases)
	suite.Time = fmt.Sprintf("%.1f", total.Seconds())
	b, err := xml.MarshalIndent(junitSuites{Suites: []junitSuite{suite}}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(*junit, append([]byte(xml.Header), b...), 0o644); err != nil { // #nosec G306 -- a report, not a secret
		return err
	}
	say.F(t.stdout, "%d targets, %d failed, %.0f s really run\n", suite.Tests, suite.Failures, total.Seconds())
	if suite.Failures > 0 {
		return fmt.Errorf("%d fuzz targets failed", suite.Failures)
	}
	return nil
}
