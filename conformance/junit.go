package main

import (
	"encoding/xml"
	"fmt"
	"os"
	"time"
)

// The result file is JUnit XML, as the other tests of the project write it:
// whatever decides something from a run reads this file with an XML parser.

type junitSuites struct {
	XMLName xml.Name    `xml:"testsuites"`
	Suites  []junitSute `xml:"testsuite"`
}

type junitSute struct {
	Name     string      `xml:"name,attr"`
	Tests    int         `xml:"tests,attr"`
	Failures int         `xml:"failures,attr"`
	Errors   int         `xml:"errors,attr"`
	Time     string      `xml:"time,attr"`
	Props    []junitProp `xml:"properties>property"`
	Cases    []junitCase `xml:"testcase"`
}

type junitProp struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

type junitCase struct {
	Class   string        `xml:"classname,attr"`
	Name    string        `xml:"name,attr"`
	Time    string        `xml:"time,attr"`
	Failure *junitFailure `xml:"failure,omitempty"`
	Out     string        `xml:"system-out,omitempty"`
}

type junitFailure struct {
	Message string `xml:"message,attr"`
	Text    string `xml:",chardata"`
}

type result struct {
	class, name string
	dur         time.Duration
	failures    []string
	log         string
}

func writeJUnit(path, suite string, props map[string]string, total time.Duration, rs []result) error {
	s := junitSute{Name: suite, Tests: len(rs), Time: fmt.Sprintf("%.3f", total.Seconds())}
	for _, k := range sortedKeys(props) {
		s.Props = append(s.Props, junitProp{Name: k, Value: props[k]})
	}
	for _, r := range rs {
		c := junitCase{Class: r.class, Name: r.name, Time: fmt.Sprintf("%.3f", r.dur.Seconds()), Out: r.log}
		if len(r.failures) > 0 {
			s.Failures++
			c.Failure = &junitFailure{Message: r.failures[0], Text: joinLines(r.failures)}
		}
		s.Cases = append(s.Cases, c)
	}
	b, err := xml.MarshalIndent(junitSuites{Suites: []junitSute{s}}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append([]byte(xml.Header), b...), 0o644) // #nosec G306 -- a result file, no secret
}

// verifyJUnit reads a result file the way a consumer must: it has to be well-formed
// and closed, hold at least one test, count what it holds, and report no failure.
// The exit status of the run is not enough: a run that stopped early leaves a short
// or missing file with an exit status of 0.
func verifyJUnit(path string) error {
	b, err := os.ReadFile(path) // #nosec G304 -- a path given on the command line
	if err != nil {
		return err
	}
	var got junitSuites
	if err := xml.Unmarshal(b, &got); err != nil {
		return fmt.Errorf("%s: not well-formed XML: %w", path, err)
	}
	if len(got.Suites) == 0 {
		return fmt.Errorf("%s: no testsuite", path)
	}
	for _, s := range got.Suites {
		if s.Tests == 0 || s.Tests != len(s.Cases) {
			return fmt.Errorf("%s: suite %q says %d tests and holds %d", path, s.Name, s.Tests, len(s.Cases))
		}
		bad := 0
		for _, c := range s.Cases {
			if c.Failure != nil {
				bad++
			}
		}
		if bad != s.Failures || s.Failures != 0 || s.Errors != 0 {
			return fmt.Errorf("%s: suite %q: %d failures (counted %d), %d errors", path, s.Name, s.Failures, bad, s.Errors)
		}
	}
	return nil
}
