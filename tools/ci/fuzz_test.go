package main

import (
	"encoding/xml"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const goList = `FuzzParse
ok  	github.com/zystem/hsmgate/internal/config	0.01s
?   	github.com/zystem/hsmgate/internal/audit	[no test files]
FuzzTamper
FuzzUnwrap
ok  	github.com/zystem/hsmgate/internal/scheme/ecies	0.02s
`

func TestFuzzTargetsAreReadFromTheList(t *testing.T) {
	got := fuzzTargets(goList)
	want := []fuzzTarget{
		{"github.com/zystem/hsmgate/internal/config", "FuzzParse"},
		{"github.com/zystem/hsmgate/internal/scheme/ecies", "FuzzTamper"},
		{"github.com/zystem/hsmgate/internal/scheme/ecies", "FuzzUnwrap"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("%d: %v != %v", i, got[i], want[i])
		}
	}
}

func TestFuzzWritesJUnitAndFailsWhenATargetFails(t *testing.T) {
	f := newFake(t)
	f.onRun = func(c call) error {
		if len(c.args) > 1 && c.args[1] == "-list" {
			reply(c, goList)
			return nil
		}
		if strings.Contains(strings.Join(c.args, " "), "^FuzzTamper$") {
			reply(c, "--- FAIL: FuzzTamper\n    a changed text opened\n")
			return errors.New("exit status 1")
		}
		return nil
	}
	file := filepath.Join(t.TempDir(), "fuzz.xml")
	err := fuzz(f.tool, []string{"-time", "5s", "-junit", file})
	if err == nil || !strings.Contains(err.Error(), "1 fuzz targets failed") {
		t.Fatalf("a failing target must fail the run: %v", err)
	}
	b, rerr := os.ReadFile(file)
	if rerr != nil {
		t.Fatal(rerr)
	}
	var res junitSuites
	if err := xml.Unmarshal(b, &res); err != nil {
		t.Fatalf("the report is not XML: %v", err)
	}
	s := res.Suites[0]
	if s.Tests != 3 || s.Failures != 1 || len(s.Cases) != 3 {
		t.Fatalf("suite %+v", s)
	}
	var failed []string
	for _, c := range s.Cases {
		if c.Failure != nil {
			failed = append(failed, c.Name)
			if !strings.Contains(c.Failure.Text, "a changed text opened") {
				t.Errorf("the output of the crash is not kept: %q", c.Failure.Text)
			}
		}
	}
	if len(failed) != 1 || failed[0] != "FuzzTamper" {
		t.Fatalf("failed %v", failed)
	}
	last := f.calls[len(f.calls)-1]
	if last.args[0] != "test" || !strings.Contains(strings.Join(last.args, " "), "-fuzztime 5s") {
		t.Fatalf("the last call %v", last.args)
	}
	if !strings.Contains(f.out.String(), "3 targets, 1 failed") {
		t.Fatalf("out %q", f.out.String())
	}
}

func TestFuzzUsageAndNoTargets(t *testing.T) {
	f := newFake(t)
	for _, args := range [][]string{{}, {"-junit", "x.xml", "-time", "0s"}, {"-junit", "x.xml", "-time", "nonsense"}} {
		if err := fuzz(f.tool, args); !errors.As(err, new(usageError)) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if err := fuzz(f.tool, []string{"-junit", filepath.Join(t.TempDir(), "x.xml")}); err == nil || !strings.Contains(err.Error(), "no fuzz targets") {
		t.Fatalf("no targets must be an error, not a pass: %v", err)
	}
}
