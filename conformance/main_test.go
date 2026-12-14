package main

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// The result file is what other programs read, so it is read back here with a parser.
func TestJUnitIsWellFormedAndCountsFailures(t *testing.T) {
	path := filepath.Join(t.TempDir(), "r.xml")
	rs := []result{
		{class: "a", name: "passes", dur: time.Second},
		{class: "a", name: "fails", dur: 2 * time.Second, failures: []string{"first <bad> & \"quoted\"", "second"}},
	}
	if err := writeJUnit(path, "s", map[string]string{"version": "v1"}, 3*time.Second, rs); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var got junitSuites
	if err := xml.Unmarshal(b, &got); err != nil {
		t.Fatalf("not well-formed XML: %v", err)
	}
	if len(got.Suites) != 1 {
		t.Fatalf("suites: %d", len(got.Suites))
	}
	s := got.Suites[0]
	if s.Tests != 2 || s.Failures != 1 || len(s.Cases) != 2 {
		t.Fatalf("counts: tests %d failures %d cases %d", s.Tests, s.Failures, len(s.Cases))
	}
	if s.Cases[0].Failure != nil || s.Cases[1].Failure == nil {
		t.Fatalf("the failure is on the wrong case")
	}
	if s.Cases[1].Failure.Message != "first <bad> & \"quoted\"" {
		t.Fatalf("message: %q", s.Cases[1].Failure.Message)
	}
	if len(s.Props) != 1 || s.Props[0].Name != "version" || s.Props[0].Value != "v1" {
		t.Fatalf("properties: %+v", s.Props)
	}
}

func TestVectorKey(t *testing.T) {
	if k, c := vectorKey("cinim/dek/v1|t1"); k != "vec" || c != "cinim/dek/v1|t1" {
		t.Fatalf("context vector: %s %s", k, c)
	}
	if k, c := vectorKey("openbao/seal/v1|bao-seal"); k != "vec-fixed" || c != "" {
		t.Fatalf("fixed vector: %s %s", k, c)
	}
}

func TestFixtureFilesHaveTheModesTheProgramDemands(t *testing.T) {
	v, err := loadVectors("../testdata/vectors/ecies2.json")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	f, err := makeFixture(dir, 20123, v, false)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"server.key": 0o400, "m1.hex": 0o400, "vec.hex": 0o400, "hsmgate.yaml": 0o600} {
		fi, err := os.Stat(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %v, want %v", name, fi.Mode().Perm(), want)
		}
	}
	for _, n := range clientNames {
		if _, ok := f.certs[n]; !ok {
			t.Errorf("no certificate for %s", n)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "vec.hex")); string(b) != v.Master.PrivateHex {
		t.Errorf("the key of the vectors is not the one of the fixture")
	}
}

func TestVerifyJUnitRefusesWhatAConsumerMust(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good.xml")
	if err := writeJUnit(good, "s", nil, time.Second, []result{{class: "a", name: "ok"}}); err != nil {
		t.Fatal(err)
	}
	if err := verifyJUnit(good); err != nil {
		t.Fatalf("a good file was refused: %v", err)
	}
	bad := filepath.Join(dir, "bad.xml")
	if err := writeJUnit(bad, "s", nil, time.Second, []result{{class: "a", name: "x", failures: []string{"no"}}}); err != nil {
		t.Fatal(err)
	}
	if verifyJUnit(bad) == nil {
		t.Error("a file with a failure was accepted")
	}
	if verifyJUnit(filepath.Join(dir, "missing.xml")) == nil {
		t.Error("a missing file was accepted")
	}
	b, _ := os.ReadFile(good)
	cut := filepath.Join(dir, "cut.xml")
	if err := os.WriteFile(cut, b[:len(b)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	if verifyJUnit(cut) == nil {
		t.Error("a file that stops in the middle was accepted")
	}
	empty := filepath.Join(dir, "empty.xml")
	if err := writeJUnit(empty, "s", nil, time.Second, nil); err != nil {
		t.Fatal(err)
	}
	if verifyJUnit(empty) == nil {
		t.Error("a file with no test was accepted")
	}
}
