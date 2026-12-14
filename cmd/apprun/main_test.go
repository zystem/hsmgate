package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestPlan(t *testing.T) {
	const here = "/tmp/app"
	setup, program := here+"/usr/bin/hsmgate-setup", here+"/usr/bin/hsmgate"
	for _, c := range []struct {
		name string
		args []string
		prog string
		argv []string
	}{
		{"no arguments: the quick setup", nil, setup, []string{setup, "-first-run"}},
		{"setup passes its flags on", []string{"setup", "-auto", "-listen", "127.0.0.1:18443"}, setup, []string{setup, "-auto", "-listen", "127.0.0.1:18443"}},
		{"setup alone", []string{"setup"}, setup, []string{setup}},
		{"serve", []string{"serve", "-config", "c.yaml"}, program, []string{program, "serve", "-config", "c.yaml"}},
		{"version", []string{"version"}, program, []string{program, "version"}},
		{"a word that only starts like setup is the program's", []string{"setupx"}, program, []string{program, "setupx"}},
	} {
		prog, argv := plan(here, c.args)
		if prog != c.prog || !reflect.DeepEqual(argv, c.argv) {
			t.Errorf("%s: got %s %q, want %s %q", c.name, prog, argv, c.prog, c.argv)
		}
	}
}

func TestEnvironment(t *testing.T) {
	got := environment("/tmp/app", []string{"HOME=/h", "PATH=/usr/bin:/bin", "HSMGATE_BIN=/old", "HSMGATE_SETUP=/old", "HSMGATE_ADDR=https://x"})
	want := []string{"HOME=/h", "HSMGATE_ADDR=https://x", "PATH=/tmp/app/usr/bin:/usr/bin:/bin", "HSMGATE_BIN=/tmp/app/usr/bin/hsmgate", "HSMGATE_SETUP=/tmp/app/usr/bin/hsmgate-setup"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	// no PATH at all: the programs of the image are still found
	got = environment("/tmp/app", nil)
	if len(got) != 3 || !strings.HasPrefix(got[0], "PATH=/tmp/app/usr/bin") {
		t.Fatalf("with no environment: %q", got)
	}
}

func TestEmptyPathIsNotExtendedWithTheCurrentDirectory(t *testing.T) {
	got := environment("/tmp/app", []string{"PATH="})
	if got[0] != "PATH=/tmp/app/usr/bin" {
		t.Fatalf("got %q", got)
	}
}
