package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type fake struct {
	s     system
	cmds  []string
	mutes []mute // what of the output of each command was asked to be dropped
	out   bytes.Buffer
	err   bytes.Buffer
}

// newFake makes a machine where every program works, the policy tools are installed and the three policy files are in dir.
func newFake(t *testing.T, uid int) (*fake, string) {
	t.Helper()
	dir := t.TempDir()
	for _, f := range []string{"hsmgate.te", "hsmgate.fc", "hsmgate.if"} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("policy "+f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	f := &fake{}
	f.s = system{
		uid:    uid,
		exists: func(string) bool { return true },
		run: func(m mute, name string, args ...string) error {
			f.cmds = append(f.cmds, name+" "+strings.Join(args, " "))
			f.mutes = append(f.mutes, m)
			if name == "make" { // the policy files are copied next to the work directory before make runs
				work := args[1]
				for _, n := range []string{"hsmgate.te", "hsmgate.fc", "hsmgate.if"} {
					if _, err := os.Stat(filepath.Join(work, n)); err != nil {
						t.Errorf("make started without %s in the work directory", n)
					}
				}
			}
			return nil
		},
		stdout: &f.out,
		stderr: &f.err,
	}
	return f, dir
}

func TestInstallBuildsLoadsAndLabels(t *testing.T) {
	f, dir := newFake(t, 0)
	if rc := f.s.do(dir, nil); rc != 0 {
		t.Fatalf("status %d: %s", rc, f.err.String())
	}
	if len(f.cmds) != 3 || !strings.HasPrefix(f.cmds[0], "make -C ") || !strings.HasSuffix(f.cmds[0], " -f "+makefile+" hsmgate.pp") ||
		!strings.HasPrefix(f.cmds[1], "semodule -i ") || !strings.HasSuffix(f.cmds[1], "hsmgate.pp") ||
		f.cmds[2] != "restorecon -R /usr/bin/hsmgate /etc/hsmgate /var/log/hsmgate /run/hsmgate" {
		t.Fatalf("commands: %q", f.cmds)
	}
	// the build prints a lot and restorecon complains of a directory that does not exist yet: both are kept off the screen; semodule is not
	if want := []mute{dropOut, showAll, dropBoth}; len(f.mutes) != 3 || f.mutes[0] != want[0] || f.mutes[1] != want[1] || f.mutes[2] != want[2] {
		t.Fatalf("what was muted: %v, want %v", f.mutes, want)
	}
	if !strings.Contains(f.out.String(), "loaded the module hsmgate") || !strings.Contains(f.out.String(), "hsmgate_t") {
		t.Fatalf("it said: %q", f.out.String())
	}
}

func TestRemove(t *testing.T) {
	f, dir := newFake(t, 0)
	if rc := f.s.do(dir, []string{"remove"}); rc != 0 {
		t.Fatalf("status %d", rc)
	}
	if len(f.cmds) != 2 || f.cmds[0] != "semodule -r hsmgate" || !strings.HasPrefix(f.cmds[1], "restorecon -R ") {
		t.Fatalf("commands: %q", f.cmds)
	}
	if !strings.Contains(f.out.String(), "removed") || !strings.Contains(f.out.String(), "stop the service BEFORE") {
		t.Fatalf("it said: %q", f.out.String())
	}
}

func TestRemoveFailsWhenTheModuleCannotBeRemoved(t *testing.T) {
	f, dir := newFake(t, 0)
	f.s.run = func(m mute, name string, args ...string) error {
		f.cmds = append(f.cmds, name)
		if name == "semodule" {
			return errors.New("the module is not loaded")
		}
		return nil
	}
	if rc := f.s.do(dir, []string{"remove"}); rc != 1 {
		t.Fatalf("status %d, want 1", rc)
	}
	if len(f.cmds) != 1 {
		t.Fatalf("it went on after the failure: %q", f.cmds)
	}
}

func TestNotRootChangesNothing(t *testing.T) {
	f, dir := newFake(t, 1000)
	if rc := f.s.do(dir, nil); rc != 1 || len(f.cmds) != 0 || !strings.Contains(f.err.String(), "run as root") {
		t.Fatalf("status %d, commands %q, said %q", rc, f.cmds, f.err.String())
	}
}

func TestWithoutPolicyDevelItSaysWhatToInstall(t *testing.T) {
	f, dir := newFake(t, 0)
	f.s.exists = func(string) bool { return false }
	if rc := f.s.do(dir, nil); rc != 1 || len(f.cmds) != 0 || !strings.Contains(f.err.String(), "dnf install selinux-policy-devel") {
		t.Fatalf("status %d, commands %q, said %q", rc, f.cmds, f.err.String())
	}
}

func TestBuildFailureDoesNotLoadAnything(t *testing.T) {
	f, dir := newFake(t, 0)
	f.s.run = func(m mute, name string, args ...string) error {
		f.cmds = append(f.cmds, name)
		return errors.New("compile error")
	}
	if rc := f.s.do(dir, nil); rc != 1 || len(f.cmds) != 1 || f.cmds[0] != "make" {
		t.Fatalf("status %d, commands %q", rc, f.cmds)
	}
}

func TestMissingPolicyFile(t *testing.T) {
	f, dir := newFake(t, 0)
	if err := os.Remove(filepath.Join(dir, "hsmgate.if")); err != nil {
		t.Fatal(err)
	}
	if rc := f.s.do(dir, nil); rc != 1 || len(f.cmds) != 0 {
		t.Fatalf("status %d, commands %q", rc, f.cmds)
	}
}

func TestUnknownArgument(t *testing.T) {
	f, dir := newFake(t, 0)
	if rc := f.s.do(dir, []string{"delete"}); rc != 2 || len(f.cmds) != 0 {
		t.Fatalf("status %d, commands %q", rc, f.cmds)
	}
}
