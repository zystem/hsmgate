// Command hsmgate-selinux builds and loads the SELinux module of the service (the domain hsmgate_t), then labels the files. A program, not a script:
// the rpm that carries it must not need a shell or Python for it. Needs selinux-policy-devel (dnf install selinux-policy-devel) and root.
//
//	sudo /usr/libexec/hsmgate/selinux-install            build, load, label
//	sudo /usr/libexec/hsmgate/selinux-install remove     unload and label again
//
// -dir names the directory with hsmgate.te, hsmgate.fc and hsmgate.if (default /usr/share/hsmgate/selinux). The service is not restarted here: a card
// without a pin_file stays locked after a restart until `hsmgate unlock`. Restart when you are ready: systemctl restart hsmgate
package main

import (
	"flag"
	"io"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/zystem/hsmgate/internal/say"
)

const makefile = "/usr/share/selinux/devel/Makefile"

var labels = []string{"/usr/bin/hsmgate", "/etc/hsmgate", "/var/log/hsmgate", "/run/hsmgate"}

// mute is what of the output of a program is dropped.
type mute int

const (
	showAll  mute = iota // nothing is dropped
	dropOut              // the standard output (make prints the whole build)
	dropBoth             // the output and the errors (restorecon complains of a directory that does not exist yet)
)

// system is what the program needs from the machine, so that a test can give it something else.
type system struct {
	uid    int
	exists func(path string) bool
	// run starts a program with an argument list; mute says what of its output is dropped
	run    func(mute mute, name string, args ...string) error
	stdout io.Writer
	stderr io.Writer
}

func (s system) say(format string, a ...any)  { say.F(s.stdout, format+"\n", a...) }
func (s system) warn(format string, a ...any) { say.F(s.stderr, format+"\n", a...) }

// relabel puts the labels of the policy on the files; a file that does not exist yet is no reason to stop.
func (s system) relabel() {
	_ = s.run(dropBoth, "restorecon", append([]string{"-R"}, labels...)...)
}

// do is the whole program; it returns the exit status.
func (s system) do(dir string, args []string) int {
	if s.uid != 0 {
		s.warn("run as root")
		return 1
	}
	switch {
	case len(args) == 1 && args[0] == "remove":
		if err := s.run(showAll, "semodule", "-r", "hsmgate"); err != nil {
			s.warn("semodule -r hsmgate: %v", err)
			return 1
		}
		s.relabel()
		s.say("removed: the service runs as unconfined_service_t after its next start")
		s.say("(stop the service BEFORE removing the module: a process left in the removed domain cannot be stopped by systemd, only killed by hand)")
		return 0
	case len(args) != 0:
		s.warn("usage: selinux-install [-dir DIR] [remove]")
		return 2
	}
	if !s.exists(makefile) {
		s.warn("selinux-policy-devel is needed: dnf install selinux-policy-devel")
		return 1
	}
	work, err := os.MkdirTemp("", "hsmgate-selinux")
	if err != nil {
		s.warn("%v", err)
		return 1
	}
	defer func() { _ = os.RemoveAll(work) }() // clean-up of a temporary path; a leftover is harmless
	for _, f := range []string{"hsmgate.te", "hsmgate.fc", "hsmgate.if"} {
		b, err := os.ReadFile(filepath.Join(dir, f)) // #nosec G304 -- the three files of the policy
		if err != nil {
			s.warn("%v", err)
			return 1
		}
		if err := os.WriteFile(filepath.Join(work, f), b, 0o600); err != nil { // #nosec G703 -- f is one of three fixed names, work is a new temporary directory
			s.warn("%v", err)
			return 1
		}
	}
	if err := s.run(dropOut, "make", "-C", work, "-f", makefile, "hsmgate.pp"); err != nil {
		s.warn("make hsmgate.pp: %v", err)
		return 1
	}
	if err := s.run(showAll, "semodule", "-i", filepath.Join(work, "hsmgate.pp")); err != nil {
		s.warn("semodule -i: %v", err)
		return 1
	}
	s.relabel()
	s.say("loaded the module hsmgate; the files are labeled. Restart the service when you are ready: systemctl restart hsmgate")
	s.say("check:  ps -eZ | grep -w hsmgate   (the domain is hsmgate_t)")
	return 0
}

func main() {
	dir := flag.String("dir", "/usr/share/hsmgate/selinux", "the directory with hsmgate.te, hsmgate.fc and hsmgate.if")
	flag.Parse()
	s := system{
		uid: os.Geteuid(),
		exists: func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		run: func(m mute, name string, args ...string) error {
			cmd := exec.Command(name, args...) // #nosec G204 -- fixed programs of the policy tools
			if m == showAll {
				cmd.Stdout = os.Stdout
			}
			if m != dropBoth {
				cmd.Stderr = os.Stderr
			}
			return cmd.Run()
		},
		stdout: os.Stdout,
		stderr: os.Stderr,
	}
	os.Exit(s.do(*dir, flag.Args()))
}
