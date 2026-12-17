// Command hsmgate-maint is what the maintainer scripts of the deb and the rpm do: the account, the quick setup offered after the first installation,
// stopping the service before a removal, and the notes. A program, not a script: the deb carries it as its four scripts (dpkg runs any executable), and
// the rpm calls it from one-line scriptlets (rpm runs a scriptlet with /bin/sh, which nfpm cannot change).
//
// The phase is named by the first argument (hsmgate-maint postinst configure ...) or, when dpkg runs the program as its script, by the end of its own
// name (/var/lib/dpkg/tmp.ci/preinst, /var/lib/dpkg/info/hsmgate.postinst). The rest are the arguments that the package manager gives the script:
//
//	preinst   before the files are unpacked: the account the service runs as (a system account with no login and no home; it owns the keys and the audit log)
//	postinst  after: the directories again, systemd told, and on a first installation with no configuration the quick setup when somebody is at the keyboard
//	prerm     before the files go: a removal (not an upgrade) stops and disables the service
//	postrm    after: systemd told, and a removal says that the configuration and the keys are kept
//
// $1 of postinst is "configure" (deb; $2 is the old version, empty on a first installation) or the number of installed copies (rpm: 1 on a first
// installation). $1 of prerm and postrm is "remove" or "upgrade" (deb) or the number of copies left (rpm: 0 on a removal).
//
// The configuration, the certificates, the keys and the audit log are NOT removed, not even by a purge: the CA key and the key files cannot be made
// again, and what was sealed under them cannot be opened without them. The account stays too, since it owns those files. The service is not started by
// the package: the unit starts only when /etc/hsmgate/hsmgate.yaml exists, and a card must not be locked by a restart nobody planned.
package main

import (
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/zystem/hsmgate/internal/say"
)

const (
	configFile = "/etc/hsmgate/hsmgate.yaml"
	confDir    = "/etc/hsmgate"
	logDir     = "/var/log/hsmgate"
)

var phases = map[string]bool{"preinst": true, "postinst": true, "prerm": true, "postrm": true}

// system is what the phases need from the machine, so that a test can give them something else.
type system struct {
	stdout, stderr io.Writer
	getenv         func(string) string
	exists         func(path string) bool
	isDir          func(path string) bool
	// run starts a program with an argument list and returns its error; its output is dropped
	run func(name string, args ...string) error
	// runSetup starts the setup tool on the terminal tty (as its input, output and errors), or, when tty is nil, with the streams of this program
	runSetup func(tty *os.File, args ...string) error
	chown    func(path, owner, group string) error
	chmod    func(path string, mode os.FileMode) error
	// openTTY opens the controlling terminal; the caller closes it
	openTTY func() (*os.File, error)
}

func (s system) out(format string, a ...any) { say.F(s.stdout, format+"\n", a...) }
func (s system) err(format string, a ...any) { say.F(s.stderr, format+"\n", a...) }
func (s system) systemd() bool               { return s.isDir("/run/systemd/system") }

// preinst makes the group and the account when they are not there. It is the one phase whose failure stops the installation.
func (s system) preinst() int {
	if s.run("getent", "group", "hsmgate") != nil {
		if err := s.run("groupadd", "--system", "hsmgate"); err != nil {
			s.err("hsmgate: groupadd: %v", err)
			return 1
		}
	}
	if s.run("getent", "passwd", "hsmgate") != nil {
		if err := s.run("useradd", "--system", "--gid", "hsmgate", "--home-dir", "/nonexistent", "--no-create-home", "--shell", "/usr/sbin/nologin", "--comment", "hsmgate service", "hsmgate"); err != nil {
			s.err("hsmgate: useradd: %v", err)
			return 1
		}
	}
	return 0
}

// postinst never fails the installation: a cancelled wizard leaves the package installed.
func (s system) postinst(args []string) int {
	fresh := false
	switch {
	case len(args) > 0 && args[0] == "configure":
		fresh = len(args) < 2 || args[1] == ""
	case len(args) > 0 && args[0] == "1":
		fresh = true
	}
	// the owners and modes the package declares, again: cheap, and right even when the packager could not set a group that did not exist yet
	_ = s.chown(confDir, "root", "hsmgate")
	_ = s.chmod(confDir, 0o750)
	_ = s.chown(logDir, "hsmgate", "hsmgate")
	_ = s.chmod(logDir, 0o750)
	if s.systemd() {
		_ = s.run("systemctl", "daemon-reload")
	}

	switch {
	case fresh && !s.exists(configFile):
		s.firstRun()
	case !fresh && s.systemd() && s.run("systemctl", "is-active", "--quiet", "hsmgate") == nil:
		s.err("hsmgate: upgraded. The running service still has the old program: restart it when you are ready ('sudo systemctl restart hsmgate').")
		s.err("         A card without a pin_file starts locked after a restart: unlock it ('sudo hsmgate unlock -config /etc/hsmgate/hsmgate.yaml -token NAME').")
	}
	return 0
}

// firstRun offers the quick setup when somebody is at the keyboard:
//   - HSMGATE_SETUP_AUTO=1: the quick setup runs with its defaults and no screen (for Ansible, Dockerfiles, cloud-init);
//   - a terminal is there (the controlling terminal can be opened, TERM is set and is not dumb) and DEBIAN_FRONTEND is not noninteractive: the wizard runs on it;
//   - otherwise nothing is made, and what to do is printed.
func (s system) firstRun() {
	term := s.getenv("TERM")
	if s.getenv("HSMGATE_SETUP_AUTO") == "1" {
		if err := s.runSetup(nil, "-first-run"); err != nil {
			s.err("hsmgate: the automatic setup did not finish: run 'sudo hsmgate-setup' to see why.")
		}
		return
	}
	if s.getenv("DEBIAN_FRONTEND") != "noninteractive" && s.getenv("HSMGATE_NO_WIZARD") == "" && term != "" && term != "dumb" {
		if tty, err := s.openTTY(); err == nil {
			defer func() { _ = tty.Close() }() // opened to read only: nothing to flush
			s.out("hsmgate: starting the quick setup (Esc cancels; run 'sudo hsmgate-setup' later).")
			_ = s.runSetup(tty, "-first-run") // a cancelled wizard is no failure
			return
		}
	}
	s.err("hsmgate: installed, not configured. Run 'sudo hsmgate-setup' (menus and a quick setup), or 'sudo hsmgate-setup -auto' for the defaults.")
}

// removal says whether the arguments of prerm and postrm name a real removal (not an upgrade).
func removal(args []string, withPurge bool) bool {
	if len(args) == 0 {
		return false
	}
	switch args[0] {
	case "remove", "0":
		return true
	case "purge":
		return withPurge
	}
	return false
}

// prerm stops and disables the service on a removal; an upgrade leaves it running.
func (s system) prerm(args []string) int {
	if removal(args, false) && s.systemd() {
		_ = s.run("systemctl", "stop", "hsmgate")
		_ = s.run("systemctl", "disable", "hsmgate")
	}
	return 0
}

func (s system) postrm(args []string) int {
	if s.systemd() {
		_ = s.run("systemctl", "daemon-reload")
	}
	if removal(args, true) && (s.isDir(confDir) || s.isDir(logDir)) {
		s.err("hsmgate: the program is removed; /etc/hsmgate (configuration, certificates, keys) and /var/log/hsmgate (audit) are kept.")
		s.err("         Delete them yourself when the keys are no longer needed (what was sealed under them cannot be opened without them).")
	}
	return 0
}

// do runs the phase for the program's own arguments and name, and returns the exit status.
func (s system) do(argv0 string, args []string) int {
	phase := ""
	if len(args) > 0 && phases[args[0]] {
		phase, args = args[0], args[1:]
	} else {
		// dpkg runs the script of a package that is being installed as /var/lib/dpkg/tmp.ci/preinst, and an installed one as /var/lib/dpkg/info/hsmgate.postrm
		base := filepath.Base(argv0)
		phase = base[strings.LastIndex(base, ".")+1:]
	}
	switch phase {
	case "preinst":
		return s.preinst()
	case "postinst":
		return s.postinst(args)
	case "prerm":
		return s.prerm(args)
	case "postrm":
		return s.postrm(args)
	}
	s.err("usage: hsmgate-maint preinst|postinst|prerm|postrm [arguments of the package manager]")
	return 2
}

// ids returns the numeric ids of an account and a group, for os.Chown.
func ids(owner, group string) (int, int, error) {
	u, err := user.Lookup(owner)
	if err != nil {
		return 0, 0, err
	}
	g, err := user.LookupGroup(group)
	if err != nil {
		return 0, 0, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return 0, 0, err
	}
	gid, err := strconv.Atoi(g.Gid)
	return uid, gid, err
}

func main() {
	s := system{
		stdout: os.Stdout,
		stderr: os.Stderr,
		getenv: os.Getenv,
		exists: func(p string) bool {
			_, err := os.Stat(p)
			return err == nil
		},
		isDir: func(p string) bool {
			fi, err := os.Stat(p)
			return err == nil && fi.IsDir()
		},
		run: func(name string, args ...string) error {
			return exec.Command(name, args...).Run() // #nosec G204 -- fixed programs of the system
		},
		runSetup: func(tty *os.File, args ...string) error {
			cmd := exec.Command("hsmgate-setup", args...) // #nosec G204 -- the setup tool, found in PATH as the shell found it
			if tty != nil {
				cmd.Stdin, cmd.Stdout, cmd.Stderr = tty, tty, tty
			} else {
				cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
			}
			return cmd.Run()
		},
		chown: func(path, owner, group string) error {
			uid, gid, err := ids(owner, group)
			if err != nil {
				return err
			}
			return os.Chown(path, uid, gid)
		},
		chmod: os.Chmod,
		openTTY: func() (*os.File, error) {
			return os.OpenFile("/dev/tty", os.O_RDWR, 0) // #nosec G304 -- the controlling terminal
		},
	}
	os.Exit(s.do(os.Args[0], os.Args[1:]))
}
