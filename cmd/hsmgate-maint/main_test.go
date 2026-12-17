package main

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

type machine struct {
	s      system
	out    bytes.Buffer
	errs   bytes.Buffer
	cmds   []string          // programs run with run()
	setups [][]string        // runs of the setup tool: its arguments, and "tty" when it got the terminal
	files  map[string]bool   // files and directories that exist
	env    map[string]string // the environment
	fail   map[string]bool   // programs (by name and first argument) that fail
	chowns []string
	chmods []string
	tty    *os.File // the controlling terminal, or nil when there is none
}

// newMachine is a Debian-like machine with systemd, a terminal, no configuration, and nobody in the group or account yet.
func newMachine(t *testing.T) *machine {
	t.Helper()
	m := &machine{files: map[string]bool{"/run/systemd/system": true, "/etc/hsmgate": true, "/var/log/hsmgate": true}, env: map[string]string{"TERM": "xterm"}, fail: map[string]bool{}}
	tty, err := os.CreateTemp(t.TempDir(), "tty")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tty.Close() }) // read side of a pty; the test is over with it
	m.tty = tty
	m.s = system{
		stdout: &m.out,
		stderr: &m.errs,
		getenv: func(k string) string { return m.env[k] },
		exists: func(p string) bool { return m.files[p] },
		isDir:  func(p string) bool { return m.files[p] },
		run: func(name string, args ...string) error {
			line := name + " " + strings.Join(args, " ")
			m.cmds = append(m.cmds, line)
			for k := range m.fail {
				if strings.HasPrefix(line, k) {
					return errors.New("failed")
				}
			}
			return nil
		},
		runSetup: func(tty *os.File, args ...string) error {
			rec := append([]string{}, args...)
			if tty != nil {
				rec = append(rec, "tty")
			}
			m.setups = append(m.setups, rec)
			if m.fail["setup"] {
				return errors.New("cancelled")
			}
			return nil
		},
		chown: func(p, o, g string) error { m.chowns = append(m.chowns, p+" "+o+":"+g); return nil },
		chmod: func(p string, mode os.FileMode) error { m.chmods = append(m.chmods, p+" "+mode.String()); return nil },
		openTTY: func() (*os.File, error) {
			if m.tty == nil {
				return nil, errors.New("no controlling terminal")
			}
			return m.tty, nil
		},
	}
	return m
}

func has(list []string, want string) bool {
	for _, l := range list {
		if l == want {
			return true
		}
	}
	return false
}

func TestPreinstMakesTheGroupAndTheAccount(t *testing.T) {
	m := newMachine(t)
	m.fail["getent"] = true // neither exists
	if rc := m.s.preinst(); rc != 0 {
		t.Fatalf("status %d", rc)
	}
	want := []string{"getent group hsmgate", "groupadd --system hsmgate", "getent passwd hsmgate",
		"useradd --system --gid hsmgate --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --comment hsmgate service hsmgate"}
	if strings.Join(m.cmds, "|") != strings.Join(want, "|") {
		t.Fatalf("commands:\n%q\nwant\n%q", m.cmds, want)
	}
}

func TestPreinstLeavesWhatIsThere(t *testing.T) {
	m := newMachine(t)
	if rc := m.s.preinst(); rc != 0 || len(m.cmds) != 2 {
		t.Fatalf("status %d, commands %q: nothing should be added when both exist", rc, m.cmds)
	}
}

func TestPreinstFailureStopsTheInstallation(t *testing.T) {
	m := newMachine(t)
	m.fail["getent"], m.fail["useradd"] = true, true
	if rc := m.s.preinst(); rc != 1 || !strings.Contains(m.errs.String(), "useradd") {
		t.Fatalf("status %d, said %q", rc, m.errs.String())
	}
}

func TestPostinstFirstInstallationWithNobodyAtTheKeyboard(t *testing.T) {
	for name, tweak := range map[string]func(*machine){
		"no terminal":       func(m *machine) { m.tty = nil },
		"TERM dumb":         func(m *machine) { m.env["TERM"] = "dumb" },
		"no TERM":           func(m *machine) { delete(m.env, "TERM") },
		"noninteractive":    func(m *machine) { m.env["DEBIAN_FRONTEND"] = "noninteractive" },
		"HSMGATE_NO_WIZARD": func(m *machine) { m.env["HSMGATE_NO_WIZARD"] = "1" },
	} {
		m := newMachine(t)
		tweak(m)
		if rc := m.s.postinst([]string{"configure"}); rc != 0 {
			t.Fatalf("%s: status %d", name, rc)
		}
		if len(m.setups) != 0 || !strings.Contains(m.errs.String(), "installed, not configured. Run 'sudo hsmgate-setup'") {
			t.Errorf("%s: setups %v, said %q", name, m.setups, m.errs.String())
		}
	}
}

func TestPostinstOffersTheWizardOnATerminal(t *testing.T) {
	m := newMachine(t)
	if rc := m.s.postinst([]string{"configure", ""}); rc != 0 {
		t.Fatalf("status %d", rc)
	}
	if len(m.setups) != 1 || !has(m.setups[0], "tty") || m.setups[0][0] != "-first-run" {
		t.Fatalf("setups %v", m.setups)
	}
	if !strings.Contains(m.out.String(), "starting the quick setup (Esc cancels") {
		t.Fatalf("it said %q", m.out.String())
	}
}

func TestPostinstCancelledWizardIsNoFailure(t *testing.T) {
	m := newMachine(t)
	m.fail["setup"] = true
	if rc := m.s.postinst([]string{"configure"}); rc != 0 {
		t.Fatalf("status %d", rc)
	}
}

func TestPostinstAutoSetupWinsAndSaysWhenItFails(t *testing.T) {
	m := newMachine(t)
	m.env["HSMGATE_SETUP_AUTO"] = "1"
	m.env["DEBIAN_FRONTEND"] = "noninteractive"
	if rc := m.s.postinst([]string{"1"}); rc != 0 || len(m.setups) != 1 || has(m.setups[0], "tty") || m.setups[0][0] != "-first-run" {
		t.Fatalf("status %d, setups %v", rc, m.setups)
	}
	m = newMachine(t)
	m.env["HSMGATE_SETUP_AUTO"] = "1"
	m.fail["setup"] = true
	if rc := m.s.postinst([]string{"configure"}); rc != 0 || !strings.Contains(m.errs.String(), "the automatic setup did not finish") {
		t.Fatalf("status %d, said %q", rc, m.errs.String())
	}
}

func TestPostinstConfiguredMachineIsLeftAlone(t *testing.T) {
	m := newMachine(t)
	m.files[configFile] = true
	m.env["HSMGATE_SETUP_AUTO"] = "1"
	if rc := m.s.postinst([]string{"configure"}); rc != 0 || len(m.setups) != 0 || m.errs.Len() != 0 {
		t.Fatalf("status %d, setups %v, said %q", rc, m.setups, m.errs.String())
	}
}

func TestPostinstDirectoriesAndSystemd(t *testing.T) {
	m := newMachine(t)
	m.files[configFile] = true
	m.s.postinst([]string{"configure"})
	if strings.Join(m.chowns, "|") != "/etc/hsmgate root:hsmgate|/var/log/hsmgate hsmgate:hsmgate" {
		t.Fatalf("chowns %q", m.chowns)
	}
	if strings.Join(m.chmods, "|") != "/etc/hsmgate -rwxr-x---|/var/log/hsmgate -rwxr-x---" {
		t.Fatalf("chmods %q", m.chmods)
	}
	if !has(m.cmds, "systemctl daemon-reload") {
		t.Fatalf("commands %q: systemd was not told", m.cmds)
	}
	m = newMachine(t)
	delete(m.files, "/run/systemd/system")
	m.files[configFile] = true
	m.s.postinst([]string{"configure"})
	if len(m.cmds) != 0 {
		t.Fatalf("a machine without systemd ran %q", m.cmds)
	}
}

func TestPostinstUpgradeOfARunningServiceSaysToRestart(t *testing.T) {
	for _, args := range [][]string{{"configure", "0.12.4"}, {"2"}} {
		m := newMachine(t)
		m.files[configFile] = true
		m.s.postinst(args)
		if !strings.Contains(m.errs.String(), "upgraded. The running service still has the old program") || !strings.Contains(m.errs.String(), "hsmgate unlock") {
			t.Errorf("%q: said %q", args, m.errs.String())
		}
		if len(m.setups) != 0 {
			t.Errorf("%q: an upgrade offered the setup", args)
		}
	}
	m := newMachine(t)
	m.files[configFile] = true
	m.fail["systemctl is-active"] = true // not running
	m.s.postinst([]string{"configure", "0.12.4"})
	if m.errs.Len() != 0 {
		t.Fatalf("a stopped service got the note: %q", m.errs.String())
	}
}

func TestPrermStopsOnlyOnARemoval(t *testing.T) {
	for args, stops := range map[string]bool{"remove": true, "0": true, "upgrade": false, "1": false, "purge": false, "": false} {
		m := newMachine(t)
		a := []string{args}
		if args == "" {
			a = nil
		}
		if rc := m.s.prerm(a); rc != 0 {
			t.Fatalf("%q: status %d", args, rc)
		}
		got := has(m.cmds, "systemctl stop hsmgate") && has(m.cmds, "systemctl disable hsmgate")
		if got != stops {
			t.Errorf("prerm %q: stopped=%v, want %v (%q)", args, got, stops, m.cmds)
		}
	}
	m := newMachine(t)
	delete(m.files, "/run/systemd/system")
	m.s.prerm([]string{"remove"})
	if len(m.cmds) != 0 {
		t.Fatalf("a machine without systemd ran %q", m.cmds)
	}
}

func TestPostrmSaysTheKeysAreKept(t *testing.T) {
	for args, says := range map[string]bool{"remove": true, "purge": true, "0": true, "upgrade": false, "1": false} {
		m := newMachine(t)
		m.s.postrm([]string{args})
		if got := strings.Contains(m.errs.String(), "are kept"); got != says {
			t.Errorf("postrm %q: said=%v, want %v", args, got, says)
		}
		if !has(m.cmds, "systemctl daemon-reload") {
			t.Errorf("postrm %q: systemd was not told", args)
		}
	}
	m := newMachine(t)
	delete(m.files, "/etc/hsmgate")
	delete(m.files, "/var/log/hsmgate")
	m.s.postrm([]string{"remove"})
	if m.errs.Len() != 0 {
		t.Fatalf("it said something when nothing is kept: %q", m.errs.String())
	}
}

func TestPhaseIsFoundByTheArgumentOrByTheNameOfTheProgram(t *testing.T) {
	for _, c := range []struct {
		argv0 string
		args  []string
		rc    int
		cmd   string
	}{
		{"/var/lib/dpkg/info/hsmgate.preinst", []string{"install"}, 0, "getent group hsmgate"},
		{"/var/lib/dpkg/tmp.ci/preinst", []string{"install"}, 0, "getent group hsmgate"}, // the script of a package that is being unpacked has no prefix
		{"/var/lib/dpkg/tmp.ci/postrm", []string{"abort-upgrade", "0.13.1"}, 0, "systemctl daemon-reload"},
		{"/var/lib/dpkg/info/hsmgate.postrm", []string{"remove"}, 0, "systemctl daemon-reload"},
		{"/var/lib/dpkg/info/hsmgate.prerm", []string{"remove"}, 0, "systemctl stop hsmgate"},
		{"/usr/libexec/hsmgate/hsmgate-maint", []string{"postrm", "0"}, 0, "systemctl daemon-reload"},
		{"/usr/libexec/hsmgate/hsmgate-maint", []string{"prerm", "0"}, 0, "systemctl stop hsmgate"},
	} {
		m := newMachine(t)
		if rc := m.s.do(c.argv0, c.args); rc != c.rc || !has(m.cmds, c.cmd) {
			t.Errorf("%s %q: status %d, commands %q, want %q", c.argv0, c.args, rc, m.cmds, c.cmd)
		}
	}
	for _, argv0 := range []string{"/usr/libexec/hsmgate/hsmgate-maint", "/x/hsmgate.frob"} {
		m := newMachine(t)
		if rc := m.s.do(argv0, []string{"configure"}); rc != 2 || len(m.cmds) != 0 || !strings.Contains(m.errs.String(), "usage") {
			t.Errorf("%s: status %d, commands %q", argv0, rc, m.cmds)
		}
	}
}
