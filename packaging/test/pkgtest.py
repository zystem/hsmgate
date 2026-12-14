"""Shared by the package tests (test_deb.py, test_rpm.py, test_card.py, test_appimage.py).

Standard library only: the tests run in a clean container that has Python and nothing else of ours (see Dockerfile.deb and Dockerfile.rpm).
No shell is used anywhere: a program is started with an argument list, files and processes are looked at with the language itself.

Every check says what it checks. The test stops at the first failure. The result is written as JUnit XML (one file for the run; --junit FILE),
and the exit status is the verdict as well: check_junit.py reads the file, so that a file that is missing or not closed is a failure too.
"""
import argparse
import grp
import os
import pwd
import re
import shlex
import signal
import subprocess
import sys
import time
import traceback
import xml.etree.ElementTree as ET

MARKER = "export HSMGATE_ADDR"  # the line of try-it commands that the setup prints


class Failure(Exception):
    pass


class Run:
    """One test program: the checks it made and where the result goes."""

    def __init__(self, name, junit):
        self.name = name
        self.junit = junit
        self.cases = []  # (what, failure text or None, seconds)
        self._t0 = time.monotonic()

    # ----- the checks

    def ok(self, what):
        self.cases.append((what, None, time.monotonic() - self._t0))
        self._t0 = time.monotonic()
        print("  ok: " + what, flush=True)

    def fail(self, what, detail=""):
        self.cases.append((what, detail or "failed", time.monotonic() - self._t0))
        print("FAIL: " + what, file=sys.stderr, flush=True)
        if detail:
            for line in detail.rstrip("\n").splitlines():
                print("      | " + line, file=sys.stderr, flush=True)
        raise Failure(what)

    def check(self, what, cond, detail=""):
        if cond:
            self.ok(what)
        else:
            self.fail(what, detail)

    def run(self, what, argv, env=None, input=None, expect_in_output=None):
        """Run a program (an argument list); it must exit 0 (and, when given, print expect_in_output). Returns what it printed."""
        res = subprocess.run(argv, env=env, input=input, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        out = res.stdout
        if res.returncode != 0:
            self.fail(what, "%s exited with %d\n%s" % (shlex.join(argv), res.returncode, out))
        if expect_in_output is not None and expect_in_output not in out:
            self.fail(what, "%s did not print %r\n%s" % (shlex.join(argv), expect_in_output, out))
        self.ok(what)
        return out

    def command(self, what, argv, env=None, log=None):
        """Run a program that is not a check itself (an installation): its output goes to a file; a failure shows it."""
        res = subprocess.run(argv, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if log:
            write(log, res.stdout)
        if res.returncode != 0:
            self.fail(what, "%s exited with %d\n%s" % (shlex.join(argv), res.returncode, res.stdout))
        return res.stdout

    # ----- the result

    def write_junit(self):
        failures = sum(1 for c in self.cases if c[1] is not None)
        suite = ET.Element("testsuite", name=self.name, tests=str(len(self.cases)), failures=str(failures), errors="0")
        for what, bad, secs in self.cases:
            case = ET.SubElement(suite, "testcase", classname=self.name, name=what, time="%.3f" % secs)
            if bad is not None:
                f = ET.SubElement(case, "failure", message=what)
                f.text = bad
        root = ET.Element("testsuites")
        root.append(suite)
        os.makedirs(os.path.dirname(os.path.abspath(self.junit)), exist_ok=True)
        ET.ElementTree(root).write(self.junit, encoding="utf-8", xml_declaration=True)


def main(name, body, modes=None):
    """Parse the command line, run body(run, args), write the result, and exit with the verdict."""
    p = argparse.ArgumentParser(prog=name)
    if modes:
        p.add_argument("mode", choices=modes)
    p.add_argument("--dist", default="/t", help="the directory with the files of the packages (default /t)")
    p.add_argument("--junit", default="/tmp/junit-%s.xml" % name, help="where the JUnit XML result goes")
    args = p.parse_args()
    label = name + (" " + args.mode if modes else "")
    run = Run(name + (("-" + args.mode) if modes else ""), args.junit)
    status = 0
    try:
        body(run, args)
    except Failure:
        status = 1
    except Exception:  # a fault of the test itself is a failure too, and it is shown
        status = 1
        run.cases.append(("the test itself", traceback.format_exc(), 0.0))
        traceback.print_exc()
    run.write_junit()
    if status == 0:
        print("PASS (%s)" % label, flush=True)
    sys.exit(status)


# ----- files and accounts

def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def owner_mode(path):
    """'root:hsmgate 750' for a path: the owner, the group, the permission bits in octal."""
    st = os.stat(path)
    return "%s:%s %o" % (pwd.getpwuid(st.st_uid).pw_name, grp.getgrgid(st.st_gid).gr_name, st.st_mode & 0o7777)


def user_exists(name):
    try:
        pwd.getpwnam(name)
        return True
    except KeyError:
        return False


def processes_of(user):
    """The pids of the processes of a user that are alive (from /proc). A zombie is a process that has ended and waits for its parent to collect it:
    in a container the parent of what was left behind is the test itself (pid 1), which does not collect it; it runs nothing, so it is not counted."""
    uid = pwd.getpwnam(user).pw_uid
    pids = []
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            if os.stat("/proc/" + d).st_uid != uid:
                continue
            state = read("/proc/%s/stat" % d).rpartition(")")[2].split()[:1]  # the state is the field after the name in brackets
            if state and state[0] not in ("Z", "X"):
                pids.append(int(d))
        except OSError:
            pass  # it ended while we looked
    return pids


# ----- the service

class Service:
    """A service started in the background, with a session of its own.

    The session (start_new_session) is what lets stop() end it together with every process it started: the pid we hold is the one of runuser
    (or of the AppImage), and signalling only that one leaves the program running (seen on 2026-12-14: the process outlived the test).
    """

    def __init__(self, run, argv, log="/tmp/serve.log", env=None, waits=10.0):
        self.run = run
        self.log = log
        self.proc = None
        out = open(log, "wb")
        self.proc = subprocess.Popen(argv, stdout=out, stderr=subprocess.STDOUT, env=env, start_new_session=True)
        out.close()
        deadline = time.monotonic() + waits
        while "listening on" not in read(log):
            if self.proc.poll() is not None or time.monotonic() > deadline:
                text = read(log)
                self.stop()
                run.fail("the service did not start", text)
            time.sleep(0.2)
        first = next((l for l in read(log).splitlines() if "listening" in l), "")
        run.ok("the service listens: " + first)

    def stop(self, wait=5.0):
        """TERM to the whole process group, wait until it is gone, then KILL what is left."""
        if self.proc is None:
            return
        pgid = self.proc.pid
        self.proc.poll()
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + wait
        while True:
            self.proc.poll()  # reaps runuser, so that it is not a zombie that keeps the group alive
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                break
            if time.monotonic() > deadline:
                try:
                    os.killpg(pgid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                self.proc.wait()
                break
            time.sleep(0.1)
        self.proc = None


def serve_as(run, config, user, env=None):
    """hsmgate serve -config CONFIG, as USER (runuser) or as ourselves when USER is None."""
    argv = ["hsmgate", "serve", "-config", config]
    if user:
        argv = ["runuser", "-u", user, "--"] + argv
    return Service(run, argv, env=env)


# ----- what a client does with the commands the setup printed

def client_env(logfile, base=None):
    """The environment that the first 'export HSMGATE_ADDR=...' line of a log sets: a dictionary, the process environment with it."""
    line = ""
    for l in read(logfile).splitlines():
        if MARKER in l:
            line = l.replace("\r", "").strip()
            break
    if line.startswith(">>>"):  # rpm prefixes what a scriptlet prints with '>>> '
        line = line[3:].strip()
    if not line:
        return None
    env = dict(os.environ if base is None else base)
    words = shlex.split(line)
    if not words or words[0] != "export":
        return None
    for w in words[1:]:
        k, sep, v = w.partition("=")
        if sep:
            env[k] = v
    return env


def roundtrip(run, logfile, program=("hsmgate",), prefix=(), env_extra=None):
    """The first try-it line is applied, then a text is sealed and opened. program is the client (the AppImage has its own name),
    prefix is put before it (runuser ... env ...), env_extra is added to the environment."""
    env = client_env(logfile)
    if env is None:
        run.fail("the setup printed no try-it commands (%s)" % logfile, read(logfile))
    if env_extra:
        env.update(env_extra)
    secret = "my secret"
    enc = subprocess.run(list(prefix) + list(program) + ["encrypt"], env=env, input=secret + "\n", capture_output=True, text=True)
    if enc.returncode != 0:
        run.fail("hsmgate encrypt", enc.stdout + enc.stderr)
    dec = subprocess.run(list(prefix) + list(program) + ["decrypt"], env=env, input=enc.stdout, capture_output=True, text=True)
    if dec.returncode != 0:
        run.fail("hsmgate decrypt", dec.stdout + dec.stderr)
    got = dec.stdout.rstrip("\n")
    run.check("the client sealed and opened a text with the certificate the setup made", got == secret, "decrypt gave %r" % got)


def has_line(path, pattern):
    """True when a line of the file matches the regular expression."""
    rx = re.compile(pattern)
    return any(rx.search(l) for l in read(path).splitlines())
