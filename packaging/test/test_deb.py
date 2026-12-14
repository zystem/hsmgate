"""Installs the deb from /t in a clean Debian or Ubuntu container and checks what the package promises.

  test_deb.py plain   nobody at the keyboard: installed, not configured, a hint is printed, nothing is started
  test_deb.py wizard  somebody at a terminal: the quick setup starts by itself, its keys are pressed
  test_deb.py auto    HSMGATE_SETUP_AUTO=1: configured, the service runs as its own user, a client seals and opens a text; removal and purge keep the keys

usage (from the repository): python3 packaging/test/run.py deb debian:13 auto   (it builds the container and runs this inside it)
"""
import glob
import os
import pty
import select
import signal
import subprocess
import time

import pkgtest
from pkgtest import has_line, owner_mode, read, roundtrip, serve_as, user_exists

TAB, CR, ESC = b"\t", b"\r", b"\x1b"
F10 = ESC + b"[21~"


def package(dist):
    found = sorted(glob.glob(os.path.join(dist, "hsmgate_*.deb")))
    if not found:
        raise SystemExit("no hsmgate_*.deb in " + dist)
    return found[0]


def apt_env(**extra):
    env = dict(os.environ, DEBIAN_FRONTEND="noninteractive")
    env.update(extra)
    return env


def plain(run, deb):
    run.command("apt-get install", ["apt-get", "install", "-y", "-qq", deb], env=apt_env(), log="/tmp/a.log")
    pw = [l for l in read("/etc/passwd").splitlines() if l.startswith("hsmgate:")]
    run.check("the account hsmgate is a system account with no login", bool(pw) and "nologin" in pw[0])
    run.check("/etc/hsmgate is root:hsmgate 0750", owner_mode("/etc/hsmgate") == "root:hsmgate 750")
    run.check("/var/log/hsmgate is hsmgate:hsmgate 0750", owner_mode("/var/log/hsmgate") == "hsmgate:hsmgate 750")
    run.check("no configuration was made", not os.path.exists("/etc/hsmgate/hsmgate.yaml"))
    run.check("the installation said what to do", "Run 'sudo hsmgate-setup'" in read("/tmp/a.log"), read("/tmp/a.log"))
    run.run("hsmgate runs", ["hsmgate", "version"])
    run.run("hsmgate-setup runs", ["hsmgate-setup", "-version"])
    run.run("hsmgate setup -h works", ["hsmgate", "setup", "-h"], expect_in_output="hsmgate-setup")
    unit = "/lib/systemd/system/hsmgate.service"
    run.check("the unit is installed", os.path.isfile(unit) and "ConditionPathExists=/etc/hsmgate/hsmgate.yaml" in read(unit))
    run.check("the polkit rule for the service account is installed", 's.user == "hsmgate"' in read("/usr/share/polkit-1/rules.d/50-hsmgate.rules"))


def auto(run, deb):
    run.command("apt-get install", ["apt-get", "install", "-y", "-qq", deb], env=apt_env(HSMGATE_SETUP_AUTO="1"), log="/tmp/b.log")
    cfg = "/etc/hsmgate/hsmgate.yaml"
    run.check("the configuration was made", os.path.isfile(cfg) and os.path.getsize(cfg) > 0)
    run.check("the configuration is readable by the service group, not by others", owner_mode(cfg) == "root:hsmgate 640")
    run.check("the key file is the service's, mode 0400", owner_mode("/etc/hsmgate/soft-app-1.hex").startswith("hsmgate:") and owner_mode("/etc/hsmgate/soft-app-1.hex").endswith(" 400"))
    run.check("the authority's key is root's and private", owner_mode("/etc/hsmgate/ca/ca.key").startswith("root:") and owner_mode("/etc/hsmgate/ca/ca.key").endswith(" 600"))
    run.run("hsmgate check passes as the service user", ["runuser", "-u", "hsmgate", "--", "hsmgate", "check", "-config", cfg])
    svc = serve_as(run, cfg, "hsmgate")
    try:
        roundtrip(run, "/tmp/b.log")
        audit = "/var/log/hsmgate/audit.log"
        run.check("the audit file belongs to the service and has the decisions",
                  owner_mode(audit).startswith("hsmgate:") and has_line(audit, r'"op":"decrypt".*"result":"ok"'))
    finally:
        svc.stop()
    run.command("apt-get remove", ["apt-get", "remove", "-y", "-qq", "hsmgate"], env=apt_env(), log="/tmp/r.log")
    run.check("removal says the keys are kept", "are kept" in read("/tmp/r.log"), read("/tmp/r.log"))
    run.command("apt-get purge", ["apt-get", "purge", "-y", "-qq", "hsmgate"], env=apt_env(), log="/tmp/p.log")
    run.check("purge keeps the configuration, the authority and the account",
              os.path.exists(cfg) and os.path.exists("/etc/hsmgate/ca/ca.key") and user_exists("hsmgate"))


def press(fd, steps):
    """Type into the terminal: steps is a list of (seconds to wait first, bytes). What the program prints is read all the time (and kept),
    because a terminal that nobody reads fills up and blocks the program."""
    out = bytearray()

    def drain(seconds):
        end = time.monotonic() + seconds
        while True:
            left = end - time.monotonic()
            if left <= 0:
                return
            r, _, _ = select.select([fd], [], [], left)
            if r:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    return  # the program closed the terminal
                if not data:
                    return
                out.extend(data)

    for wait, data in steps:
        drain(wait)
        os.write(fd, data)
    return out, drain


def wizard(run, deb):
    # somebody is at the keyboard: apt-get runs on a terminal (a pty), the quick setup starts by itself, and the keys of the wizard are pressed
    env = dict(os.environ, TERM="xterm")
    env.pop("DEBIAN_FRONTEND", None)
    pid, fd = pty.fork()
    if pid == 0:
        os.execvpe("apt-get", ["apt-get", "install", "-y", deb], env)
    steps = [
        (12, TAB * 2 + CR),   # 1: keys in files -> Next
        (1.5, TAB * 6 + CR),  # 2: the place -> Next
        (1.5, TAB * 5 + CR),  # 3: the key and the client -> Next
        (1.5, TAB * 5 + CR),  # 4: the audit -> Next
        (1.5, TAB + CR),      # 5: review -> Install
        (12, ESC),            # the setup works; close the result page
        (1.5, F10),           # leave the menus
    ]
    out, drain = press(fd, steps)
    drain(2)
    # wait for apt-get to end; what is left after a minute is stopped
    end = time.monotonic() + 60
    while time.monotonic() < end:
        done, _ = os.waitpid(pid, os.WNOHANG)
        if done:
            break
        drain(0.5)
    else:
        os.kill(pid, signal.SIGKILL)
        os.waitpid(pid, 0)
    drain(0.1)
    pkgtest.write("/tmp/typescript", out.decode("utf-8", "replace"))
    cfg = "/etc/hsmgate/hsmgate.yaml"
    run.check("the wizard started by itself and made the configuration", os.path.isfile(cfg) and os.path.getsize(cfg) > 0, read("/tmp/typescript")[-2000:])
    run.check("the wizard's text was on the terminal", "Quick setup" in read("/tmp/typescript"))
    run.run("hsmgate check passes as the service user", ["runuser", "-u", "hsmgate", "--", "hsmgate", "check", "-config", cfg])
    svc = serve_as(run, cfg, "hsmgate")
    svc.stop()


def body(run, args):
    deb = package(args.dist)
    # the list of packages is refreshed when it can be (a failure is not a result of the test: the install says what is missing)
    subprocess.run(["apt-get", "update", "-qq"], env=apt_env(), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    {"plain": plain, "auto": auto, "wizard": wizard}[args.mode](run, deb)


if __name__ == "__main__":
    pkgtest.main("deb", body, modes=["plain", "auto", "wizard"])
