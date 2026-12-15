"""The same for the rpm, in a Fedora or Rocky/Alma container (or on a machine: python3 test_rpm.py auto --dist DIR).

  test_rpm.py plain   installed, not configured
  test_rpm.py auto    HSMGATE_SETUP_AUTO=1: configured, the service runs as its own user, a client seals and opens a text; removal keeps the keys

usage (from the repository): python3 packaging/test/run.py rpm fedora:latest auto
"""
import glob
import os

import pkgtest
from pkgtest import owner_mode, read, roundtrip, serve_as, user_exists
import subprocess


def package(dist):
    found = sorted(glob.glob(os.path.join(dist, "hsmgate-*.rpm")))
    if not found:
        raise SystemExit("no hsmgate-*.rpm in " + dist)
    return found[0]


def systemd_runs_the_service():
    if not os.path.isdir("/run/systemd/system"):
        return False
    return subprocess.run(["systemctl", "is-active", "--quiet", "hsmgate"]).returncode == 0


def plain(run, rpm):
    run.command("dnf install", ["dnf", "install", "-y", "-q", rpm], log="/tmp/a.log")
    pw = [l for l in read("/etc/passwd").splitlines() if l.startswith("hsmgate:")]
    run.check("the account hsmgate is a system account with no login and no home", bool(pw) and pw[0].endswith(":/nonexistent:/usr/sbin/nologin"), "\n".join(pw))
    run.check("/etc/hsmgate is root:hsmgate 0750", owner_mode("/etc/hsmgate") == "root:hsmgate 750")
    run.check("no configuration was made", not os.path.exists("/etc/hsmgate/hsmgate.yaml"))
    run.run("hsmgate runs", ["hsmgate", "version"])
    run.run("hsmgate-setup runs", ["hsmgate-setup", "-version"])
    run.check("the unit is installed", os.path.isfile("/usr/lib/systemd/system/hsmgate.service"))
    run.check("the polkit rule for the service account is installed", 's.user == "hsmgate"' in read("/usr/share/polkit-1/rules.d/50-hsmgate.rules"))


def auto(run, rpm):
    # No -q: dnf 4 (AlmaLinux, Rocky) then hides what the scriptlet prints, and the try-it commands are in it.
    run.command("dnf install", ["dnf", "install", "-y", rpm], env=dict(os.environ, HSMGATE_SETUP_AUTO="1"), log="/tmp/b.log")
    cfg = "/etc/hsmgate/hsmgate.yaml"
    run.check("the configuration was made", os.path.isfile(cfg) and os.path.getsize(cfg) > 0)
    run.run("hsmgate check passes as the service user", ["runuser", "-u", "hsmgate", "--", "hsmgate", "check", "-config", cfg])
    # On a machine with systemd the package starts the service by itself (a container has no systemd): then it is that service that is tried,
    # and a second one on the same port would fail.
    svc = None
    if systemd_runs_the_service():
        run.ok("the package started the service under systemd: the test uses it")
    else:
        svc = serve_as(run, cfg, "hsmgate")
    try:
        roundtrip(run, "/tmp/b.log")
    finally:
        if svc:
            svc.stop()
    run.command("rpm -e", ["rpm", "-e", "hsmgate"], log="/tmp/r.log")
    run.check("removal says the keys are kept", "are kept" in read("/tmp/r.log"), read("/tmp/r.log"))
    run.check("removal keeps the configuration and the authority", os.path.exists(cfg) and os.path.exists("/etc/hsmgate/ca/ca.key"))


def body(run, args):
    rpm = package(args.dist)
    # the minimal Fedora image has no runuser (the tests run the service as its own user with it): Dockerfile.rpm installs util-linux
    {"plain": plain, "auto": auto}[args.mode](run, rpm)


if __name__ == "__main__":
    pkgtest.main("rpm", body, modes=["plain", "auto"])
