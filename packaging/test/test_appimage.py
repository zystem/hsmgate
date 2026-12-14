"""The AppImage as an ordinary user, with nothing installed and no FUSE (the AppImage unpacks itself: APPIMAGE_EXTRACT_AND_RUN=1).

usage (from the repository): python3 packaging/test/run.py appimage debian:13
"""
import glob
import os
import shutil
import subprocess
import time

import pkgtest
from pkgtest import Service, processes_of, read, roundtrip

HOME = "/home/tester"
APP = "/tmp/hsmgate.AppImage"
CONF = HOME + "/.config/hsmgate/hsmgate.yaml"


def as_tester(*cmd):
    """The argument list that runs cmd as the user tester, with the AppImage unpacking itself and the home of that user."""
    return ["runuser", "-u", "tester", "--", "env", "APPIMAGE_EXTRACT_AND_RUN=1", "HOME=" + HOME,
            "XDG_CONFIG_HOME=" + HOME + "/.config", "XDG_STATE_HOME=" + HOME + "/.state"] + list(cmd)


def body(run, args):
    images = sorted(glob.glob(os.path.join(args.dist, "hsmgate-*.AppImage")))
    if not images:
        raise SystemExit("no hsmgate-*.AppImage in " + args.dist)
    if not pkgtest.user_exists("tester"):
        run.command("useradd tester", ["useradd", "-m", "tester"])
    shutil.copy(images[0], APP)
    os.chmod(APP, 0o755)
    out = run.run("the AppImage runs the program", as_tester(APP, "version"))
    run.check("the program names itself", any(l.startswith("hsmgate ") for l in out.splitlines()), out)
    out = run.run("the AppImage runs the setup tool", as_tester(APP, "setup", "-version"))
    run.check("the setup tool names itself", any(l.startswith("hsmgate-setup ") for l in out.splitlines()), out)
    run.command("setup -auto", as_tester(APP, "setup", "-auto", "-listen", "127.0.0.1:18443"), log="/tmp/b.log")
    run.check("everything is in the home of the user", os.path.isfile(CONF) and os.path.getsize(CONF) > 0)
    # The service gets a session of its own (Service), so that it can be stopped with its whole process group: the pid we hold is that of runuser,
    # and killing only that leaves the AppImage and the program running (found on 2026-12-14 on a real machine, where the processes outlived the test).
    svc = Service(run, as_tester(APP, "serve", "-config", CONF), waits=20.0)
    try:
        roundtrip(run, "/tmp/b.log", program=(APP,), prefix=as_tester())
    finally:
        svc.stop()
    deadline = time.monotonic() + 5
    while processes_of("tester") and time.monotonic() < deadline:
        time.sleep(0.1)
    left = processes_of("tester")
    run.check("the service and every process of its user are gone", not left, "still running: %s" % left)


if __name__ == "__main__":
    pkgtest.main("appimage", body)
