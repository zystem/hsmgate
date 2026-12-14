"""Runs one package test in a clean container: builds the image (a base image and Python, see Dockerfile.deb and Dockerfile.rpm) and runs the test in it.

usage (from the repository, the files of the packages in dist/):
  python3 packaging/test/run.py deb      debian:13 auto        (modes: plain, auto, wizard; images: debian:12, debian:13, ubuntu:24.04)
  python3 packaging/test/run.py rpm      fedora:latest auto    (modes: plain, auto)
  python3 packaging/test/run.py card     debian:13
  python3 packaging/test/run.py appimage debian:13
  options: --dist DIR (default dist), --results DIR (default results): the JUnit XML of the run goes there

The exit status is the verdict, and the result file is read again (check_junit.py): a file that is missing or has a failure in it fails the run.
"""
import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = {  # kind -> (Dockerfile, test program)
    "deb": ("Dockerfile.deb", "test_deb.py"),
    "wizard": ("Dockerfile.deb", "test_deb.py"),
    "card": ("Dockerfile.deb", "test_card.py"),
    "appimage": ("Dockerfile.deb", "test_appimage.py"),
    "rpm": ("Dockerfile.rpm", "test_rpm.py"),
}


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("kind", choices=sorted(KINDS))
    p.add_argument("image", help="the base image, for example debian:13")
    p.add_argument("mode", nargs="?", help="plain, auto or wizard (deb); plain or auto (rpm)")
    p.add_argument("--dist", default="dist")
    p.add_argument("--results", default="results")
    a = p.parse_args()
    dockerfile, program = KINDS[a.kind]
    mode = a.mode or ("wizard" if a.kind == "wizard" else None)
    slug = re.sub(r"[^a-z0-9]+", "-", a.image.lower()).strip("-")
    tag = "hsmgate-pkgtest-%s-%s" % (dockerfile.split(".")[1], slug)
    name = "-".join(x for x in (a.kind, slug, mode) if x)
    results = os.path.abspath(a.results)
    os.makedirs(results, exist_ok=True)
    junit = os.path.join(results, name + ".xml")
    if os.path.exists(junit):
        os.remove(junit)  # a result of an earlier run must not be taken for this one

    subprocess.run(["docker", "build", "-q", "--build-arg", "BASE=" + a.image, "-f", os.path.join(HERE, dockerfile), "-t", tag, HERE], check=True, stdout=subprocess.DEVNULL)
    cmd = ["docker", "run", "--rm", "-v", os.path.abspath(a.dist) + ":/t:ro", "-v", HERE + ":/p:ro", "-v", results + ":/r",
           tag, "python3", "/p/" + program]
    if mode:
        cmd.append(mode)
    cmd += ["--junit", "/r/" + name + ".xml"]
    status = subprocess.run(cmd).returncode
    second = subprocess.run([sys.executable, os.path.join(HERE, "check_junit.py"), junit]).returncode
    return status or second


if __name__ == "__main__":
    sys.exit(main())
