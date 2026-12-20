#!/usr/bin/env python3
"""The one entry point for fuzzing hsmgate: every runner (the pull request check, Buildbot, later CiNim) calls it the same way.

    python3 -I tools/fuzz.py --seconds N --corpus DIR --crashes DIR --junit FILE [--cache DIR]

What it does, for every FuzzXxx function of the module (found with `go test -list`, so a new target needs no line here):
  1. replays the saved crashes and the seed corpus of the repository (testdata/fuzz of the package); a failure there is a failure of the target, and it is not fuzzed;
  2. fuzzes it for its share of N seconds (N divided evenly, at least one second each) with the fuzzer's cache pointed at DIR/<target>/, so that the corpus
     outlives the run (when DIR/<target>/ is empty the seeds of the repository are copied in first; Go keeps the corpus small by minimising what it adds);
  3. moves the inputs that made it fail from testdata/fuzz of the package to CRASHES/<target>/ (the tree stays as it was);
  4. writes one JUnit test case for it, with the properties seconds_requested, seconds_measured, execs and corpus_files.

Exit status 0 only when no target failed and each one measured at least 90 % of its seconds. The seconds it measured are the "elapsed" the fuzzer itself
prints, never the wall clock of the process (a build is not fuzzing); a target with no such line measured 0.

--cache DIR is a folder that the runner keeps between runs but may wipe at any time: GOCACHE (DIR/go-build) and GOMODCACHE (DIR/go-mod, where a toolchain that go.mod
asks for is downloaded too) are under it and nowhere else, never in --corpus, which holds the corpus only. A wiped cache only makes the next run slower; Go leaves the toolchain it downloads (and a module or two) read-only, so make the folder writable (chmod -R u+w) before deleting it. Without the flag the
runner's own caches are used.

No network while fuzzing: the modules are fetched first, then GOPROXY is off. No secret and no token is read. The tools are the Go of go.mod and python3 of the
runner's image. Go fuzzing does not use AddressSanitizer, so there is no vm.mmap_rnd_bits to check here; a libFuzzer or ASan target added later must check it.

The text printed by `go test -fuzz` is for a person, but it is the only place where the fuzzer says how long it ran and how many inputs it tried: those two
numbers are read from its last "fuzz: elapsed:" line, and nothing else is decided from text (a crash is the exit status of go test).
"""

import argparse
import os
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

MIN_SHARE = 0.9  # each target must measure at least this part of its seconds
SLACK = 900  # seconds a process may take beyond its fuzzing time (build, shutdown) before it is killed

NAME = re.compile(r"^Fuzz[A-Za-z0-9_]*$")
OK_LINE = re.compile(r"^ok\s+(\S+)\s")
ELAPSED = re.compile(r"fuzz: elapsed: (?:(\d+)h)?(?:(\d+)m)?(\d+)s")  # Go prints 59s, then 1m3s, then 1h2m3s
EXECS = re.compile(r"execs: (\d+)")


def parse_targets(listing):
    """The (package, name) pairs of the output of `go test -list ^Fuzz ./...`: the names of a package come before its "ok  <package>" line."""
    out, names = [], []
    for line in listing.splitlines():
        line = line.strip()
        m = OK_LINE.match(line)
        if m:
            out.extend((m.group(1), n) for n in names)
            names = []
        elif NAME.match(line):
            names.append(line)
    return out


def directory_names(targets):
    """The folder name of each target: its name, or the last element of its package before it when two packages have the same name."""
    count = {}
    for _, n in targets:
        count[n] = count.get(n, 0) + 1
    return [n if count[n] == 1 else pkg.rsplit("/", 1)[-1] + "_" + n for pkg, n in targets]


def measure(text):
    """(seconds, execs) from the last "fuzz: elapsed:" line of what the fuzzer printed; (0, 0) when there is none."""
    seconds = execs = 0
    for line in text.splitlines():
        m = ELAPSED.search(line)
        if m:
            seconds = int(m.group(1) or 0) * 3600 + int(m.group(2) or 0) * 60 + int(m.group(3))
            e = EXECS.search(line)
            execs = int(e.group(1)) if e else execs
    return seconds, execs


def files_in(path):
    """The regular files under path (an absent folder holds none)."""
    if not path.is_dir():
        return []
    return sorted(p for p in path.rglob("*") if p.is_file())


def run(args, env, timeout):
    """Run a program with an argument list (no shell); (exit status, its output). A program that does not end in time is killed and counts as failed."""
    try:
        p = subprocess.run(args, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out + "\nkilled: it did not end in %d seconds\n" % timeout
    return p.returncode, p.stdout


def go_env(cache):
    """The environment of every go command: with --cache, the build cache, the module cache (a toolchain that go.mod asks for is downloaded into it) and the
    flags that keep that folder removable are under it and nowhere else; without it, the ones of the runner's own user."""
    env = os.environ.copy()
    if cache is not None:
        env["GOCACHE"] = str(cache / "go-build")
        env["GOMODCACHE"] = str(cache / "go-mod")
        env["GOFLAGS"] = (env.get("GOFLAGS", "") + " -modcacherw").strip()  # a module cache is read-only by default, and this folder may be wiped at any time
    return env


def package_dir(pkg, env):
    """The folder of a package."""
    rc, out = run(["go", "list", "-f", "{{.Dir}}", pkg], env, 300)
    if rc != 0:
        raise RuntimeError("go list %s: %s" % (pkg, out.strip()))
    return Path(out.strip())


class Result:
    def __init__(self, pkg, name):
        self.pkg, self.name = pkg, name
        self.requested = 0
        self.measured = 0
        self.execs = 0
        self.corpus = 0
        self.failure = ""  # empty when the target passed

    def ok(self):
        return not self.failure and self.measured >= MIN_SHARE * self.requested


def seed(pkg_dir, name, corpus_dir):
    """Copy the seed corpus of the repository into an empty corpus folder, in the layout the fuzzer's cache uses (folder/<Fuzz name>/<input>)."""
    if files_in(corpus_dir):
        return
    src = pkg_dir / "testdata" / "fuzz" / name
    if not src.is_dir():
        return
    dst = corpus_dir / name
    dst.mkdir(parents=True, exist_ok=True)
    for f in files_in(src):
        shutil.copy2(f, dst / f.name)


def fuzz_one(target, folder, seconds, corpus, crashes, env):
    pkg, name = target
    r = Result(pkg, name)
    r.requested = seconds
    pkg_dir = package_dir(pkg, env)
    saved = pkg_dir / "testdata" / "fuzz" / name
    before = set(files_in(saved))
    cache = corpus / folder
    cache.mkdir(parents=True, exist_ok=True)
    seed(pkg_dir, name, cache)

    rc, out = run(["go", "test", "-count=1", "-run", "^%s$" % name, pkg], env, SLACK)
    if rc != 0:
        r.failure = "the saved crashes or seeds fail:\n" + tail(out)
        return r
    rc, out = run(["go", "test", "-run", "^$", "-fuzz", "^%s$" % name, "-fuzztime", "%ds" % seconds, pkg, "-test.fuzzcachedir=%s" % cache], env, seconds + SLACK)
    r.measured, r.execs = measure(out)
    r.corpus = len(files_in(cache))
    new = [f for f in files_in(saved) if f not in before]
    for f in new:  # the inputs that made it fail: out of the tree, into the crashes folder
        dst = crashes / folder
        dst.mkdir(parents=True, exist_ok=True)
        shutil.move(str(f), str(dst / f.name))
    if rc != 0:
        r.failure = "the target failed (exit status %d, %d new input(s) in %s):\n%s" % (rc, len(new), crashes / folder, tail(out))
    elif r.measured < MIN_SHARE * seconds:
        r.failure = "it measured %d s of the %d s asked (less than %d %%)" % (r.measured, seconds, int(MIN_SHARE * 100))
    return r


def tail(text, n=40):
    return "\n".join(text.rstrip("\n").splitlines()[-n:])


def write_junit(path, results, folders):
    suite = ET.Element("testsuite", name="fuzz", tests=str(len(results)), failures=str(sum(1 for r in results if not r.ok())),
                       time="%d" % sum(r.measured for r in results))
    for r, folder in zip(results, folders):
        case = ET.SubElement(suite, "testcase", name=r.name, classname=r.pkg, time="%d" % r.measured)
        props = ET.SubElement(case, "properties")
        for k, v in (("seconds_requested", r.requested), ("seconds_measured", r.measured), ("execs", r.execs), ("corpus_files", r.corpus)):
            ET.SubElement(props, "property", name=k, value=str(v))
        if not r.ok():
            msg = r.failure.splitlines()[0] if r.failure else "it measured %d s of the %d s asked" % (r.measured, r.requested)
            f = ET.SubElement(case, "failure", message=msg)
            f.text = r.failure
    root = ET.Element("testsuites")
    root.append(suite)
    ET.indent(root)
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    ET.ElementTree(root).write(path, encoding="utf-8", xml_declaration=True)


def main(argv):
    ap = argparse.ArgumentParser(description="fuzz every FuzzXxx of the module (see the top of this file)")
    ap.add_argument("--seconds", type=int, required=True, help="the seconds to fuzz in all, divided among the targets")
    ap.add_argument("--corpus", type=Path, required=True, help="a folder that outlives the run: DIR/<target>/ for each target")
    ap.add_argument("--crashes", type=Path, required=True, help="where the inputs that made a target fail are written: DIR/<target>/")
    ap.add_argument("--junit", type=Path, required=True, help="the JUnit XML file to write")
    ap.add_argument("--cache", type=Path, help="a folder that outlives the run but may be wiped at any time: the Go build cache and module cache go here, and nowhere else")
    a = ap.parse_args(argv)
    if a.seconds < 1:
        ap.error("--seconds must be 1 or more")

    base = go_env(a.cache)
    if a.cache is not None:
        a.cache.mkdir(parents=True, exist_ok=True)
    rc, listing = run(["go", "test", "-list", "^Fuzz", "./..."], base, 1800)
    if rc != 0:
        print("go test -list failed:\n" + tail(listing), file=sys.stderr)
        return 2
    targets = parse_targets(listing)
    if not targets:
        print("no fuzz targets found", file=sys.stderr)
        return 2
    folders = directory_names(targets)
    rc, out = run(["go", "mod", "download"], base, 1800)  # the last use of the network
    if rc != 0:
        print("go mod download failed:\n" + tail(out), file=sys.stderr)
        return 2
    env = dict(base)
    env["GOPROXY"] = "off"
    each = max(1, a.seconds // len(targets))
    results = []
    for t, folder in zip(targets, folders):
        t0 = time.monotonic()
        r = fuzz_one(t, folder, each, a.corpus, a.crashes, env)
        results.append(r)
        print("%-4s %s %s: %d of %d s, %d execs, %d corpus files (%.0f s of the clock)" %
              ("ok" if r.ok() else "FAIL", t[0], t[1], r.measured, r.requested, r.execs, r.corpus, time.monotonic() - t0), flush=True)
        if not r.ok() and r.failure:
            print(r.failure, file=sys.stderr, flush=True)
    write_junit(a.junit, results, folders)
    bad = [r for r in results if not r.ok()]
    print("%d targets, %d failed, %d s measured of %d s asked" % (len(results), len(bad), sum(r.measured for r in results), sum(r.requested for r in results)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
