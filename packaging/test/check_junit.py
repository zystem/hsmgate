"""Reads the JUnit XML files that the package tests wrote and fails when one is missing, not closed, empty, or has a failure.

The exit status of a test is its verdict, and this is the second look: a test that ended early with status 0 leaves no (or a short) result file.

usage: python3 packaging/test/check_junit.py FILE [FILE...]
"""
import sys
import xml.etree.ElementTree as ET


def check(path):
    try:
        root = ET.parse(path).getroot()
    except (OSError, ET.ParseError) as e:
        return "%s: cannot be read: %s" % (path, e)
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    cases = [c for s in suites for c in s.findall("testcase")]
    if not cases:
        return "%s: no test case in it" % path
    bad = [c.get("name") for c in cases if c.find("failure") is not None or c.find("error") is not None]
    if bad:
        return "%s: failed: %s" % (path, "; ".join(bad))
    print("%s: %d checks, all passed" % (path, len(cases)))
    return None


def main(paths):
    if not paths:
        print("no result file was given", file=sys.stderr)
        return 1
    problems = [p for p in map(check, paths) if p]
    for p in problems:
        print(p, file=sys.stderr)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
