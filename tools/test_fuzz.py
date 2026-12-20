"""Tests of tools/fuzz.py: what it reads from the output of go, and the JUnit file it writes. Run: python3 -I tools/test_fuzz.py"""

import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fuzz  # noqa: E402

LISTING = """ok  \tgithub.com/zystem/hsmgate/cmd/apprun\t0.004s
FuzzReadSecret
ok  \tgithub.com/zystem/hsmgate/internal/backend\t0.005s
FuzzBlob
ok  \tgithub.com/zystem/hsmgate/internal/kmsops\t0.005s
FuzzBlob
FuzzTamper
ok  \tgithub.com/zystem/hsmgate/internal/scheme/ecies\t0.006s
"""


class Targets(unittest.TestCase):
    def test_names_belong_to_the_package_that_follows(self):
        got = fuzz.parse_targets(LISTING)
        self.assertEqual(got, [
            ("github.com/zystem/hsmgate/internal/backend", "FuzzReadSecret"),
            ("github.com/zystem/hsmgate/internal/kmsops", "FuzzBlob"),
            ("github.com/zystem/hsmgate/internal/scheme/ecies", "FuzzBlob"),
            ("github.com/zystem/hsmgate/internal/scheme/ecies", "FuzzTamper"),
        ])

    def test_two_packages_with_one_name_get_folders_of_their_own(self):
        got = fuzz.directory_names(fuzz.parse_targets(LISTING))
        self.assertEqual(got, ["FuzzReadSecret", "kmsops_FuzzBlob", "ecies_FuzzBlob", "FuzzTamper"])
        self.assertEqual(len(set(got)), len(got))

    def test_a_line_that_is_not_a_target_is_ignored(self):
        self.assertEqual(fuzz.parse_targets("FuzzOK\nnot a target\nFuzz bad\nok  \tp\t1s\n"), [("p", "FuzzOK")])


class Measure(unittest.TestCase):
    def test_the_elapsed_time_after_the_first_minute_has_minutes_and_hours(self):
        # Go prints "59s", then "1m3s" and "1m0s", then "1h2m3s": a pattern of seconds only measured 59 at most (found by the Buildbot session on 2026-12-20)
        for text, secs in (("59s", 59), ("1m3s", 63), ("3m0s", 180), ("1h2m3s", 3723), ("1h0m0s", 3600)):
            out = "fuzz: elapsed: %s, execs: 10 (1/sec), new interesting: 0 (total: 1)\n" % text
            self.assertEqual(fuzz.measure(out), (secs, 10), text)

    def test_the_last_elapsed_line_is_the_measure(self):
        out = ("fuzz: elapsed: 0s, gathering baseline coverage: 0/2 completed\n"
               "fuzz: elapsed: 3s, execs: 1276512 (425390/sec), new interesting: 4 (total: 6)\n"
               "fuzz: elapsed: 4s, execs: 1300000 (0/sec), new interesting: 4 (total: 6)\nPASS\n")
        self.assertEqual(fuzz.measure(out), (4, 1300000))

    def test_no_line_is_no_seconds(self):
        self.assertEqual(fuzz.measure("--- FAIL: FuzzX\nbuild failed\n"), (0, 0))


class Verdict(unittest.TestCase):
    def result(self, requested, measured, failure=""):
        r = fuzz.Result("p", "FuzzX")
        r.requested, r.measured, r.failure = requested, measured, failure
        return r

    def test_ninety_percent_passes_and_less_fails(self):
        self.assertTrue(self.result(100, 90).ok())
        self.assertFalse(self.result(100, 89).ok())

    def test_a_failure_fails_whatever_was_measured(self):
        self.assertFalse(self.result(10, 10, "crash").ok())


class Junit(unittest.TestCase):
    def test_one_case_for_each_target_with_its_properties(self):
        ok, bad = fuzz.Result("p", "FuzzA"), fuzz.Result("q", "FuzzB")
        ok.requested, ok.measured, ok.execs, ok.corpus = 10, 10, 500, 7
        bad.requested, bad.measured, bad.failure = 10, 2, "the target failed\nmore"
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "sub" / "r.xml"
            fuzz.write_junit(path, [ok, bad], ["FuzzA", "FuzzB"])
            root = ET.parse(path).getroot()
        suite = root.find("testsuite")
        self.assertEqual((suite.get("tests"), suite.get("failures")), ("2", "1"))
        cases = suite.findall("testcase")
        self.assertEqual([c.get("name") for c in cases], ["FuzzA", "FuzzB"])
        props = {p.get("name"): p.get("value") for p in cases[0].iter("property")}
        self.assertEqual(props, {"seconds_requested": "10", "seconds_measured": "10", "execs": "500", "corpus_files": "7"})
        self.assertIsNone(cases[0].find("failure"))
        self.assertEqual(cases[1].find("failure").get("message"), "the target failed")


class GoEnv(unittest.TestCase):
    def test_without_a_cache_the_caches_are_the_users(self):
        env = fuzz.go_env(None)
        self.assertEqual(env.get("GOCACHE"), __import__("os").environ.get("GOCACHE"))
        self.assertNotIn("-modcacherw", env.get("GOFLAGS", ""))

    def test_with_a_cache_both_caches_are_under_it(self):
        cache = Path("/some/cache")
        env = fuzz.go_env(cache)
        self.assertEqual(env["GOCACHE"], "/some/cache/go-build")
        self.assertEqual(env["GOMODCACHE"], "/some/cache/go-mod")
        self.assertIn("-modcacherw", env["GOFLAGS"].split())


class Corpus(unittest.TestCase):
    def test_an_empty_corpus_is_seeded_and_a_kept_one_is_not(self):
        with tempfile.TemporaryDirectory() as d:
            pkg, corpus = Path(d) / "pkg", Path(d) / "corpus"
            seeds = pkg / "testdata" / "fuzz" / "FuzzX"
            seeds.mkdir(parents=True)
            (seeds / "a").write_text("seed a")
            corpus.mkdir()
            fuzz.seed(pkg, "FuzzX", corpus)
            self.assertEqual([p.name for p in fuzz.files_in(corpus)], ["a"])
            (seeds / "b").write_text("seed b")
            fuzz.seed(pkg, "FuzzX", corpus)  # not empty: left alone
            self.assertEqual([p.name for p in fuzz.files_in(corpus)], ["a"])


if __name__ == "__main__":
    unittest.main()
