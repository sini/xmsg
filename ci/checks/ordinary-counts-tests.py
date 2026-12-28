"""Controls for missing targets, ignored tests and incomplete ordinary-suite output."""
from pathlib import Path
import runpy
import unittest

MODULE = runpy.run_path(str(Path(__file__).with_name("ordinary-counts.py")))
CHECK = MODULE["check"]
STATIC = MODULE["check_static"]
EXPECTED = {"integration_targets": ["tests/example.rs"], "platforms": {
    "linux": {"passed": 2, "failed": 0, "ignored": 1, "summaries": 4}}}
CARGO = {"test": [{"path": "tests/example.rs"}]}
LOG = """     Running unittests src/lib.rs (target/debug/deps/lib)
test result: ok. 0 passed; 0 failed; 0 ignored;
     Running unittests src/main.rs (target/debug/deps/bin)
test result: ok. 0 passed; 0 failed; 0 ignored;
     Running tests/example.rs (target/debug/deps/example)
test result: ok. 2 passed; 0 failed; 1 ignored;
   Doc-tests xmsg
test result: ok. 0 passed; 0 failed; 0 ignored;
"""


class CountTests(unittest.TestCase):
    def test_complete(self):
        self.assertEqual(CHECK(EXPECTED, "linux", CARGO, LOG)["passed"], 2)

    def test_static(self):
        STATIC(EXPECTED, CARGO)

    def test_static_stale_summaries(self):
        stale = {**EXPECTED, "platforms": {"linux": {**EXPECTED["platforms"]["linux"], "summaries": 3}}}
        with self.assertRaisesRegex(ValueError, "expected summaries for linux: got 3, expected 4"):
            STATIC(stale, CARGO)

    def test_static_missing_target(self):
        with self.assertRaisesRegex(ValueError, "test target inventory mismatch"):
            STATIC(EXPECTED, {"test": []})

    def test_dropped_target(self):
        with self.assertRaisesRegex(ValueError, "test target inventory mismatch"):
            CHECK(EXPECTED, "linux", {"test": []}, LOG)

    def test_target_not_executed(self):
        with self.assertRaisesRegex(ValueError, "executed target inventory mismatch"):
            CHECK(EXPECTED, "linux", CARGO, LOG.replace("Running tests/example.rs", "Running tests/other.rs"))

    def test_wrong_pass_ignore_and_missing_summary(self):
        for wrong in (LOG.replace("2 passed", "1 passed"), LOG.replace("1 ignored", "0 ignored"),
                      LOG.rsplit("test result:", 1)[0]):
            with self.assertRaisesRegex(ValueError, "result counts mismatch"):
                CHECK(EXPECTED, "linux", CARGO, wrong)

    def test_derived_passed_and_stale_check(self):
        derived_expected = {
            "baseline": {
                "base": {"linux": 1, "darwin": 2},
                "additions": [
                    {"tests": 1, "desc": "shared addition"},
                    {"tests": 3, "desc": "darwin-only addition", "platforms": ["darwin"]},
                ],
            },
            "integration_targets": ["tests/example.rs"],
            "platforms": {
                "linux": {"failed": 0, "ignored": 1, "summaries": 4},
                "darwin": {"passed": 5, "failed": 0, "ignored": 1, "summaries": 4},
            },
        }
        self.assertEqual(CHECK(derived_expected, "linux", CARGO, LOG)["passed"], 2)
        stale_expected = {
            **derived_expected,
            "platforms": {
                **derived_expected["platforms"],
                "linux": {"passed": 99, "failed": 0, "ignored": 1, "summaries": 4},
            },
        }
        with self.assertRaisesRegex(ValueError, r"stale: got 99, expected 2"):
            CHECK(stale_expected, "linux", CARGO, LOG)


if __name__ == "__main__":
    unittest.main()
