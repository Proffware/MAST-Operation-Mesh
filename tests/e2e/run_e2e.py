"""CLI runner for the MASSPORTAL E2E test suite (zero external runner deps)."""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import unittest
from pathlib import Path
from typing import Any


def _ensure_interpreter() -> None:
    if sys.version_info < (3, 11):
        sys.stderr.write(
            f"[ERROR] MASSPORTAL E2E runner requires Python >= 3.11, got {sys.version.split()[0]} "
            f"({sys.executable}). Use `python` or `py -3.12`.\n"
        )
        sys.exit(2)
    try:
        import cryptography  # noqa: F401
    except ImportError:
        sys.stderr.write(
            f"[ERROR] Missing `cryptography` package in {sys.executable}. "
            "Use `python` or `py -3.12` where cryptography is pre-installed.\n"
        )
        sys.exit(2)


_ensure_interpreter()

E2E_DIR = Path(__file__).resolve().parent
REPO_ROOT = E2E_DIR.parents[1]

TIER_PATTERNS: dict[str, str] = {
    "self": "test_harness_self.py",
    "1": "test_tier1_*.py",
    "2": "test_tier2_*.py",
    "3": "test_tier3_*.py",
    "4": "test_tier4_*.py",
}


def _iter_tests(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _iter_tests(item)
        else:
            yield item


def _filter_suite(suite: unittest.TestSuite, substring: str | None) -> unittest.TestSuite:
    if not substring:
        return suite
    needle = substring.lower()
    filtered = unittest.TestSuite()
    for test in _iter_tests(suite):
        if needle in test.id().lower():
            filtered.addTest(test)
    return filtered


class _TrackingResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.passed_tests: list[str] = []

    def addSuccess(self, test):
        super().addSuccess(test)
        self.passed_tests.append(test.id())


class _TrackingRunner(unittest.TextTestRunner):
    resultclass = _TrackingResult


def _run_single_tier(
    tier_name: str,
    pattern: str,
    verbosity: int,
    substring_filter: str | None,
) -> dict[str, Any]:
    loader = unittest.TestLoader()
    discovered = loader.discover(
        start_dir=str(E2E_DIR),
        pattern=pattern,
        top_level_dir=str(REPO_ROOT),
    )
    suite = _filter_suite(discovered, substring_filter)
    test_count = suite.countTestCases()

    t0 = time.monotonic()
    if test_count == 0:
        duration = round(time.monotonic() - t0, 3)
        summary = {
            "tier": tier_name,
            "pattern": pattern,
            "ran": 0,
            "passed": 0,
            "failed": 0,
            "errors": 0,
            "skipped": 0,
            "duration_sec": duration,
            "status": "NO_TESTS",
            "failures": [],
            "error_details": [],
        }
        print(
            f"[E2E] tier={tier_name} ran=0 passed=0 failed=0 errors=0 skipped=0 "
            f"duration_sec={duration} status=NO_TESTS"
        )
        return summary

    runner = _TrackingRunner(stream=sys.stdout, verbosity=verbosity, descriptions=True)
    result = runner.run(suite)
    duration = round(time.monotonic() - t0, 3)

    ran = result.testsRun
    failed = len(result.failures)
    errors = len(result.errors)
    skipped = len(result.skipped)
    passed = len(getattr(result, "passed_tests", []))
    status = "PASS" if (ran > 0 and failed == 0 and errors == 0 and skipped == 0) else "FAIL"

    summary = {
        "tier": tier_name,
        "pattern": pattern,
        "ran": ran,
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "skipped": skipped,
        "duration_sec": duration,
        "status": status,
        "failures": [{"test": t.id(), "traceback": tb} for t, tb in result.failures],
        "error_details": [{"test": t.id(), "traceback": tb} for t, tb in result.errors],
    }
    print(
        f"[E2E] tier={tier_name} ran={ran} passed={passed} failed={failed} "
        f"errors={errors} skipped={skipped} duration_sec={duration} status={status}"
    )
    return summary


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run MASSPORTAL E2E tests by tier with isolated ephemeral clusters."
    )
    parser.add_argument(
        "--tier",
        choices=["1", "2", "3", "4", "all", "self"],
        default=None,
        help="Test tier to run (1, 2, 3, 4, all, or self).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run harness self-tests (test_harness_self.py).",
    )
    parser.add_argument("--base-url", default=None, help="Override Portal HTTPS base URL.")
    parser.add_argument("--node-url", default=None, help="Override Node mTLS base URL.")
    parser.add_argument("--bin-dir", default=None, help="Override MASSPORTAL backend binary directory.")
    parser.add_argument("--json-report", default=None, help="Write structured JSON test report to PATH.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose unittest output.")
    parser.add_argument("-k", "--pattern", default=None, help="Substring filter on test ID.")
    args = parser.parse_args(argv)

    if args.self_test and args.tier not in (None, "self"):
        parser.error("--self-test cannot be combined with --tier " + str(args.tier))
    if not args.self_test and args.tier is None:
        parser.error("One of --tier {1,2,3,4,all,self} or --self-test is required.")
    return args


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    args = parse_args(argv)

    if args.base_url:
        os.environ["MASS_E2E_BASE_URL"] = args.base_url
    if args.node_url:
        os.environ["MASS_E2E_NODE_URL"] = args.node_url
    if args.bin_dir:
        os.environ["MASS_E2E_BIN_DIR"] = args.bin_dir

    if str(REPO_ROOT) not in sys.path:
        sys.path.insert(0, str(REPO_ROOT))

    requested_tiers = ["self"] if (args.self_test or args.tier == "self") else (
        ["1", "2", "3", "4"] if args.tier == "all" else [args.tier]
    )

    verbosity = 2 if args.verbose else 1
    t_all = time.monotonic()
    tier_results: list[dict[str, Any]] = []

    for t in requested_tiers:
        tier_results.append(
            _run_single_tier(
                tier_name=t,
                pattern=TIER_PATTERNS[t],
                verbosity=verbosity,
                substring_filter=args.pattern,
            )
        )

    total_duration = round(time.monotonic() - t_all, 3)
    total_ran = sum(r["ran"] for r in tier_results)
    total_passed = sum(r["passed"] for r in tier_results)
    total_failed = sum(r["failed"] for r in tier_results)
    total_errors = sum(r["errors"] for r in tier_results)
    total_skipped = sum(r["skipped"] for r in tier_results)
    has_empty_tier = any(r["ran"] == 0 for r in tier_results)

    if total_failed > 0 or total_errors > 0 or total_skipped > 0:
        overall_status = "FAIL"
        exit_code = 1
    elif total_ran == 0 or has_empty_tier:
        overall_status = "NO_TESTS"
        exit_code = 2
    else:
        overall_status = "PASS"
        exit_code = 0

    report = {
        "requested_tier": "self" if (args.self_test or args.tier == "self") else args.tier,
        "overall": {
            "tier": "self" if (args.self_test or args.tier == "self") else args.tier,
            "ran": total_ran,
            "passed": total_passed,
            "failed": total_failed,
            "errors": total_errors,
            "skipped": total_skipped,
            "duration_sec": total_duration,
            "status": overall_status,
            "exit_code": exit_code,
        },
        "tiers": tier_results,
    }

    print(
        f"[E2E-SUMMARY] tier={report['overall']['tier']} ran={total_ran} "
        f"passed={total_passed} failed={total_failed} errors={total_errors} "
        f"skipped={total_skipped} duration_sec={total_duration} status={overall_status}"
    )

    if args.json_report:
        report_path = Path(args.json_report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
