"""Tier 2 Boundary & Corner Case E2E tests for F4: Timeout-Safe Shell Execution."""

from __future__ import annotations

import sys
import time
import unittest
import uuid

from tests.e2e.harness import ClusterConfig, MassCluster, inspect_linux_contracts


class TestTier2F4Shell(unittest.TestCase):
    """Boundary, negative, and corner cases for /node/action shell.exec."""

    cluster: MassCluster
    node_client: object

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t2-f4-node"))
        cls.cluster.start()
        cls.node_client = cls.cluster.create_node_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f4_shell_exec_empty_missing_or_non_string_command_400(self) -> None:
        for params in (
            {},
            {"command": ""},
            {"command": 123},
            {"command": "echo hi", "cwd": 456},
        ):
            with self.subTest(params=params):
                resp = self.node_client.post_action("shell.exec", params)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertFalse(data["ok"])
                self.assertEqual(data["exit_code"], -1)

    def test_f4_shell_exec_invalid_timeout_sec_returns_400(self) -> None:
        for bad_timeout in (0, -1, -60, "5", 1.5, False):
            with self.subTest(timeout_sec=bad_timeout):
                resp = self.node_client.post_action(
                    "shell.exec",
                    {"command": "echo ok", "timeout_sec": bad_timeout},
                )
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertFalse(data["ok"])
                self.assertEqual(data["exit_code"], -1)

    def test_f4_shell_exec_timeout_enforced_with_exit_code_124(self) -> None:
        t0 = time.monotonic()
        resp = self.node_client.post_action(
            "shell.exec",
            {
                "command": f'"{sys.executable}" -c "import time; time.sleep(20)"',
                "timeout_sec": 1,
            },
            timeout=15.0,
        )
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 8.0, f"Timed-out shell command took too long: {elapsed:.2f}s")
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], 124)
        self.assertTrue(data["data"]["timed_out"])
        self.assertIn("timed out", data["error"].lower())

    def test_f4_shell_exec_missing_cwd_returns_exit_code_minus_one(self) -> None:
        missing_cwd = str(self.cluster.sandbox_dir / f"missing_cwd_{uuid.uuid4().hex[:8]}")
        resp = self.node_client.post_action(
            "shell.exec",
            {"command": "echo should_not_run", "cwd": missing_cwd},
        )
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], -1)
        self.assertFalse(data["data"]["timed_out"])
        self.assertIn("does not exist", data["error"].lower())

    def test_f4_shell_exec_nonzero_exit_and_stderr_capture(self) -> None:
        marker = f"ERR_MARKER_{uuid.uuid4().hex[:8]}"
        cmd = (
            f'"{sys.executable}" -c "import sys; '
            f"sys.stderr.write('{marker}\\n'); sys.exit(42)\""
        )
        resp = self.node_client.post_action("shell.exec", {"command": cmd})
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], 42)
        self.assertFalse(data["data"]["timed_out"])
        self.assertIn(marker, data["data"]["stderr"])
        self.assertIn(marker, data["error"])
        self.assertIn(marker, data["output"])

    def test_f4_shell_exec_large_output_and_turkish_utf8_no_deadlock(self) -> None:
        # >80KB stdout + concurrent stderr + Turkish UTF-8 output without pipe deadlock
        py_code = (
            "import sys; "
            "sys.stdout.buffer.write(('MASSPORTAL_öüğşıçÖÜĞŞİÇ_' * 4000).encode('utf-8')); "
            "sys.stderr.buffer.write(('UYARI_çğıöşü_' * 500).encode('utf-8'))"
        )
        resp = self.node_client.post_action(
            "shell.exec",
            {
                "command": f'"{sys.executable}" -c "{py_code}"',
                "cwd": str(self.cluster.sandbox_dir),
                "timeout_sec": 20,
            },
            timeout=30.0,
        )
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertTrue(data["ok"], resp.text)
        self.assertEqual(data["exit_code"], 0)
        self.assertFalse(data["data"]["timed_out"])
        self.assertGreaterEqual(len(data["data"]["stdout"].encode("utf-8")), 80000)
        self.assertGreaterEqual(len(data["data"]["stdout"]), 80000)
        self.assertIn("öüğşıçÖÜĞŞİÇ", data["data"]["stdout"])
        self.assertIn("UYARI_çğıöşü", data["data"]["stderr"])

        linux_contracts = inspect_linux_contracts()
        self.assertTrue(linux_contracts["pc_control_has_posix_shell"])


if __name__ == "__main__":
    unittest.main()
