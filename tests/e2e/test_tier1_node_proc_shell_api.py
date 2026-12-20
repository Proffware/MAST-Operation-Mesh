"""Tier 1 Feature Coverage E2E tests for F3 (Process Control), F4 (Shell Exec), and F5 (Node mTLS API)."""

from __future__ import annotations

import base64
import hashlib
import shutil
import sys
import time
import unittest
import uuid
from pathlib import Path
from typing import Any

from tests.e2e.harness import (
    ClusterConfig,
    MassCluster,
    WindowFixture,
    create_unicode_sandbox,
    inspect_linux_contracts,
    is_pid_alive,
    kill_pid_tree,
)

EXPECTED_ENVELOPE_KEYS = frozenset(
    {"ok", "exit_code", "action", "platform", "summary", "output", "error", "data"}
)


def _assert_action_envelope(
    tc: unittest.TestCase,
    resp: Any,
    expected_action: str,
    *,
    expected_ok: bool = True,
    expected_exit: int | None = 0,
) -> dict[str, Any]:
    tc.assertEqual(resp.status, 200, f"Expected HTTP 200 for {expected_action}, got {resp.status}: {resp.text}")
    body = resp.require_json()
    tc.assertIsInstance(body, dict)
    tc.assertEqual(set(body.keys()), EXPECTED_ENVELOPE_KEYS)
    tc.assertEqual(body["action"], expected_action)
    tc.assertEqual(body["ok"], expected_ok, f"Unexpected ok={body['ok']} error={body['error']!r}")
    if expected_exit is not None:
        tc.assertEqual(body["exit_code"], expected_exit, f"Unexpected exit_code: {body}")
    tc.assertIn(body["platform"], ("windows", "linux"))
    tc.assertIsInstance(body["summary"], str)
    tc.assertIsInstance(body["output"], str)
    tc.assertIsInstance(body["error"], str)
    tc.assertIsInstance(body["data"], dict)
    return body


class TestTier1F3ProcessAndAppControl(unittest.TestCase):
    """Tier 1 Feature Coverage for F3: Process & App Control."""

    cluster: MassCluster
    node_client: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-proc", node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        portal = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(portal, timeout=15.0)
        cls.node_client = cls.cluster.create_node_client()

    def test_f3_01_process_list_all_and_filter_finds_node(self) -> None:
        all_resp = _assert_action_envelope(
            self, self.node_client.post_action("process.list", {}), "process.list"
        )
        all_data = all_resp["data"]
        self.assertGreater(all_data["count"], 0)
        self.assertEqual(len(all_data["processes"]), all_data["count"])
        sample = all_data["processes"][0]
        self.assertEqual(set(sample.keys()), {"pid", "name", "cmdline"})

        filt_resp = _assert_action_envelope(
            self, self.node_client.post_action("process.list", {"filter": "mass_node"}), "process.list"
        )
        filt_procs = filt_resp["data"]["processes"]
        self.assertTrue(
            any(int(p["pid"]) == self.cluster.pids["node"] for p in filt_procs),
            f"Expected node PID {self.cluster.pids['node']} in filtered process list: {filt_procs}",
        )

    def test_f3_02_process_launch_detached_with_args_and_cwd(self) -> None:
        work_dir = self.cluster.sandbox_dir / f"proc_cwd_{uuid.uuid4().hex[:6]}"
        work_dir.mkdir(parents=True, exist_ok=True)
        launched_pid: int | None = None
        try:
            resp = self.node_client.post_action(
                "process.launch",
                {
                    "command": sys.executable,
                    "args": ["-c", "import os, time; open('launched.txt', 'w').write(os.getcwd()); time.sleep(30)"],
                    "cwd": str(work_dir),
                },
            )
            body = _assert_action_envelope(self, resp, "process.launch")
            launched_pid = int(body["data"]["pid"])
            self.assertGreater(launched_pid, 0)
            self.assertEqual(body["data"]["command"], sys.executable)
            self.assertTrue(is_pid_alive(launched_pid))

            plist = _assert_action_envelope(
                self, self.node_client.post_action("process.list", {}), "process.list"
            )["data"]["processes"]
            self.assertTrue(any(int(p["pid"]) == launched_pid for p in plist))

            deadline = time.monotonic() + 3.0
            marker = work_dir / "launched.txt"
            while time.monotonic() < deadline and not marker.is_file():
                time.sleep(0.1)
            self.assertTrue(marker.is_file(), "Detached process did not execute in expected cwd")
            self.assertEqual(Path(marker.read_text(encoding="utf-8").strip()).resolve(), work_dir.resolve())
        finally:
            if launched_pid is not None and is_pid_alive(launched_pid):
                self.node_client.post_action("process.kill", {"pid": launched_pid, "force": True})
                if is_pid_alive(launched_pid):
                    kill_pid_tree(launched_pid)

    def test_f3_03_process_kill_by_pid_force_true(self) -> None:
        launched_pid: int | None = None
        try:
            launch_body = _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "process.launch",
                    {"command": sys.executable, "args": ["-c", "import time; time.sleep(30)"]},
                ),
                "process.launch",
            )
            launched_pid = int(launch_body["data"]["pid"])
            self.assertTrue(is_pid_alive(launched_pid))

            kill_body = _assert_action_envelope(
                self,
                self.node_client.post_action("process.kill", {"pid": launched_pid, "force": True}),
                "process.kill",
            )
            self.assertIn(launched_pid, kill_body["data"]["killed_pids"])
            self.assertTrue(kill_body["data"]["force"])

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and is_pid_alive(launched_pid):
                time.sleep(0.1)
            self.assertFalse(is_pid_alive(launched_pid))
        finally:
            if launched_pid is not None and is_pid_alive(launched_pid):
                kill_pid_tree(launched_pid)

    def test_f3_04_process_kill_graceful_gui_window_force_false(self) -> None:
        title = f"MASS_T1_PKILL_{uuid.uuid4().hex[:8]}"
        with WindowFixture(title=title, geometry="300x180+120+120") as wf:
            self.assertIsNotNone(wf.pid)
            self.assertTrue(is_pid_alive(wf.pid))

            kill_body = _assert_action_envelope(
                self,
                self.node_client.post_action("process.kill", {"pid": wf.pid, "force": False}),
                "process.kill",
            )
            self.assertIn(wf.pid, kill_body["data"]["killed_pids"])
            self.assertFalse(kill_body["data"]["force"])

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and is_pid_alive(wf.pid):
                time.sleep(0.1)
            self.assertFalse(is_pid_alive(wf.pid))

    def test_f3_05_process_kill_by_name_terminates_isolated_target(self) -> None:
        if sys.platform == "win32":
            target_cmd = shutil.which("ping.exe") or "ping.exe"
            target_args = ["-n", "30", "127.0.0.1"]
            target_name = "ping.exe"
            match_names = {"ping.exe", "ping"}
            filter_needle = "ping"
        else:
            target_cmd = "sleep"
            target_args = ["30"]
            target_name = "sleep"
            match_names = {"sleep"}
            filter_needle = "sleep"

        pre = _assert_action_envelope(
            self,
            self.node_client.post_action("process.list", {"filter": filter_needle}),
            "process.list",
        )["data"]
        pre_targets = [p for p in pre["processes"] if p["name"].lower() in match_names]
        self.assertEqual(
            len(pre_targets),
            0,
            f"Unexpected pre-existing {target_name} processes on host; refusing unsafe kill by name: {pre_targets}",
        )

        launched_pid: int | None = None
        try:
            launch_body = _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "process.launch",
                    {"command": target_cmd, "args": target_args},
                ),
                "process.launch",
            )
            launched_pid = int(launch_body["data"]["pid"])
            self.assertTrue(is_pid_alive(launched_pid))

            kill_body = _assert_action_envelope(
                self,
                self.node_client.post_action("process.kill", {"name": target_name, "force": True}),
                "process.kill",
            )
            self.assertIn(launched_pid, kill_body["data"]["killed_pids"])
            self.assertTrue(kill_body["data"]["force"])

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and is_pid_alive(launched_pid):
                time.sleep(0.1)
            self.assertFalse(is_pid_alive(launched_pid))
        finally:
            if launched_pid is not None and is_pid_alive(launched_pid):
                kill_pid_tree(launched_pid)


class TestTier1F4TimeoutSafeShellExecution(unittest.TestCase):
    """Tier 1 Feature Coverage for F4: Timeout-Safe Shell Execution."""

    cluster: MassCluster
    node_client: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-shell", node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        portal = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(portal, timeout=15.0)
        cls.node_client = cls.cluster.create_node_client()

    def test_f4_01_shell_exec_exit_zero_and_stdout(self) -> None:
        body = _assert_action_envelope(
            self,
            self.node_client.post_action("shell.exec", {"command": "echo MASS_T1_SHELL_OK"}),
            "shell.exec",
            expected_ok=True,
            expected_exit=0,
        )
        data = body["data"]
        self.assertFalse(data["timed_out"])
        self.assertEqual(data["exit_code"], 0)
        self.assertIn("MASS_T1_SHELL_OK", data["stdout"])
        self.assertIn("MASS_T1_SHELL_OK", body["output"])

    def test_f4_02_shell_exec_nonzero_exit_and_stderr_capture(self) -> None:
        cmd = "echo MASS_ERR_LINE 1>&2 & exit 7" if sys.platform == "win32" else "echo MASS_ERR_LINE 1>&2; exit 7"
        body = _assert_action_envelope(
            self,
            self.node_client.post_action("shell.exec", {"command": cmd}),
            "shell.exec",
            expected_ok=False,
            expected_exit=7,
        )
        data = body["data"]
        self.assertEqual(data["exit_code"], 7)
        self.assertFalse(data["timed_out"])
        self.assertIn("MASS_ERR_LINE", data["stderr"])

    def test_f4_03_shell_exec_cwd_override_unicode_and_turkish_utf8_output(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            cmd = "cd & dir /b örnek_veri.txt" if sys.platform == "win32" else "pwd && ls -1 örnek_veri.txt"
            body = _assert_action_envelope(
                self,
                self.node_client.post_action("shell.exec", {"command": cmd, "cwd": str(sb.quote_dir)}),
                "shell.exec",
                expected_ok=True,
                expected_exit=0,
            )
            data = body["data"]
            self.assertEqual(Path(data["cwd"]).resolve(), sb.quote_dir.resolve())
            self.assertIn("örnek_veri.txt", data["stdout"])

    def test_f4_04_shell_exec_multiline_script_execution(self) -> None:
        body = _assert_action_envelope(
            self,
            self.node_client.post_action(
                "shell.exec", {"command": "echo FIRST_LINE\necho SECOND_LINE", "timeout_sec": 10}
            ),
            "shell.exec",
            expected_ok=True,
            expected_exit=0,
        )
        self.assertIn("FIRST_LINE", body["data"]["stdout"])
        self.assertIn("SECOND_LINE", body["data"]["stdout"])

    def test_f4_05_shell_exec_timeout_enforcement_kills_job(self) -> None:
        cmd = "ping -n 15 127.0.0.1 >nul" if sys.platform == "win32" else "sleep 15"
        t0 = time.monotonic()
        body = _assert_action_envelope(
            self,
            self.node_client.post_action("shell.exec", {"command": cmd, "timeout_sec": 1}),
            "shell.exec",
            expected_ok=False,
            expected_exit=124,
        )
        elapsed = time.monotonic() - t0
        self.assertTrue(body["data"]["timed_out"])
        self.assertLess(elapsed, 8.0)


class TestTier1F5NodeActionMtlsApi(unittest.TestCase):
    """Tier 1 Feature Coverage for F5: Node Action mTLS API & Backwards Compatibility."""

    cluster: MassCluster
    portal_client: Any
    node_client: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-f5", node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        cls.portal_client = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(cls.portal_client, timeout=15.0)
        cls.node_client = cls.cluster.create_node_client()

    def test_f5_01_node_action_envelope_schema_across_all_4_domains(self) -> None:
        expected_platform = "windows" if sys.platform == "win32" else "linux"
        cases = [
            ("windows.list", {}),
            ("files.stat", {"path": str(self.cluster.sandbox_dir)}),
            ("process.list", {}),
            ("shell.exec", {"command": "echo F5_OK"}),
        ]
        for action, params in cases:
            resp = self.node_client.post_action(action, params)
            body = _assert_action_envelope(self, resp, action, expected_ok=True, expected_exit=0)
            self.assertEqual(body["platform"], expected_platform)
            self.assertEqual(body["error"], "")
            self.assertTrue(bool(body["summary"]))

    def test_f5_02_node_mtls_enforces_client_certificate(self) -> None:
        rejected, detail = self.node_client.probe_without_client_cert()
        self.assertTrue(rejected, f"Expected mTLS rejection without client certificate, got: {detail}")

    def test_f5_03_node_exec_legacy_endpoint_backwards_compatible(self) -> None:
        resp = self.node_client.exec("echo LEGACY_EXEC_OK")
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertFalse(data["requires_password"])
        self.assertEqual(data["exit_code"], 0)
        self.assertIn("LEGACY_EXEC_OK", data["output"])
        self.assertTrue(bool(data.get("cwd")))

    def test_f5_04_node_files_write_read_legacy_endpoints_backwards_compatible(self) -> None:
        target = self.cluster.sandbox_dir / "legacy_roundtrip.bin"
        payload = b"MASS_LEGACY_\x00_" + "öüğ".encode("utf-8")
        expected_sha = hashlib.sha256(payload).hexdigest()

        w_resp = self.node_client.files_write(str(target), payload)
        self.assertEqual(w_resp.status, 200, w_resp.text)
        w_json = w_resp.require_json()
        self.assertEqual(w_json.get("status"), "written")
        self.assertEqual(w_json.get("sha256"), expected_sha)

        r_resp = self.node_client.files_read(str(target))
        self.assertEqual(r_resp.status, 200, r_resp.text)
        r_json = r_resp.require_json()
        self.assertEqual(r_json.get("sha256"), expected_sha)
        self.assertEqual(base64.b64decode(r_json["content_b64"]), payload)

    def test_f5_05_master_console_exec_forwards_over_mtls_to_node(self) -> None:
        resp = self.portal_client.console_exec(self.cluster.config.node_id, "echo MASTER_NODE_MTLS_OK")
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertFalse(data["requires_password"])
        self.assertEqual(data["exit_code"], 0)
        self.assertIn("MASTER_NODE_MTLS_OK", data["output"])

    def test_f5_06_node_action_linux_contract_parity(self) -> None:
        info = inspect_linux_contracts()
        self.assertTrue(info["has_std_filesystem"])
        self.assertTrue(info["has_posix_proc"])
        self.assertTrue(info["pc_control_has_posix_shell"])
        self.assertTrue(info["has_linux_ifdef"])


if __name__ == "__main__":
    unittest.main()
