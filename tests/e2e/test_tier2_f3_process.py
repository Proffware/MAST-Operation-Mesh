"""Tier 2 Boundary & Corner Case E2E tests for F3: Process & App Control (Win & Linux)."""

from __future__ import annotations

import subprocess
import sys
import time
import unittest
import uuid

from tests.e2e.harness import ClusterConfig, MassCluster, inspect_linux_contracts, is_pid_alive, kill_pid_tree


class TestTier2F3Process(unittest.TestCase):
    """Boundary, negative, and corner cases for /node/action process.* actions."""

    cluster: MassCluster
    node_client: object

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t2-f3-node"))
        cls.cluster.start()
        cls.node_client = cls.cluster.create_node_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f3_process_list_filter_miss_and_bad_filter_type(self) -> None:
        miss = f"__NO_SUCH_MASS_PROC_{uuid.uuid4().hex[:8]}__"
        resp = self.node_client.post_action("process.list", {"filter": miss})
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertTrue(data["ok"])
        self.assertEqual(data["exit_code"], 0)
        self.assertEqual(data["data"]["count"], 0)
        self.assertEqual(data["data"]["processes"], [])

        bad_resp = self.node_client.post_action("process.list", {"filter": 12345})
        self.assertEqual(bad_resp.status, 400, bad_resp.text)
        self.assertFalse(bad_resp.require_json()["ok"])

    def test_f3_process_launch_invalid_params_return_400(self) -> None:
        bad_cases = [
            {},
            {"command": ""},
            {"command": 123},
            {"command": sys.executable, "cwd": 456},
            {"command": sys.executable, "args": "not-an-array"},
            {"command": sys.executable, "args": ["-c", 123]},
        ]
        for params in bad_cases:
            with self.subTest(params=params):
                resp = self.node_client.post_action("process.launch", params)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertFalse(data["ok"])
                self.assertEqual(data["exit_code"], -1)

    def test_f3_process_launch_nonexistent_exe_and_missing_cwd(self) -> None:
        missing_exe = f"__nonexistent_mass_exe_{uuid.uuid4().hex[:8]}__.exe"
        resp_exe = self.node_client.post_action("process.launch", {"command": missing_exe})
        self.assertEqual(resp_exe.status, 200, resp_exe.text)
        exe_json = resp_exe.require_json()
        self.assertFalse(exe_json["ok"])
        self.assertEqual(exe_json["exit_code"], 1)
        self.assertTrue(exe_json["error"])

        missing_cwd = str(self.cluster.sandbox_dir / f"no_cwd_{uuid.uuid4().hex[:6]}")
        resp_cwd = self.node_client.post_action(
            "process.launch",
            {"command": sys.executable, "args": ["-c", "pass"], "cwd": missing_cwd},
        )
        self.assertEqual(resp_cwd.status, 200, resp_cwd.text)
        cwd_json = resp_cwd.require_json()
        self.assertFalse(cwd_json["ok"])
        self.assertEqual(cwd_json["exit_code"], 1)

    def test_f3_process_launch_kill_and_rekill_dead_pid(self) -> None:
        launched_pid: int | None = None
        try:
            launch_resp = self.node_client.post_action(
                "process.launch",
                {
                    "command": sys.executable,
                    "args": ["-c", "import time; time.sleep(30)"],
                },
            )
            self.assertEqual(launch_resp.status, 200, launch_resp.text)
            launch_json = launch_resp.require_json()
            self.assertTrue(launch_json["ok"], launch_resp.text)
            launched_pid = int(launch_json["data"]["pid"])
            self.assertGreater(launched_pid, 0)
            self.assertTrue(is_pid_alive(launched_pid))

            list_resp = self.node_client.post_action("process.list", {"filter": "python"})
            self.assertEqual(list_resp.status, 200, list_resp.text)
            pids_found = [int(p["pid"]) for p in list_resp.require_json()["data"]["processes"]]
            self.assertIn(launched_pid, pids_found)

            kill_resp = self.node_client.post_action(
                "process.kill",
                {"pid": launched_pid, "force": True},
            )
            self.assertEqual(kill_resp.status, 200, kill_resp.text)
            kill_json = kill_resp.require_json()
            self.assertTrue(kill_json["ok"], kill_resp.text)
            self.assertIn(launched_pid, kill_json["data"]["killed_pids"])

            deadline = time.monotonic() + 3.0
            while time.monotonic() < deadline and is_pid_alive(launched_pid):
                time.sleep(0.05)
            self.assertFalse(is_pid_alive(launched_pid))

            rekill_resp = self.node_client.post_action(
                "process.kill",
                {"pid": launched_pid, "force": True},
            )
            self.assertEqual(rekill_resp.status, 200, rekill_resp.text)
            rekill_json = rekill_resp.require_json()
            self.assertFalse(rekill_json["ok"])
            self.assertEqual(rekill_json["exit_code"], 1)
            self.assertEqual(rekill_json["data"]["killed_pids"], [])
        finally:
            if launched_pid is not None and is_pid_alive(launched_pid):
                kill_pid_tree(launched_pid)

    def test_f3_process_kill_invalid_params_400_and_unknown_name_200(self) -> None:
        bad_cases = [
            {},
            {"pid": 0},
            {"pid": -10},
            {"pid": 5_000_000_000},
            {"pid": "1234"},
            {"name": ""},
            {"name": 999},
            {"name": "notepad.exe", "force": "true"},
        ]
        for params in bad_cases:
            with self.subTest(params=params):
                resp = self.node_client.post_action("process.kill", params)
                self.assertEqual(resp.status, 400, resp.text)
                self.assertFalse(resp.require_json()["ok"])
                self.assertEqual(resp.require_json()["exit_code"], -1)

        unknown_resp = self.node_client.post_action(
            "process.kill",
            {"name": f"__no_such_proc_{uuid.uuid4().hex[:8]}.exe"},
        )
        self.assertEqual(unknown_resp.status, 200, unknown_resp.text)
        unk_json = unknown_resp.require_json()
        self.assertFalse(unk_json["ok"])
        self.assertEqual(unk_json["exit_code"], 1)
        self.assertEqual(unk_json["data"]["killed_pids"], [])

    def test_f3_process_kill_protected_pid_and_force_false_gui_refusal_then_force_true(self) -> None:
        # 1. Protected PID=1 and self node PID refused
        for protected_pid in (1, self.cluster.pids["node"]):
            assert protected_pid is not None
            resp = self.node_client.post_action(
                "process.kill",
                {"pid": protected_pid, "force": True},
            )
            self.assertEqual(resp.status, 200, resp.text)
            p_json = resp.require_json()
            self.assertFalse(p_json["ok"])
            self.assertEqual(p_json["exit_code"], 1)
            self.assertIn("Refusing", p_json["error"])
            self.assertEqual(p_json["data"]["killed_pids"], [])

        self.assertTrue(self.cluster.is_running()["node"])

        # 2. GUI window that ignores WM_CLOSE refuses force=false, then terminates on force=true
        stub_title = f"MASS_STUBBORN_WIN_{uuid.uuid4().hex[:8]}"
        stub_script = (
            "import sys, tkinter as tk\n"
            "root = tk.Tk()\n"
            "root.title(sys.argv[1])\n"
            "root.geometry('240x120+40+40')\n"
            "root.protocol('WM_DELETE_WINDOW', lambda: None)\n"
            "root.update()\n"
            "root.mainloop()\n"
        )
        proc = subprocess.Popen(
            [sys.executable, "-c", stub_script, stub_title],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 10.0
            visible = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    self.fail(f"Stubborn GUI process exited prematurely with {proc.returncode}")
                w_resp = self.node_client.post_action("windows.list", {"filter": stub_title})
                if w_resp.status == 200 and w_resp.require_json()["data"]["count"] >= 1:
                    visible = True
                    break
                time.sleep(0.1)
            self.assertTrue(visible, "Stubborn GUI window did not become visible in time")

            graceful = self.node_client.post_action(
                "process.kill",
                {"pid": proc.pid, "force": False},
            )
            self.assertEqual(graceful.status, 200, graceful.text)
            g_json = graceful.require_json()
            self.assertFalse(g_json["ok"])
            self.assertEqual(g_json["exit_code"], 1)
            self.assertIn("retry with force: true", g_json["error"])
            self.assertTrue(is_pid_alive(proc.pid))

            forced = self.node_client.post_action(
                "process.kill",
                {"pid": proc.pid, "force": True},
            )
            self.assertEqual(forced.status, 200, forced.text)
            f_json = forced.require_json()
            self.assertTrue(f_json["ok"], forced.text)
            self.assertIn(proc.pid, f_json["data"]["killed_pids"])

            end_deadline = time.monotonic() + 3.0
            while time.monotonic() < end_deadline and is_pid_alive(proc.pid):
                time.sleep(0.05)
            self.assertFalse(is_pid_alive(proc.pid))
        finally:
            if proc.poll() is None:
                kill_pid_tree(proc.pid)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                pass

        linux_contracts = inspect_linux_contracts()
        self.assertTrue(linux_contracts["has_posix_proc"])


if __name__ == "__main__":
    unittest.main()
