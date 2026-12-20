"""Tier 1 Feature Coverage E2E tests for F1 (Window Management) and F2 (File System Operations)."""

from __future__ import annotations

import base64
import sys
import time
import unittest
import uuid
from typing import Any

from tests.e2e.harness import (
    ClusterConfig,
    MassCluster,
    WindowFixture,
    create_unicode_sandbox,
    inspect_linux_contracts,
    is_pid_alive,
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
    expected_exit: int = 0,
) -> dict[str, Any]:
    tc.assertEqual(resp.status, 200, f"Expected HTTP 200 for {expected_action}, got {resp.status}: {resp.text}")
    body = resp.require_json()
    tc.assertIsInstance(body, dict)
    tc.assertEqual(set(body.keys()), EXPECTED_ENVELOPE_KEYS)
    tc.assertEqual(body["action"], expected_action)
    tc.assertEqual(body["ok"], expected_ok, f"Unexpected ok={body['ok']} error={body['error']!r}")
    tc.assertEqual(body["exit_code"], expected_exit, f"Unexpected exit_code: {body}")
    tc.assertIn(body["platform"], ("windows", "linux"))
    tc.assertIsInstance(body["summary"], str)
    tc.assertIsInstance(body["output"], str)
    tc.assertIsInstance(body["error"], str)
    tc.assertIsInstance(body["data"], dict)
    return body


def _rects_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    ax1, ay1 = int(a["x"]), int(a["y"])
    ax2, ay2 = ax1 + int(a["width"]), ay1 + int(a["height"])
    bx1, by1 = int(b["x"]), int(b["y"])
    bx2, by2 = bx1 + int(b["width"]), by1 + int(b["height"])
    return not (ax2 <= bx1 or bx2 <= ax1 or ay2 <= by1 or by2 <= ay1)


class TestTier1F1WindowManagement(unittest.TestCase):
    """Tier 1 Feature Coverage for F1: Window Management (Windows & Linux contracts)."""

    cluster: MassCluster
    node_client: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-winfile", node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        portal = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(portal, timeout=15.0)
        cls.node_client = cls.cluster.create_node_client()

    def _find_fixture_window(self, wf: WindowFixture) -> dict[str, Any]:
        resp = self.node_client.post_action("windows.list", {"filter": wf.title})
        body = _assert_action_envelope(self, resp, "windows.list")
        for win in body["data"]["windows"]:
            if int(win.get("pid", -1)) == wf.pid and wf.title in win.get("title", ""):
                return win
        self.fail(
            f"Could not find WindowFixture pid={wf.pid} title={wf.title!r} in windows.list: {body['data']}"
        )

    def test_f1_01_windows_list_finds_visible_window_fixture_with_schema(self) -> None:
        title = f"MASS_T1_LIST_{uuid.uuid4().hex[:8]}"
        with WindowFixture(title=title, geometry="340x210+90+90") as wf:
            resp = self.node_client.post_action("windows.list", {"filter": wf.title})
            body = _assert_action_envelope(self, resp, "windows.list")
            data = body["data"]
            self.assertGreaterEqual(data["count"], 1)
            self.assertEqual(len(data["windows"]), data["count"])

            matches = [w for w in data["windows"] if int(w.get("pid", -1)) == wf.pid]
            self.assertEqual(len(matches), 1, f"Expected exact PID match for {wf.pid}, got: {data['windows']}")
            win = matches[0]
            expected_keys = {
                "window_id",
                "title",
                "process_name",
                "pid",
                "x",
                "y",
                "width",
                "height",
                "state",
                "is_focused",
            }
            self.assertEqual(set(win.keys()), expected_keys)
            self.assertTrue(win["window_id"].startswith("0x"))
            self.assertIn(wf.title, win["title"])
            self.assertGreater(win["width"], 1)
            self.assertGreater(win["height"], 1)
            self.assertIn(win["state"], ("normal", "minimized", "maximized"))
            self.assertIsInstance(win["is_focused"], bool)

    def test_f1_02_windows_sort_grid_arranges_filtered_fixtures_without_overlap(self) -> None:
        pfx = f"MASS_T1_GRID_{uuid.uuid4().hex[:6]}"
        with (
            WindowFixture(title=f"{pfx}_A", geometry="320x200+60+60") as wf_a,
            WindowFixture(title=f"{pfx}_B", geometry="320x200+80+80") as wf_b,
        ):
            resp = self.node_client.post_action("windows.sort", {"mode": "grid", "filter": pfx})
            body = _assert_action_envelope(self, resp, "windows.sort")
            data = body["data"]
            self.assertEqual(data["mode"], "grid")
            self.assertEqual(data["arranged_count"], 2)
            self.assertEqual(len(data["placements"]), 2)
            self.assertIn("work_area", data)
            self.assertGreaterEqual(data["work_area"]["width"], 100)
            self.assertGreaterEqual(data["work_area"]["height"], 100)

            p0, p1 = data["placements"][0], data["placements"][1]
            self.assertTrue(p0["applied"])
            self.assertTrue(p1["applied"])
            self.assertGreater(p0["width"], 0)
            self.assertGreater(p0["height"], 0)
            self.assertFalse(_rects_overlap(p0, p1), f"Grid placements overlap: {p0} vs {p1}")

            listed = _assert_action_envelope(
                self, self.node_client.post_action("windows.list", {"filter": pfx}), "windows.list"
            )["data"]["windows"]
            by_pid = {int(w["pid"]): w for w in listed}
            self.assertIn(wf_a.pid, by_pid)
            self.assertIn(wf_b.pid, by_pid)
            self.assertNotEqual(
                (by_pid[wf_a.pid]["x"], by_pid[wf_a.pid]["y"]),
                (by_pid[wf_b.pid]["x"], by_pid[wf_b.pid]["y"]),
            )

    def test_f1_03_windows_sort_title_az_horizontal_vertical_cascade_modes(self) -> None:
        pfx = f"MASS_T1_MODES_{uuid.uuid4().hex[:6]}"
        with (
            WindowFixture(title=f"{pfx}_Zebra", geometry="300x200+100+100") as wf_z,
            WindowFixture(title=f"{pfx}_Alpha", geometry="300x200+120+120") as wf_a,
        ):
            wid_alpha = self._find_fixture_window(wf_a)["window_id"].lower()
            wid_zebra = self._find_fixture_window(wf_z)["window_id"].lower()

            # 1. title_az
            r_az = _assert_action_envelope(
                self,
                self.node_client.post_action("windows.sort", {"mode": "title_az", "filter": pfx}),
                "windows.sort",
            )["data"]
            self.assertEqual(r_az["mode"], "title_az")
            self.assertEqual(r_az["arranged_count"], 2)
            self.assertEqual(r_az["placements"][0]["window_id"].lower(), wid_alpha)
            self.assertEqual(r_az["placements"][1]["window_id"].lower(), wid_zebra)

            # 2. horizontal
            r_h = _assert_action_envelope(
                self,
                self.node_client.post_action("windows.sort", {"mode": "horizontal", "filter": pfx}),
                "windows.sort",
            )["data"]
            self.assertEqual(r_h["mode"], "horizontal")
            self.assertEqual(r_h["arranged_count"], 2)
            hp0, hp1 = r_h["placements"][0], r_h["placements"][1]
            self.assertEqual(hp0["y"], hp1["y"])
            self.assertEqual(hp0["height"], hp1["height"])
            self.assertLessEqual(hp0["x"] + hp0["width"], hp1["x"] + 1)

            # 3. vertical
            r_v = _assert_action_envelope(
                self,
                self.node_client.post_action("windows.sort", {"mode": "vertical", "filter": pfx}),
                "windows.sort",
            )["data"]
            self.assertEqual(r_v["mode"], "vertical")
            self.assertEqual(r_v["arranged_count"], 2)
            vp0, vp1 = r_v["placements"][0], r_v["placements"][1]
            self.assertEqual(vp0["x"], vp1["x"])
            self.assertEqual(vp0["width"], vp1["width"])
            self.assertLessEqual(vp0["y"] + vp0["height"], vp1["y"] + 1)

            # 4. cascade
            r_c = _assert_action_envelope(
                self,
                self.node_client.post_action("windows.sort", {"mode": "cascade", "filter": pfx}),
                "windows.sort",
            )["data"]
            self.assertEqual(r_c["mode"], "cascade")
            self.assertEqual(r_c["arranged_count"], 2)
            cp0, cp1 = r_c["placements"][0], r_c["placements"][1]
            self.assertGreater(cp1["x"], cp0["x"])
            self.assertGreater(cp1["y"], cp0["y"])

    def test_f1_04_windows_minimize_maximize_restore_lifecycle(self) -> None:
        title = f"MASS_T1_STATE_{uuid.uuid4().hex[:8]}"
        with WindowFixture(title=title, geometry="340x220+90+90") as wf:
            wid = self._find_fixture_window(wf)["window_id"]

            def _wait_state(expected_state: str, timeout: float = 3.0) -> None:
                deadline = time.monotonic() + timeout
                last_state = None
                while time.monotonic() < deadline:
                    win = self._find_fixture_window(wf)
                    last_state = win["state"]
                    if last_state == expected_state:
                        return
                    time.sleep(0.1)
                self.fail(f"Expected window {wid} state={expected_state!r}, got {last_state!r}")

            for act_name, expected_state in (
                ("windows.minimize", "minimized"),
                ("windows.maximize", "maximized"),
                ("windows.restore", "normal"),
            ):
                resp = self.node_client.post_action(act_name, {"window_id": wid})
                body = _assert_action_envelope(self, resp, act_name)
                self.assertEqual(body["data"]["window"]["window_id"].lower(), wid.lower())
                _wait_state(expected_state)

    def test_f1_05_windows_focus_and_close_by_window_id(self) -> None:
        title = f"MASS_T1_CLOSE_{uuid.uuid4().hex[:8]}"
        with WindowFixture(title=title, geometry="320x200+110+110") as wf:
            wid = self._find_fixture_window(wf)["window_id"]

            focus_resp = self.node_client.post_action("windows.focus", {"window_id": wid})
            focus_body = _assert_action_envelope(self, focus_resp, "windows.focus")
            self.assertEqual(focus_body["data"]["window"]["window_id"].lower(), wid.lower())

            close_resp = self.node_client.post_action("windows.close", {"window_id": wid})
            close_body = _assert_action_envelope(self, close_resp, "windows.close")
            self.assertEqual(close_body["data"]["window"]["window_id"].lower(), wid.lower())

            deadline = time.monotonic() + 5.0
            while time.monotonic() < deadline:
                if wf.proc is not None and wf.proc.poll() is not None:
                    break
                if not is_pid_alive(wf.pid):
                    break
                time.sleep(0.1)
            self.assertFalse(
                is_pid_alive(wf.pid),
                f"WindowFixture PID {wf.pid} remained alive after windows.close WM_CLOSE",
            )

    def test_f1_06_linux_window_control_contracts_present(self) -> None:
        info = inspect_linux_contracts()
        self.assertTrue(info["pc_control_hpp_exists"])
        self.assertTrue(info["pc_control_cpp_exists"])
        self.assertTrue(info["has_linux_ifdef"])
        self.assertTrue(info["has_wmctrl_or_x11"])
        self.assertTrue(info["has_wayland_wm"])
        self.assertTrue(info["pc_control_has_linux_parsers"])

        pc_cpp = info["pc_control_cpp"]
        for symbol in (
            "windows.sort",
            "build_linux_window_action_cmds",
            "parse_wmctrl_list",
            "parse_hyprctl_clients",
            "parse_sway_tree",
        ):
            self.assertIn(symbol, pc_cpp)


class TestTier1F2FileSystemOperations(unittest.TestCase):
    """Tier 1 Feature Coverage for F2: Cross-Platform File System Operations."""

    cluster: MassCluster
    node_client: Any

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-files", node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        portal = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(portal, timeout=15.0)
        cls.node_client = cls.cluster.create_node_client()

    def test_f2_01_files_mkdir_and_stat_unicode_path(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            nested = sb.quote_dir / "alt_klasör_ğüşiöç" / "derin"

            r1 = _assert_action_envelope(
                self, self.node_client.post_action("files.mkdir", {"path": str(nested)}), "files.mkdir"
            )
            self.assertTrue(r1["data"]["created"])
            self.assertTrue(nested.is_dir())

            r2 = _assert_action_envelope(
                self, self.node_client.post_action("files.mkdir", {"path": str(nested)}), "files.mkdir"
            )
            self.assertFalse(r2["data"]["created"])

            stat_dir = _assert_action_envelope(
                self, self.node_client.post_action("files.stat", {"path": str(nested)}), "files.stat"
            )["data"]
            self.assertTrue(stat_dir["exists"])
            self.assertTrue(stat_dir["is_dir"])
            self.assertFalse(stat_dir["is_file"])

            stat_file = _assert_action_envelope(
                self,
                self.node_client.post_action("files.stat", {"path": str(sb.sample_file)}),
                "files.stat",
            )["data"]
            self.assertTrue(stat_file["exists"])
            self.assertTrue(stat_file["is_file"])
            self.assertFalse(stat_file["is_dir"])
            self.assertGreater(stat_file["size"], 0)
            self.assertGreater(stat_file["modified_epoch"], 0)

    def test_f2_02_files_write_create_dirs_and_append_utf8(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            target = sb.quote_dir / "yeni_klasör" / "günlük_öüğşıç.txt"
            line1 = "Satır 1: öüğşıç\n"
            line2 = "Satır 2: ÖÜĞŞİÇ"

            w1 = _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.write",
                    {"path": str(target), "content": line1, "create_dirs": True},
                ),
                "files.write",
            )["data"]
            self.assertFalse(w1["append"])
            self.assertEqual(w1["bytes_written"], len(line1.encode("utf-8")))

            w2 = _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.write",
                    {"path": str(target), "content": line2, "append": True},
                ),
                "files.write",
            )["data"]
            self.assertTrue(w2["append"])
            self.assertEqual(w2["bytes_written"], len(line2.encode("utf-8")))

            expected = line1 + line2
            self.assertEqual(target.read_text(encoding="utf-8"), expected)

            rd = _assert_action_envelope(
                self, self.node_client.post_action("files.read", {"path": str(target)}), "files.read"
            )
            self.assertEqual(rd["output"], expected)

    def test_f2_03_files_read_utf8_and_max_bytes_truncation(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            full = _assert_action_envelope(
                self,
                self.node_client.post_action("files.read", {"path": str(sb.sample_file)}),
                "files.read",
            )
            self.assertEqual(full["data"]["encoding"], "utf-8")
            self.assertFalse(full["data"]["truncated"])
            self.assertEqual(full["data"]["bytes_read"], full["data"]["total_size"])
            self.assertIn("öüğşıç ÖÜĞŞİÇ", full["output"])

            partial = _assert_action_envelope(
                self,
                self.node_client.post_action("files.read", {"path": str(sb.sample_file), "max_bytes": 7}),
                "files.read",
            )
            self.assertEqual(partial["data"]["encoding"], "utf-8")
            self.assertEqual(partial["data"]["bytes_read"], 7)
            self.assertTrue(partial["data"]["truncated"])
            self.assertGreater(partial["data"]["total_size"], 7)

    def test_f2_04_files_read_binary_returns_base64(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            raw = b"\x00\x01\xfe\xffMASS_BIN\x00\x42"
            bin_path = sb.quote_dir / "binary_veri.bin"
            bin_path.write_bytes(raw)

            rd = _assert_action_envelope(
                self, self.node_client.post_action("files.read", {"path": str(bin_path)}), "files.read"
            )
            data = rd["data"]
            self.assertEqual(data["encoding"], "base64")
            self.assertEqual(data["bytes_read"], len(raw))
            self.assertEqual(data["total_size"], len(raw))
            self.assertFalse(data["truncated"])
            self.assertEqual(base64.b64decode(data["content_b64"]), raw)

    def test_f2_05_files_list_non_recursive_and_recursive_unicode(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            extra_sub = sb.turkish_dir / "extra_sub"
            extra_sub.mkdir(parents=True, exist_ok=True)
            (extra_sub / "iç_dosya.txt").write_text("merhaba", encoding="utf-8")

            non_rec = _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.list", {"path": str(sb.turkish_dir), "recursive": False}
                ),
                "files.list",
            )["data"]
            self.assertFalse(non_rec["recursive"])
            self.assertFalse(non_rec["truncated"])
            self.assertEqual(non_rec["count"], len(non_rec["entries"]))
            top_names = {e["name"] for e in non_rec["entries"]}
            self.assertIn("test folder", top_names)
            self.assertIn("extra_sub", top_names)
            self.assertNotIn("örnek_veri.txt", top_names)

            rec = _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.list", {"path": str(sb.turkish_dir), "recursive": True}
                ),
                "files.list",
            )["data"]
            self.assertTrue(rec["recursive"])
            rec_names = {e["name"] for e in rec["entries"]}
            self.assertIn("örnek_veri.txt", rec_names)
            self.assertIn("iç_dosya.txt", rec_names)

    def test_f2_06_files_copy_and_move_with_overwrite(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            original_text = sb.sample_file.read_text(encoding="utf-8")
            copy_dst = sb.space_dir / "kopya_öüğ.txt"
            move_dst = sb.turkish_dir / "taşınan_öüğ.txt"

            _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.copy", {"source": str(sb.sample_file), "destination": str(copy_dst)}
                ),
                "files.copy",
            )
            self.assertTrue(sb.sample_file.is_file())
            self.assertTrue(copy_dst.is_file())
            self.assertEqual(copy_dst.read_text(encoding="utf-8"), original_text)

            copy_dst.write_text("tampered", encoding="utf-8")
            _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.copy",
                    {"source": str(sb.sample_file), "destination": str(copy_dst), "overwrite": True},
                ),
                "files.copy",
            )
            self.assertEqual(copy_dst.read_text(encoding="utf-8"), original_text)

            _assert_action_envelope(
                self,
                self.node_client.post_action(
                    "files.move",
                    {"source": str(copy_dst), "destination": str(move_dst), "overwrite": False},
                ),
                "files.move",
            )
            self.assertFalse(copy_dst.exists())
            self.assertTrue(move_dst.is_file())
            self.assertEqual(move_dst.read_text(encoding="utf-8"), original_text)

    def test_f2_07_files_delete_file_and_recursive_directory(self) -> None:
        with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
            del_dir = sb.quote_dir / "silinecek_klasör"
            f1 = del_dir / "dosya1.txt"
            f2 = del_dir / "alt" / "dosya2.txt"
            f2.parent.mkdir(parents=True, exist_ok=True)
            f1.write_text("one", encoding="utf-8")
            f2.write_text("two", encoding="utf-8")

            d1 = _assert_action_envelope(
                self,
                self.node_client.post_action("files.delete", {"path": str(f1), "recursive": False}),
                "files.delete",
            )["data"]
            self.assertEqual(d1["removed_count"], 1)
            self.assertFalse(f1.exists())

            d2 = _assert_action_envelope(
                self,
                self.node_client.post_action("files.delete", {"path": str(del_dir), "recursive": True}),
                "files.delete",
            )["data"]
            self.assertGreaterEqual(d2["removed_count"], 2)
            self.assertFalse(del_dir.exists())


if __name__ == "__main__":
    unittest.main()
