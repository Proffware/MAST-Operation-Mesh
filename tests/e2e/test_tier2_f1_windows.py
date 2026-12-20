"""Tier 2 Boundary & Corner Case E2E tests for F1: Window Management (Win & Linux)."""

from __future__ import annotations

import sys
import time
import unittest
import uuid

from tests.e2e.harness import ClusterConfig, MassCluster, WindowFixture, inspect_linux_contracts


class TestTier2F1Windows(unittest.TestCase):
    """Boundary, negative, and corner cases for /node/action windows.* actions."""

    cluster: MassCluster
    node_client: object

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t2-f1-node"))
        cls.cluster.start()
        cls.node_client = cls.cluster.create_node_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f1_windows_sort_invalid_mode_returns_400(self) -> None:
        resp = self.node_client.post_action(
            "windows.sort",
            {"mode": "diagonal", "filter": "__NO_MATCH__"},
        )
        self.assertEqual(resp.status, 400, resp.text)
        data = resp.require_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], -1)
        self.assertEqual(data["action"], "windows.sort")
        self.assertIn("Invalid mode", data["error"])

    def test_f1_windows_sort_invalid_param_types_400_and_empty_mode_defaults_grid(self) -> None:
        bad_payloads = [
            {"mode": 123},
            {"filter": ["not-a-string"]},
            {"include_minimized": "yes"},
        ]
        for params in bad_payloads:
            with self.subTest(params=params):
                resp = self.node_client.post_action("windows.sort", params)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertFalse(data["ok"])
                self.assertEqual(data["exit_code"], -1)

        miss_filter = f"__MASS_EMPTY_MODE_{uuid.uuid4().hex[:8]}__"
        resp_empty_mode = self.node_client.post_action(
            "windows.sort",
            {"mode": "", "filter": miss_filter},
        )
        self.assertEqual(resp_empty_mode.status, 200, resp_empty_mode.text)
        data_empty = resp_empty_mode.require_json()
        self.assertTrue(data_empty["ok"])
        self.assertEqual(data_empty["exit_code"], 0)
        self.assertEqual(data_empty["data"]["mode"], "grid")
        self.assertEqual(data_empty["data"]["arranged_count"], 0)

    def test_f1_windows_list_and_sort_filter_miss_return_empty_200(self) -> None:
        miss = f"__MASS_T2_F1_NOMATCH_{uuid.uuid4().hex[:8]}__"

        list_resp = self.node_client.post_action("windows.list", {"filter": miss})
        self.assertEqual(list_resp.status, 200, list_resp.text)
        list_json = list_resp.require_json()
        self.assertTrue(list_json["ok"])
        self.assertEqual(list_json["exit_code"], 0)
        self.assertEqual(list_json["data"]["count"], 0)
        self.assertEqual(list_json["data"]["windows"], [])

        sort_resp = self.node_client.post_action(
            "windows.sort",
            {"mode": "cascade", "filter": miss},
        )
        self.assertEqual(sort_resp.status, 200, sort_resp.text)
        sort_json = sort_resp.require_json()
        self.assertTrue(sort_json["ok"])
        self.assertEqual(sort_json["exit_code"], 0)
        self.assertEqual(sort_json["data"]["arranged_count"], 0)
        self.assertEqual(sort_json["data"]["placements"], [])

        bad_list = self.node_client.post_action("windows.list", {"filter": 42})
        self.assertEqual(bad_list.status, 400, bad_list.text)

    def test_f1_windows_sort_include_minimized_boundary(self) -> None:
        title = f"MASS_T2_MIN_{uuid.uuid4().hex[:8]}"
        with WindowFixture(title=title):
            min_resp = self.node_client.post_action("windows.minimize", {"title": title})
            self.assertEqual(min_resp.status, 200, min_resp.text)
            self.assertTrue(min_resp.require_json()["ok"], min_resp.text)
            time.sleep(0.25)

            sort_excl = self.node_client.post_action(
                "windows.sort",
                {"mode": "grid", "filter": title, "include_minimized": False},
            )
            self.assertEqual(sort_excl.status, 200, sort_excl.text)
            excl_data = sort_excl.require_json()
            self.assertTrue(excl_data["ok"])
            self.assertEqual(excl_data["data"]["arranged_count"], 0)

            sort_incl = self.node_client.post_action(
                "windows.sort",
                {"mode": "horizontal", "filter": title, "include_minimized": True},
            )
            self.assertEqual(sort_incl.status, 200, sort_incl.text)
            incl_data = sort_incl.require_json()
            self.assertTrue(incl_data["ok"], sort_incl.text)
            self.assertGreaterEqual(incl_data["data"]["arranged_count"], 1)
            self.assertGreaterEqual(len(incl_data["data"]["placements"]), 1)

    def test_f1_single_window_actions_missing_or_invalid_selectors_return_400(self) -> None:
        for action in (
            "windows.focus",
            "windows.minimize",
            "windows.maximize",
            "windows.restore",
            "windows.close",
        ):
            with self.subTest(action=action, case="empty_params"):
                resp = self.node_client.post_action(action, {})
                self.assertEqual(resp.status, 400, resp.text)
                self.assertFalse(resp.require_json()["ok"])
                self.assertEqual(resp.require_json()["exit_code"], -1)

            with self.subTest(action=action, case="empty_strings"):
                resp_empty = self.node_client.post_action(
                    action,
                    {"window_id": "", "title": "", "process_name": ""},
                )
                self.assertEqual(resp_empty.status, 400, resp_empty.text)

            with self.subTest(action=action, case="wrong_type"):
                resp_type = self.node_client.post_action(action, {"title": 999})
                self.assertEqual(resp_type.status, 400, resp_type.text)

    def test_f1_windows_focus_missing_window_returns_200_ok_false(self) -> None:
        resp_title = self.node_client.post_action(
            "windows.focus",
            {"title": f"__NO_SUCH_WINDOW_{uuid.uuid4().hex[:8]}__"},
        )
        self.assertEqual(resp_title.status, 200, resp_title.text)
        data = resp_title.require_json()
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], 1)
        self.assertEqual(data["error"], "No matching window found")
        self.assertEqual(data["data"], {})

        resp_id = self.node_client.post_action(
            "windows.close",
            {"window_id": "0xDEADBEEF"},
        )
        self.assertEqual(resp_id.status, 200, resp_id.text)
        self.assertFalse(resp_id.require_json()["ok"])
        self.assertEqual(resp_id.require_json()["error"], "No matching window found")

    def test_f1_ambiguous_filter_disambiguation_special_chars_and_linux_contract(self) -> None:
        uid = uuid.uuid4().hex[:6]
        prefix = f"MASSPORTAL_T2_{uid}"
        title1 = f"{prefix}_alpha"
        title2 = f'{prefix}_öüğşıç \'q\' "dq"'

        with (
            WindowFixture(title=title1, geometry="320x200+60+60"),
            WindowFixture(title=title2, geometry="320x200+420+60"),
        ):
            list_resp = self.node_client.post_action("windows.list", {"filter": prefix})
            self.assertEqual(list_resp.status, 200, list_resp.text)
            listed = list_resp.require_json()["data"]["windows"]
            self.assertEqual(len(listed), 2, f"Expected 2 fixture windows, got: {listed}")

            # Ambiguous filter deterministically selects one matching window
            amb_resp = self.node_client.post_action("windows.focus", {"title": prefix})
            self.assertEqual(amb_resp.status, 200, amb_resp.text)
            amb_json = amb_resp.require_json()
            self.assertTrue(amb_json["ok"], amb_resp.text)
            self.assertIn("window", amb_json["data"])
            self.assertIn(prefix, amb_json["data"]["window"]["title"])

            # Disambiguate special-char Turkish/quote window explicitly by window_id
            special_win = next(w for w in listed if "öüğşıç" in w["title"])
            win_id = special_win["window_id"]

            for act in ("windows.minimize", "windows.restore", "windows.maximize", "windows.close"):
                act_resp = self.node_client.post_action(act, {"window_id": win_id})
                self.assertEqual(act_resp.status, 200, act_resp.text)
                act_json = act_resp.require_json()
                self.assertTrue(act_json["ok"], f"{act} failed: {act_resp.text}")
                self.assertEqual(act_json["data"]["window"]["window_id"], win_id)

            # After closing window 2, only window 1 remains
            deadline = time.monotonic() + 3.0
            remaining = listed
            while time.monotonic() < deadline:
                after_list = self.node_client.post_action("windows.list", {"filter": prefix})
                remaining = after_list.require_json()["data"]["windows"]
                if len(remaining) == 1:
                    break
                time.sleep(0.1)
            self.assertEqual(len(remaining), 1)
            self.assertEqual(remaining[0]["title"], title1)

        # Verify Linux cross-platform window management contracts remain intact
        linux_contracts = inspect_linux_contracts()
        self.assertTrue(linux_contracts["has_linux_ifdef"])
        self.assertTrue(linux_contracts["has_wmctrl_or_x11"])
        self.assertTrue(linux_contracts["has_wayland_wm"])
        self.assertTrue(linux_contracts["pc_control_has_linux_parsers"])


if __name__ == "__main__":
    unittest.main()
