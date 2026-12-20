"""Tier 1 Feature Coverage E2E tests for F6 (SI/SSA Agentic Loop & Delegation)."""

from __future__ import annotations

import unittest
import uuid
from typing import Any

from tests.e2e.harness import (
    ClusterConfig,
    MassCluster,
    WindowFixture,
    create_unicode_sandbox,
    pick_ollama_model,
)

CONTRACT3_QUERY_KEYS = frozenset(
    {
        "model_id",
        "runtime",
        "session_id",
        "status",
        "full_access",
        "requires_approval",
        "answer",
        "pending_actions",
        "executed_actions",
    }
)

EXECUTED_ACTION_KEYS = frozenset(
    {
        "action_id",
        "target_node_id",
        "action",
        "params",
        "ok",
        "exit_code",
        "summary",
        "output",
        "error",
    }
)


def _rects_overlap(a: dict[str, Any], b: dict[str, Any]) -> bool:
    ax1, ay1 = int(a["x"]), int(a["y"])
    ax2, ay2 = ax1 + int(a["width"]), ay1 + int(a["height"])
    bx1, by1 = int(b["x"]), int(b["y"])
    bx2, by2 = bx1 + int(b["width"]), by1 + int(b["height"])
    return not (ax2 <= bx1 or bx2 <= ax1 or ay2 <= by1 or by2 <= ay1)


class TestTier1F6SsaAgenticLoop(unittest.TestCase):
    """Tier 1 Feature Coverage for F6: SI/SSA Agentic Loop & Node Delegation."""

    cluster: MassCluster
    client: Any
    model_id: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.model_id = pick_ollama_model()
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-ssa", node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(cls.client, timeout=15.0)

    def _require_full_access_enabled(self) -> None:
        resp = self.client.set_settings(True)
        self.assertEqual(
            resp.status,
            200,
            f"Expected POST /v1/settings HTTP 200 before full-access SSA test, got {resp.status}: {resp.text}",
        )
        data = resp.require_json()
        self.assertTrue(data.get("full_access"), f"Expected full_access=True, got: {data}")

    def _assert_contract3_query_envelope(self, data: Any) -> dict[str, Any]:
        self.assertIsInstance(data, dict)
        missing = CONTRACT3_QUERY_KEYS - set(data.keys())
        self.assertFalse(missing, f"Contract #3 keys missing from /v1/ssa/query response: {sorted(missing)}; got {data}")
        self.assertEqual(data["model_id"], self.model_id)
        self.assertEqual(data["runtime"], "Ollama")
        self.assertIsInstance(data["session_id"], str)
        self.assertTrue(len(data["session_id"]) > 0)
        self.assertIn(data["status"], ("completed", "awaiting_approval", "error"))
        self.assertIsInstance(data["full_access"], bool)
        self.assertIsInstance(data["requires_approval"], bool)
        self.assertIsInstance(data["answer"], str)
        self.assertIsInstance(data["pending_actions"], list)
        self.assertIsInstance(data["executed_actions"], list)
        return data

    def test_f6_01_ssa_models_lists_installed_ollama_models_with_schema(self) -> None:
        resp = self.client.ssa_models()
        self.assertEqual(resp.status, 200, f"GET /v1/ssa/models failed: {resp.status} {resp.text}")
        body = resp.require_json()
        models = body.get("models")
        self.assertIsInstance(models, list)
        self.assertGreaterEqual(len(models), 1)

        expected_keys = {
            "id",
            "name",
            "runtime",
            "quant",
            "context_window",
            "running",
            "vram_gb",
            "status",
        }
        for m in models:
            self.assertIsInstance(m, dict)
            self.assertTrue(expected_keys.issubset(set(m.keys())), f"Missing model keys in {m}")
            self.assertEqual(m["runtime"], "Ollama")
            self.assertIn(m["status"], ("running", "available"))
            self.assertIsInstance(m["running"], bool)

        self.assertIn(self.model_id, [m["id"] for m in models])

    def test_f6_02_ssa_query_contract3_response_schema_general_chat(self) -> None:
        resp = self.client.ssa_query(
            self.model_id,
            "Merhaba, sadece kısa bir metin selamlaması ile kendini tanıt; hiçbir dosya, pencere, süreç veya sistem aracı çalıştırma.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(resp.status, 200, resp.text)
        data = self._assert_contract3_query_envelope(resp.require_json())
        self.assertEqual(data["status"], "completed")
        self.assertFalse(data["requires_approval"])
        self.assertEqual(data["pending_actions"], [])
        self.assertTrue(len(data["answer"].strip()) > 0)

    def test_f6_03_ssa_query_single_step_file_write_delegation_full_access(self) -> None:
        self._require_full_access_enabled()
        try:
            with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
                target_file = sb.space_dir / f"ssa_single_{uuid.uuid4().hex[:6]}.txt"
                marker = f"MASS_F6_SINGLE_{uuid.uuid4().hex[:8]}"
                prompt = (
                    f"On node '{self.cluster.config.node_id}', use your file write tool to write the exact text "
                    f"'{marker}' to path '{target_file}'. Do not simulate; execute it now."
                )
                resp = self.client.ssa_query(
                    self.model_id,
                    prompt,
                    scope_node_id=self.cluster.config.node_id,
                )
                self.assertEqual(resp.status, 200, resp.text)
                data = self._assert_contract3_query_envelope(resp.require_json())
                self.assertEqual(data["status"], "completed")
                self.assertTrue(data["full_access"])
                self.assertFalse(data["requires_approval"])
                self.assertEqual(data["pending_actions"], [])
                self.assertGreaterEqual(len(data["executed_actions"]), 1)

                matched_write = False
                for act in data["executed_actions"]:
                    self.assertTrue(EXECUTED_ACTION_KEYS.issubset(set(act.keys())), f"Missing keys in {act}")
                    if act["target_node_id"] == self.cluster.config.node_id and act["ok"] and act["exit_code"] == 0:
                        matched_write = True
                self.assertTrue(matched_write, f"Expected ok=True executed action on node: {data['executed_actions']}")
                self.assertTrue(target_file.is_file(), f"Target file was not written: {target_file}")
                self.assertIn(marker, target_file.read_text(encoding="utf-8"))
        finally:
            self.client.set_settings(False)

    def test_f6_04_ssa_query_single_step_window_sort_delegation_full_access(self) -> None:
        self._require_full_access_enabled()
        pfx = f"MASS_F6_WIN_{uuid.uuid4().hex[:6]}"
        try:
            with (
                WindowFixture(title=f"{pfx}_1", geometry="300x200+60+60") as wf_1,
                WindowFixture(title=f"{pfx}_2", geometry="300x200+80+80") as wf_2,
            ):
                node_client = self.cluster.create_node_client()
                before_resp = node_client.post_action("windows.list", {"filter": pfx})
                self.assertEqual(before_resp.status, 200, before_resp.text)
                before_by_pid = {
                    int(w["pid"]): w for w in before_resp.require_json()["data"]["windows"]
                }
                self.assertIn(wf_1.pid, before_by_pid)
                self.assertIn(wf_2.pid, before_by_pid)
                self.assertTrue(
                    _rects_overlap(before_by_pid[wf_1.pid], before_by_pid[wf_2.pid]),
                    f"Expected overlapping initial WindowFixtures: {before_by_pid}",
                )

                prompt = (
                    f"On node '{self.cluster.config.node_id}', arrange the open windows matching filter '{pfx}' "
                    f"in grid layout."
                )
                resp = self.client.ssa_query(
                    self.model_id,
                    prompt,
                    scope_node_id=self.cluster.config.node_id,
                )
                self.assertEqual(resp.status, 200, resp.text)
                data = self._assert_contract3_query_envelope(resp.require_json())
                self.assertEqual(data["status"], "completed")
                self.assertTrue(data["full_access"])
                self.assertFalse(data["requires_approval"])
                self.assertGreaterEqual(len(data["executed_actions"]), 1)
                self.assertTrue(
                    any(
                        a.get("action") == "windows.sort"
                        and a.get("target_node_id") == self.cluster.config.node_id
                        and a.get("ok") is True
                        and a.get("exit_code") == 0
                        for a in data["executed_actions"]
                    ),
                    f"Expected successful windows.sort action on target node in {data['executed_actions']}",
                )
                self.assertTrue(len(data["answer"].strip()) > 0)

                after_resp = node_client.post_action("windows.list", {"filter": pfx})
                self.assertEqual(after_resp.status, 200, after_resp.text)
                after_by_pid = {
                    int(w["pid"]): w for w in after_resp.require_json()["data"]["windows"]
                }
                self.assertIn(wf_1.pid, after_by_pid, f"Missing wf_1 pid={wf_1.pid} in {after_by_pid}")
                self.assertIn(wf_2.pid, after_by_pid, f"Missing wf_2 pid={wf_2.pid} in {after_by_pid}")
                w1 = after_by_pid[wf_1.pid]
                w2 = after_by_pid[wf_2.pid]
                self.assertFalse(
                    _rects_overlap(w1, w2),
                    f"Expected windows to be non-overlapping after windows.sort: w1={w1}, w2={w2}",
                )
                moved_from_before = (
                    (int(w1["x"]), int(w1["y"]))
                    != (int(before_by_pid[wf_1.pid]["x"]), int(before_by_pid[wf_1.pid]["y"]))
                    or (int(w2["x"]), int(w2["y"]))
                    != (int(before_by_pid[wf_2.pid]["x"]), int(before_by_pid[wf_2.pid]["y"]))
                )
                moved_from_initial = (
                    (int(w1["x"]), int(w1["y"])) != (60, 60)
                    or (int(w2["x"]), int(w2["y"])) != (80, 80)
                )
                self.assertTrue(
                    moved_from_before and moved_from_initial,
                    f"Expected at least one window to move from initial geometry: before={before_by_pid}, after={after_by_pid}",
                )
        finally:
            self.client.set_settings(False)

    def test_f6_05_ssa_query_multi_step_read_then_write_delegation(self) -> None:
        self._require_full_access_enabled()
        try:
            with create_unicode_sandbox(base_dir=self.cluster.sandbox_dir) as sb:
                secret = f"TOKEN_{uuid.uuid4().hex[:10]}"
                src = sb.quote_dir / "kaynak_token.txt"
                dst = sb.space_dir / "hedef_token.txt"
                src.write_text(secret, encoding="utf-8")

                prompt = (
                    f"On node '{self.cluster.config.node_id}', perform a two-step task: "
                    f"(1) read '{src}' to get the token string inside it, and "
                    f"(2) write that exact token string to '{dst}'."
                )
                resp = self.client.ssa_query(
                    self.model_id,
                    prompt,
                    scope_node_id=self.cluster.config.node_id,
                )
                self.assertEqual(resp.status, 200, resp.text)
                data = self._assert_contract3_query_envelope(resp.require_json())
                self.assertEqual(data["status"], "completed")
                self.assertGreaterEqual(len(data["executed_actions"]), 2)
                self.assertTrue(all(bool(a.get("ok")) for a in data["executed_actions"]))
                self.assertTrue(dst.is_file(), f"Destination file was not created: {dst}")
                self.assertIn(secret, dst.read_text(encoding="utf-8"))
        finally:
            self.client.set_settings(False)

    def test_f6_06_ssa_query_session_continuity_and_think_tag_integrity(self) -> None:
        r1 = self.client.ssa_query(
            self.model_id,
            "Remember this unique reference code: MASS_REF_9182. Reply briefly confirming.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(r1.status, 200, r1.text)
        d1 = self._assert_contract3_query_envelope(r1.require_json())
        session_id = d1["session_id"]
        if "<think>" in d1["answer"].lower():
            self.assertIn("</think>", d1["answer"].lower())

        r2 = self.client.ssa_query(
            self.model_id,
            "What was the unique reference code I just gave you?",
            scope_node_id=self.cluster.config.node_id,
            session_id=session_id,
        )
        self.assertEqual(r2.status, 200, r2.text)
        d2 = self._assert_contract3_query_envelope(r2.require_json())
        self.assertEqual(d2["session_id"], session_id)
        self.assertIn("9182", d2["answer"])


if __name__ == "__main__":
    unittest.main()
