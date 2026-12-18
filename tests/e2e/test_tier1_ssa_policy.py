"""Tier 1 Feature Coverage E2E tests for F7 (Approval Gate) and F8 (Settings Persistence)."""

from __future__ import annotations

import subprocess
import unittest
import uuid
from pathlib import Path
from typing import Any

from tests.e2e.harness import (
    ClusterConfig,
    MassCluster,
    is_pid_alive,
    kill_pid_tree,
    pick_ollama_model,
)

PENDING_ACTION_KEYS = frozenset(
    {
        "action_id",
        "session_id",
        "target_node_id",
        "action",
        "params",
        "description",
        "status",
        "created_at",
    }
)


class TestTier1F7ApprovalGateAndRestrictedDefault(unittest.TestCase):
    """Tier 1 Feature Coverage for F7: Pre-Action Approval Gate & Restricted Default."""

    cluster: MassCluster
    client: Any
    model_id: str

    def setUp(self) -> None:
        self.model_id = pick_ollama_model()
        self.cluster = MassCluster(ClusterConfig(node_id="e2e-t1-policy", node_role="workstation"))
        self.addCleanup(self.cluster.cleanup)
        self.cluster.start()
        self.client = self.cluster.create_paired_client()
        self.cluster.wait_for_node_online(self.client, timeout=15.0)

    def _assert_restricted_preconditions(self) -> None:
        s_resp = self.client.get_settings()
        self.assertEqual(
            s_resp.status,
            200,
            f"GET /v1/settings must return HTTP 200 (Contract #2), got {s_resp.status}: {s_resp.text}",
        )
        s_data = s_resp.require_json()
        self.assertEqual(s_data, {"full_access": False, "policy_mode": "restricted"})

        a_resp = self.client.ssa_approvals()
        self.assertEqual(
            a_resp.status,
            200,
            f"GET /v1/ssa/approvals must return HTTP 200 (Contract #3), got {a_resp.status}: {a_resp.text}",
        )
        a_data = a_resp.require_json()
        self.assertIs(a_data.get("full_access"), False)
        self.assertIsInstance(a_data.get("pending_actions"), list)
        self.assertIsInstance(a_data.get("recent_actions"), list)

    def _assert_pending_schema(self, item: dict[str, Any]) -> None:
        missing = PENDING_ACTION_KEYS - set(item.keys())
        self.assertFalse(missing, f"Missing pending action keys {sorted(missing)} in {item}")
        self.assertEqual(item["status"], "pending")
        self.assertEqual(item["target_node_id"], self.cluster.config.node_id)
        self.assertIsInstance(item["params"], dict)

    def test_f7_01_restricted_default_queues_proposed_action_without_executing(self) -> None:
        self._assert_restricted_preconditions()
        blocked_file = self.cluster.sandbox_dir / f"must_not_exist_{uuid.uuid4().hex[:6]}.txt"
        resp = self.client.ssa_query(
            self.model_id,
            f"On node '{self.cluster.config.node_id}', create file '{blocked_file}' with content 'SHOULD_WAIT'.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertEqual(data["status"], "awaiting_approval")
        self.assertIs(data["full_access"], False)
        self.assertIs(data["requires_approval"], True)
        self.assertGreaterEqual(len(data["pending_actions"]), 1)
        self.assertEqual(data["executed_actions"], [])
        self.assertFalse(blocked_file.exists(), "Action must NOT execute before approval in restricted mode")
        self._assert_pending_schema(data["pending_actions"][0])

    def test_f7_02_get_ssa_approvals_lists_pending_and_recent_actions(self) -> None:
        self._assert_restricted_preconditions()
        target_file = self.cluster.sandbox_dir / f"queued_{uuid.uuid4().hex[:6]}.txt"
        q_resp = self.client.ssa_query(
            self.model_id,
            f"On node '{self.cluster.config.node_id}', write text 'QUEUED_702' to '{target_file}'.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(q_resp.status, 200, q_resp.text)
        q_data = q_resp.require_json()
        self.assertGreaterEqual(len(q_data["pending_actions"]), 1)
        action_id = q_data["pending_actions"][0]["action_id"]

        appr_resp = self.client.ssa_approvals()
        self.assertEqual(appr_resp.status, 200, appr_resp.text)
        appr = appr_resp.require_json()
        self.assertIs(appr["full_access"], False)
        self.assertIsInstance(appr["pending_actions"], list)
        self.assertIsInstance(appr["recent_actions"], list)

        matching = [a for a in appr["pending_actions"] if a.get("action_id") == action_id]
        self.assertEqual(len(matching), 1, f"Expected {action_id} in pending_actions: {appr['pending_actions']}")
        self._assert_pending_schema(matching[0])
        self.assertFalse(target_file.exists())

    def test_f7_03_post_ssa_approve_executes_only_approved_action_and_clears_queue(self) -> None:
        self._assert_restricted_preconditions()
        target_file = self.cluster.sandbox_dir / f"approved_{uuid.uuid4().hex[:6]}.txt"
        q_resp = self.client.ssa_query(
            self.model_id,
            f"On node '{self.cluster.config.node_id}', write 'APPROVED_MARKER_703' to '{target_file}'.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(q_resp.status, 200, q_resp.text)
        q_data = q_resp.require_json()
        self.assertGreaterEqual(len(q_data["pending_actions"]), 1)
        action_id = q_data["pending_actions"][0]["action_id"]
        self.assertFalse(target_file.exists())

        res = self.client.ssa_approve(action_id)
        self.assertEqual(res.status, 200, res.text)
        rj = res.require_json()
        self.assertIs(rj["full_access"], False)
        self.assertEqual(rj["action_result"]["action_id"], action_id)
        self.assertIs(rj["action_result"]["ok"], True)
        self.assertEqual(rj["action_result"]["exit_code"], 0)
        self.assertGreaterEqual(len(rj["executed_actions"]), 1)

        self.assertTrue(target_file.is_file(), f"Approved file write did not create {target_file}")
        self.assertIn("APPROVED_MARKER_703", target_file.read_text(encoding="utf-8"))

        appr = self.client.ssa_approvals().require_json()
        self.assertTrue(all(a.get("action_id") != action_id for a in appr["pending_actions"]))
        self.assertTrue(any(a.get("action_id") == action_id for a in appr["recent_actions"]))

    def test_f7_04_post_ssa_reject_marks_rejected_without_execution(self) -> None:
        self._assert_restricted_preconditions()
        rejected_file = self.cluster.sandbox_dir / f"rejected_{uuid.uuid4().hex[:6]}.txt"
        q_resp = self.client.ssa_query(
            self.model_id,
            f"On node '{self.cluster.config.node_id}', write 'NEVER_WRITTEN' to '{rejected_file}'.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(q_resp.status, 200, q_resp.text)
        q_data = q_resp.require_json()
        self.assertGreaterEqual(len(q_data["pending_actions"]), 1)
        action_id = q_data["pending_actions"][0]["action_id"]
        self.assertFalse(rejected_file.exists())

        res = self.client.ssa_reject(action_id, reason="Kullanıcı onayı reddedildi")
        self.assertEqual(res.status, 200, res.text)
        rj = res.require_json()
        self.assertEqual(rj["status"], "rejected")
        self.assertEqual(rj["action_id"], action_id)
        self.assertIsInstance(rj["answer"], str)
        self.assertTrue(len(rj["answer"].strip()) > 0)
        self.assertTrue(all(a.get("action_id") != action_id for a in rj["pending_actions"]))

        self.assertFalse(rejected_file.exists(), "Rejected action MUST NOT execute on node")
        appr = self.client.ssa_approvals().require_json()
        self.assertTrue(all(a.get("action_id") != action_id for a in appr["pending_actions"]))

    def test_f7_05_multi_step_restricted_mode_gates_every_substep(self) -> None:
        self._assert_restricted_preconditions()
        src = self.cluster.sandbox_dir / "gate_src.txt"
        dst = self.cluster.sandbox_dir / "gate_dst.txt"
        src.write_text("STEP_TOKEN_705", encoding="utf-8")

        q_resp = self.client.ssa_query(
            self.model_id,
            (
                f"On node '{self.cluster.config.node_id}': Do NOT use files.copy. "
                f"Perform two separate sequential steps: first call files.read on '{src}' to inspect its token, "
                f"and then call files.write to write that exact token to '{dst}'."
            ),
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(q_resp.status, 200, q_resp.text)
        q_data = q_resp.require_json()
        self.assertEqual(q_data["status"], "awaiting_approval")
        self.assertGreaterEqual(len(q_data["pending_actions"]), 1)
        self.assertEqual(q_data["executed_actions"], [])
        self.assertFalse(dst.exists())

        act1_id = q_data["pending_actions"][0]["action_id"]
        r1 = self.client.ssa_approve(act1_id)
        self.assertEqual(r1.status, 200, r1.text)
        r1_json = r1.require_json()
        self.assertIs(r1_json["action_result"]["ok"], True)
        self.assertEqual(r1_json["status"], "awaiting_approval")
        self.assertIs(r1_json["requires_approval"], True)
        self.assertGreaterEqual(len(r1_json["pending_actions"]), 1)
        self.assertFalse(dst.exists(), "Step 2 must be gated in restricted mode until approved")

        act2_id = r1_json["pending_actions"][0]["action_id"]
        r2 = self.client.ssa_approve(act2_id)
        self.assertEqual(r2.status, 200, r2.text)
        r2_json = r2.require_json()
        self.assertIs(r2_json["action_result"]["ok"], True)
        self.assertTrue(dst.is_file(), f"Step 2 write did not produce {dst}")
        self.assertIn("STEP_TOKEN_705", dst.read_text(encoding="utf-8"))

    def test_f7_06_approve_one_of_two_queued_actions_executes_only_selected(self) -> None:
        self._assert_restricted_preconditions()
        file_a = self.cluster.sandbox_dir / f"sel_a_{uuid.uuid4().hex[:6]}.txt"
        file_b = self.cluster.sandbox_dir / f"sel_b_{uuid.uuid4().hex[:6]}.txt"

        qa = self.client.ssa_query(
            self.model_id,
            f"On node '{self.cluster.config.node_id}', write 'ONLY_A' to '{file_a}'.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(qa.status, 200, qa.text)
        act_a = qa.require_json()["pending_actions"][0]["action_id"]

        qb = self.client.ssa_query(
            self.model_id,
            f"On node '{self.cluster.config.node_id}', write 'ONLY_B' to '{file_b}'.",
            scope_node_id=self.cluster.config.node_id,
        )
        self.assertEqual(qb.status, 200, qb.text)
        act_b = qb.require_json()["pending_actions"][0]["action_id"]

        appr_before = self.client.ssa_approvals().require_json()
        pending_ids_before = {a["action_id"] for a in appr_before["pending_actions"]}
        self.assertIn(act_a, pending_ids_before)
        self.assertIn(act_b, pending_ids_before)
        self.assertFalse(file_a.exists())
        self.assertFalse(file_b.exists())

        res_a = self.client.ssa_approve(act_a)
        self.assertEqual(res_a.status, 200, res_a.text)
        self.assertTrue(file_a.is_file())
        self.assertFalse(file_b.exists(), "Unapproved action B executed unexpectedly")

        appr_after = self.client.ssa_approvals().require_json()
        pending_ids_after = {a["action_id"] for a in appr_after["pending_actions"]}
        self.assertNotIn(act_a, pending_ids_after)
        self.assertIn(act_b, pending_ids_after)


class TestTier1F8SettingsPersistenceAndApi(unittest.TestCase):
    """Tier 1 Feature Coverage for F8: Backend Settings Persistence & API."""

    def _start_isolated_cluster(self, *, start_node: bool = False) -> tuple[MassCluster, Any]:
        cluster = MassCluster(ClusterConfig(start_node=start_node, node_id="e2e-t1-settings"))
        self.addCleanup(cluster.cleanup)
        cluster.start()
        client = cluster.create_paired_client()
        if start_node:
            cluster.wait_for_node_online(client, timeout=15.0)
        return cluster, client

    def test_f8_01_get_settings_defaults_to_restricted_on_fresh_db(self) -> None:
        _, client = self._start_isolated_cluster(start_node=False)
        resp = client.get_settings()
        self.assertEqual(resp.status, 200, f"GET /v1/settings failed: {resp.status} {resp.text}")
        self.assertEqual(resp.require_json(), {"full_access": False, "policy_mode": "restricted"})

    def test_f8_02_post_settings_toggles_full_access_true_and_false(self) -> None:
        _, client = self._start_isolated_cluster(start_node=False)

        r_on = client.set_settings(True)
        self.assertEqual(r_on.status, 200, r_on.text)
        self.assertEqual(r_on.require_json(), {"full_access": True, "policy_mode": "full_access"})

        g_on = client.get_settings()
        self.assertEqual(g_on.status, 200, g_on.text)
        self.assertEqual(g_on.require_json(), {"full_access": True, "policy_mode": "full_access"})

        r_off = client.set_settings(False)
        self.assertEqual(r_off.status, 200, r_off.text)
        self.assertEqual(r_off.require_json(), {"full_access": False, "policy_mode": "restricted"})

        g_off = client.get_settings()
        self.assertEqual(g_off.status, 200, g_off.text)
        self.assertEqual(g_off.require_json(), {"full_access": False, "policy_mode": "restricted"})

    def test_f8_03_health_endpoint_reflects_policy_mode_fields(self) -> None:
        _, client = self._start_isolated_cluster(start_node=False)

        h1 = client.health()
        self.assertEqual(h1.status, 200, h1.text)
        j1 = h1.require_json()
        self.assertEqual(j1.get("status"), "ok")
        self.assertIn("full_access", j1, f"Missing full_access in /v1/health: {j1}")
        self.assertIn("policy_mode", j1, f"Missing policy_mode in /v1/health: {j1}")
        self.assertIs(j1["full_access"], False)
        self.assertEqual(j1["policy_mode"], "restricted")

        s_on = client.set_settings(True)
        self.assertEqual(s_on.status, 200, s_on.text)
        j2 = client.health().require_json()
        self.assertIs(j2["full_access"], True)
        self.assertEqual(j2["policy_mode"], "full_access")

        s_off = client.set_settings(False)
        self.assertEqual(s_off.status, 200, s_off.text)
        j3 = client.health().require_json()
        self.assertIs(j3["full_access"], False)
        self.assertEqual(j3["policy_mode"], "restricted")

    def test_f8_04_settings_persist_in_sqlite_across_master_restart(self) -> None:
        cluster, client = self._start_isolated_cluster(start_node=False)

        r_on = client.set_settings(True)
        self.assertEqual(r_on.status, 200, r_on.text)
        self.assertEqual(client.get_settings().require_json()["full_access"], True)

        old_proc = cluster.master_proc
        assert old_proc is not None
        old_proc.terminate()
        try:
            old_proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            kill_pid_tree(old_proc.pid)
            old_proc.wait(timeout=3.0)
        cluster.master_proc = None

        if cluster._master_log_fh is not None:
            try:
                cluster._master_log_fh.close()
            except OSError:
                pass
            cluster._master_log_fh = None

        assert cluster.pki is not None
        assert cluster.portal_port is not None
        assert cluster.node_mtls_port is not None

        master_exe = cluster._exe("mass_master")
        cluster._master_log_fh = open(cluster.master_log_path, "a", encoding="utf-8", errors="replace")
        master_cmd = [
            str(master_exe),
            "--port",
            str(cluster.portal_port),
            "--node-port",
            str(cluster.node_mtls_port),
            "--db",
            str(cluster.db_path),
            "--license",
            str(cluster.license_path),
            "--pubkey",
            str(cluster.vendor_pub_path),
            "--cert",
            str(cluster.pki.master_cert),
            "--key",
            str(cluster.pki.master_key),
            "--ca",
            str(cluster.pki.ca_cert),
        ]
        new_proc = subprocess.Popen(
            master_cmd,
            cwd=str(cluster.temp_dir),
            env=cluster._child_env(),
            stdout=cluster._master_log_fh,
            stderr=subprocess.STDOUT,
        )
        cluster.master_proc = new_proc

        def _ensure_restarted_dead() -> None:
            if is_pid_alive(new_proc.pid):
                kill_pid_tree(new_proc.pid)

        self.addCleanup(_ensure_restarted_dead)
        cluster._wait_for_master_ready()

        g_after = client.get_settings()
        self.assertEqual(g_after.status, 200, g_after.text)
        self.assertEqual(g_after.require_json(), {"full_access": True, "policy_mode": "full_access"})

        h_after = client.health()
        self.assertEqual(h_after.status, 200, h_after.text)
        h_json = h_after.require_json()
        self.assertIs(h_json["full_access"], True)
        self.assertEqual(h_json["policy_mode"], "full_access")

    def test_f8_05_settings_idempotent_repeated_updates(self) -> None:
        _, client = self._start_isolated_cluster(start_node=False)
        for _ in range(2):
            r1 = client.set_settings(True)
            self.assertEqual(r1.status, 200, r1.text)
            self.assertEqual(r1.require_json(), {"full_access": True, "policy_mode": "full_access"})
        for _ in range(2):
            r2 = client.set_settings(False)
            self.assertEqual(r2.status, 200, r2.text)
            self.assertEqual(r2.require_json(), {"full_access": False, "policy_mode": "restricted"})

    def test_f8_06_settings_toggle_takes_effect_immediately_for_ssa_query(self) -> None:
        model_id = pick_ollama_model()
        cluster, client = self._start_isolated_cluster(start_node=True)

        g0 = client.get_settings()
        self.assertEqual(g0.status, 200, g0.text)
        self.assertIs(g0.require_json()["full_access"], False)

        s_on = client.set_settings(True)
        self.assertEqual(s_on.status, 200, s_on.text)

        instant_file = cluster.sandbox_dir / f"instant_{uuid.uuid4().hex[:6]}.txt"
        r1 = client.ssa_query(
            model_id,
            f"On node '{cluster.config.node_id}', write 'INSTANT_OK' to '{instant_file}'.",
            scope_node_id=cluster.config.node_id,
        )
        self.assertEqual(r1.status, 200, r1.text)
        d1 = r1.require_json()
        self.assertEqual(d1["status"], "completed")
        self.assertIs(d1["full_access"], True)
        self.assertIs(d1["requires_approval"], False)
        self.assertTrue(instant_file.is_file())
        self.assertIn("INSTANT_OK", instant_file.read_text(encoding="utf-8"))

        s_off = client.set_settings(False)
        self.assertEqual(s_off.status, 200, s_off.text)

        gated_file = cluster.sandbox_dir / f"gated_{uuid.uuid4().hex[:6]}.txt"
        r2 = client.ssa_query(
            model_id,
            f"On node '{cluster.config.node_id}', write 'GATED_WAIT' to '{gated_file}'.",
            scope_node_id=cluster.config.node_id,
        )
        self.assertEqual(r2.status, 200, r2.text)
        d2 = r2.require_json()
        self.assertEqual(d2["status"], "awaiting_approval")
        self.assertIs(d2["full_access"], False)
        self.assertIs(d2["requires_approval"], True)
        self.assertFalse(gated_file.exists())


if __name__ == "__main__":
    unittest.main()
