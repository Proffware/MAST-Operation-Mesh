"""Tier 2 Boundary & Corner Case E2E tests for F7: Pre-Action Approval Gate & Restricted Default."""

from __future__ import annotations

import unittest
import uuid

from tests.e2e.harness import ClusterConfig, MassCluster, MassPortalClient, pick_ollama_model


class TestTier2F7Approvals(unittest.TestCase):
    """Boundary, negative, and approval-gate tests for /v1/ssa/{approvals,approve,reject}."""

    cluster: MassCluster
    client: MassPortalClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t2-f7-node"))
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(cls.client, timeout=15.0)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f7_ssa_approvals_unauth_401_and_fresh_empty_200(self) -> None:
        unauth = self.client.unsigned_request("GET", "/v1/ssa/approvals")
        self.assertEqual(unauth.status, 401, unauth.text)
        self.assertIn("error", unauth.require_json())

        resp = self.client.ssa_approvals()
        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        self.assertIs(data["full_access"], False)
        self.assertEqual(data["pending_actions"], [])
        self.assertIsInstance(data["recent_actions"], list)

    def test_f7_ssa_approve_invalid_json_missing_and_unknown_action_id(self) -> None:
        bad_json = self.client.signed_request("POST", "/v1/ssa/approve", raw_body="{bad")
        self.assertEqual(bad_json.status, 400, bad_json.text)
        self.assertIn("error", bad_json.require_json())

        for body in ({}, {"action_id": ""}, {"action_id": 123}):
            with self.subTest(body=body):
                resp = self.client.signed_request("POST", "/v1/ssa/approve", json_body=body)
                self.assertEqual(resp.status, 400, resp.text)
                self.assertIn("error", resp.require_json())

        unknown = self.client.ssa_approve("act_unknown_999")
        self.assertIn(unknown.status, (400, 404), unknown.text)
        unk_json = unknown.require_json()
        self.assertIn("error", unk_json)
        self.assertTrue(str(unk_json["error"]).strip())

    def test_f7_ssa_reject_invalid_json_missing_and_unknown_action_id(self) -> None:
        bad_json = self.client.signed_request("POST", "/v1/ssa/reject", raw_body="{bad")
        self.assertEqual(bad_json.status, 400, bad_json.text)
        self.assertIn("error", bad_json.require_json())

        for body in ({}, {"action_id": ""}, {"action_id": 123}):
            with self.subTest(body=body):
                resp = self.client.signed_request("POST", "/v1/ssa/reject", json_body=body)
                self.assertEqual(resp.status, 400, resp.text)
                self.assertIn("error", resp.require_json())

        unknown = self.client.ssa_reject("act_unknown_999", reason="nope")
        self.assertIn(unknown.status, (400, 404), unknown.text)
        unk_json = unknown.require_json()
        self.assertIn("error", unk_json)
        self.assertTrue(str(unk_json["error"]).strip())

    def test_f7_ssa_approve_and_reject_replay_and_unauth_401(self) -> None:
        for path, body in (
            ("/v1/ssa/approve", {"action_id": "act_dummy_1"}),
            ("/v1/ssa/reject", {"action_id": "act_dummy_1", "reason": "test"}),
        ):
            with self.subTest(path=path):
                unauth = self.client.unsigned_request("POST", path, json_body=body)
                self.assertEqual(unauth.status, 401, unauth.text)
                self.assertIn("error", unauth.require_json())

                nonce = self.client.get_challenge()
                _ = self.client.signed_request("POST", path, json_body=body, nonce=nonce)
                replayed = self.client.signed_request("POST", path, json_body=body, nonce=nonce)
                self.assertEqual(replayed.status, 401, replayed.text)
                self.assertIn("error", replayed.require_json())

    def test_f7_ssa_reject_with_and_without_reason_prevents_execution_and_blocks_double_decision(
        self,
    ) -> None:
        model_id = pick_ollama_model()

        # Ensure restricted default is active
        approvals = self.client.ssa_approvals()
        self.assertEqual(approvals.status, 200, approvals.text)
        self.assertIs(approvals.require_json()["full_access"], False)

        # Case A: reject with Turkish reason
        target_a = self.cluster.sandbox_dir / f"reject_a_{uuid.uuid4().hex[:6]}.txt"
        q_a = self.client.ssa_query(
            model_id=model_id,
            query=f'Create a file at "{target_a}" with content "REJECTED_A".',
            scope_node_id=self.cluster.config.node_id,
            timeout=600.0,
        )
        self.assertEqual(q_a.status, 200, q_a.text)
        qa_json = q_a.require_json()
        self.assertEqual(qa_json.get("status"), "awaiting_approval", qa_json)
        self.assertGreaterEqual(len(qa_json.get("pending_actions", [])), 1, qa_json)
        self.assertFalse(target_a.exists(), "Action executed before approval!")

        act_a = qa_json["pending_actions"][0]["action_id"]
        rej_a = self.client.ssa_reject(act_a, reason="Güvenlik nedeniyle reddedildi: öüğşıç")
        self.assertEqual(rej_a.status, 200, rej_a.text)
        ra_json = rej_a.require_json()
        self.assertEqual(ra_json.get("status"), "rejected")
        self.assertEqual(ra_json.get("action_id"), act_a)
        self.assertFalse(target_a.exists(), "Rejected action must NOT execute!")

        # Approving an already-rejected action_id must be refused
        double_approve = self.client.ssa_approve(act_a)
        self.assertIn(double_approve.status, (400, 404, 409), double_approve.text)
        self.assertIn("error", double_approve.require_json())
        self.assertFalse(target_a.exists())

        # Case B: reject without reason (omitted)
        target_b = self.cluster.sandbox_dir / f"reject_b_{uuid.uuid4().hex[:6]}.txt"
        q_b = self.client.ssa_query(
            model_id=model_id,
            query=f'Create a file at "{target_b}" with content "REJECTED_B".',
            scope_node_id=self.cluster.config.node_id,
            timeout=600.0,
        )
        self.assertEqual(q_b.status, 200, q_b.text)
        qb_json = q_b.require_json()
        self.assertEqual(qb_json.get("status"), "awaiting_approval", qb_json)
        act_b = qb_json["pending_actions"][0]["action_id"]

        rej_b = self.client.ssa_reject(act_b, reason=None)
        self.assertEqual(rej_b.status, 200, rej_b.text)
        self.assertEqual(rej_b.require_json().get("status"), "rejected")
        self.assertFalse(target_b.exists())

    def test_f7_ssa_multi_step_restricted_queues_step2_and_blocks_double_approve(self) -> None:
        model_id = pick_ollama_model()
        target_dir = self.cluster.sandbox_dir / f"multi_{uuid.uuid4().hex[:6]}"
        target_file = target_dir / "note.txt"

        q_resp = self.client.ssa_query(
            model_id=model_id,
            query=(
                f'First create the directory "{target_dir}", then write "MULTI_OK" '
                f'into "{target_file}".'
            ),
            scope_node_id=self.cluster.config.node_id,
            timeout=600.0,
        )
        self.assertEqual(q_resp.status, 200, q_resp.text)
        q_json = q_resp.require_json()
        self.assertEqual(q_json.get("status"), "awaiting_approval", q_json)
        pending = q_json.get("pending_actions", [])
        self.assertGreaterEqual(len(pending), 1, q_json)
        self.assertFalse(target_file.exists(), "Target file created before approval!")

        step1_id = pending[0]["action_id"]
        app1 = self.client.ssa_approve(step1_id, timeout=600.0)
        self.assertEqual(app1.status, 200, app1.text)
        app1_json = app1.require_json()
        self.assertTrue(app1_json["action_result"]["ok"], app1_json)
        if app1_json.get("pending_actions"):
            self.assertEqual(app1_json.get("status"), "awaiting_approval")
            self.assertTrue(app1_json.get("requires_approval"))

        # Double-approve on step1_id must fail cleanly without re-running
        reapprove = self.client.ssa_approve(step1_id)
        self.assertIn(reapprove.status, (400, 404, 409), reapprove.text)
        self.assertIn("error", reapprove.require_json())


if __name__ == "__main__":
    unittest.main()
