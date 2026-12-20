"""Tier 2 Boundary & Corner Case E2E tests for F6: SI/SSA Agentic Loop & Delegation."""

from __future__ import annotations

import inspect
import unittest

from tests.e2e.harness import ClusterConfig, MassCluster, MassPortalClient, pick_ollama_model


class TestTier2F6SsaAgent(unittest.TestCase):
    """Boundary, negative, and contract tests for /v1/ssa/models and /v1/ssa/query."""

    cluster: MassCluster
    client: MassPortalClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(start_node=False, node_id="e2e-t2-f6-node"))
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f6_ssa_query_missing_or_empty_required_fields_400(self) -> None:
        bad_payloads = [
            {},
            {"query": "Açık pencereleri listele"},
            {"model_id": "", "query": "Açık pencereleri listele"},
            {"model_id": "gemma4:12b"},
            {"model_id": "gemma4:12b", "query": ""},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                resp = self.client.signed_request("POST", "/v1/ssa/query", json_body=payload)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertIn("error", data)
                self.assertTrue(str(data["error"]).strip())

    def test_f6_ssa_query_malformed_json_and_wrong_field_types_400(self) -> None:
        # Raw malformed / empty / non-object JSON
        for raw in ("{bad json", "", "[]", '"string_body"'):
            with self.subTest(raw=raw):
                resp = self.client.signed_request("POST", "/v1/ssa/query", raw_body=raw)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertIn("error", data)

        # Wrong JSON types must return structured 400 JSON error (never 500 type_error)
        wrong_type_payloads = [
            {"model_id": 123, "query": ["not_str"]},
            {"model_id": None, "query": "merhaba"},
            {"model_id": "gemma4:12b", "query": {"nested": True}},
            {"model_id": "gemma4:12b", "query": "merhaba", "scope_node_id": 42},
        ]
        for payload in wrong_type_payloads:
            with self.subTest(payload=payload):
                resp = self.client.signed_request("POST", "/v1/ssa/query", json_body=payload)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self.assertIn("error", data)

    def test_f6_ssa_query_unknown_model_returns_502_json(self) -> None:
        resp = self.client.ssa_query(
            model_id="nonexistent-mass-e2e-model:999b",
            query="Merhaba, sistem durumu nedir?",
            scope_node_id=None,
            timeout=30.0,
        )
        self.assertEqual(resp.status, 502, resp.text)
        data = resp.require_json()
        self.assertIn("error", data)
        self.assertTrue(str(data["error"]).strip())

    def test_f6_ssa_query_offline_scope_node_and_contract_schema(self) -> None:
        model_id = pick_ollama_model()
        resp = self.client.ssa_query(
            model_id=model_id,
            query="Açık pencereleri listele.",
            scope_node_id="offline-node-404",
            timeout=600.0,
        )
        if resp.status in (400, 404):
            data = resp.require_json()
            self.assertIn("error", data)
            self.assertTrue(str(data["error"]).strip())
            return

        self.assertEqual(resp.status, 200, resp.text)
        data = resp.require_json()
        required_keys = (
            "model_id",
            "runtime",
            "session_id",
            "status",
            "full_access",
            "requires_approval",
            "answer",
            "pending_actions",
            "executed_actions",
        )
        for key in required_keys:
            self.assertIn(key, data, f"Missing M2 Interface #3 key {key!r} in {data!r}")
        self.assertIn(data["status"], ("completed", "awaiting_approval", "error"))
        self.assertIsInstance(data["full_access"], bool)
        self.assertIsInstance(data["requires_approval"], bool)
        self.assertIsInstance(data["pending_actions"], list)
        self.assertIsInstance(data["executed_actions"], list)
        self.assertEqual(data["executed_actions"], [])

    def test_f6_ssa_auth_401_and_client_timeout_boundary(self) -> None:
        # Unauthenticated requests -> 401 JSON error
        unauth_models = self.client.unsigned_request("GET", "/v1/ssa/models")
        self.assertEqual(unauth_models.status, 401, unauth_models.text)
        self.assertIn("error", unauth_models.require_json())

        unauth_query = self.client.unsigned_request(
            "POST",
            "/v1/ssa/query",
            json_body={"model_id": "gemma4:12b", "query": "test"},
        )
        self.assertEqual(unauth_query.status, 401, unauth_query.text)
        self.assertIn("error", unauth_query.require_json())

        # Replayed nonce -> 401 JSON error
        nonce = self.client.get_challenge()
        first = self.client.signed_request("GET", "/v1/ssa/models", nonce=nonce)
        self.assertEqual(first.status, 200, first.text)
        self.assertIsInstance(first.require_json().get("models"), list)

        replayed = self.client.signed_request("GET", "/v1/ssa/models", nonce=nonce)
        self.assertEqual(replayed.status, 401, replayed.text)
        self.assertIn("error", replayed.require_json())

        # Harness client timeout default must accommodate long cold/overthinker inference
        timeout_param = inspect.signature(MassPortalClient.ssa_query).parameters["timeout"]
        self.assertGreaterEqual(float(timeout_param.default), 600.0)


if __name__ == "__main__":
    unittest.main()
