"""Tier 2 Boundary & Corner Case E2E tests for F8: Backend Settings Persistence & API."""

from __future__ import annotations

import base64
import subprocess
import unittest

from tests.e2e.harness import ClusterConfig, MassCluster, MassPortalClient
from tests.e2e.harness.process_mgr import _terminate_proc


class TestTier2F8Settings(unittest.TestCase):
    """Boundary, negative, and SQLite persistence tests for /v1/settings and /v1/health."""

    cluster: MassCluster
    client: MassPortalClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(start_node=False, node_id="e2e-t2-f8-node"))
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f8_settings_unauthenticated_tampered_and_replay_401(self) -> None:
        for method, path, body in (
            ("GET", "/v1/settings", None),
            ("POST", "/v1/settings", {"full_access": True}),
        ):
            with self.subTest(method=method, case="unauthenticated"):
                unauth = self.client.unsigned_request(method, path, json_body=body)
                self.assertEqual(unauth.status, 401, unauth.text)
                self.assertIn("error", unauth.require_json())

            with self.subTest(method=method, case="tampered_sig"):
                nonce = self.client.get_challenge()
                raw_payload = "" if body is None else '{"full_access":true}'
                sig = self.client.sign_canonical(method, path, nonce, raw_payload)
                sig_bytes = bytearray(base64.b64decode(sig))
                sig_bytes[-1] ^= 0xFF
                tampered_sig = base64.b64encode(bytes(sig_bytes)).decode("ascii")
                bad = self.client.signed_request(
                    method,
                    path,
                    raw_body=raw_payload if body is not None else None,
                    nonce=nonce,
                    signature=tampered_sig,
                )
                self.assertEqual(bad.status, 401, bad.text)
                self.assertIn("error", bad.require_json())

        # Replay on GET /v1/settings
        replay_nonce = self.client.get_challenge()
        first = self.client.signed_request("GET", "/v1/settings", nonce=replay_nonce)
        self.assertEqual(first.status, 200, first.text)
        second = self.client.signed_request("GET", "/v1/settings", nonce=replay_nonce)
        self.assertEqual(second.status, 401, second.text)
        self.assertIn("error", second.require_json())

    def test_f8_settings_post_invalid_json_and_empty_body_400(self) -> None:
        for raw in ("{bad json", "", "[]", '"true"', "123"):
            with self.subTest(raw=raw):
                resp = self.client.signed_request("POST", "/v1/settings", raw_body=raw)
                self.assertEqual(resp.status, 400, resp.text)
                self.assertIn("error", resp.require_json())

    def test_f8_settings_post_missing_or_non_bool_full_access_400(self) -> None:
        # Ensure known baseline first
        init_get = self.client.get_settings()
        self.assertEqual(init_get.status, 200, init_get.text)

        bad_bodies = [
            {},
            {"full_access": "true"},
            {"full_access": 1},
            {"full_access": 0},
            {"full_access": None},
            {"policy_mode": "full_access"},
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                resp = self.client.signed_request("POST", "/v1/settings", json_body=body)
                self.assertEqual(resp.status, 400, resp.text)
                self.assertIn("error", resp.require_json())

        after_get = self.client.get_settings()
        self.assertEqual(after_get.status, 200, after_get.text)
        after_json = after_get.require_json()
        self.assertIs(after_json["full_access"], False)
        self.assertEqual(after_json["policy_mode"], "restricted")

    def test_f8_settings_idempotent_toggle_and_health_policy_fields(self) -> None:
        # 1. Default restricted
        r0 = self.client.get_settings()
        self.assertEqual(r0.status, 200, r0.text)
        self.assertEqual(r0.require_json(), {"full_access": False, "policy_mode": "restricted"})

        # 2. Idempotent False -> False
        for _ in range(2):
            rf = self.client.set_settings(False)
            self.assertEqual(rf.status, 200, rf.text)
            self.assertEqual(rf.require_json(), {"full_access": False, "policy_mode": "restricted"})

        # 3. Idempotent True -> True + /v1/health sync
        for _ in range(2):
            rt = self.client.set_settings(True)
            self.assertEqual(rt.status, 200, rt.text)
            self.assertEqual(rt.require_json(), {"full_access": True, "policy_mode": "full_access"})

        h_true = self.client.health()
        self.assertEqual(h_true.status, 200, h_true.text)
        h_true_json = h_true.require_json()
        self.assertIs(h_true_json["full_access"], True)
        self.assertEqual(h_true_json["policy_mode"], "full_access")

        # 4. Toggle back to False + /v1/health sync
        rb = self.client.set_settings(False)
        self.assertEqual(rb.status, 200, rb.text)
        self.assertEqual(rb.require_json(), {"full_access": False, "policy_mode": "restricted"})

        h_false = self.client.health()
        self.assertEqual(h_false.status, 200, h_false.text)
        h_false_json = h_false.require_json()
        self.assertIs(h_false_json["full_access"], False)
        self.assertEqual(h_false_json["policy_mode"], "restricted")

    def test_f8_settings_persists_across_master_restart_sqlite(self) -> None:
        with MassCluster(ClusterConfig(start_node=False, node_id="e2e-t2-f8-persist")) as iso:
            client = iso.create_paired_client()

            set_resp = client.set_settings(True)
            self.assertEqual(set_resp.status, 200, set_resp.text)
            self.assertIs(set_resp.require_json()["full_access"], True)

            # Stop mass_master strictly by PID and restart against the same SQLite DB/PKI/port
            _terminate_proc(iso.master_proc, timeout=3.0)
            iso.master_proc = None
            if iso._master_log_fh is not None:
                iso._master_log_fh.close()
                iso._master_log_fh = None

            assert iso.pki is not None
            master_exe = iso._exe("mass_master")
            iso._master_log_fh = open(iso.master_log_path, "a", encoding="utf-8", errors="replace")
            master_cmd = [
                str(master_exe),
                "--port",
                str(iso.portal_port),
                "--node-port",
                str(iso.node_mtls_port),
                "--db",
                str(iso.db_path),
                "--license",
                str(iso.license_path),
                "--pubkey",
                str(iso.vendor_pub_path),
                "--cert",
                str(iso.pki.master_cert),
                "--key",
                str(iso.pki.master_key),
                "--ca",
                str(iso.pki.ca_cert),
            ]
            iso.master_proc = subprocess.Popen(
                master_cmd,
                cwd=str(iso.temp_dir),
                env=iso._child_env(),
                stdout=iso._master_log_fh,
                stderr=subprocess.STDOUT,
            )
            iso._wait_for_master_ready()

            persisted = client.get_settings()
            self.assertEqual(persisted.status, 200, persisted.text)
            self.assertEqual(
                persisted.require_json(),
                {"full_access": True, "policy_mode": "full_access"},
            )

            health_after = client.health()
            self.assertEqual(health_after.status, 200, health_after.text)
            self.assertIs(health_after.require_json()["full_access"], True)
            self.assertEqual(health_after.require_json()["policy_mode"], "full_access")


if __name__ == "__main__":
    unittest.main()
