"""Tier 2 Boundary & Corner Case E2E tests for F5: Node Action mTLS API (/node/action)."""

from __future__ import annotations

import base64
import hashlib
import socket
import ssl
import unittest
import uuid
from pathlib import Path

from tests.e2e.harness import ClusterConfig, MassCluster, generate_test_pki


class TestTier2F5NodeApi(unittest.TestCase):
    """Boundary, negative, mTLS, and backwards-compat tests for /node/* endpoints."""

    cluster: MassCluster
    node_client: object

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id="e2e-t2-f5-node"))
        cls.cluster.start()
        cls.node_client = cls.cluster.create_node_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def _assert_action_schema(self, data: dict, expected_action: str | None = None) -> None:
        required = ("ok", "exit_code", "action", "platform", "summary", "output", "error", "data")
        for key in required:
            self.assertIn(key, data, f"Missing key {key!r} in {data!r}")
        self.assertIsInstance(data["ok"], bool)
        self.assertIsInstance(data["exit_code"], int)
        self.assertIsInstance(data["action"], str)
        self.assertIn(data["platform"], ("windows", "linux"))
        self.assertIsInstance(data["summary"], str)
        self.assertIsInstance(data["output"], str)
        self.assertIsInstance(data["error"], str)
        self.assertIsInstance(data["data"], dict)
        if expected_action is not None:
            self.assertEqual(data["action"], expected_action)

    def test_f5_unknown_action_returns_400_with_8_key_schema(self) -> None:
        resp = self.node_client.post_action("unknown.operation", {"foo": "bar"})
        self.assertEqual(resp.status, 400, resp.text)
        data = resp.require_json()
        self._assert_action_schema(data, expected_action="unknown.operation")
        self.assertFalse(data["ok"])
        self.assertEqual(data["exit_code"], -1)
        self.assertIn("Unknown action", data["error"])
        self.assertEqual(data["data"], {})

    def test_f5_malformed_and_non_object_json_returns_400(self) -> None:
        for raw in ("{bad json", "", "[]", '"just_a_string"', "12345", "null"):
            with self.subTest(raw=raw):
                resp = self.node_client.request("POST", "/node/action", raw_body=raw)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self._assert_action_schema(data)
                self.assertFalse(data["ok"])
                self.assertEqual(data["exit_code"], -1)

    def test_f5_missing_action_and_params_object_boundaries(self) -> None:
        bad_requests = [
            {},
            {"action": ""},
            {"action": 123},
            {"action": "windows.list", "params": []},
            {"action": "windows.list", "params": "invalid"},
            {"action": "windows.list", "params": 42},
        ]
        for body in bad_requests:
            with self.subTest(body=body):
                resp = self.node_client.request("POST", "/node/action", json_body=body)
                self.assertEqual(resp.status, 400, resp.text)
                data = resp.require_json()
                self._assert_action_schema(data)
                self.assertFalse(data["ok"])

        # Omitted or null params defaults to {} -> succeeds for parameterless actions
        for payload in (
            {"action": "windows.list"},
            {"action": "windows.list", "params": None},
            {"action": "process.list"},
        ):
            with self.subTest(payload=payload):
                resp_ok = self.node_client.request("POST", "/node/action", json_body=payload)
                self.assertEqual(resp_ok.status, 200, resp_ok.text)
                data_ok = resp_ok.require_json()
                self._assert_action_schema(data_ok, expected_action=payload["action"])
                self.assertTrue(data_ok["ok"])

        # Omitted params on action with required params returns 400
        resp_req = self.node_client.request("POST", "/node/action", json_body={"action": "files.read"})
        self.assertEqual(resp_req.status, 400, resp_req.text)
        self.assertFalse(resp_req.require_json()["ok"])

    def test_f5_mtls_rejects_missing_and_untrusted_client_certificates(self) -> None:
        rejected_no_cert, detail = self.node_client.probe_without_client_cert()
        self.assertTrue(rejected_no_cert, f"Expected mTLS rejection without cert: {detail}")

        # Generate an unrelated PKI client cert not signed by this cluster's CA
        rogue_dir = self.cluster.sandbox_dir / f"rogue_pki_{uuid.uuid4().hex[:6]}"
        rogue_pki = generate_test_pki(rogue_dir)
        assert self.cluster.pki is not None
        assert self.cluster.node_ctrl_port is not None

        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self.cluster.pki.ca_cert))
        ctx.load_cert_chain(certfile=str(rogue_pki.client_cert), keyfile=str(rogue_pki.client_key))

        rejected_untrusted = False
        try:
            with socket.create_connection(("127.0.0.1", self.cluster.node_ctrl_port), timeout=5.0) as sock:
                with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls_sock:
                    tls_sock.settimeout(5.0)
                    tls_sock.sendall(
                        b"POST /node/action HTTP/1.1\r\nHost: 127.0.0.1\r\n"
                        b"Content-Length: 2\r\nConnection: close\r\n\r\n{}"
                    )
                    data = tls_sock.recv(4096)
                    if not data:
                        rejected_untrusted = True
        except (ssl.SSLError, ConnectionError, TimeoutError, OSError):
            rejected_untrusted = True

        self.assertTrue(rejected_untrusted, "Node accepted client cert signed by untrusted CA")

    def test_f5_legacy_node_exec_backwards_compatibility_and_cwd_persistence(self) -> None:
        bad_json = self.node_client.request("POST", "/node/exec", raw_body="{bad")
        self.assertEqual(bad_json.status, 400, bad_json.text)

        empty_cmd = self.node_client.exec("")
        self.assertEqual(empty_cmd.status, 400, empty_cmd.text)
        self.assertIn("error", empty_cmd.require_json())

        target_dir = self.cluster.sandbox_dir / f"exec_cwd_{uuid.uuid4().hex[:6]}"
        target_dir.mkdir(parents=True, exist_ok=True)
        escaped = str(target_dir).replace("'", "''")
        cd_resp = self.node_client.exec(f"Set-Location -LiteralPath '{escaped}'")
        self.assertEqual(cd_resp.status, 200, cd_resp.text)
        cd_json = cd_resp.require_json()
        self.assertFalse(cd_json["requires_password"])
        self.assertEqual(cd_json["exit_code"], 0, cd_resp.text)
        self.assertEqual(Path(cd_json["cwd"]).resolve(), target_dir.resolve())

        pwd_resp = self.node_client.exec("(Get-Location).Path")
        self.assertEqual(pwd_resp.status, 200, pwd_resp.text)
        pwd_json = pwd_resp.require_json()
        self.assertEqual(pwd_json["exit_code"], 0, pwd_resp.text)
        self.assertEqual(Path(pwd_json["output"].strip()).resolve(), target_dir.resolve())

    def test_f5_legacy_node_files_read_write_backwards_compat_and_errors(self) -> None:
        missing_path = self.cluster.sandbox_dir / f"missing_{uuid.uuid4().hex[:6]}.bin"
        read_miss = self.node_client.files_read(str(missing_path))
        self.assertEqual(read_miss.status, 404, read_miss.text)
        self.assertIn("error", read_miss.require_json())

        # SHA-256 mismatch on /node/files/write -> 400
        payload = b"MASSPORTAL_LEGACY_CHECK"
        b64 = base64.b64encode(payload).decode("ascii")
        target = self.cluster.sandbox_dir / f"legacy_{uuid.uuid4().hex[:6]}.txt"
        bad_sha_resp = self.node_client.request(
            "POST",
            "/node/files/write",
            json_body={"path": str(target), "content_b64": b64, "sha256": "0" * 64},
        )
        self.assertEqual(bad_sha_resp.status, 400, bad_sha_resp.text)
        self.assertFalse(target.exists())

        # Valid write + read roundtrip -> 200
        write_ok = self.node_client.files_write(str(target), payload)
        self.assertEqual(write_ok.status, 200, write_ok.text)
        self.assertEqual(write_ok.require_json()["status"], "written")
        self.assertEqual(write_ok.require_json()["sha256"], hashlib.sha256(payload).hexdigest())

        read_ok = self.node_client.files_read(str(target))
        self.assertEqual(read_ok.status, 200, read_ok.text)
        self.assertEqual(base64.b64decode(read_ok.require_json()["content_b64"]), payload)


if __name__ == "__main__":
    unittest.main()
