"""Self-tests verifying the MASSPORTAL E2E harness, isolation, crypto, clients, and tooling."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import http.server
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID

from tests.e2e.harness import (
    FORBIDDEN_PORTS,
    ClusterConfig,
    MassCluster,
    MassPortalClient,
    WindowFixture,
    allocate_distinct_ports,
    allocate_free_port,
    check_vs18_cmake_cache,
    create_unicode_sandbox,
    discover_ctest,
    generate_test_pki,
    inspect_android_contracts,
    inspect_linux_contracts,
    is_pid_alive,
    list_android_sources,
    probe_ollama,
    run_gradle_version,
)

E2E_DIR = Path(__file__).resolve().parent
RUNNER_PATH = E2E_DIR / "run_e2e.py"


class TestPortAllocation(unittest.TestCase):
    def test_allocate_distinct_ports_never_uses_forbidden_ports(self) -> None:
        ports = allocate_distinct_ports(12)
        self.assertEqual(len(ports), 12)
        self.assertEqual(len(set(ports)), 12)
        for p in ports:
            self.assertNotIn(p, FORBIDDEN_PORTS)
            self.assertGreater(p, 0)
            self.assertLessEqual(p, 65535)

    def test_allocate_free_port_respects_custom_exclude(self) -> None:
        first = allocate_free_port()
        second = allocate_free_port(exclude={first})
        self.assertNotEqual(first, second)
        self.assertNotIn(first, FORBIDDEN_PORTS)
        self.assertNotIn(second, FORBIDDEN_PORTS)


class TestPkiAndEcdsaSigning(unittest.TestCase):
    def test_generate_test_pki_extensions_and_signatures(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mass_e2e_pki_") as tmp:
            pki = generate_test_pki(Path(tmp) / "certs")
            ca_cert = x509.load_pem_x509_certificate(pki.ca_cert.read_bytes())
            ca_bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            self.assertTrue(ca_bc.ca)
            ca_ku = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value
            self.assertTrue(ca_ku.key_cert_sign)
            self.assertTrue(ca_ku.crl_sign)

            ca_pub = ca_cert.public_key()
            assert isinstance(ca_pub, ec.EllipticCurvePublicKey)

            for leaf_path in (pki.master_cert, pki.node_cert, pki.client_cert):
                leaf = x509.load_pem_x509_certificate(leaf_path.read_bytes())
                bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
                self.assertFalse(bc.ca)
                ku = leaf.extensions.get_extension_for_class(x509.KeyUsage).value
                self.assertTrue(ku.digital_signature)
                self.assertTrue(ku.key_encipherment)
                eku = leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                self.assertIn(ExtendedKeyUsageOID.SERVER_AUTH, list(eku))
                self.assertIn(ExtendedKeyUsageOID.CLIENT_AUTH, list(eku))
                san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                dns_vals = san.get_values_for_type(x509.DNSName)
                ip_vals = [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
                self.assertIn("localhost", dns_vals)
                self.assertIn("127.0.0.1", ip_vals)
                ca_pub.verify(
                    leaf.signature,
                    leaf.tbs_certificate_bytes,
                    ec.ECDSA(leaf.signature_hash_algorithm),
                )

    def test_portal_client_spki_pem_and_canonical_der_signature(self) -> None:
        client = MassPortalClient("https://127.0.0.1:65000", insecure_skip_verify=True)
        self.assertTrue(client.public_key_pem.startswith("-----BEGIN PUBLIC KEY-----\n"))
        self.assertTrue(client.public_key_pem.strip().endswith("-----END PUBLIC KEY-----"))

        pub = serialization.load_pem_public_key(client.public_key_pem.encode("ascii"))
        assert isinstance(pub, ec.EllipticCurvePublicKey)

        nonce = "0123456789abcdef" * 4
        body = '{"query":"merhaba öüğşıç"}'
        sig_with_query = client.sign_canonical("POST", "/v1/ssa/query?foo=1&bar=2", nonce, body)
        sig_no_query = client.sign_canonical("POST", "/v1/ssa/query", nonce, body)

        body_sha = hashlib.sha256(body.encode("utf-8")).hexdigest()
        canonical = f"POST\n/v1/ssa/query\n{nonce}\n{body_sha}".encode("utf-8")

        pub.verify(base64.b64decode(sig_with_query), canonical, ec.ECDSA(hashes.SHA256()))
        pub.verify(base64.b64decode(sig_no_query), canonical, ec.ECDSA(hashes.SHA256()))

    def test_portal_client_raw_bytes_signing_and_base_path_prefix(self) -> None:
        raw_payload = b"\xff\xfe\xfd"
        nonce = "abcdef0123456789" * 4

        with tempfile.TemporaryDirectory(prefix="mass_e2e_prefix_") as tmp:
            pki = generate_test_pki(Path(tmp) / "certs")
            captured: dict[str, object] = {}

            class _CaptureHandler(http.server.BaseHTTPRequestHandler):
                def do_POST(self) -> None:
                    length = int(self.headers.get("Content-Length", "0"))
                    body = self.rfile.read(length)
                    captured["path"] = self.path
                    captured["nonce"] = self.headers.get("X-MASS-Nonce")
                    captured["signature"] = self.headers.get("X-MASS-Signature")
                    captured["body"] = body
                    resp = b'{"ok":true}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(resp)))
                    self.end_headers()
                    self.wfile.write(resp)

                def log_message(self, format: str, *args: object) -> None:
                    return

            server = http.server.HTTPServer(("127.0.0.1", 0), _CaptureHandler)
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(certfile=str(pki.master_cert), keyfile=str(pki.master_key))
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                client = MassPortalClient(
                    f"https://127.0.0.1:{port}/proxy/api",
                    ca_cert_path=pki.ca_cert,
                )
                direct_sig = client.sign_canonical("POST", "/proxy/api/v1/settings", nonce, raw_payload)
                resp = client.signed_request(
                    "POST",
                    "/v1/settings?dry=1",
                    raw_body=raw_payload,
                    nonce=nonce,
                )
                self.assertEqual(resp.status, 200)
                self.assertEqual(captured.get("path"), "/proxy/api/v1/settings?dry=1")
                self.assertEqual(captured.get("body"), raw_payload)
                self.assertEqual(captured.get("nonce"), nonce)

                pub = serialization.load_pem_public_key(client.public_key_pem.encode("ascii"))
                assert isinstance(pub, ec.EllipticCurvePublicKey)
                expected_sha = hashlib.sha256(raw_payload).hexdigest()
                canonical = f"POST\n/proxy/api/v1/settings\n{nonce}\n{expected_sha}".encode("utf-8")
                pub.verify(base64.b64decode(direct_sig), canonical, ec.ECDSA(hashes.SHA256()))
                wire_sig = captured.get("signature")
                assert isinstance(wire_sig, str)
                pub.verify(base64.b64decode(wire_sig), canonical, ec.ECDSA(hashes.SHA256()))
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2.0)


class TestLiveIsolatedCluster(unittest.TestCase):
    def test_isolated_cluster_pairing_auth_security_and_node_mtls(self) -> None:
        cfg = ClusterConfig(node_id="e2e-self-node", node_role="workstation")
        with MassCluster(cfg) as cluster:
            self.assertNotIn(cluster.portal_port, FORBIDDEN_PORTS)
            self.assertNotIn(cluster.node_mtls_port, FORBIDDEN_PORTS)
            self.assertNotIn(cluster.node_ctrl_port, FORBIDDEN_PORTS)
            self.assertEqual(
                len({cluster.portal_port, cluster.node_mtls_port, cluster.node_ctrl_port}),
                3,
            )
            self.assertEqual(cluster.is_running(), {"master": True, "node": True})

            # 1. Challenge endpoint returns 64-hex nonce
            unpaired = cluster.create_portal_client()
            nonce = unpaired.get_challenge()
            self.assertRegex(nonce, r"^[0-9a-f]{64}$")

            # 2. Missing auth on /v1/health -> 401
            unauth_resp = unpaired.unsigned_request("GET", "/v1/health")
            self.assertEqual(unauth_resp.status, 401)

            # 3. Pair primary client; second pair attempt with pre-issued code -> 409
            code1 = cluster.generate_pair_code()
            code2 = cluster.generate_pair_code()
            client = cluster.create_portal_client()
            pair_resp = client.pair(code1)
            self.assertEqual(pair_resp.status, 200, pair_resp.text)
            second_client = cluster.create_portal_client()
            conflict_resp = second_client.pair(code2)
            self.assertEqual(conflict_resp.status, 409)

            # 4. Signed /v1/health & /v1/nodes -> 200 and node online
            health_resp = client.health()
            self.assertEqual(health_resp.status, 200, health_resp.text)
            health_json = health_resp.require_json()
            self.assertEqual(health_json.get("status"), "ok")
            self.assertEqual(health_json.get("portal_port"), cluster.portal_port)

            online_node = cluster.wait_for_node_online(client, node_id="e2e-self-node", timeout=15.0)
            self.assertEqual(online_node.get("status"), "online")

            # 5. Replay protection: reusing a consumed nonce returns 401
            reused_nonce = client.get_challenge()
            first_use = client.signed_request("GET", "/v1/health", nonce=reused_nonce)
            self.assertEqual(first_use.status, 200)
            replay_use = client.signed_request("GET", "/v1/health", nonce=reused_nonce)
            self.assertEqual(replay_use.status, 401)

            # 6. Tampered signature returns 401
            fresh_nonce = client.get_challenge()
            valid_sig = client.sign_canonical("GET", "/v1/health", fresh_nonce, "")
            tampered_bytes = bytearray(base64.b64decode(valid_sig))
            tampered_bytes[-1] ^= 0xFF
            tampered_sig = base64.b64encode(bytes(tampered_bytes)).decode("ascii")
            tampered_resp = client.signed_request(
                "GET", "/v1/health", nonce=fresh_nonce, signature=tampered_sig
            )
            self.assertEqual(tampered_resp.status, 401)

            # 7. Node mTLS direct client: /node/exec and /node/files/{write,read}
            node_cli = cluster.create_node_client()
            exec_resp = node_cli.exec("echo MASS_E2E_OK")
            self.assertEqual(exec_resp.status, 200, exec_resp.text)
            exec_json = exec_resp.require_json()
            self.assertEqual(exec_json.get("exit_code"), 0)
            self.assertIn("MASS_E2E_OK", exec_json.get("output", ""))

            test_file = cluster.sandbox_dir / "roundtrip_turkish.txt"
            payload_bytes = "MASSPORTAL_UTF8_öüğşıçÖÜĞŞİÇ".encode("utf-8")
            write_resp = node_cli.files_write(str(test_file), payload_bytes)
            self.assertEqual(write_resp.status, 200, write_resp.text)
            read_resp = node_cli.files_read(str(test_file))
            self.assertEqual(read_resp.status, 200, read_resp.text)
            read_json = read_resp.require_json()
            decoded = base64.b64decode(read_json["content_b64"])
            self.assertEqual(decoded, payload_bytes)

            # 8. Node mTLS rejects connection without client certificate
            rejected, detail = node_cli.probe_without_client_cert()
            self.assertTrue(rejected, f"Expected mTLS rejection without client cert, got: {detail}")

            # 9. Revoke device and verify create_paired_client() re-pairs cleanly
            cluster.revoke_device()
            repaired_client = cluster.create_paired_client()
            repaired_health = repaired_client.health()
            self.assertEqual(repaired_health.status, 200)

    def test_cluster_cleanup_on_exception_kills_pids_and_removes_temp_dir(self) -> None:
        captured_pids: dict[str, int | None] = {}
        captured_temp: Path | None = None

        class _SentinelError(RuntimeError):
            pass

        with self.assertRaises(_SentinelError):
            with MassCluster(ClusterConfig(node_id="e2e-cleanup-node")) as cluster:
                captured_pids = dict(cluster.pids)
                captured_temp = cluster.temp_dir
                self.assertIsNotNone(captured_pids["master"])
                self.assertIsNotNone(captured_pids["node"])
                self.assertTrue(is_pid_alive(captured_pids["master"]))
                self.assertTrue(is_pid_alive(captured_pids["node"]))
                self.assertTrue(captured_temp.exists())
                raise _SentinelError("intentional failure to verify cleanup")

        self.assertFalse(is_pid_alive(captured_pids["master"]))
        self.assertFalse(is_pid_alive(captured_pids["node"]))
        assert captured_temp is not None
        self.assertFalse(captured_temp.exists())

    def test_cluster_start_node_false_sets_node_url_none_and_queries_master(self) -> None:
        cfg = ClusterConfig(start_node=False)
        with MassCluster(cfg) as cluster:
            self.assertIsNone(cluster.node_url)
            self.assertEqual(cluster.is_running(), {"master": True, "node": False})
            with self.assertRaises(RuntimeError):
                cluster.create_node_client()

            client = cluster.create_paired_client()
            health_resp = client.health()
            self.assertEqual(health_resp.status, 200, health_resp.text)
            self.assertEqual(health_resp.require_json().get("status"), "ok")

            nodes_resp = client.nodes()
            self.assertEqual(nodes_resp.status, 200, nodes_resp.text)
            nodes_list = nodes_resp.require_json().get("nodes", [])
            online_nodes = [n for n in nodes_list if n.get("status") == "online"]
            self.assertEqual(len(online_nodes), 0)

            with MassCluster(ClusterConfig(base_url=cluster.portal_url)) as ext_cluster:
                self.assertIsNone(ext_cluster.node_url)
                with self.assertRaises(RuntimeError) as ctx:
                    ext_cluster.create_paired_client()
                self.assertIn("pair_code", str(ctx.exception))


class TestRunnerAndToolingProbes(unittest.TestCase):
    def test_runner_cli_empty_tier_exits_2_and_writes_json_report(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mass_e2e_report_") as tmp:
            report_path = Path(tmp) / "tier1_report.json"
            proc = subprocess.run(
                [
                    sys.executable,
                    str(RUNNER_PATH),
                    "--tier",
                    "1",
                    "--pattern",
                    "__nonexistent_e2e_filter__",
                    "--json-report",
                    str(report_path),
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30,
                check=False,
            )
            self.assertEqual(proc.returncode, 2, f"stdout={proc.stdout}\nstderr={proc.stderr}")
            self.assertTrue(report_path.is_file())
            data = json.loads(report_path.read_text(encoding="utf-8"))
            self.assertEqual(data["overall"]["tier"], "1")
            self.assertEqual(data["overall"]["ran"], 0)
            self.assertEqual(data["overall"]["status"], "NO_TESTS")
            self.assertEqual(data["overall"]["exit_code"], 2)

    def test_tooling_probes_and_unicode_sandbox_and_window_fixture(self) -> None:
        ollama_info = probe_ollama()
        self.assertIn("reachable", ollama_info)
        self.assertIsInstance(ollama_info["models"], list)

        cmake_info = check_vs18_cmake_cache()
        self.assertTrue(cmake_info["exists"])
        self.assertTrue(cmake_info["is_vs18"], cmake_info)
        self.assertTrue(cmake_info["has_vcpkg"], cmake_info)

        ctests = discover_ctest()
        self.assertGreaterEqual(len(ctests), 14, f"Unexpected CTest list: {ctests}")

        kt_files = list_android_sources()
        self.assertGreaterEqual(len(kt_files), 8)
        android_contracts = inspect_android_contracts()
        self.assertTrue(android_contracts["has_sha256_ecdsa"])
        self.assertTrue(android_contracts["has_x_mass_nonce"])
        self.assertTrue(android_contracts["has_x_mass_signature"])

        linux_contracts = inspect_linux_contracts()
        self.assertTrue(linux_contracts["pc_control_hpp_exists"])
        self.assertTrue(linux_contracts["pc_control_cpp_exists"])
        self.assertIn("has_linux_ifdef", linux_contracts)
        self.assertTrue(linux_contracts["has_linux_ifdef"])
        self.assertTrue(linux_contracts["has_std_filesystem"])
        self.assertTrue(linux_contracts["pc_control_has_linux_parsers"])
        self.assertTrue(linux_contracts["pc_control_has_posix_shell"])

        gradle_ver = run_gradle_version()
        self.assertTrue(gradle_ver["passed"], gradle_ver["stderr"])
        self.assertIn("Gradle", gradle_ver["stdout"])

        with create_unicode_sandbox() as sb:
            self.assertTrue(sb.quote_dir.is_dir())
            self.assertTrue(sb.sample_file.is_file())
            content = sb.sample_file.read_text(encoding="utf-8")
            self.assertIn("öüğşıç", content)
            root_path = sb.root
        self.assertFalse(root_path.exists())

        win_pid: int | None = None
        with WindowFixture() as wf:
            win_pid = wf.pid
            self.assertIsNotNone(win_pid)
            self.assertTrue(is_pid_alive(win_pid))
            if sys.platform == "win32":
                self.assertGreaterEqual(len(wf.hwnds), 1)
        self.assertFalse(is_pid_alive(win_pid))

    def test_window_fixture_overlapping_titles_isolates_pids(self) -> None:
        w1_pid: int | None = None
        w2_pid: int | None = None
        with (
            WindowFixture(title='MASSPORTAL_öüğşıç \'test\' "quote"') as w1,
            WindowFixture(title="MASSPORTAL_öüğşıç") as w2,
        ):
            w1_pid = w1.pid
            w2_pid = w2.pid
            self.assertIsNotNone(w1_pid)
            self.assertIsNotNone(w2_pid)
            self.assertNotEqual(w1_pid, w2_pid)
            if sys.platform == "win32":
                self.assertGreaterEqual(len(w1.hwnds), 1)
                self.assertGreaterEqual(len(w2.hwnds), 1)
                self.assertTrue(set(w1.hwnds).isdisjoint(set(w2.hwnds)))
                user32 = ctypes.windll.user32
                for hwnd in w2.hwnds:
                    owner_pid = ctypes.c_ulong(0)
                    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(owner_pid))
                    self.assertEqual(owner_pid.value, w2_pid)
                    self.assertNotEqual(owner_pid.value, w1_pid)
        self.assertFalse(is_pid_alive(w1_pid))
        self.assertFalse(is_pid_alive(w2_pid))


if __name__ == "__main__":
    unittest.main()
