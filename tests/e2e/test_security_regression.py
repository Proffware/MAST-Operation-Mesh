"""End-to-end security hardening regression suite for MASSPORTAL V5.

Covers:
1. Replay attack prevention, exclusive single-device lock, and constant-time pair codes.
2. Application-layer E2E encryption (ECDH P-256 + HKDF-SHA256 + AES-256-GCM) over
   simulated Cloudflare Tunnel headers (CF-Ray 426 enforcement + CF-Access checks).
3. mTLS Common Name role isolation on :8444 and :8445 + IDE ECDSA signing/revocation.
4. Agent-side ECDSA command authority verification (--require-cmd-sig) and
   direct exec allowlisting (--shell-allowlist) blocking shell metacharacters.
5. Audit log secret redaction.
6. Android Hardware Key Attestation enforcement (--require-attestation).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import http.client
import json
import os
import ssl
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID, ObjectIdentifier

from tests.e2e.harness import ClusterConfig, MassCluster, MassPortalClient
from tests.e2e.harness.certs import _issue_leaf_cert, _write_key_and_cert
from tests.e2e.harness.ports import allocate_distinct_ports
from tests.e2e.harness.process_mgr import _tcp_can_connect, _terminate_proc


def _der_tlv(tag: int, content: bytes) -> bytes:
    if len(content) < 128:
        length_bytes = bytes([len(content)])
    elif len(content) < 256:
        length_bytes = bytes([0x81, len(content)])
    else:
        length_bytes = bytes([0x82, (len(content) >> 8) & 0xFF, len(content) & 0xFF])
    return bytes([tag]) + length_bytes + content


def _build_android_attestation_ext(sec_level: int, challenge: bytes) -> bytes:
    inner = bytearray()
    inner += bytes([0x02, 0x01, 4])  # attestationVersion
    inner += bytes([0x0A, 0x01, sec_level])  # attestationSecurityLevel
    inner += bytes([0x02, 0x01, 4])  # keymasterVersion
    inner += bytes([0x0A, 0x01, sec_level])  # keymasterSecurityLevel
    inner += _der_tlv(0x04, challenge)
    inner += _der_tlv(0x04, b"")  # uniqueId
    inner += _der_tlv(0x30, b"")  # softwareEnforced
    inner += _der_tlv(0x30, b"")  # teeEnforced
    return _der_tlv(0x30, bytes(inner))


def _hkdf_aes256_key(
    own_priv: ec.EllipticCurvePrivateKey,
    peer_pub: ec.EllipticCurvePublicKey,
    aad: str,
    salt: str,
) -> bytes:
    shared = own_priv.exchange(ec.ECDH(), peer_pub)
    salt_bytes = salt.encode("utf-8") if salt else b"\x00" * 32
    prk = hmac.new(salt_bytes, shared, hashlib.sha256).digest()
    info = f"MASS-E2E-v1|{aad}".encode("utf-8") + b"\x01"
    return hmac.new(prk, info, hashlib.sha256).digest()


def _e2e_encrypt(
    server_pub_pem: str,
    plaintext: bytes,
    aad: str,
    nonce: str,
) -> tuple[str, ec.EllipticCurvePrivateKey, str]:
    server_pub = serialization.load_pem_public_key(server_pub_pem.encode("utf-8"))
    assert isinstance(server_pub, ec.EllipticCurvePublicKey)
    eph_priv = ec.generate_private_key(ec.SECP256R1())
    aes_key = _hkdf_aes256_key(eph_priv, server_pub, aad, nonce)
    iv = os.urandom(12)
    ct_and_tag = AESGCM(aes_key).encrypt(iv, plaintext, aad.encode("utf-8"))
    spki_der = eph_priv.public_key().public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    spki_b64 = base64.b64encode(spki_der).decode("ascii")
    env = {
        "v": 1,
        "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
        "epk_b64": spki_b64,
        "iv_b64": base64.b64encode(iv).decode("ascii"),
        "ct_b64": base64.b64encode(ct_and_tag).decode("ascii"),
    }
    return json.dumps(env, ensure_ascii=False), eph_priv, spki_b64


def _e2e_decrypt(
    own_priv: ec.EllipticCurvePrivateKey,
    envelope_json: str,
    aad: str,
    nonce: str,
) -> bytes:
    obj = json.loads(envelope_json)
    epk_der = base64.b64decode(obj["epk_b64"])
    iv = base64.b64decode(obj["iv_b64"])
    ct_and_tag = base64.b64decode(obj["ct_b64"])
    peer_pub = serialization.load_der_public_key(epk_der)
    assert isinstance(peer_pub, ec.EllipticCurvePublicKey)
    aes_key = _hkdf_aes256_key(own_priv, peer_pub, aad, nonce)
    return AESGCM(aes_key).decrypt(iv, ct_and_tag, aad.encode("utf-8"))


def _mtls_request(
    port: int,
    method: str,
    path: str,
    *,
    ca_cert: Path,
    client_cert: Path,
    client_key: Path,
    body: bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], str]:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(ca_cert))
    ctx.load_cert_chain(certfile=str(client_cert), keyfile=str(client_key))

    req_headers: dict[str, str] = {"Accept": "application/json"}
    if body is not None:
        req_headers["Content-Type"] = "application/json"
    if headers:
        req_headers.update(headers)

    conn = http.client.HTTPSConnection("127.0.0.1", port, timeout=15.0, context=ctx)
    try:
        conn.request(method, path, body=body, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}, raw
    finally:
        conn.close()


def _wait_tcp_port(port: int, timeout: float = 15.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _tcp_can_connect("127.0.0.1", port, timeout=0.3):
            return
        time.sleep(0.1)
    raise TimeoutError(f"TCP port 127.0.0.1:{port} did not become ready within {timeout}s")


class SecurityRegressionTests(unittest.TestCase):
    def test_sec01_replay_pair_lock_e2e_cf_and_audit_masking(self) -> None:
        with MassCluster(ClusterConfig(node_id="sec-node-01")) as cluster:
            code1 = cluster.generate_pair_code()
            code2 = cluster.generate_pair_code()
            other_client = cluster.create_portal_client()

            # 1. Wrong pair code -> 401
            bad_code = "000000" if code1 != "000000" else "111111"
            self.assertEqual(other_client.pair(bad_code).status, 401)

            client = cluster.create_paired_client(pair_code=code1)
            cluster.wait_for_node_online(client, timeout=15.0)

            # 2. Exclusive single-device lock -> 409 for second device
            self.assertEqual(other_client.pair(code2).status, 409)

            # 3. Replay attack prevention on signed request -> 401 on reuse
            nonce = client.get_challenge()
            sig = client.sign_canonical("GET", "/v1/health", nonce, b"")
            first = client.signed_request("GET", "/v1/health", nonce=nonce, signature=sig)
            self.assertEqual(first.status, 200)
            replay = client.signed_request("GET", "/v1/health", nonce=nonce, signature=sig)
            self.assertEqual(replay.status, 401)

            # 4. Plaintext request MUST be rejected with HTTP 426 by default (both LAN and Cloudflare Tunnel)
            lan_plain = client.signed_request("GET", "/v1/health", use_e2e=False)
            self.assertEqual(lan_plain.status, 426, lan_plain.text)
            cf_plain = client.signed_request(
                "GET",
                "/v1/health",
                extra_headers={"CF-Ray": "8f1234567890-IST"},
                use_e2e=False,
            )
            self.assertEqual(cf_plain.status, 426, cf_plain.text)

            # 5. Full E2E round-trip + Master CA-bound E2E key signature check
            ch_resp = client.unsigned_request("GET", "/v1/auth/challenge")
            self.assertEqual(ch_resp.status, 200)
            ch_json = ch_resp.require_json()
            e2e_pub = ch_json.get("e2e_public_key_pem", "")
            self.assertIn("BEGIN PUBLIC KEY", e2e_pub)
            self.assertTrue(ch_json.get("e2e_required"))
            self.assertTrue(ch_json.get("e2e_key_signature_b64"))
            self.assertIn("BEGIN CERTIFICATE", ch_json.get("e2e_cert_pem", ""))

            health_nonce = ch_json["nonce"]
            eph_get = ec.generate_private_key(ec.SECP256R1())
            spki_get_b64 = base64.b64encode(
                eph_get.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).decode("ascii")
            e2e_health = client.signed_request(
                "GET",
                "/v1/health",
                nonce=health_nonce,
                extra_headers={
                    "CF-Ray": "8f1234567891-IST",
                    "X-MASS-E2E": "v1",
                    "X-MASS-E2E-Client-Pub": spki_get_b64,
                },
            )
            self.assertEqual(e2e_health.status, 200, e2e_health.text)
            self.assertEqual(e2e_health.headers.get("x-mass-e2e"), "v1")
            health_plain = json.loads(
                _e2e_decrypt(eph_get, e2e_health.text, f"RESP\n/v1/health\n{health_nonce}", health_nonce).decode("utf-8")
            )
            self.assertEqual(health_plain["status"], "ok")
            self.assertTrue(health_plain["e2e_supported"])

            # 6. E2E POST /v1/console/exec + Audit log masking
            ch2 = client.unsigned_request("GET", "/v1/auth/challenge").require_json()
            n2 = ch2["nonce"]
            secret_cmd = "echo Bearer tok_super_secret_999 password=SuperSecretPw42"
            cmd_canonical = f"CMD\nsec-node-01\n{secret_cmd}\n{n2}".encode("utf-8")
            cmd_sig_b64 = base64.b64encode(
                client._private_key.sign(cmd_canonical, ec.ECDSA(hashes.SHA256()))
            ).decode("ascii")
            plain_exec = json.dumps(
                {
                    "target_node_id": "sec-node-01",
                    "command": secret_cmd,
                    "cmd_sig_b64": cmd_sig_b64,
                }
            ).encode("utf-8")
            aad_exec = f"POST\n/v1/console/exec\n{n2}"
            env_exec, eph_exec, _ = _e2e_encrypt(e2e_pub, plain_exec, aad_exec, n2)
            e2e_exec = client.signed_request(
                "POST",
                "/v1/console/exec",
                raw_body=env_exec,
                nonce=n2,
                extra_headers={
                    "CF-Ray": "8f1234567892-IST",
                    "X-MASS-E2E": "v1",
                },
            )
            self.assertIn(e2e_exec.status, (200, 202), e2e_exec.text)
            self.assertEqual(e2e_exec.headers.get("x-mass-e2e"), "v1")
            exec_dec = json.loads(
                _e2e_decrypt(eph_exec, e2e_exec.text, f"RESP\n/v1/console/exec\n{n2}", n2).decode("utf-8")
            )
            if e2e_exec.status == 200:
                self.assertEqual(exec_dec.get("exit_code"), 0)
            else:
                self.assertTrue(exec_dec.get("requires_approval"))

            # Tampered E2E envelope tag -> 400
            bad_env = json.loads(env_exec)
            ct_bytes = bytearray(base64.b64decode(bad_env["ct_b64"]))
            ct_bytes[0] ^= 0xFF
            bad_env["ct_b64"] = base64.b64encode(bytes(ct_bytes)).decode("ascii")
            tamper_resp = client.signed_request(
                "POST",
                "/v1/console/exec",
                raw_body=json.dumps(bad_env),
                extra_headers={"X-MASS-E2E": "v1"},
            )
            self.assertEqual(tamper_resp.status, 400, tamper_resp.text)

            # Audit log secret redaction
            audit = client.signed_request("GET", "/v1/audit/logs?limit=20")
            self.assertEqual(audit.status, 200, audit.text)
            audit_text = audit.text
            self.assertNotIn("tok_super_secret_999", audit_text)
            self.assertNotIn("SuperSecretPw42", audit_text)
            self.assertIn("[REDACTED]", audit_text)

            # 7. Device revoke & re-pair
            cluster.revoke_device()
            self.assertEqual(client.health().status, 401)
            re_code = cluster.generate_pair_code()
            self.assertEqual(other_client.pair(re_code).status, 200)
            self.assertEqual(other_client.health().status, 200)

    def test_sec02_mtls_cn_isolation_and_ide_ecdsa_pinning(self) -> None:
        with MassCluster(ClusterConfig(node_id="sec-node-02")) as cluster:
            client = cluster.create_paired_client()
            cluster.wait_for_node_online(client, timeout=15.0)
            assert cluster.pki is not None
            assert cluster.node_mtls_port is not None
            assert cluster.node_ctrl_port is not None

            # Mint an IDE mTLS certificate (CN=mass-ide) signed by cluster CA
            ca_cert = x509.load_pem_x509_certificate(cluster.pki.ca_cert.read_bytes())
            ca_key = serialization.load_pem_private_key(cluster.pki.ca_key.read_bytes(), password=None)
            assert isinstance(ca_key, ec.EllipticCurvePrivateKey)
            now = datetime.datetime.now(datetime.timezone.utc)
            san = [x509.DNSName("localhost")]
            ide_mtls_key, ide_mtls_cert = _issue_leaf_cert(
                common_name="mass-ide",
                ca_cert=ca_cert,
                ca_key=ca_key,
                san_entries=san,
                now=now,
            )
            ide_key_path = cluster.certs_dir / "ide.key"
            ide_cert_path = cluster.certs_dir / "ide.crt"
            _write_key_and_cert(ide_key_path, ide_cert_path, ide_mtls_key, ide_mtls_cert)

            # 1. Node cert (CN=mass-node) MUST be rejected (403) on :8444 IDE coordinator endpoints
            st_list, _, body_list = _mtls_request(
                cluster.node_mtls_port,
                "GET",
                "/internal/nodes/list",
                ca_cert=cluster.pki.ca_cert,
                client_cert=cluster.pki.node_cert,
                client_key=cluster.pki.node_key,
            )
            self.assertEqual(st_list, 403, body_list)

            st_act, _, body_act = _mtls_request(
                cluster.node_mtls_port,
                "POST",
                "/internal/nodes/action",
                ca_cert=cluster.pki.ca_cert,
                client_cert=cluster.pki.node_cert,
                client_key=cluster.pki.node_key,
                body=b'{"node_id":"sec-node-02","action":"shell.exec","params":{"command":"whoami"}}',
            )
            self.assertEqual(st_act, 403, body_act)

            # 2. Both CN=mass-node AND CN=mass-ide MUST be rejected (403) directly on Agent :8445
            for bad_cert, bad_key in [
                (cluster.pki.node_cert, cluster.pki.node_key),
                (ide_cert_path, ide_key_path),
            ]:
                st_node, _, body_node = _mtls_request(
                    cluster.node_ctrl_port,
                    "POST",
                    "/node/exec",
                    ca_cert=cluster.pki.ca_cert,
                    client_cert=bad_cert,
                    client_key=bad_key,
                    body=b'{"command":"whoami"}',
                )
                self.assertEqual(st_node, 403, body_node)

            # 3. IDE CN=mass-ide on :8444 without ECDSA signature -> 401
            st_nosig, _, body_nosig = _mtls_request(
                cluster.node_mtls_port,
                "POST",
                "/internal/nodes/action",
                ca_cert=cluster.pki.ca_cert,
                client_cert=ide_cert_path,
                client_key=ide_key_path,
                body=b'{"node_id":"sec-node-02","action":"shell.exec","params":{"command":"whoami"}}',
            )
            self.assertEqual(st_nosig, 401, body_nosig)

            # 4. IDE challenge + signed action with registered ECDSA key succeeds (200)
            ide_ecdsa_priv = ec.generate_private_key(ec.SECP256R1())
            ide_ecdsa_pub_pem = ide_ecdsa_priv.public_key().public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("utf-8")
            ide_ecdsa_spki_b64 = base64.b64encode(
                ide_ecdsa_priv.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).decode("ascii")
            ide_ecdsa_pub_path = cluster.certs_dir / "ide_ecdsa_pub.pem"
            ide_ecdsa_pub_path.write_text(ide_ecdsa_pub_pem, encoding="utf-8")
            reg_res = subprocess.run(
                [
                    str(cluster._exe("mass-cli")),
                    "--db",
                    str(cluster.db_path),
                    "ide",
                    "register",
                    str(ide_ecdsa_pub_path),
                ],
                cwd=str(cluster.temp_dir),
                env=cluster._child_env(),
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(reg_res.returncode, 0, reg_res.stdout + reg_res.stderr)

            action_body = json.dumps(
                {"node_id": "sec-node-02", "action": "shell.exec", "params": {"command": "whoami"}}
            ).encode("utf-8")
            action_hash = hashlib.sha256(action_body).hexdigest()

            st_ok, body_ok = 0, ""
            sync_deadline = time.monotonic() + 12.0
            while True:
                st_ch, _, body_ch = _mtls_request(
                    cluster.node_mtls_port,
                    "GET",
                    "/internal/auth/challenge",
                    ca_cert=cluster.pki.ca_cert,
                    client_cert=ide_cert_path,
                    client_key=ide_key_path,
                )
                self.assertEqual(st_ch, 200, body_ch)
                ide_nonce = json.loads(body_ch)["nonce"]

                canonical = f"POST\n/internal/nodes/action\n{ide_nonce}\n{action_hash}".encode("utf-8")
                ide_sig_b64 = base64.b64encode(
                    ide_ecdsa_priv.sign(canonical, ec.ECDSA(hashes.SHA256()))
                ).decode("ascii")

                st_ok, _, body_ok = _mtls_request(
                    cluster.node_mtls_port,
                    "POST",
                    "/internal/nodes/action",
                    ca_cert=cluster.pki.ca_cert,
                    client_cert=ide_cert_path,
                    client_key=ide_key_path,
                    body=action_body,
                    headers={
                        "X-MASS-Nonce": ide_nonce,
                        "X-MASS-Signature": ide_sig_b64,
                        "X-MASS-IDE-PubKey": ide_ecdsa_spki_b64,
                    },
                )
                if st_ok == 200 or time.monotonic() >= sync_deadline or "No trusted signer public key" not in body_ok:
                    break
                time.sleep(0.5)
            self.assertEqual(st_ok, 200, body_ok)
            self.assertTrue(json.loads(body_ok).get("ok"))

            # 5. Different ECDSA key must be rejected (key pinned!)
            _, _, body_ch2 = _mtls_request(
                cluster.node_mtls_port,
                "GET",
                "/internal/auth/challenge",
                ca_cert=cluster.pki.ca_cert,
                client_cert=ide_cert_path,
                client_key=ide_key_path,
            )
            n_rogue = json.loads(body_ch2)["nonce"]
            rogue_priv = ec.generate_private_key(ec.SECP256R1())
            rogue_spki_b64 = base64.b64encode(
                rogue_priv.public_key().public_bytes(
                    serialization.Encoding.DER,
                    serialization.PublicFormat.SubjectPublicKeyInfo,
                )
            ).decode("ascii")
            rogue_sig_b64 = base64.b64encode(
                rogue_priv.sign(
                    f"POST\n/internal/nodes/action\n{n_rogue}\n{action_hash}".encode("utf-8"),
                    ec.ECDSA(hashes.SHA256()),
                )
            ).decode("ascii")
            st_rogue, _, body_rogue = _mtls_request(
                cluster.node_mtls_port,
                "POST",
                "/internal/nodes/action",
                ca_cert=cluster.pki.ca_cert,
                client_cert=ide_cert_path,
                client_key=ide_key_path,
                body=action_body,
                headers={
                    "X-MASS-Nonce": n_rogue,
                    "X-MASS-Signature": rogue_sig_b64,
                    "X-MASS-IDE-PubKey": rogue_spki_b64,
                },
            )
            self.assertEqual(st_rogue, 401, body_rogue)

            # 6. mass-cli ide revoke works cleanly
            cli_res = subprocess.run(
                [str(cluster._exe("mass-cli")), "--db", str(cluster.db_path), "ide", "revoke"],
                cwd=str(cluster.temp_dir),
                env=cluster._child_env(),
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(cli_res.returncode, 0, cli_res.stdout + cli_res.stderr)

    def test_sec03_agent_cmd_sig_and_shell_allowlist(self) -> None:
        with MassCluster(ClusterConfig(start_node=False, node_id="hard-node-01")) as cluster:
            client = cluster.create_paired_client()
            assert cluster.pki is not None
            assert cluster.node_mtls_port is not None

            # Issue a dedicated per-node cert via mass-cli node issue-cert
            issued_dir = cluster.temp_dir / "issued_hard_node"
            issue_res = subprocess.run(
                [
                    str(cluster._exe("mass-cli")),
                    "node",
                    "issue-cert",
                    "--unsafe-server-keygen",
                    "--node-id", "hard-node-01",
                    "--ip", "127.0.0.1",
                    "--ca-cert", str(cluster.pki.ca_cert),
                    "--ca-key", str(cluster.pki.ca_key),
                    "--out-dir", str(issued_dir),
                ],
                cwd=str(cluster.temp_dir),
                env=cluster._child_env(),
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            self.assertEqual(issue_res.returncode, 0, issue_res.stdout + issue_res.stderr)

            # A node presenting CN=hard-node-01 MUST be rejected (403) if it tries to register as another node_id
            st_spoof, _, body_spoof = _mtls_request(
                cluster.node_mtls_port,
                "POST",
                "/internal/nodes/register",
                ca_cert=issued_dir / "ca.crt",
                client_cert=issued_dir / "node.crt",
                client_key=issued_dir / "node.key",
                body=b'{"node_id":"other-victim-node","hostname":"other","ip":"127.0.0.1","role":"server"}',
            )
            self.assertEqual(st_spoof, 403, body_spoof)

            # mass_node MUST refuse unsafe interpreters in --shell-allowlist at startup
            for bad_interp in ("bash", "python3", "powershell"):
                refuse_res = subprocess.run(
                    [
                        str(cluster._exe("mass_node")),
                        "--node-id", "hard-node-01",
                        "--cert", str(issued_dir / "node.crt"),
                        "--key", str(issued_dir / "node.key"),
                        "--ca", str(issued_dir / "ca.crt"),
                        "--shell-allowlist", bad_interp,
                    ],
                    cwd=str(cluster.sandbox_dir),
                    env=cluster._child_env(),
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=10,
                )
                self.assertNotEqual(refuse_res.returncode, 0, f"Expected refusal for {bad_interp}")

            hard_node_port = allocate_distinct_ports(1)[0]
            phone_pub_path = cluster.temp_dir / "phone_pub.pem"
            phone_pub_path.write_text(client.public_key_pem, encoding="utf-8")

            node_proc = subprocess.Popen(
                [
                    str(cluster._exe("mass_node")),
                    "--node-id", "hard-node-01",
                    "--role", "workstation",
                    "--master-host", "127.0.0.1",
                    "--master-port", str(cluster.node_mtls_port),
                    "--port", str(hard_node_port),
                    "--ip", "127.0.0.1",
                    "--cert", str(issued_dir / "node.crt"),
                    "--key", str(issued_dir / "node.key"),
                    "--ca", str(issued_dir / "ca.crt"),
                    "--paired-pubkey", str(phone_pub_path),
                    "--allowed-controllers", "mass-master,mass-e2e-client",
                    "--shell-allowlist", "whoami",
                ],
                cwd=str(cluster.sandbox_dir),
                env=cluster._child_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_tcp_port(hard_node_port, timeout=15.0)
                cluster.wait_for_node_online(client, node_id="hard-node-01", timeout=15.0)

                # 1. Direct unsigned /node/exec from valid mTLS client (CN=mass-e2e-client) -> 401
                st_unsig, _, body_unsig = _mtls_request(
                    hard_node_port,
                    "POST",
                    "/node/exec",
                    ca_cert=cluster.pki.ca_cert,
                    client_cert=cluster.pki.client_cert,
                    client_key=cluster.pki.client_key,
                    body=b'{"command":"whoami"}',
                )
                self.assertEqual(st_unsig, 401, body_unsig)

                # 2. Signed with WRONG command vs header -> 401 (spoofed Master blocked at agent)
                fake_nonce = "fake-origin-nonce-1"
                fake_body = json.dumps({"target_node_id": "hard-node-01", "command": "whoami"}).encode("utf-8")
                fake_sig = client.sign_canonical("POST", "/v1/console/exec", fake_nonce, fake_body)
                st_tamper, _, body_tamper = _mtls_request(
                    hard_node_port,
                    "POST",
                    "/node/exec",
                    ca_cert=cluster.pki.ca_cert,
                    client_cert=cluster.pki.client_cert,
                    client_key=cluster.pki.client_key,
                    body=b'{"command":"id"}',
                    headers={
                        "X-MASS-Origin-Actor": "phone",
                        "X-MASS-Origin-Method": "POST",
                        "X-MASS-Origin-Path": "/v1/console/exec",
                        "X-MASS-Origin-Nonce": fake_nonce,
                        "X-MASS-Origin-Signature": fake_sig,
                        "X-MASS-Origin-Body-B64": base64.b64encode(fake_body).decode("ascii"),
                    },
                )
                self.assertEqual(st_tamper, 401, body_tamper)

                # 3. Signed for /v1/health cannot be replayed onto /node/exec -> 401
                health_nonce = "health-origin-nonce-2"
                health_sig = client.sign_canonical("GET", "/v1/health", health_nonce, b"{}")
                st_cross, _, body_cross = _mtls_request(
                    hard_node_port,
                    "POST",
                    "/node/exec",
                    ca_cert=cluster.pki.ca_cert,
                    client_cert=cluster.pki.client_cert,
                    client_key=cluster.pki.client_key,
                    body=b'{"command":"whoami"}',
                    headers={
                        "X-MASS-Origin-Actor": "phone",
                        "X-MASS-Origin-Method": "GET",
                        "X-MASS-Origin-Path": "/v1/health",
                        "X-MASS-Origin-Nonce": health_nonce,
                        "X-MASS-Origin-Signature": health_sig,
                        "X-MASS-Origin-Body-B64": base64.b64encode(b"{}").decode("ascii"),
                    },
                )
                self.assertEqual(st_cross, 401, body_cross)

                # 4. Valid phone-signed /v1/console/exec for allowlisted 'whoami' -> 200
                exec_ok = client.console_exec("hard-node-01", "whoami")
                self.assertEqual(exec_ok.status, 200, exec_ok.text)
                self.assertEqual(exec_ok.require_json().get("exit_code"), 0)

                # 5. Disallowed / metacharacter injection blocked by hybrid policy (202) or --shell-allowlist (400)
                exec_inj = client.console_exec("hard-node-01", "whoami; echo pwned")
                self.assertIn(exec_inj.status, (400, 202), exec_inj.text)
            finally:
                _terminate_proc(node_proc)

    def test_sec04_cf_access_and_key_attestation_enforcement(self) -> None:
        with MassCluster(ClusterConfig(start_node=False, node_id="unused")) as helper:
            assert helper.pki is not None
            portal_port, node_mtls_port = allocate_distinct_ports(2)
            db2 = helper.temp_dir / "master_sec.db"

            cf_id = "cf-test-client-id"
            cf_sec = "cf-test-client-secret-9876"

            master_proc = subprocess.Popen(
                [
                    str(helper._exe("mass_master")),
                    "--port", str(portal_port),
                    "--node-port", str(node_mtls_port),
                    "--db", str(db2),
                    "--license", str(helper.license_path),
                    "--pubkey", str(helper.vendor_pub_path),
                    "--cert", str(helper.pki.master_cert),
                    "--key", str(helper.pki.master_key),
                    "--ca", str(helper.pki.ca_cert),
                    "--require-attestation",
                    "--attestation-roots", str(helper.pki.ca_cert),
                    "--cf-access-client-id", cf_id,
                    "--cf-access-client-secret", cf_sec,
                ],
                cwd=str(helper.temp_dir),
                env=helper._child_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_tcp_port(portal_port, timeout=15.0)
                cli = MassPortalClient(f"https://127.0.0.1:{portal_port}", ca_cert_path=helper.pki.ca_cert)

                # 1. Missing CF-Access service token headers -> 403
                no_cf = cli.unsigned_request("GET", "/v1/auth/challenge")
                self.assertEqual(no_cf.status, 403, no_cf.text)

                # 2. Valid CF-Access headers -> 200
                cf_hdrs = {
                    "CF-Access-Client-Id": cf_id,
                    "CF-Access-Client-Secret": cf_sec,
                }
                att_ch = cli.unsigned_request("GET", "/v1/device/attestation-challenge", extra_headers=cf_hdrs)
                self.assertEqual(att_ch.status, 200, att_ch.text)
                att_nonce = att_ch.require_json()["attestation_nonce"]

                # Generate pair code on db2
                code_res = subprocess.run(
                    [str(helper._exe("mass-cli")), "--db", str(db2), "device", "pair-code"],
                    cwd=str(helper.temp_dir),
                    env=helper._child_env(),
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                import re
                m = re.search(r"\b(\d{6})\b", code_res.stdout)
                assert m is not None
                pair_code = m.group(1)

                # 3. Pairing without attestation_chain under --require-attestation -> 403
                no_att = cli.unsigned_request(
                    "POST",
                    "/v1/device/pair",
                    json_body={"pair_code": pair_code, "device_public_key": cli.public_key_pem},
                    extra_headers=cf_hdrs,
                )
                self.assertEqual(no_att.status, 403, no_att.text)

                # 4. Pairing with Software-level (security_level=0) Android attestation -> 403
                now = datetime.datetime.now(datetime.timezone.utc)
                subj = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Android Keystore Software")])
                ext_der = _build_android_attestation_ext(sec_level=0, challenge=att_nonce.encode("utf-8"))
                sw_cert = (
                    x509.CertificateBuilder()
                    .subject_name(subj)
                    .issuer_name(subj)
                    .public_key(cli._private_key.public_key())
                    .serial_number(x509.random_serial_number())
                    .not_valid_before(now - datetime.timedelta(minutes=5))
                    .not_valid_after(now + datetime.timedelta(days=1))
                    .add_extension(
                        x509.UnrecognizedExtension(ObjectIdentifier("1.3.6.1.4.1.11129.2.1.17"), ext_der),
                        critical=False,
                    )
                    .sign(private_key=cli._private_key, algorithm=hashes.SHA256())
                )
                sw_pem = sw_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
                sw_att = cli.unsigned_request(
                    "POST",
                    "/v1/device/pair",
                    json_body={
                        "pair_code": pair_code,
                        "device_public_key": cli.public_key_pem,
                        "attestation_nonce": att_nonce,
                        "attestation_chain": [sw_pem],
                    },
                    extra_headers=cf_hdrs,
                )
                self.assertEqual(sw_att.status, 403, sw_att.text)
            finally:
                _terminate_proc(master_proc)

    def test_sec05_pair_code_attempt_lockout_and_bound_e2e_key(self) -> None:
        with MassCluster(ClusterConfig(start_node=False, node_id="sec-lockout")) as helper:
            assert helper.pki is not None
            portal_port, node_mtls_port = allocate_distinct_ports(2)
            db3 = helper.temp_dir / "master_lockout.db"
            master_proc = subprocess.Popen(
                [
                    str(helper._exe("mass_master")),
                    "--port", str(portal_port),
                    "--node-port", str(node_mtls_port),
                    "--db", str(db3),
                    "--license", str(helper.license_path),
                    "--pubkey", str(helper.vendor_pub_path),
                    "--cert", str(helper.pki.master_cert),
                    "--key", str(helper.pki.master_key),
                    "--ca", str(helper.pki.ca_cert),
                    "--pair-rate-limit", "30",
                ],
                cwd=str(helper.temp_dir),
                env=helper._child_env(),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            try:
                _wait_tcp_port(portal_port, timeout=15.0)
                cli = MassPortalClient(f"https://127.0.0.1:{portal_port}", ca_cert_path=helper.pki.ca_cert)

                # mass-cli prints both 6-digit code and Master CA SHA-256 fingerprint
                code_res = subprocess.run(
                    [
                        str(helper._exe("mass-cli")),
                        "--db", str(db3),
                        "device", "pair-code",
                        "--ca", str(helper.pki.ca_cert),
                    ],
                    cwd=str(helper.temp_dir),
                    env=helper._child_env(),
                    capture_output=True,
                    text=True,
                    check=True,
                    timeout=15,
                )
                self.assertIn("Master CA SHA-256 Fingerprint:", code_res.stdout)
                import re
                m = re.search(r"\b(\d{6})\b", code_res.stdout)
                assert m is not None
                real_code = m.group(1)
                wrong_code = "000000" if real_code != "000000" else "999999"

                # 5 failed guesses must permanently burn the active pair code even under high rate limit
                for _ in range(5):
                    self.assertEqual(cli.pair(wrong_code).status, 401)
                self.assertEqual(cli.pair(real_code).status, 401)
            finally:
                _terminate_proc(master_proc)


if __name__ == "__main__":
    unittest.main()
