"""ECDSA P-256 HTTPS Portal client matching Android MassApiClient & C++ auth.cpp."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import json
import os
import ssl
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as rsa_padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

@dataclass(frozen=True)
class ApiResponse:
    """Structured HTTP response returned by MassPortalClient and NodeMtlsClient."""

    status: int
    headers: dict[str, str]
    raw_body: bytes
    text: str
    json_data: Any | None

    def require_json(self) -> Any:
        """Return parsed JSON or raise AssertionError with HTTP context."""
        if self.json_data is None:
            raise AssertionError(
                f"Expected JSON response (HTTP {self.status}), got: {self.text[:400]!r}"
            )
        return self.json_data

def build_response(status: int, raw_headers: list[tuple[str, str]], raw_body: bytes) -> ApiResponse:
    headers = {k.lower(): v for k, v in raw_headers}
    text = raw_body.decode("utf-8", errors="replace")
    parsed: Any | None = None
    if text.strip():
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            parsed = None
    return ApiResponse(
        status=status,
        headers=headers,
        raw_body=raw_body,
        text=text,
        json_data=parsed,
    )

class MassPortalClient:
    """Authenticated ECDSA P-256 HTTPS client for the MASSPORTAL Master API."""

    def __init__(
        self,
        base_url: str,
        ca_cert_path: Path | str | None = None,
        insecure_skip_verify: bool = False,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        parsed = urlsplit(self.base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"Expected https:// URL for Portal client, got: {base_url!r}")
        self._host = parsed.hostname
        self._port = parsed.port or 443
        self._base_path = parsed.path.rstrip("/")

        self._ca_cert_path = Path(ca_cert_path) if ca_cert_path else None
        self._insecure_skip_verify = insecure_skip_verify
        self._ssl_ctx = self._build_ssl_context()

        self._private_key: ec.EllipticCurvePrivateKey = ec.generate_private_key(ec.SECP256R1())
        self.public_key_pem: str = self._private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        self._e2e_pub_pem: str | None = None

    @staticmethod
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

    def _verify_and_cache_bound_e2e_key(self, data: dict[str, Any]) -> None:
        e2e_pub = data.get("e2e_public_key_pem", "")
        if not isinstance(e2e_pub, str) or not e2e_pub.strip():
            return
        if self._ca_cert_path is not None and not self._insecure_skip_verify:
            sig_b64 = data.get("e2e_key_signature_b64", "")
            cert_pem = data.get("e2e_cert_pem", "")
            if not isinstance(sig_b64, str) or not sig_b64 or not isinstance(cert_pem, str) or not cert_pem:
                raise RuntimeError("Master response missing e2e_key_signature_b64 or e2e_cert_pem")
            ca_cert = x509.load_pem_x509_certificate(self._ca_cert_path.read_bytes())
            master_cert = x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))
            ca_cert.public_key().verify(
                master_cert.signature,
                master_cert.tbs_certificate_bytes,
                ec.ECDSA(master_cert.signature_hash_algorithm),
            )
            cns = [a.value for a in master_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
            if cns != ["mass-master"]:
                raise RuntimeError(f"Unexpected E2E binding cert CN: {cns!r}")
            canonical = f"MASS-E2E-KEY-V1\n{e2e_pub}".encode("utf-8")
            sig_bytes = base64.b64decode(sig_b64)
            mpub = master_cert.public_key()
            if isinstance(mpub, ec.EllipticCurvePublicKey):
                mpub.verify(sig_bytes, canonical, ec.ECDSA(hashes.SHA256()))
            elif isinstance(mpub, rsa.RSAPublicKey):
                mpub.verify(sig_bytes, canonical, rsa_padding.PKCS1v15(), hashes.SHA256())
            else:
                raise RuntimeError("Unsupported Master certificate public key type")
        self._e2e_pub_pem = e2e_pub

    def _e2e_encrypt(self, plaintext: bytes, aad: str, nonce: str) -> tuple[bytes, ec.EllipticCurvePrivateKey]:
        assert self._e2e_pub_pem is not None
        server_pub = serialization.load_pem_public_key(self._e2e_pub_pem.encode("utf-8"))
        assert isinstance(server_pub, ec.EllipticCurvePublicKey)
        eph_priv = ec.generate_private_key(ec.SECP256R1())
        aes_key = self._hkdf_aes256_key(eph_priv, server_pub, aad, nonce)
        iv = os.urandom(12)
        ct_and_tag = AESGCM(aes_key).encrypt(iv, plaintext, aad.encode("utf-8"))
        spki_der = eph_priv.public_key().public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        env = {
            "v": 1,
            "alg": "ECDH-P256-HKDF-SHA256-AES256GCM",
            "epk_b64": base64.b64encode(spki_der).decode("ascii"),
            "iv_b64": base64.b64encode(iv).decode("ascii"),
            "ct_b64": base64.b64encode(ct_and_tag).decode("ascii"),
        }
        return json.dumps(env, ensure_ascii=False).encode("utf-8"), eph_priv

    def _e2e_decrypt(self, own_priv: ec.EllipticCurvePrivateKey, envelope_text: str, aad: str, nonce: str) -> bytes:
        obj = json.loads(envelope_text)
        peer_pub = serialization.load_der_public_key(base64.b64decode(obj["epk_b64"]))
        assert isinstance(peer_pub, ec.EllipticCurvePublicKey)
        iv = base64.b64decode(obj["iv_b64"])
        ct_and_tag = base64.b64decode(obj["ct_b64"])
        aes_key = self._hkdf_aes256_key(own_priv, peer_pub, aad, nonce)
        return AESGCM(aes_key).decrypt(iv, ct_and_tag, aad.encode("utf-8"))

    def sign_command_authority(self, node_id: str, command: str, nonce: str) -> str:
        canonical = f"CMD\n{node_id}\n{command}\n{nonce}".encode("utf-8")
        der_sig = self._private_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(der_sig).decode("ascii")

    @property
    def private_key(self) -> ec.EllipticCurvePrivateKey:
        return self._private_key

    def _build_ssl_context(self) -> ssl.SSLContext:
        if self._ca_cert_path is not None:
            ctx = ssl.create_default_context(cafile=str(self._ca_cert_path))
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = True
            ctx.verify_mode = ssl.CERT_REQUIRED
            return ctx
        if self._insecure_skip_verify:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx

    def _full_path(self, path: str) -> str:
        rel = path if path.startswith("/") else f"/{path}"
        return f"{self._base_path}{rel}" if self._base_path else rel

    def _encode_body(self, json_body: Any = None, raw_body: str | bytes | None = None) -> bytes:
        if raw_body is not None:
            if isinstance(raw_body, bytes):
                return raw_body
            return raw_body.encode("utf-8")
        if json_body is not None:
            return json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        return b""

    def _send(
        self,
        method: str,
        path: str,
        body_bytes: bytes,
        headers: dict[str, str],
        timeout: float,
    ) -> ApiResponse:
        full_path = self._full_path(path)
        conn = http.client.HTTPSConnection(
            self._host,
            self._port,
            timeout=timeout,
            context=self._ssl_ctx,
        )
        try:
            conn.request(method.upper(), full_path, body=body_bytes if body_bytes else None, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return build_response(resp.status, resp.getheaders(), raw)
        finally:
            conn.close()

    def sign_canonical(self, method: str, path: str, nonce: str, body: str | bytes) -> str:
        """Compute Base64(ASN.1 DER ECDSA-P256-SHA256) over METHOD\\nPATH\\nNONCE\\nSHA256_HEX(BODY)."""
        path_no_query = path.split("?", 1)[0]
        body_bytes = body if isinstance(body, bytes) else body.encode("utf-8")
        body_hash = hashlib.sha256(body_bytes).hexdigest()
        canonical = f"{method.upper()}\n{path_no_query}\n{nonce}\n{body_hash}"
        der_sig = self._private_key.sign(canonical.encode("utf-8"), ec.ECDSA(hashes.SHA256()))
        return base64.b64encode(der_sig).decode("ascii")

    def get_challenge(self, timeout: float = 15.0) -> str:
        """Fetch a single-use cryptographic nonce from GET /v1/auth/challenge."""
        resp = self.unsigned_request("GET", "/v1/auth/challenge", timeout=timeout)
        if resp.status != 200:
            raise RuntimeError(
                f"GET /v1/auth/challenge failed with HTTP {resp.status}: {resp.text}"
            )
        data = resp.require_json()
        self._verify_and_cache_bound_e2e_key(data)
        nonce = data.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            raise RuntimeError(f"Missing nonce in /v1/auth/challenge response: {data!r}")
        return nonce

    def pair(
        self,
        pair_code: str,
        *,
        device_public_key: str | None = None,
        timeout: float = 15.0,
    ) -> ApiResponse:
        """Pair this client's ECDSA P-256 public key via POST /v1/device/pair."""
        payload = {
            "pair_code": pair_code,
            "device_public_key": self.public_key_pem if device_public_key is None else device_public_key,
        }
        return self.unsigned_request("POST", "/v1/device/pair", json_body=payload, timeout=timeout)

    def unsigned_request(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        *,
        raw_body: str | bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> ApiResponse:
        """Send an HTTP request without X-MASS-* auth headers (for public endpoints & negative tests)."""
        body_bytes = self._encode_body(json_body=json_body, raw_body=raw_body)
        headers: dict[str, str] = {"Accept": "application/json"}
        if body_bytes or method.upper() in ("POST", "PUT", "PATCH"):
            headers["Content-Type"] = "application/json; charset=utf-8"
        if extra_headers:
            headers.update(extra_headers)
        return self._send(method, path, body_bytes, headers, timeout)

    def signed_request(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        *,
        raw_body: str | bytes | None = None,
        nonce: str | None = None,
        signature: str | None = None,
        extra_headers: dict[str, str] | None = None,
        use_e2e: bool | None = None,
        timeout: float = 15.0,
    ) -> ApiResponse:
        """Send an ECDSA-signed request using X-MASS-Nonce, X-MASS-Signature, and X-MASS-E2E: v1."""
        signed_path = self._full_path(path).split("?", 1)[0]
        manual_e2e = bool(extra_headers and any(k.lower() == "x-mass-e2e" for k in extra_headers))
        binary_path = signed_path.startswith("/v1/files/upload") or signed_path.startswith("/v1/files/download")
        effective_e2e = (not manual_e2e and not binary_path) if use_e2e is None else bool(use_e2e)

        effective_nonce = self.get_challenge(timeout=min(timeout, 15.0)) if nonce is None else nonce
        if effective_e2e and self._e2e_pub_pem is None:
            self.get_challenge(timeout=min(timeout, 15.0))

        effective_json = json_body
        if isinstance(json_body, dict) and raw_body is None and "cmd_sig_b64" not in json_body:
            if signed_path == "/v1/console/exec" and json_body.get("target_node_id") and json_body.get("command") is not None:
                effective_json = dict(json_body)
                effective_json["cmd_sig_b64"] = self.sign_command_authority(
                    str(json_body["target_node_id"]), str(json_body["command"]), effective_nonce
                )
            elif signed_path == "/v1/files/delete" and json_body.get("node_id"):
                effective_json = dict(json_body)
                effective_json["cmd_sig_b64"] = self.sign_command_authority(
                    str(json_body["node_id"]), "files.delete", effective_nonce
                )
            elif signed_path == "/v1/nodes/power" and json_body.get("node_id"):
                effective_json = dict(json_body)
                effective_json["cmd_sig_b64"] = self.sign_command_authority(
                    str(json_body["node_id"]), "power.control", effective_nonce
                )

        body_bytes = self._encode_body(json_body=effective_json, raw_body=raw_body)
        eph_priv: ec.EllipticCurvePrivateKey | None = None
        wire_bytes = body_bytes
        e2e_headers: dict[str, str] = {}

        if effective_e2e and self._e2e_pub_pem is not None:
            e2e_headers["X-MASS-E2E"] = "v1"
            if body_bytes:
                aad = f"{method.upper()}\n{signed_path}\n{effective_nonce}"
                wire_bytes, eph_priv = self._e2e_encrypt(body_bytes, aad, effective_nonce)
            else:
                eph_priv = ec.generate_private_key(ec.SECP256R1())
                spki_der = eph_priv.public_key().public_bytes(
                    encoding=serialization.Encoding.DER,
                    format=serialization.PublicFormat.SubjectPublicKeyInfo,
                )
                e2e_headers["X-MASS-E2E-Client-Pub"] = base64.b64encode(spki_der).decode("ascii")

        full_target = self._full_path(path)
        sig_target = full_target
        if extra_headers and ("X-MASS-Node-Id" in extra_headers or "X-MASS-Path-B64" in extra_headers):
            sig_target = (
                f"{full_target}\n"
                f"{extra_headers.get('X-MASS-Node-Id', '')}|"
                f"{extra_headers.get('X-MASS-Path-B64', '')}|"
                f"{extra_headers.get('X-MASS-Offset', '')}|"
                f"{extra_headers.get('X-MASS-Truncate', '')}|"
                f"{extra_headers.get('X-MASS-Finalize', '')}|"
                f"{extra_headers.get('X-MASS-Expected-SHA256', '')}"
            )
        effective_sig = (
            self.sign_canonical(method, sig_target, effective_nonce, wire_bytes)
            if signature is None
            else signature
        )

        headers: dict[str, str] = {
            "Accept": "application/json",
            "X-MASS-Nonce": effective_nonce,
            "X-MASS-Signature": effective_sig,
        }
        headers.update(e2e_headers)
        if wire_bytes or method.upper() in ("POST", "PUT", "PATCH"):
            headers["Content-Type"] = "application/json; charset=utf-8"
        if extra_headers:
            headers.update(extra_headers)
        resp = self._send(method, path, wire_bytes, headers, timeout)
        if (
            effective_e2e
            and eph_priv is not None
            and resp.headers.get("x-mass-e2e") == "v1"
            and resp.text.strip()
        ):
            plain_bytes = self._e2e_decrypt(
                eph_priv, resp.text, f"RESP\n{signed_path}\n{effective_nonce}", effective_nonce
            )
            return build_response(resp.status, list(resp.headers.items()), plain_bytes)
        return resp

    def health(self, timeout: float = 15.0) -> ApiResponse:
        return self.signed_request("GET", "/v1/health", timeout=timeout)

    def nodes(self, timeout: float = 15.0) -> ApiResponse:
        return self.signed_request("GET", "/v1/nodes", timeout=timeout)

    def get_settings(self, timeout: float = 15.0) -> ApiResponse:
        return self.signed_request("GET", "/v1/settings", timeout=timeout)

    def set_settings(self, full_access: bool, timeout: float = 15.0) -> ApiResponse:
        return self.signed_request(
            "POST",
            "/v1/settings",
            json_body={"full_access": bool(full_access)},
            timeout=timeout,
        )

    def ssa_models(self, timeout: float = 15.0) -> ApiResponse:
        return self.signed_request("GET", "/v1/ssa/models", timeout=timeout)

    def ssa_query(
        self,
        model_id: str,
        query: str,
        scope_node_id: str | None = None,
        session_id: str | None = None,
        timeout: float = 600.0,
    ) -> ApiResponse:
        payload: dict[str, Any] = {
            "model_id": model_id,
            "query": query,
            "scope_node_id": scope_node_id,
        }
        if session_id is not None:
            payload["session_id"] = session_id
        return self.signed_request("POST", "/v1/ssa/query", json_body=payload, timeout=timeout)

    def ssa_approvals(self, timeout: float = 15.0) -> ApiResponse:
        return self.signed_request("GET", "/v1/ssa/approvals", timeout=timeout)

    def ssa_approve(self, action_id: str, timeout: float = 600.0) -> ApiResponse:
        return self.signed_request(
            "POST",
            "/v1/ssa/approve",
            json_body={"action_id": action_id},
            timeout=timeout,
        )

    def ssa_reject(
        self,
        action_id: str,
        reason: str | None = None,
        timeout: float = 15.0,
    ) -> ApiResponse:
        payload: dict[str, Any] = {"action_id": action_id}
        if reason is not None:
            payload["reason"] = reason
        return self.signed_request("POST", "/v1/ssa/reject", json_body=payload, timeout=timeout)

    def console_exec(
        self,
        node_id: str,
        command: str,
        sudo_password: str | None = None,
        timeout: float = 60.0,
    ) -> ApiResponse:
        payload: dict[str, Any] = {"target_node_id": node_id, "command": command}
        if sudo_password is not None:
            payload["sudo_password"] = sudo_password
        return self.signed_request("POST", "/v1/console/exec", json_body=payload, timeout=timeout)
