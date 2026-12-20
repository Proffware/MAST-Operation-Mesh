"""Strict TLS 1.2+ mutual-TLS client for direct mass_node (/node/*) calls."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import secrets
import socket
import ssl
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .portal_client import ApiResponse, build_response


class NodeMtlsClient:
    """Mutual-TLS HTTPS client for mass_node control endpoints."""

    def __init__(
        self,
        base_url: str,
        ca_cert_path: Path | str,
        client_cert_path: Path | str,
        client_key_path: Path | str,
        *,
        node_id: str = "",
        signer_key: ec.EllipticCurvePrivateKey | None = None,
        signer_actor: str = "phone",
    ) -> None:
        self.base_url = base_url.rstrip("/")
        parsed = urlsplit(self.base_url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError(f"Expected https:// URL for NodeMtlsClient, got: {base_url!r}")
        self._host = parsed.hostname
        self._port = parsed.port or 8445
        self._base_path = parsed.path.rstrip("/")

        self._ca_cert_path = Path(ca_cert_path)
        self._client_cert_path = Path(client_cert_path)
        self._client_key_path = Path(client_key_path)
        self._node_id = node_id
        self._signer_key = signer_key
        self._signer_actor = signer_actor
        self._ssl_ctx = self._build_mtls_context()

    def _sign_cmd_headers(self, expected_cmd: str) -> dict[str, str]:
        if self._signer_key is None or not self._node_id:
            return {}
        nonce = secrets.token_hex(16)
        canonical = f"CMD\n{self._node_id}\n{expected_cmd}\n{nonce}".encode("utf-8")
        der_sig = self._signer_key.sign(canonical, ec.ECDSA(hashes.SHA256()))
        return {
            "X-MASS-Origin-Actor": self._signer_actor,
            "X-MASS-Origin-Nonce": nonce,
            "X-MASS-Cmd-Signature": base64.b64encode(der_sig).decode("ascii"),
        }

    def _build_mtls_context(self) -> ssl.SSLContext:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(self._ca_cert_path))
        ctx.load_cert_chain(
            certfile=str(self._client_cert_path),
            keyfile=str(self._client_key_path),
        )
        return ctx

    def _full_path(self, path: str) -> str:
        rel = path if path.startswith("/") else f"/{path}"
        return f"{self._base_path}{rel}" if self._base_path else rel

    def request(
        self,
        method: str,
        path: str,
        json_body: Any = None,
        *,
        raw_body: str | bytes | None = None,
        extra_headers: dict[str, str] | None = None,
        timeout: float = 15.0,
    ) -> ApiResponse:
        if raw_body is not None:
            body_bytes = raw_body if isinstance(raw_body, bytes) else raw_body.encode("utf-8")
        elif json_body is not None:
            body_bytes = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
        else:
            body_bytes = b""

        headers: dict[str, str] = {"Accept": "application/json"}
        if body_bytes or method.upper() in ("POST", "PUT", "PATCH"):
            headers["Content-Type"] = "application/json; charset=utf-8"
        if extra_headers:
            headers.update(extra_headers)

        conn = http.client.HTTPSConnection(
            self._host,
            self._port,
            timeout=timeout,
            context=self._ssl_ctx,
        )
        try:
            conn.request(
                method.upper(),
                self._full_path(path),
                body=body_bytes if body_bytes else None,
                headers=headers,
            )
            resp = conn.getresponse()
            raw = resp.read()
            return build_response(resp.status, resp.getheaders(), raw)
        finally:
            conn.close()

    def post_action(
        self,
        action: str,
        params: dict[str, Any] | None = None,
        timeout: float = 30.0,
    ) -> ApiResponse:
        p = params or {}
        payload = {"action": action, "params": p}
        expected_cmd = str(p.get("command", action)) if isinstance(p.get("command"), str) else action
        return self.request(
            "POST",
            "/node/action",
            json_body=payload,
            extra_headers=self._sign_cmd_headers(expected_cmd),
            timeout=timeout,
        )

    def exec(
        self,
        command: str,
        sudo_password: str | None = None,
        timeout: float = 30.0,
    ) -> ApiResponse:
        payload: dict[str, Any] = {"command": command}
        if sudo_password is not None:
            payload["sudo_password"] = sudo_password
        return self.request(
            "POST",
            "/node/exec",
            json_body=payload,
            extra_headers=self._sign_cmd_headers(command),
            timeout=timeout,
        )

    def files_read(self, path: str, timeout: float = 15.0) -> ApiResponse:
        return self.request("POST", "/node/files/read", json_body={"path": path}, timeout=timeout)

    def files_write(self, path: str, content: bytes, timeout: float = 15.0) -> ApiResponse:
        b64 = base64.b64encode(content).decode("ascii")
        sha = hashlib.sha256(content).hexdigest()
        return self.request(
            "POST",
            "/node/files/write",
            json_body={"path": path, "content_b64": b64, "sha256": sha},
            timeout=timeout,
        )

    def probe_without_client_cert(self, timeout: float = 5.0) -> tuple[bool, str]:
        """Attempt TLS/HTTPS connection without a client certificate.

        Returns ``(rejected, detail)`` where ``rejected=True`` confirms mTLS enforcement.
        In TLS 1.3, server alert on missing client certificate can arrive either during
        the handshake or when reading the first response bytes.
        """
        ctx = ssl.create_default_context(cafile=str(self._ca_cert_path))
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED

        raw_sock: socket.socket | None = None
        tls_sock: ssl.SSLSocket | None = None
        try:
            raw_sock = socket.create_connection((self._host, self._port), timeout=timeout)
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=self._host)
            tls_sock.settimeout(timeout)
            tls_sock.sendall(
                f"POST /node/exec HTTP/1.1\r\nHost: {self._host}:{self._port}\r\n"
                f"Content-Length: 2\r\nConnection: close\r\n\r\n{{}}".encode("ascii")
            )
            data = tls_sock.recv(4096)
            if not data:
                return True, "Connection closed cleanly by server without HTTP response"
            return False, f"Server accepted unauthenticated TLS client and replied: {data[:120]!r}"
        except (ssl.SSLError, ConnectionError, TimeoutError, OSError) as exc:
            return True, f"{type(exc).__name__}: {exc}"
        finally:
            if tls_sock is not None:
                try:
                    tls_sock.close()
                except OSError:
                    pass
            elif raw_sock is not None:
                try:
                    raw_sock.close()
                except OSError:
                    pass
