"""Tier 1 Feature Coverage E2E tests for MASS Portal V4.1.0 Production Hardening."""

from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import unittest
import uuid
from pathlib import Path
from urllib.parse import quote

from tests.e2e.harness import ClusterConfig, MassCluster, inspect_android_contracts, pick_ollama_model

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
ANDROID_DIR = REPO_ROOT / "android"


class TestTier1V41Hardening(unittest.TestCase):
    """Verify rate limiting, payload cap, path protection, resumable downloads, and TLS/CI contracts."""

    cluster: MassCluster
    node_id: str = "e2e-t1-v41-node"

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id=cls.node_id, node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(cls.client, timeout=15.0)

    def test_v41_01_pairing_rate_limit_enforced_429(self) -> None:
        statuses: list[int] = []
        for i in range(13):
            res = self.client.unsigned_request(
                "POST",
                "/v1/device/pair",
                json_body={"pair_code": f"{i:06d}", "device_public_key": "invalid"},
            )
            statuses.append(res.status)
        self.assertIn(429, statuses, f"Expected HTTP 429 rate-limit response among {statuses}")

    def test_v41_02_oversized_payload_rejected_with_413(self) -> None:
        oversized = b"A" * (8 * 1024 * 1024 + 4096)
        res = self.client.signed_request(
            "POST",
            "/v1/files/stat",
            raw_body=oversized,
            timeout=30.0,
        )
        self.assertEqual(res.status, 413, f"Expected HTTP 413 for >8 MiB payload, got {res.status}")
        # Ensure Master remains healthy afterwards
        health = self.client.health()
        self.assertEqual(health.status, 200, health.text)

    def test_v41_03_protected_files_blocked_from_delete_and_overwrite(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mass_v41_guard_") as tmp_dir:
            for protected_name in ("ca.key", "master.key", "license.mass"):
                protected_path = Path(tmp_dir) / protected_name
                protected_path.write_bytes(b"SENSITIVE_MATERIAL")
                path_b64 = base64.b64encode(str(protected_path).encode("utf-8")).decode("ascii")

                del_res = self.client.signed_request(
                    "POST",
                    "/v1/files/delete",
                    json_body={"node_id": self.node_id, "path": str(protected_path), "recursive": False},
                )
                if del_res.status == 202:
                    aid = del_res.require_json().get("action_id", "")
                    self.assertTrue(aid, del_res.text)
                    app_res = self.client.ssa_approve(aid)
                    self.assertEqual(app_res.status, 200, app_res.text)
                    app_j = app_res.require_json()
                    ar = app_j.get("action_result") or app_j.get("executed_action") or {}
                    self.assertIs(ar.get("ok"), False, app_res.text)
                else:
                    self.assertEqual(del_res.status, 200, del_res.text)
                    self.assertFalse(del_res.require_json().get("ok"), del_res.text)
                self.assertTrue(protected_path.exists(), f"{protected_name} should still exist after blocked delete")

                up_res = self.client.signed_request(
                    "POST",
                    f"/v1/files/upload_chunk?node_id={quote(self.node_id)}",
                    raw_body=b"OVERWRITE",
                    extra_headers={
                        "Content-Type": "application/octet-stream",
                        "X-MASS-Node-Id": self.node_id,
                        "X-MASS-Path-B64": path_b64,
                        "X-MASS-Offset": "0",
                        "X-MASS-Truncate": "1",
                    },
                )
                self.assertEqual(up_res.status, 403, up_res.text)
                self.assertEqual(protected_path.read_bytes(), b"SENSITIVE_MATERIAL")

    def test_v41_04_resumable_download_with_offset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mass_v41_resume_") as tmp_dir:
            fpath = Path(tmp_dir) / "resume_sample.bin"
            raw = os.urandom(300_000)
            fpath.write_bytes(raw)
            path_b64 = base64.b64encode(str(fpath).encode("utf-8")).decode("ascii")

            offset = 123_456
            dl_res = self.client.signed_request(
                "GET",
                f"/v1/files/download?node_id={quote(self.node_id)}&path_b64={quote(path_b64)}&offset={offset}",
                timeout=30.0,
            )
            self.assertEqual(dl_res.status, 200, dl_res.text[:200])
            self.assertEqual(dl_res.headers.get("x-mass-file-size"), str(len(raw)))
            self.assertEqual(dl_res.raw_body, raw[offset:])
            self.assertEqual(
                hashlib.sha256(dl_res.raw_body).hexdigest(),
                hashlib.sha256(raw[offset:]).hexdigest(),
            )

    def test_v41_05_android_tls_proguard_and_infra_contracts(self) -> None:
        contracts = inspect_android_contracts()
        api_kt = contracts["contents"]["app/src/main/java/com/mass_solutions/mass/network/MassApiClient.kt"]
        self.assertNotIn("trustAll", api_kt)
        self.assertNotIn("X509ExtendedTrustManager", api_kt)
        self.assertNotIn("HostnameVerifier { _, _ -> true }", api_kt)
        self.assertIn("getDefaultHostnameVerifier()", api_kt)
        self.assertIn("pairDeviceWithTofu", api_kt)
        self.assertIn("CancelFileTransfer", contracts["contents"]["app/src/main/java/com/mass_solutions/mass/MainActivity.kt"])

        self.assertTrue((ANDROID_DIR / "app" / "proguard-rules.pro").is_file())
        self.assertTrue((BACKEND_DIR / "install_mass_service_win.bat").is_file())
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "ci.yml").is_file())

    def test_v41_06_pair_returns_ca_cert_pem(self) -> None:
        fresh = MassCluster(ClusterConfig(node_id="e2e-v41-tofu-node", node_role="workstation"))
        self.addCleanup(fresh.cleanup)
        fresh.start()
        code = fresh.generate_pair_code()
        unpaired = fresh.create_portal_client()
        pair_resp = unpaired.pair(code)
        self.assertEqual(pair_resp.status, 200, pair_resp.text)
        data = pair_resp.require_json()
        assert fresh.pki is not None
        expected_ca = fresh.pki.ca_cert.read_text(encoding="utf-8").strip()
        self.assertEqual(data.get("ca_cert_pem", "").strip(), expected_ca)

    def test_v41_07_files_list_roots_rename_and_masspart_upload_finalize(self) -> None:
        list_res = self.client.signed_request(
            "POST",
            "/v1/files/list",
            json_body={"node_id": self.node_id, "path": ""},
        )
        self.assertEqual(list_res.status, 200, list_res.text)
        list_json = list_res.require_json()
        self.assertTrue(list_json.get("ok"), list_json)
        self.assertTrue(list_json.get("path"), list_json)
        self.assertGreaterEqual(len(list_json.get("roots", [])), 1)

        with tempfile.TemporaryDirectory(prefix="mass_v41_files_") as tmp_dir:
            target_dir = Path(tmp_dir)
            orig_path = target_dir / "multi_chunk_test.bin"
            payload = os.urandom(1_200_000)
            expected_sha = hashlib.sha256(payload).hexdigest()
            path_b64 = base64.b64encode(str(orig_path).encode("utf-8")).decode("ascii")
            upload_path = f"/v1/files/upload_chunk?node_id={quote(self.node_id)}"

            mid = 600_000
            chunk1 = payload[:mid]
            chunk2 = payload[mid:]

            res1 = self.client.signed_request(
                "POST",
                upload_path,
                raw_body=chunk1,
                extra_headers={
                    "Content-Type": "application/octet-stream",
                    "X-MASS-Path-B64": path_b64,
                    "X-MASS-Offset": "0",
                    "X-MASS-Truncate": "1",
                    "X-MASS-Chunk-SHA256": hashlib.sha256(chunk1).hexdigest(),
                },
                timeout=30.0,
            )
            self.assertEqual(res1.status, 200, res1.text)
            # While upload is mid-flight, final file must NOT appear until Finalize=1
            self.assertFalse(orig_path.exists())
            self.assertTrue((target_dir / "multi_chunk_test.bin.masspart").exists())

            res2 = self.client.signed_request(
                "POST",
                upload_path,
                raw_body=chunk2,
                extra_headers={
                    "Content-Type": "application/octet-stream",
                    "X-MASS-Path-B64": path_b64,
                    "X-MASS-Offset": str(mid),
                    "X-MASS-Truncate": "0",
                    "X-MASS-Chunk-SHA256": hashlib.sha256(chunk2).hexdigest(),
                    "X-MASS-Finalize": "1",
                    "X-MASS-Expected-SHA256": expected_sha,
                },
                timeout=30.0,
            )
            self.assertEqual(res2.status, 200, res2.text)
            self.assertTrue(orig_path.is_file())
            self.assertEqual(hashlib.sha256(orig_path.read_bytes()).hexdigest(), expected_sha)

            dl_res = self.client.signed_request(
                "GET",
                f"/v1/files/download?node_id={quote(self.node_id)}&path_b64={quote(path_b64)}",
                timeout=30.0,
            )
            self.assertEqual(dl_res.status, 200, dl_res.text[:200])
            self.assertEqual(hashlib.sha256(dl_res.raw_body).hexdigest(), expected_sha)

            renamed_path = target_dir / "güncel_doğrulama.bin"
            ren_res = self.client.signed_request(
                "POST",
                "/v1/files/rename",
                json_body={
                    "node_id": self.node_id,
                    "old_path": str(orig_path),
                    "new_path": str(renamed_path),
                },
            )
            if ren_res.status == 202:
                aid = ren_res.require_json().get("action_id", "")
                self.assertTrue(aid, ren_res.text)
                app_res = self.client.ssa_approve(aid)
                self.assertEqual(app_res.status, 200, app_res.text)
                app_j = app_res.require_json()
                ar = app_j.get("action_result") or app_j.get("executed_action") or {}
                self.assertIs(ar.get("ok"), True, app_res.text)
            else:
                self.assertEqual(ren_res.status, 200, ren_res.text)
                self.assertTrue(ren_res.require_json().get("ok"), ren_res.text)
            self.assertFalse(orig_path.exists())
            self.assertEqual(hashlib.sha256(renamed_path.read_bytes()).hexdigest(), expected_sha)

    def test_v41_08_desktop_monitors_input_and_no_empty_200_streams(self) -> None:
        mon_res = self.client.signed_request(
            "GET",
            f"/v1/desktop/monitors?node_id={quote(self.node_id)}",
        )
        self.assertEqual(mon_res.status, 200, mon_res.text)
        mons = mon_res.require_json().get("monitors", [])
        self.assertGreaterEqual(len(mons), 1, mon_res.text)
        self.assertGreater(int(mons[0].get("width", 0)), 0)
        self.assertGreater(int(mons[0].get("height", 0)), 0)

        inp_res = self.client.signed_request(
            "POST",
            "/v1/desktop/input",
            json_body={"target_node_id": self.node_id, "type": "move", "x_norm": 0.5, "y_norm": 0.5},
        )
        self.assertEqual(inp_res.status, 200, inp_res.text)

        bad_stream = self.client.signed_request(
            "GET",
            "/v1/desktop/h264?node_id=nonexistent-offline-node",
            timeout=15.0,
        )
        self.assertGreaterEqual(bad_stream.status, 400, f"Offline/failed stream must never return 200: {bad_stream.status}")

    def test_v41_09_live_si_real_side_effect_no_hallucination(self) -> None:
        try:
            model_id = pick_ollama_model()
        except RuntimeError as exc:
            self.skipTest(str(exc))
        set_res = self.client.set_settings(True)
        self.assertEqual(set_res.status, 200, set_res.text)
        self.assertTrue(set_res.require_json().get("full_access"))

        with tempfile.TemporaryDirectory(prefix="mass_v41_si_") as tmp_dir:
            marker = f"MASS_LIVE_SI_{uuid.uuid4().hex[:10]}"
            out_file = Path(tmp_dir) / "si_live_proof.txt"
            query = (
                f"On node '{self.node_id}', write the exact text {marker} "
                f"to the file {out_file} using files.write."
            )
            q_res = self.client.signed_request(
                "POST",
                "/v1/ssa/query",
                json_body={
                    "model_id": model_id,
                    "query": query,
                    "scope_node_id": self.node_id,
                },
                timeout=120.0,
            )
            self.assertEqual(q_res.status, 200, q_res.text)
            q_json = q_res.require_json()
            self.assertEqual(q_json.get("status"), "completed", q_json)
            self.assertGreaterEqual(len(q_json.get("executed_actions", [])), 1, q_json)
            self.assertTrue(q_json["executed_actions"][0].get("ok"), q_json)
            self.assertTrue(out_file.is_file(), f"SI claimed execution without creating {out_file}: {q_json}")
            self.assertIn(marker, out_file.read_text(encoding="utf-8", errors="replace"))

    def test_v41_10_node_delete_and_si_context_capacity(self) -> None:
        # 1. Verify SI models expose expanded context window (>= 32768)
        models_res = self.client.signed_request("GET", "/v1/ssa/models")
        self.assertEqual(models_res.status, 200, models_res.text)
        models = models_res.require_json().get("models", [])
        if models:
            self.assertGreaterEqual(int(models[0].get("context_window", 0)), 32768, models[0])

        # 2. Deleting an unknown node returns 404
        missing_res = self.client.signed_request(
            "POST",
            "/v1/nodes/delete",
            json_body={"node_id": "nonexistent-node-v41"},
        )
        self.assertEqual(missing_res.status, 404, missing_res.text)

        # 3. Register an ephemeral node via mTLS and delete it via /v1/nodes/delete
        assert self.cluster.pki is not None
        import http.client, json as _json, ssl as _ssl, subprocess as _sp
        ephem_id = f"ephem-del-{uuid.uuid4().hex[:6]}"
        ephem_dir = self.cluster.temp_dir / f"certs_{ephem_id}"
        issue = _sp.run(
            [
                str(self.cluster._exe("mass-cli")),
                "node",
                "issue-cert",
                "--unsafe-server-keygen",
                "--node-id", ephem_id,
                "--ip", "127.0.0.2",
                "--ca-cert", str(self.cluster.pki.ca_cert),
                "--ca-key", str(self.cluster.pki.ca_key),
                "--out-dir", str(ephem_dir),
            ],
            cwd=str(self.cluster.temp_dir),
            env=self.cluster._child_env(),
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        self.assertEqual(issue.returncode, 0, issue.stdout + issue.stderr)
        ctx = _ssl.create_default_context(cafile=str(ephem_dir / "ca.crt"))
        ctx.check_hostname = False
        ctx.load_cert_chain(certfile=str(ephem_dir / "node.crt"), keyfile=str(ephem_dir / "node.key"))
        assert self.cluster.node_mtls_port is not None
        conn = http.client.HTTPSConnection("127.0.0.1", self.cluster.node_mtls_port, timeout=5, context=ctx)
        conn.request(
            "POST",
            "/internal/nodes/register",
            body=_json.dumps({
                "node_id": ephem_id,
                "hostname": "ephem-host",
                "ip": "127.0.0.2",
                "role": "pc",
                "mac_address": "AA:BB:CC:DD:EE:FF",
            }),
            headers={"Content-Type": "application/json"},
        )
        reg_resp = conn.getresponse()
        reg_resp.read()
        conn.close()
        self.assertEqual(reg_resp.status, 200)

        before_ids = [n.get("node_id") for n in self.client.signed_request("GET", "/v1/nodes").require_json().get("nodes", [])]
        self.assertIn(ephem_id, before_ids)

        del_res = self.client.signed_request("POST", "/v1/nodes/delete", json_body={"node_id": ephem_id})
        self.assertEqual(del_res.status, 200, del_res.text)
        self.assertTrue(del_res.require_json().get("ok"), del_res.text)

        after_ids = [n.get("node_id") for n in self.client.signed_request("GET", "/v1/nodes").require_json().get("nodes", [])]
        self.assertNotIn(ephem_id, after_ids)

    def test_v41_11_master_health_wol_identity_and_android_zoom_contracts(self) -> None:
        health_res = self.client.signed_request("GET", "/v1/health")
        self.assertEqual(health_res.status, 200, health_res.text)
        h = health_res.require_json()
        self.assertIn("master_mac_address", h)
        self.assertIn("master_ip", h)
        self.assertIn("master_hostname", h)
        self.assertTrue(str(h.get("master_hostname", "")).strip(), h)
        self.assertGreaterEqual(int(h.get("desktop_stream_fps", 0)), 60, h)

        android_root = Path(__file__).resolve().parents[2] / "android" / "app" / "src" / "main"
        manifest = (android_root / "AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn("android.permission.ACCESS_WIFI_STATE", manifest)
        self.assertIn("android.permission.CHANGE_WIFI_MULTICAST_STATE", manifest)
        self.assertIn("android.permission.ACCESS_NETWORK_STATE", manifest)

        dash_kt = (android_root / "java" / "com" / "mass_solutions" / "mass" / "ui" / "DashboardScreen.kt").read_text(encoding="utf-8")
        self.assertIn("WakeMasterWol", dash_kt)

        desk_kt = (android_root / "java" / "com" / "mass_solutions" / "mass" / "ui" / "DesktopScreen.kt").read_text(encoding="utf-8")
        self.assertIn("TextureView", desk_kt)
        self.assertIn("DesktopViewportMath", desk_kt)
        self.assertIn("DesktopScaleMode.Fit", desk_kt)
        self.assertIn("FilterQuality.High", desk_kt)

        api_kt = (android_root / "java" / "com" / "mass_solutions" / "mass" / "network" / "MassApiClient.kt").read_text(encoding="utf-8")
        self.assertIn("scaleWidth = 0", api_kt)
        self.assertIn("Bitmap.Config.ARGB_8888", api_kt)
        self.assertIn("MulticastLock", api_kt)

    def test_v41_12_expanded_ssa_tools_end_to_end(self) -> None:
        node_cli = self.cluster.create_node_client()

        with tempfile.TemporaryDirectory(prefix="mass_v41_tools_") as tmp_dir:
            cfg = Path(tmp_dir) / "service.conf"
            log = Path(tmp_dir) / "events.log"

            w1 = node_cli.post_action(
                "files.write",
                {"path": str(cfg), "content": "bind=0.0.0.0\nport=7000\nport=7000\n"},
            ).require_json()
            self.assertTrue(w1["ok"], w1)
            self.assertTrue(w1["data"].get("created_new"))
            self.assertEqual(len(w1["data"].get("sha256", "")), 64)

            ed = node_cli.post_action(
                "files.edit",
                {
                    "path": str(cfg),
                    "find": "port=7000",
                    "replace": "port=8444",
                    "replace_all": True,
                    "expected_occurrences": 2,
                },
            ).require_json()
            self.assertTrue(ed["ok"], ed)
            self.assertEqual(ed["data"].get("replacements_made"), 2)

            hs = node_cli.post_action(
                "files.hash",
                {"path": str(cfg), "expected_sha256": ed["data"]["sha256"]},
            ).require_json()
            self.assertTrue(hs["ok"], hs)
            self.assertTrue(hs["data"].get("verified"))

            log.write_text("alpha\nbeta [NEEDLE_99]\ngamma\ndelta\n", encoding="utf-8")
            tl = node_cli.post_action("files.tail", {"path": str(log), "lines": 2}).require_json()
            self.assertTrue(tl["ok"], tl)
            self.assertEqual(tl["data"].get("lines_returned"), 2)
            self.assertIn("delta", tl["output"])

            sr = node_cli.post_action(
                "files.search",
                {"path": tmp_dir, "extensions": ["log"], "content_query": "needle_99"},
            ).require_json()
            self.assertTrue(sr["ok"], sr)
            self.assertEqual(sr["data"].get("count"), 1)
            self.assertEqual(sr["data"]["matches"][0]["line_matches"][0]["line"], 2)

        for action, params in (
            ("system.info", {}),
            ("system.top", {"limit": 5}),
            ("system.env", {}),
            ("system.services", {"limit": 10}),
            ("network.status", {}),
            ("network.connections", {"protocol": "tcp", "state": "listen", "limit": 10}),
            ("desktop.monitors", {}),
        ):
            resp = node_cli.post_action(action, params)
            self.assertEqual(resp.status, 200, f"{action} HTTP {resp.status}: {resp.text}")
            body = resp.require_json()
            self.assertTrue(body.get("ok"), f"{action} failed: {body}")

        try:
            model_id = pick_ollama_model()
        except RuntimeError:
            model_id = None
        if model_id:
            q_res = self.client.signed_request(
                "POST",
                "/v1/ssa/query",
                json_body={
                    "model_id": model_id,
                    "query": "En çok RAM tüketen süreçleri göster",
                    "scope_node_id": self.node_id,
                },
                timeout=120.0,
            )
            self.assertEqual(q_res.status, 200, q_res.text)
            qj = q_res.require_json()
            self.assertEqual(qj.get("status"), "completed", qj)
            exec_acts = qj.get("executed_actions", [])
            self.assertGreaterEqual(len(exec_acts), 1, qj)
            self.assertEqual(exec_acts[0].get("action"), "system.top", qj)
            self.assertTrue(exec_acts[0].get("ok"), qj)

        ssa_kt = (
            ANDROID_DIR / "app" / "src" / "main" / "java" / "com" / "mass_solutions" / "mass" / "ui" / "SsaScreen.kt"
        ).read_text(encoding="utf-8")
        self.assertIn("ssaToolSubtitle", ssa_kt)
        self.assertIn("\"system.top\"", ssa_kt)
        self.assertIn("\"network.connections\"", ssa_kt)
        self.assertIn("\"files.search\"", ssa_kt)


if __name__ == "__main__":
    unittest.main()
