"""Tier 1 Feature Coverage E2E tests for MASS Portal V4.0.0."""

from __future__ import annotations

import base64
import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from urllib.parse import quote

from tests.e2e.harness import ClusterConfig, MassCluster, inspect_android_contracts

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
ANDROID_DIR = REPO_ROOT / "android"


class TestTier1V4Features(unittest.TestCase):
    """End-to-end validation of V4.0.0 binary file transfer, SSE, WoL/Power, monitors, and audit logs."""

    cluster: MassCluster
    node_id: str = "e2e-t1-v4-node"

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(node_id=cls.node_id, node_role="workstation"))
        cls.addClassCleanup(cls.cluster.cleanup)
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()
        cls.cluster.wait_for_node_online(cls.client, timeout=15.0)

    def test_v4_01_health_version_and_node_mac_address(self) -> None:
        expected_ver = (BACKEND_DIR / "VERSION").read_text(encoding="utf-8").strip()
        h = self.client.health()
        self.assertEqual(h.status, 200, h.text)
        hj = h.require_json()
        self.assertEqual(hj.get("version"), f"V{expected_ver}")

        nodes_res = self.client.nodes()
        self.assertEqual(nodes_res.status, 200, nodes_res.text)
        nodes = nodes_res.require_json().get("nodes", [])
        target = next((n for n in nodes if n.get("node_id") == self.node_id), None)
        self.assertIsNotNone(target, f"Expected node {self.node_id} in {nodes}")
        self.assertIn("mac_address", target)
        self.assertIsInstance(target["mac_address"], str)

    def test_v4_02_chunked_upload_list_stat_download_delete_and_unicode(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mass_v4_files_") as tmp_dir:
            sub_dir = str(Path(tmp_dir) / "katalog_ığüşöç")
            mk_res = self.client.signed_request(
                "POST",
                "/v1/files/mkdir",
                json_body={"node_id": self.node_id, "path": sub_dir},
            )
            if mk_res.status == 202:
                aid = mk_res.require_json().get("action_id", "")
                self.assertTrue(aid, mk_res.text)
                app_res = self.client.ssa_approve(aid)
                self.assertEqual(app_res.status, 200, app_res.text)
                app_j = app_res.require_json()
                ar = app_j.get("action_result") or app_j.get("executed_action") or {}
                self.assertTrue(ar.get("ok"), app_res.text)
            else:
                self.assertEqual(mk_res.status, 200, mk_res.text)
                self.assertTrue(mk_res.require_json().get("ok"))

            # Build 1.1 MiB binary payload across 2 chunks
            payload = (os.urandom(524_288) + b"MASS_V4_TURKISH_UTF8_\xc4\xb1\xc4\x9f\xc3\xbc\xc5\x9f\xc3\xb6\xc3\xa7_" * 2048)[:1_100_000]
            expected_sha = hashlib.sha256(payload).hexdigest()
            remote_path = str(Path(sub_dir) / "dosya_ığüşöç.bin")
            path_b64 = base64.b64encode(remote_path.encode("utf-8")).decode("ascii")
            upload_url = f"/v1/files/upload_chunk?node_id={quote(self.node_id)}"

            # Negative test: mismatched chunk SHA-256 must fail
            bad_res = self.client.signed_request(
                "POST",
                upload_url,
                raw_body=b"corrupt",
                extra_headers={
                    "Content-Type": "application/octet-stream",
                    "X-MASS-Node-Id": self.node_id,
                    "X-MASS-Path-B64": path_b64,
                    "X-MASS-Offset": "0",
                    "X-MASS-Truncate": "1",
                    "X-MASS-Chunk-SHA256": "0" * 64,
                },
            )
            self.assertIn(bad_res.status, (400, 422), bad_res.text)

            chunk1 = payload[:524_288]
            chunk2 = payload[524_288:]
            r1 = self.client.signed_request(
                "POST",
                upload_url,
                raw_body=chunk1,
                extra_headers={
                    "Content-Type": "application/octet-stream",
                    "X-MASS-Node-Id": self.node_id,
                    "X-MASS-Path-B64": path_b64,
                    "X-MASS-Offset": "0",
                    "X-MASS-Truncate": "1",
                    "X-MASS-Chunk-SHA256": hashlib.sha256(chunk1).hexdigest(),
                },
            )
            self.assertEqual(r1.status, 200, r1.text)

            r2 = self.client.signed_request(
                "POST",
                upload_url,
                raw_body=chunk2,
                extra_headers={
                    "Content-Type": "application/octet-stream",
                    "X-MASS-Node-Id": self.node_id,
                    "X-MASS-Path-B64": path_b64,
                    "X-MASS-Offset": str(len(chunk1)),
                    "X-MASS-Truncate": "0",
                    "X-MASS-Chunk-SHA256": hashlib.sha256(chunk2).hexdigest(),
                    "X-MASS-Finalize": "1",
                    "X-MASS-Expected-SHA256": expected_sha,
                },
            )
            self.assertEqual(r2.status, 200, r2.text)
            self.assertEqual(r2.require_json().get("sha256"), expected_sha)

            # /v1/files/list
            list_res = self.client.signed_request(
                "POST",
                "/v1/files/list",
                json_body={"node_id": self.node_id, "path": sub_dir},
            )
            self.assertEqual(list_res.status, 200, list_res.text)
            lj = list_res.require_json()
            self.assertTrue(lj.get("ok"))
            names = [e.get("name") for e in lj.get("entries", [])]
            self.assertIn("dosya_ığüşöç.bin", names)

            # /v1/files/stat
            stat_res = self.client.signed_request(
                "POST",
                "/v1/files/stat",
                json_body={"node_id": self.node_id, "path": remote_path},
            )
            self.assertEqual(stat_res.status, 200, stat_res.text)
            sj = stat_res.require_json()
            self.assertTrue(sj["data"]["is_file"])
            self.assertEqual(sj["data"]["size"], len(payload))

            # /v1/files/download
            dl_res = self.client.signed_request(
                "GET",
                f"/v1/files/download?node_id={quote(self.node_id)}&path_b64={quote(path_b64)}",
                timeout=30.0,
            )
            self.assertEqual(dl_res.status, 200, dl_res.text[:200])
            self.assertEqual(dl_res.headers.get("x-mass-file-size"), str(len(payload)))
            self.assertEqual(len(dl_res.raw_body), len(payload))
            self.assertEqual(hashlib.sha256(dl_res.raw_body).hexdigest(), expected_sha)

            # /v1/files/delete
            del_res = self.client.signed_request(
                "POST",
                "/v1/files/delete",
                json_body={"node_id": self.node_id, "path": remote_path, "recursive": False},
            )
            if del_res.status == 202:
                aid = del_res.require_json().get("action_id", "")
                self.assertTrue(aid, del_res.text)
                app_res = self.client.ssa_approve(aid)
                self.assertEqual(app_res.status, 200, app_res.text)
                app_j = app_res.require_json()
                ar = app_j.get("action_result") or app_j.get("executed_action") or {}
                self.assertTrue(ar.get("ok"), app_res.text)
            else:
                self.assertEqual(del_res.status, 200, del_res.text)
                self.assertTrue(del_res.require_json().get("ok"))

    def test_v4_03_multi_mb_node_to_node_transfer_and_job_tracking(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mass_v4_xfer_") as tmp_dir:
            src_path = Path(tmp_dir) / "source_2_5mb.bin"
            dst_path = Path(tmp_dir) / "target_2_5mb.bin"
            raw = os.urandom(2_621_440)  # 2.5 MiB (spans 3 x 1 MiB transfer chunks)
            src_path.write_bytes(raw)
            expected_sha = hashlib.sha256(raw).hexdigest()

            xfer_res = self.client.signed_request(
                "POST",
                "/v1/files/transfer",
                json_body={
                    "source_node_id": self.node_id,
                    "target_node_id": self.node_id,
                    "source_path": str(src_path),
                    "target_path": str(dst_path),
                    "expected_sha256": expected_sha,
                },
                timeout=60.0,
            )
            self.assertEqual(xfer_res.status, 200, xfer_res.text)
            xj = xfer_res.require_json()
            self.assertEqual(xj.get("status"), "completed")
            self.assertEqual(xj.get("sha256"), expected_sha)
            self.assertEqual(xj.get("bytes_transferred"), len(raw))
            self.assertEqual(hashlib.sha256(dst_path.read_bytes()).hexdigest(), expected_sha)

            jobs_res = self.client.signed_request("GET", "/v1/files/transfers")
            self.assertEqual(jobs_res.status, 200, jobs_res.text)
            jobs = jobs_res.require_json().get("transfers", [])
            self.assertTrue(any(j.get("sha256") == expected_sha and j.get("status") == "completed" for j in jobs))

    def test_v4_04_wol_power_clipboard_monitors_and_audit_logs(self) -> None:
        # WoL error cases + valid broadcast
        r404 = self.client.signed_request("POST", "/v1/nodes/wol", json_body={"node_id": "nonexistent-node-xyz"})
        self.assertEqual(r404.status, 404, r404.text)

        r400 = self.client.signed_request(
            "POST",
            "/v1/nodes/wol",
            json_body={"node_id": self.node_id, "mac_address": "not-a-mac"},
        )
        self.assertEqual(r400.status, 400, r400.text)

        r200 = self.client.signed_request(
            "POST",
            "/v1/nodes/wol",
            json_body={"node_id": self.node_id, "mac_address": "AA:BB:CC:DD:EE:FF"},
        )
        self.assertEqual(r200.status, 200, r200.text)
        self.assertTrue(r200.require_json().get("ok"))

        # Power invalid mode rejected cleanly (never trigger real host shutdown/sleep)
        p_bad = self.client.signed_request(
            "POST",
            "/v1/nodes/power",
            json_body={"node_id": self.node_id, "mode": "invalid_power_mode"},
        )
        self.assertEqual(p_bad.status, 400, p_bad.text)

        # Clipboard get + invalid op
        c_bad = self.client.signed_request(
            "POST",
            "/v1/nodes/clipboard",
            json_body={"node_id": self.node_id, "op": "clear_all"},
        )
        self.assertEqual(c_bad.status, 400, c_bad.text)
        c_get = self.client.signed_request(
            "POST",
            "/v1/nodes/clipboard",
            json_body={"node_id": self.node_id, "op": "get"},
        )
        self.assertEqual(c_get.status, 200, c_get.text)

        # Monitors endpoint returns at least 1 display
        mon_res = self.client.signed_request("GET", f"/v1/desktop/monitors?node_id={quote(self.node_id)}")
        self.assertEqual(mon_res.status, 200, mon_res.text)
        monitors = mon_res.require_json().get("monitors", [])
        self.assertGreaterEqual(len(monitors), 1)
        self.assertGreater(monitors[0].get("width", 0), 0)
        self.assertGreater(monitors[0].get("height", 0), 0)

        # Audit logs endpoint records recent V4 events
        audit_res = self.client.signed_request("GET", "/v1/audit/logs?limit=30")
        self.assertEqual(audit_res.status, 200, audit_res.text)
        logs = audit_res.require_json().get("logs", [])
        self.assertTrue(any(str(l.get("action", "")).startswith("wol_wake:") for l in logs))

    def test_v4_05_ssa_stream_sse_auth_validation_and_framing(self) -> None:
        r401 = self.client.unsigned_request("POST", "/v1/ssa/stream", json_body={"model_id": "x", "query": "y"})
        self.assertEqual(r401.status, 401, r401.text)

        r400 = self.client.signed_request("POST", "/v1/ssa/stream", json_body={"model_id": "", "query": ""})
        self.assertEqual(r400.status, 400, r400.text)

        r_sse = self.client.signed_request(
            "POST",
            "/v1/ssa/stream",
            json_body={"model_id": "nonexistent-v4-sse-model:99b", "query": "Durum nedir?"},
            timeout=30.0,
        )
        self.assertEqual(r_sse.status, 200, r_sse.text)
        self.assertIn("text/event-stream", r_sse.headers.get("content-type", ""))
        self.assertIn("event: error", r_sse.text)
        self.assertIn("data:", r_sse.text)

    def test_v4_06_version_and_android_contracts(self) -> None:
        expected_ver = (BACKEND_DIR / "VERSION").read_text(encoding="utf-8").strip()
        self.assertRegex(expected_ver, r"^\d+\.\d+\.\d+$")
        android_ver_file = ANDROID_DIR / "VERSION"
        if android_ver_file.is_file():
            self.assertEqual(android_ver_file.read_text(encoding="utf-8").strip(), expected_ver)
        gradle = (ANDROID_DIR / "app" / "build.gradle.kts").read_text(encoding="utf-8")
        self.assertIn(f'val defaultMassVersion = "{expected_ver}"', gradle)
        self.assertIn('versionName = "V$massVersion"', gradle)
        self.assertIn("versionCode = massVersionCode", gradle)
        cmake_txt = (BACKEND_DIR / "CMakeLists.txt").read_text(encoding="utf-8")
        self.assertIn('file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" MASS_VERSION_RAW)', cmake_txt)
        manifest = (ANDROID_DIR / "app" / "src" / "main" / "AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn("POST_NOTIFICATIONS", manifest)

        contracts = inspect_android_contracts()
        for ep in ("/v1/ssa/stream", "/v1/files/upload_chunk", "/v1/nodes/wol", "/v1/audit/logs"):
            self.assertIn(ep, "\n".join(contracts["contents"].values()))
        self.assertTrue(
            any(f.endswith("FilesScreen.kt") for f in contracts["files"]),
            f"FilesScreen.kt missing in {contracts['files']}",
        )


if __name__ == "__main__":
    unittest.main()
