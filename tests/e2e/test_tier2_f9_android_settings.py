"""Tier 2 Boundary & Corner Case E2E tests for F9: Android 'Tam Erişim' Settings Toggle & Signing Parity."""

from __future__ import annotations

import base64
import os
import re
import subprocess
import unittest
from pathlib import Path

from tests.e2e.harness import ClusterConfig, MassCluster, MassPortalClient, inspect_android_contracts
from tests.e2e.harness.tools import DEFAULT_ANDROID_DIR, DEFAULT_JBR_DIR


class TestTier2F9AndroidSettings(unittest.TestCase):
    """Contract, UI/prefs, and live ECDSA signing parity tests for F9 (no Gradle daemon)."""

    cluster: MassCluster
    client: MassPortalClient

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(start_node=False, node_id="e2e-t2-f9-node"))
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f9_android_settings_endpoint_and_json_key_parity(self) -> None:
        contracts = inspect_android_contracts()
        self.assertTrue(contracts["has_settings_endpoint"], contracts["endpoints"])
        self.assertTrue(contracts["has_full_access_token"])
        self.assertTrue(contracts["has_sha256_ecdsa"])
        self.assertTrue(contracts["has_x_mass_nonce"])
        self.assertTrue(contracts["has_x_mass_signature"])
        self.assertTrue(contracts["strips_query_before_sign"])

        contents = contracts["contents"]
        helpers = contents["app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt"]
        main_act = contents["app/src/main/java/com/mass_solutions/mass/MainActivity.kt"]

        for token in (
            "fun buildSettingsPayload(fullAccess: Boolean)",
            "fun parseSettingsResponse(body: String)",
            "fun parseHealthFullAccess(body: String)",
            '"full_access"',
            '"policy_mode"',
            '"restricted"',
        ):
            self.assertIn(token, helpers)

        for token in (
            "MassIntent.FetchPortalSettings",
            "MassIntent.ToggleFullAccess",
            'path = "/v1/settings"',
            'method = "GET"',
            'method = "POST"',
        ):
            self.assertIn(token, main_act)

    def test_f9_android_portal_prefs_and_turkish_label_parity(self) -> None:
        contracts = inspect_android_contracts()
        contents = contracts["contents"]
        security_kt = contents["app/src/main/java/com/mass_solutions/mass/security/MassSecurity.kt"]
        settings_kt = contents["app/src/main/java/com/mass_solutions/mass/ui/SettingsScreen.kt"]
        ssa_kt = contents["app/src/main/java/com/mass_solutions/mass/ui/SsaScreen.kt"]

        for token in (
            'KEY_FULL_ACCESS = "full_access"',
            "fun loadFullAccess(",
            "fun saveFullAccess(",
            ".getBoolean(KEY_FULL_ACCESS, false)",
        ):
            self.assertIn(token, security_kt)

        for token in (
            "Tam Erişim",
            "Full Access",
            "Kısıtlı Mod",
            "state.fullAccessEnabled",
            "state.fullAccessSyncing",
            "MassIntent.ToggleFullAccess",
            "MassIntent.FetchPortalSettings",
        ):
            self.assertIn(token, settings_kt)

        self.assertRegex(
            settings_kt,
            r"Switch\s*\([^)]*?checked\s*=\s*state\.fullAccessEnabled[^)]*?enabled\s*=\s*![^\n,)]*fullAccessSyncing",
            "SettingsScreen Full Access Switch must bind checked=state.fullAccessEnabled and disable while fullAccessSyncing",
        )

        self.assertIn("Tam Erişim • Doğrudan Yürütme", ssa_kt)
        self.assertIn("Kısıtlı Mod • Onay Gerekli", ssa_kt)

    def test_f9_ecdsa_query_strip_signing_parity_live_master(self) -> None:
        # Hardened V7 security contract: Android and Master MUST sign the full target (path + query string)
        # to prevent query parameter tampering over TLS-terminating tunnels; stripped-query sigs are rejected (401).
        resp_ok = self.client.signed_request("GET", "/v1/health?parity=1&mode=TamErisim")
        self.assertEqual(resp_ok.status, 200, resp_ok.text)
        self.assertEqual(resp_ok.require_json().get("status"), "ok")

        nonce = self.client.get_challenge()
        # Manually compute signature WITH query stripped (violating hardened full-target contract)
        import hashlib
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec

        empty_sha = hashlib.sha256(b"").hexdigest()
        bad_canonical = f"GET\n/v1/health\n{nonce}\n{empty_sha}".encode("utf-8")
        bad_der = self.client.private_key.sign(bad_canonical, ec.ECDSA(hashes.SHA256()))
        bad_sig = base64.b64encode(bad_der).decode("ascii")

        resp_bad = self.client.signed_request(
            "GET",
            "/v1/health?parity=1",
            nonce=nonce,
            signature=bad_sig,
        )
        self.assertEqual(resp_bad.status, 401, resp_bad.text)
        self.assertIn("error", resp_bad.require_json())

    def test_f9_ecdsa_empty_and_non_ascii_utf8_body_signing_parity_live_master(self) -> None:
        # 1. Empty body GET /v1/health -> 200
        h_resp = self.client.health()
        self.assertEqual(h_resp.status, 200, h_resp.text)

        # 2. {} body POST /v1/ssa/query -> passes auth, hits validation 400 JSON error
        empty_obj_resp = self.client.signed_request("POST", "/v1/ssa/query", json_body={})
        self.assertEqual(empty_obj_resp.status, 400, empty_obj_resp.text)
        self.assertIn("error", empty_obj_resp.require_json())

        # 3. Non-ASCII Turkish UTF-8 body -> passes ECDSA SHA-256 auth, hits validation 400 JSON error
        turkish_resp = self.client.signed_request(
            "POST",
            "/v1/ssa/query",
            json_body={"model_id": "", "query": "Tam Erişim öüğşıçÖÜĞŞİÇ"},
        )
        self.assertEqual(turkish_resp.status, 400, turkish_resp.text)
        self.assertIn("error", turkish_resp.require_json())

        # 4. Tampered signature and replayed nonce -> 401
        nonce = self.client.get_challenge()
        sig = self.client.sign_canonical("GET", "/v1/health", nonce, "")
        tampered = bytearray(base64.b64decode(sig))
        tampered[-1] ^= 0xFF
        resp_tampered = self.client.signed_request(
            "GET",
            "/v1/health",
            nonce=nonce,
            signature=base64.b64encode(bytes(tampered)).decode("ascii"),
        )
        self.assertEqual(resp_tampered.status, 401, resp_tampered.text)

        nonce2 = self.client.get_challenge()
        first = self.client.signed_request("GET", "/v1/health", nonce=nonce2)
        self.assertEqual(first.status, 200, first.text)
        replay = self.client.signed_request("GET", "/v1/health", nonce=nonce2)
        self.assertEqual(replay.status, 401, replay.text)

    def test_f9_android_gradle_nodaemon_version_and_settings_unit_tests_present(self) -> None:
        # Invoke gradlew.bat --no-daemon --version directly (never assembleDebug or Gradle daemon)
        wrapper = Path(DEFAULT_ANDROID_DIR) / "gradlew.bat"
        self.assertTrue(wrapper.is_file(), f"Missing {wrapper}")
        java_exe = Path(DEFAULT_JBR_DIR) / "bin" / "java.exe"
        self.assertTrue(java_exe.is_file(), f"Missing {java_exe}")

        env = os.environ.copy()
        env["JAVA_HOME"] = str(DEFAULT_JBR_DIR)
        env["PATH"] = f"{Path(DEFAULT_JBR_DIR) / 'bin'}{os.pathsep}{env.get('PATH', '')}"
        res = subprocess.run(
            ["cmd.exe", "/c", str(wrapper), "--no-daemon", "--version"],
            cwd=str(DEFAULT_ANDROID_DIR),
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"stdout={res.stdout}\nstderr={res.stderr}")
        self.assertIn("Gradle", res.stdout)

        unit_test_path = (
            Path(DEFAULT_ANDROID_DIR)
            / "app"
            / "src"
            / "test"
            / "java"
            / "com"
            / "mass_solutions"
            / "mass"
            / "SsaParsersAndStateTest.kt"
        )
        self.assertTrue(unit_test_path.is_file(), f"Missing {unit_test_path}")
        unit_src = unit_test_path.read_text(encoding="utf-8", errors="replace")
        for sym in (
            "buildSettingsPayload",
            "parseSettingsResponse",
            "parseHealthFullAccess",
            "applySettingsSync",
        ):
            self.assertIn(sym, unit_src)


if __name__ == "__main__":
    unittest.main()
