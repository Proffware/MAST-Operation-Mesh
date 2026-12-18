"""Tier 1 Feature Coverage E2E tests for F9 (Android Full Access Settings) and F10 (Android SI Approval UI)."""

from __future__ import annotations

import re
import unittest
import zipfile
from pathlib import Path

from tests.e2e.harness import (
    DEFAULT_JBR_DIR,
    ClusterConfig,
    MassCluster,
    inspect_android_contracts,
    run_gradle_assemble_debug,
    run_gradle_version,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
ANDROID_DIR = REPO_ROOT / "android"
ANDROID_PKG_ROOT = ANDROID_DIR / "app" / "src" / "main" / "java" / "com" / "mass_solutions" / "mass"
ANDROID_TEST_ROOT = ANDROID_DIR / "app" / "src" / "test" / "java" / "com" / "mass_solutions" / "mass"


def _read_android(rel_path: str) -> str:
    return (ANDROID_DIR / rel_path).read_text(encoding="utf-8")


class TestTier1F9AndroidTamErisimToggle(unittest.TestCase):
    """Tier 1 Feature Coverage for F9: Android 'Tam Erişim' Settings Toggle & ECDSA Parity."""

    def test_f9_01_settings_screen_tam_erisim_switch_and_labels(self) -> None:
        contracts = inspect_android_contracts()
        self.assertTrue(contracts["has_tam_erisim_label"])
        self.assertTrue(contracts["has_full_access_token"])

        settings_kt = _read_android("app/src/main/java/com/mass_solutions/mass/ui/SettingsScreen.kt")
        for expected_token in (
            "YAPAY ZEKA ERİŞİM POLİTİKASI",
            "AI ACCESS POLICY",
            "Tam Erişim",
            "Full Access",
            "checked = state.fullAccessEnabled",
            "enabled = !state.fullAccessSyncing",
            "onCheckedChange = { onIntent(MassIntent.ToggleFullAccess(it)) }",
            "Aktif Politika: Tam Erişim",
            "Aktif Politika: Kısıtlı Mod",
            "Senkronize Et",
            "MassIntent.FetchPortalSettings",
            "state.fullAccessError",
        ):
            self.assertIn(expected_token, settings_kt)

    def test_f9_02_portal_prefs_persistence_and_session_restore(self) -> None:
        security_kt = _read_android("app/src/main/java/com/mass_solutions/mass/security/MassSecurity.kt")
        state_kt = _read_android("app/src/main/java/com/mass_solutions/mass/state/MassState.kt")

        self.assertIn('KEY_FULL_ACCESS = "full_access"', security_kt)
        self.assertIn("getBoolean(KEY_FULL_ACCESS, false)", security_kt)
        self.assertIn("putBoolean(KEY_FULL_ACCESS, enabled)", security_kt)

        self.assertIn("fun loadFullAccess", security_kt)
        self.assertIn("fun saveFullAccess", security_kt)
        self.assertIn("fullAccessEnabled = PortalPrefs.loadFullAccess(context)", state_kt)
        self.assertIn("val fullAccessEnabled: Boolean = false", state_kt)
        self.assertIn("val fullAccessSyncing: Boolean = false", state_kt)
        self.assertIn("val fullAccessError: String? = null", state_kt)

    def test_f9_03_settings_api_client_and_main_activity_wiring(self) -> None:
        contracts = inspect_android_contracts()
        self.assertTrue(contracts["has_settings_endpoint"])
        self.assertTrue(contracts["has_full_access_token"])
        self.assertTrue(contracts["has_sha256_ecdsa"])
        self.assertTrue(contracts["has_x_mass_nonce"])
        self.assertTrue(contracts["has_x_mass_signature"])
        self.assertTrue(contracts["strips_query_before_sign"])

        main_kt = _read_android("app/src/main/java/com/mass_solutions/mass/MainActivity.kt")
        helpers_kt = _read_android("app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt")

        self.assertIn("fun buildSettingsPayload(fullAccess: Boolean)", helpers_kt)
        self.assertIn("fun parseSettingsResponse(body: String)", helpers_kt)
        self.assertIn("fun parseHealthFullAccess(body: String)", helpers_kt)

        for token in (
            "is MassIntent.FetchPortalSettings",
            "is MassIntent.ToggleFullAccess",
            'path = "/v1/settings"',
            "buildSettingsPayload(intent.enabled)",
            "settingsMutationEpoch",
            "PortalPrefs.saveFullAccess(context,",
            "parseHealthFullAccess",
            "Screen.Settings -> dispatch(MassIntent.FetchPortalSettings)",
            "Screen.SsaAgent ->",
        ):
            self.assertIn(token, main_kt)

    def test_f9_04_gradle_assemble_debug_produces_valid_apk(self) -> None:
        ver = run_gradle_version(jbr_dir=DEFAULT_JBR_DIR, timeout=120.0)
        self.assertTrue(ver["passed"], f"Gradle --version failed: {ver['stderr']}\n{ver['stdout']}")
        self.assertIn("Gradle", ver["stdout"])

        res = run_gradle_assemble_debug(jbr_dir=DEFAULT_JBR_DIR, timeout=600.0)
        self.assertEqual(res["returncode"], 0, f"assembleDebug failed:\n{res['stdout']}\n{res['stderr']}")
        self.assertTrue(res["passed"])
        self.assertTrue(res["apk_exists"])

        apk_path = Path(res["apk_path"])
        self.assertGreater(apk_path.stat().st_size, 1_000_000)

        with zipfile.ZipFile(apk_path, "r") as zf:
            names = set(zf.namelist())
            self.assertIn("AndroidManifest.xml", names)
            self.assertIn("resources.arsc", names)
            self.assertTrue(any(n.startswith("classes") and n.endswith(".dex") for n in names))
            manifest_bytes = zf.read("AndroidManifest.xml")
            pkg_utf8 = b"com.mass_solutions.mass"
            pkg_utf16le = "com.mass_solutions.mass".encode("utf-16-le")
            self.assertTrue(
                pkg_utf8 in manifest_bytes or pkg_utf16le in manifest_bytes,
                "Expected com.mass_solutions.mass package identifier in compiled AndroidManifest.xml",
            )

    def test_f9_05_android_gradle_props_and_settings_unit_tests(self) -> None:
        gradle_props = _read_android("gradle.properties")
        self.assertIn("android.overridePathCheck=true", gradle_props)
        self.assertIn("org.gradle.configuration-cache=true", gradle_props)

        unit_test_kt = _read_android(
            "app/src/test/java/com/mass_solutions/mass/SsaParsersAndStateTest.kt"
        )
        test_methods = re.findall(r"@Test\s+fun\s+(\w+)\s*\(", unit_test_kt)
        self.assertGreaterEqual(len(test_methods), 10)
        for symbol in (
            "buildSettingsPayload",
            "parseSettingsResponse",
            "parseHealthFullAccess",
            "applySettingsSync",
        ):
            self.assertIn(symbol, unit_test_kt)

    def test_f9_06_android_ecdsa_query_strip_signing_parity_against_live_master(self) -> None:
        contracts = inspect_android_contracts()
        self.assertTrue(contracts["has_sha256_ecdsa"])
        self.assertTrue(contracts["has_x_mass_nonce"])
        self.assertTrue(contracts["has_x_mass_signature"])
        self.assertTrue(contracts["strips_query_before_sign"])

        api_kt = _read_android("app/src/main/java/com/mass_solutions/mass/network/MassApiClient.kt")
        sec_kt = _read_android("app/src/main/java/com/mass_solutions/mass/security/MassSecurity.kt")
        self.assertIn('path.substringBefore("?")', api_kt)
        self.assertIn('"$method\\n$path\\n$nonce\\n${sha256Hex(body)}"', sec_kt)

        with MassCluster(ClusterConfig(start_node=False, node_id="e2e-t1-f9-parity")) as cluster:
            client = cluster.create_paired_client()

            nonce = client.get_challenge()
            self.assertRegex(nonce, r"^[0-9a-f]{64}$")

            health_q = client.signed_request("GET", "/v1/health?ui=settings")
            self.assertEqual(health_q.status, 200, health_q.text)
            self.assertEqual(health_q.require_json().get("status"), "ok")

            nodes_q = client.signed_request("GET", "/v1/nodes?filter=test")
            self.assertEqual(nodes_q.status, 200, nodes_q.text)
            self.assertIsInstance(nodes_q.require_json().get("nodes"), list)


class TestTier1F10AndroidSsaActionsAndApprovals(unittest.TestCase):
    """Tier 1 Feature Coverage for F10: Android SI Action Results & Approval UI."""

    def test_f10_01_ssa_screen_access_mode_indicator_and_quick_prompts(self) -> None:
        ssa_kt = _read_android("app/src/main/java/com/mass_solutions/mass/ui/SsaScreen.kt")
        for token in (
            "Tam Erişim • Doğrudan Yürütme",
            "Full Access • Direct Execution",
            "Kısıtlı Mod • Onay Gerekli",
            "Restricted Mode • Approval Required",
            "MassIntent.Navigate(Screen.Settings)",
            "onay bekliyor",
            "Yenile",
            "MassIntent.FetchPendingApprovals",
            "MassIntent.FetchPortalSettings",
            "Açık pencereleri sırala",
            "Arrange open windows",
        ):
            self.assertIn(token, ssa_kt)

    def test_f10_02_executed_action_cards_and_think_rendering(self) -> None:
        ssa_kt = _read_android("app/src/main/java/com/mass_solutions/mass/ui/SsaScreen.kt")
        for token in (
            "private fun ExecutedActionCard(",
            "act.action",
            "act.targetNodeId",
            "act.ok",
            "exit ${act.exitCode}",
            "act.summary",
            "act.output",
            "act.error",
            "Çıktı / Hata",
            "Output / Error",
            "msg.thinkingText",
            "Düşünce Süreci",
            "Reasoning",
        ):
            self.assertIn(token, ssa_kt)

    def test_f10_03_pending_action_approve_reject_controls_and_badge(self) -> None:
        ssa_kt = _read_android("app/src/main/java/com/mass_solutions/mass/ui/SsaScreen.kt")
        main_kt = _read_android("app/src/main/java/com/mass_solutions/mass/MainActivity.kt")

        for token in (
            "private fun PendingActionCard(",
            "BEKLEYEN EYLEM ONAYLARI",
            "PENDING ACTION APPROVALS",
            "pending.action",
            "pending.targetNodeId",
            "pending.description",
            "pending.paramsJson",
            "Onayla",
            "Approve",
            "Reddet",
            "Reject",
            "MassIntent.ApproveSsaAction",
            "MassIntent.RejectSsaAction",
            "val locked = isInFlight || isThinking",
            "Reddedildi",
            "Onaylandı",
        ):
            self.assertIn(token, ssa_kt)

        self.assertIn("SI ($pendingApprovalCount)", main_kt)

    def test_f10_04_ssa_models_payload_builders_and_timeouts(self) -> None:
        contracts = inspect_android_contracts()
        self.assertTrue(contracts["has_ssa_approvals_endpoint"])
        self.assertTrue(contracts["has_ssa_approve_endpoint"])
        self.assertTrue(contracts["has_ssa_reject_endpoint"])
        self.assertTrue(contracts["has_pending_actions_token"])
        self.assertTrue(contracts["has_executed_actions_token"])

        state_kt = _read_android("app/src/main/java/com/mass_solutions/mass/state/MassState.kt")
        helpers_kt = _read_android("app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt")
        api_kt = _read_android("app/src/main/java/com/mass_solutions/mass/network/MassApiClient.kt")
        main_kt = _read_android("app/src/main/java/com/mass_solutions/mass/MainActivity.kt")

        for token in (
            "data class SsaActionResult(",
            "data class PendingSsaAction(",
            "val actionId: String",
            "val targetNodeId: String",
            "val paramsJson: String",
            "val exitCode: Int",
            "val pendingActions: List<PendingSsaAction>",
            "val executedActions: List<SsaActionResult>",
        ):
            self.assertIn(token, state_kt)

        for token in (
            "fun buildSsaQueryPayload(",
            "JsonNull.INSTANCE",
            "fun buildSsaApprovePayload(",
            "fun buildSsaRejectPayload(",
            "fun parseSsaQueryResponse(",
            "fun parseSsaApprovalsResponse(",
            "fun parseSsaApproveResponse(",
            "fun parseSsaRejectResponse(",
        ):
            self.assertIn(token, helpers_kt)

        self.assertIn('path.startsWith("/v1/ssa/query") || path.startsWith("/v1/ssa/approve")', api_kt)
        self.assertIn("900_000", api_kt)

        for route in ("/v1/ssa/models", "/v1/ssa/query", "/v1/ssa/approvals", "/v1/ssa/approve", "/v1/ssa/reject"):
            self.assertIn(route, main_kt)

    def test_f10_05_android_ssa_unit_test_coverage_and_edge_cases(self) -> None:
        unit_test_kt = _read_android(
            "app/src/test/java/com/mass_solutions/mass/SsaParsersAndStateTest.kt"
        )
        for token in (
            "parseSsaQueryResponse",
            "parseSsaApproveResponse",
            "parseSsaRejectResponse",
            "parseSsaApprovalsResponse",
            "splitThinkAndAnswer",
            "awaiting_approval",
            "502 Bad Gateway",
            "applySsaApproveResult_multiStepRestrictedModeQueuesNextPendingAction",
            "applySsaApproveResult_omittedPendingActionsPreservesOtherPendingActions",
        ):
            self.assertIn(token, unit_test_kt)

    def test_f10_06_android_ssa_models_contract_parity_against_live_master(self) -> None:
        state_kt = _read_android("app/src/main/java/com/mass_solutions/mass/state/MassState.kt")
        helpers_kt = _read_android("app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt")
        unit_test_kt = _read_android(
            "app/src/test/java/com/mass_solutions/mass/SsaParsersAndStateTest.kt"
        )

        self.assertIn("fun parseModelsFromJson(body: String)", state_kt)
        for key in ('"id"', '"name"', '"runtime"', '"quant"', '"context_window"'):
            self.assertIn(key, state_kt)
        for contract_key in ('"session_id"', '"status"', '"full_access"', '"requires_approval"', '"pending_actions"', '"executed_actions"'):
            self.assertIn(contract_key, helpers_kt)
            self.assertIn(contract_key, unit_test_kt)

        with MassCluster(ClusterConfig(start_node=False, node_id="e2e-t1-f10-parity")) as cluster:
            client = cluster.create_paired_client()
            resp = client.ssa_models()
            self.assertEqual(resp.status, 200, resp.text)
            payload = resp.require_json()
            self.assertIn("models", payload)
            self.assertIsInstance(payload["models"], list)
            expected_model_keys = {
                "id",
                "name",
                "runtime",
                "quant",
                "context_window",
                "running",
                "vram_gb",
                "status",
            }
            for item in payload["models"]:
                self.assertIsInstance(item, dict)
                self.assertTrue(expected_model_keys.issubset(set(item.keys())), f"Missing keys in {item}")
                self.assertEqual(item["runtime"], "Ollama")
                self.assertIn(item["status"], ("running", "available"))


if __name__ == "__main__":
    unittest.main()
