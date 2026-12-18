"""Tier 2 Boundary & Corner Case E2E tests for F10: Android SI Action Results & Approval UI Parity."""

from __future__ import annotations

import inspect
import re
import unittest
from pathlib import Path

from tests.e2e.harness import ClusterConfig, MassCluster, MassPortalClient, inspect_android_contracts
from tests.e2e.harness.tools import DEFAULT_ANDROID_DIR


class TestTier2F10AndroidSsa(unittest.TestCase):
    """Contract, boundary-parsing, UI state, and live SSA error parity tests for F10."""

    cluster: MassCluster
    client: MassPortalClient
    unit_test_src: str

    @classmethod
    def setUpClass(cls) -> None:
        cls.cluster = MassCluster(ClusterConfig(start_node=False, node_id="e2e-t2-f10-node"))
        cls.cluster.start()
        cls.client = cls.cluster.create_paired_client()

        unit_path = (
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
        cls.unit_test_src = unit_path.read_text(encoding="utf-8", errors="replace")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.cluster.cleanup()

    def test_f10_android_ssa_endpoints_and_payload_key_parity(self) -> None:
        contracts = inspect_android_contracts()
        self.assertTrue(contracts["has_ssa_approvals_endpoint"])
        self.assertTrue(contracts["has_ssa_approve_endpoint"])
        self.assertTrue(contracts["has_ssa_reject_endpoint"])
        self.assertTrue(contracts["has_pending_actions_token"])
        self.assertTrue(contracts["has_executed_actions_token"])

        helpers = contracts["contents"]["app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt"]
        for key in (
            "action_id",
            "target_node_id",
            "params",
            "status",
            "answer",
            "pending_actions",
            "executed_actions",
            "recent_actions",
            "action_result",
            "requires_approval",
            "full_access",
            "exit_code",
            "ok",
            "summary",
            "output",
            "error",
        ):
            self.assertIn(f'"{key}"', helpers, f"Missing JSON contract key {key!r} in MassSsaHelpers.kt")

    def test_f10_android_rejection_reason_boundary_and_query_payload_parity(self) -> None:
        contracts = inspect_android_contracts()
        contents = contracts["contents"]
        helpers = contents["app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt"]
        mass_state = contents["app/src/main/java/com/mass_solutions/mass/state/MassState.kt"]

        # Reject payload builder emits non-blank reason and omits null/blank reason
        self.assertIn("fun buildSsaRejectPayload(actionId: String, reason: String? = null)", helpers)
        self.assertIn("if (!reason.isNullOrBlank())", helpers)
        self.assertIn('addProperty("reason", reason)', helpers)
        self.assertIn("data class RejectSsaAction(val actionId: String, val reason: String? = null)", mass_state)

        # Query payload builder serializes explicit null scope_node_id and omits blank session_id
        self.assertIn("GsonBuilder().serializeNulls().create()", helpers)
        self.assertIn('add("scope_node_id", JsonNull.INSTANCE)', helpers)
        self.assertIn('addProperty("session_id", sessionId)', helpers)

        # Verify Kotlin unit tests explicitly verify both with-reason and without-reason reject payloads
        self.assertIn("buildSsaRejectPayload", self.unit_test_src)
        self.assertIn("buildSsaQueryPayload", self.unit_test_src)
        self.assertIn("assertFalse(rejectNoReason.has(\"reason\"))", self.unit_test_src)

    def test_f10_android_empty_lists_null_params_and_omitted_fields_safety(self) -> None:
        contracts = inspect_android_contracts()
        helpers = contracts["contents"]["app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt"]

        for fn_name in (
            "parseSsaQueryResponse",
            "parseSsaApprovalsResponse",
            "parseSsaApproveResponse",
            "parsePendingAction",
            "parseActionResult",
            "formatParamsJson",
            "applySsaApproveResult",
            "applySsaRejectResult",
        ):
            self.assertIn(fn_name, helpers)

        # Empty lists, null/primitive/empty params, omitted pending_actions, and exit_code overflow protection
        format_params_match = re.search(
            r"fun formatParamsJson\b.*?(?=\n(?:private\s+)?fun\s|\Z)",
            helpers,
            re.DOTALL,
        )
        self.assertIsNotNone(format_params_match, "Missing formatParamsJson in MassSsaHelpers.kt")
        format_params_src = format_params_match.group(0)
        for tok in ("isJsonNull", "isJsonPrimitive", "isJsonObject", "isJsonArray", "isEmpty()"):
            self.assertIn(tok, format_params_src)

        parse_action_match = re.search(
            r"(?:private\s+)?fun parseActionResult\b.*?(?=\n(?:private\s+)?fun\s|\Z)",
            helpers,
            re.DOTALL,
        )
        self.assertIsNotNone(parse_action_match, "Missing parseActionResult in MassSsaHelpers.kt")
        parse_action_src = parse_action_match.group(0)
        self.assertRegex(
            parse_action_src,
            r'optNullableBool\("ok"\)\s*\?:\s*\w+\.isZero',
            "parseActionResult must fall back ok to ParsedExitCode.isZero when 'ok' is null/omitted",
        )
        self.assertIn('optExitCode("exit_code")', parse_action_src)
        for tok in ("optExitCode", "BigDecimal", "Int.MAX_VALUE", "Int.MIN_VALUE", "isZero"):
            self.assertIn(tok, helpers, f"Missing overflow-safe exit_code token {tok!r} in MassSsaHelpers.kt")
        self.assertIn("pendingActions ?: state.pendingSsaActions", helpers)

        for test_name in (
            "applySsaApproveResult_omittedPendingActionsPreservesOtherPendingActions",
            "parseActionResult_exitCodeOverflowDoesNotWrapToOkTrue",
            "parseSsaQueryAndNumericHelpers_handleErrorFallbackHugeExitCodesAndLargeNumericBool",
            "parseSsaApprovalsResponse_malformedOrMissingPendingPreservesExistingApprovals",
        ):
            self.assertIn(test_name, self.unit_test_src)

    def test_f10_android_error_json_parity_and_live_master_ssa_400_401_502(self) -> None:
        contracts = inspect_android_contracts()
        helpers = contracts["contents"]["app/src/main/java/com/mass_solutions/mass/state/MassSsaHelpers.kt"]

        self.assertIn("fun parseSsaErrorMsg(body: String, fallback: String): String", helpers)
        err_fn_match = re.search(
            r"fun parseSsaErrorMsg\(body: String, fallback: String\): String\b.*?(?=\n(?:private\s+)?fun\s|\Z)",
            helpers,
            re.DOTALL,
        )
        self.assertIsNotNone(err_fn_match, "Missing parseSsaErrorMsg body in MassSsaHelpers.kt")
        err_fn_src = err_fn_match.group(0)
        self.assertRegex(
            err_fn_src,
            r'optStr\("error"\).*?optStr\("message"\).*?fallback',
            "parseSsaErrorMsg must prioritize JSON 'error', then 'message', then fallback",
        )
        self.assertIn("return fallback", err_fn_src)
        for test_name in (
            "parseSsaErrorMsg_extractsErrorOrFallback",
            "applySsaApproveResult_malformedHtmlOrTruncatedJsonPreservesPendingAndDoesNotMarkApproved",
            "parseSsaQueryResponse_nonJsonHttp200ReturnsErrorStatus",
            "parseSsaRejectResponse_malformedHttp200ReturnsErrorAndPreservesPending",
        ):
            self.assertIn(test_name, self.unit_test_src)

        # Live Master parity on implemented SSA endpoints: 401, 400, and 502 always return JSON {"error": ...}
        r401 = self.client.unsigned_request("GET", "/v1/ssa/models")
        self.assertEqual(r401.status, 401, r401.text)
        self.assertTrue(str(r401.require_json()["error"]).strip())

        r400_empty = self.client.signed_request("POST", "/v1/ssa/query", json_body={"model_id": "", "query": ""})
        self.assertEqual(r400_empty.status, 400, r400_empty.text)
        self.assertTrue(str(r400_empty.require_json()["error"]).strip())

        r400_bad_json = self.client.signed_request("POST", "/v1/ssa/query", raw_body="{bad")
        self.assertEqual(r400_bad_json.status, 400, r400_bad_json.text)
        self.assertTrue(str(r400_bad_json.require_json()["error"]).strip())

        r502 = self.client.ssa_query(
            model_id="nonexistent-mass-e2e-model:999b",
            query="Durum nedir?",
            scope_node_id=None,
            timeout=30.0,
        )
        self.assertEqual(r502.status, 502, r502.text)
        self.assertTrue(str(r502.require_json()["error"]).strip())

    def test_f10_android_think_block_timeout_and_ui_card_contracts(self) -> None:
        contracts = inspect_android_contracts()
        contents = contracts["contents"]
        mass_state = contents["app/src/main/java/com/mass_solutions/mass/state/MassState.kt"]
        api_client = contents["app/src/main/java/com/mass_solutions/mass/network/MassApiClient.kt"]
        ssa_screen = contents["app/src/main/java/com/mass_solutions/mass/ui/SsaScreen.kt"]

        self.assertIn("fun splitThinkAndAnswer(raw: String): Pair<String?, String>", mass_state)
        self.assertIn("splitThinkAndAnswer_handlesMultipleNestedAndUnclosedTags", self.unit_test_src)

        self.assertIn('path.startsWith("/v1/ssa/query") || path.startsWith("/v1/ssa/approve")', api_client)
        self.assertIn("900_000", api_client)

        for ui_tok in (
            "fun ExecutedActionCard(",
            "fun PendingActionCard(",
            "exit ${act.exitCode}",
            "Çıktı / Hata",
            "Output / Error",
            '"Onayla"',
            '"Approve"',
            '"Reddet"',
            '"Reject"',
        ):
            self.assertIn(ui_tok, ssa_screen)

        pending_card_match = re.search(
            r"fun PendingActionCard\b.*?(?=\n(?:@Composable|private\s+fun|fun)\s|\Z)",
            ssa_screen,
            re.DOTALL,
        )
        self.assertIsNotNone(pending_card_match, "Missing PendingActionCard in SsaScreen.kt")
        pending_card_src = pending_card_match.group(0)
        for tok in ("isActivePending", "isInFlight", "isThinking", "enabled ="):
            self.assertIn(tok, pending_card_src)
        self.assertRegex(
            pending_card_src,
            r"\bisInFlight\s*\|\|\s*isThinking\b|\bisThinking\s*\|\|\s*isInFlight\b",
            "PendingActionCard must lock approval buttons while isInFlight or isThinking is active",
        )

        self.assertGreaterEqual(
            float(inspect.signature(MassPortalClient.ssa_query).parameters["timeout"].default),
            600.0,
        )
        self.assertGreaterEqual(
            float(inspect.signature(MassPortalClient.ssa_approve).parameters["timeout"].default),
            600.0,
        )


if __name__ == "__main__":
    unittest.main()
