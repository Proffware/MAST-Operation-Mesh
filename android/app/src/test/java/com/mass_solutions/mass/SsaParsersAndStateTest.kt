package com.mass_solutions.mass

import com.google.gson.JsonParser
import com.mass_solutions.mass.state.LocalAiMessage
import com.mass_solutions.mass.state.MassPortalState
import com.mass_solutions.mass.state.PendingSsaAction
import com.mass_solutions.mass.state.applySettingsSync
import com.mass_solutions.mass.state.applySsaApprovalsResult
import com.mass_solutions.mass.state.applySsaApproveResult
import com.mass_solutions.mass.state.applySsaQueryResult
import com.mass_solutions.mass.state.applySsaRejectResult
import com.mass_solutions.mass.state.buildSettingsPayload
import com.mass_solutions.mass.state.buildSsaApprovePayload
import com.mass_solutions.mass.state.buildSsaQueryPayload
import com.mass_solutions.mass.state.buildSsaRejectPayload
import com.mass_solutions.mass.state.parseAuditLogsResponse
import com.mass_solutions.mass.state.parseFilesListResponse
import com.mass_solutions.mass.state.parseHealthFullAccess
import com.mass_solutions.mass.state.parseMonitorsResponse
import com.mass_solutions.mass.state.parseSettingsResponse
import com.mass_solutions.mass.state.parseSsaApprovalsResponse
import com.mass_solutions.mass.state.parseSsaApproveResponse
import com.mass_solutions.mass.state.parseSsaErrorMsg
import com.mass_solutions.mass.state.parseSsaQueryResponse
import com.mass_solutions.mass.state.parseSsaRejectResponse
import com.mass_solutions.mass.state.splitThinkAndAnswer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SsaParsersAndStateTest {

    @Test
    fun payloadBuilders_produceContractCompliantJson() {
        val settingsObj = JsonParser.parseString(buildSettingsPayload(true)).asJsonObject
        assertTrue(settingsObj.get("full_access").asBoolean)

        val queryObjWithScope = JsonParser.parseString(
            buildSsaQueryPayload("gemma4:12b", "Açık pencereleri sırala", "node-1", "sess-42")
        ).asJsonObject
        assertEquals("gemma4:12b", queryObjWithScope.get("model_id").asString)
        assertEquals("Açık pencereleri sırala", queryObjWithScope.get("query").asString)
        assertEquals("node-1", queryObjWithScope.get("scope_node_id").asString)
        assertEquals("sess-42", queryObjWithScope.get("session_id").asString)

        val queryObjNullScope = JsonParser.parseString(
            buildSsaQueryPayload("gemma4:12b", "List processes", null, null)
        ).asJsonObject
        assertTrue(queryObjNullScope.get("scope_node_id").isJsonNull)
        assertFalse(queryObjNullScope.has("session_id"))

        val approveObj = JsonParser.parseString(buildSsaApprovePayload("act_1")).asJsonObject
        assertEquals("act_1", approveObj.get("action_id").asString)

        val rejectWithReason = JsonParser.parseString(
            buildSsaRejectPayload("act_2", "Not now")
        ).asJsonObject
        assertEquals("act_2", rejectWithReason.get("action_id").asString)
        assertEquals("Not now", rejectWithReason.get("reason").asString)

        val rejectNoReason = JsonParser.parseString(buildSsaRejectPayload("act_3")).asJsonObject
        assertEquals("act_3", rejectNoReason.get("action_id").asString)
        assertFalse(rejectNoReason.has("reason"))
    }

    @Test
    fun parseSettingsResponse_parsesTrueFalseAndDefaults() {
        val resTrue = parseSettingsResponse("""{"full_access": true, "policy_mode": "full_access"}""")
        assertNotNull(resTrue)
        assertTrue(resTrue!!.fullAccess)
        assertEquals("full_access", resTrue.policyMode)

        val resFalse = parseSettingsResponse("""{"full_access": false, "policy_mode": "restricted"}""")
        assertNotNull(resFalse)
        assertFalse(resFalse!!.fullAccess)
        assertEquals("restricted", resFalse.policyMode)

        val resPolicyOnly = parseSettingsResponse("""{"policy_mode": "full_access"}""")
        assertNotNull(resPolicyOnly)
        assertTrue(resPolicyOnly!!.fullAccess)

        assertNull(parseSettingsResponse("not-json"))
        assertNull(parseSettingsResponse("<html><body>502 Bad Gateway</body></html>"))
        assertNull(parseSettingsResponse("""{"full_access": tru"""))
        assertNull(parseSettingsResponse(""))
        assertNull(parseSettingsResponse("{}"))
        assertNull(parseSettingsResponse("""{"full_access": "maybe"}"""))
    }

    @Test
    fun parseHealthFullAccess_supportsPresentAndAbsentBackwardsCompatibility() {
        assertEquals(true, parseHealthFullAccess("""{"status":"ok","full_access":true,"policy_mode":"full_access"}"""))
        assertEquals(false, parseHealthFullAccess("""{"status":"ok","full_access":false,"policy_mode":"restricted"}"""))
        assertEquals(true, parseHealthFullAccess("""{"status":"ok","policy_mode":"full_access"}"""))
        assertNull(parseHealthFullAccess("""{"status":"ok","version":"3.0"}"""))
        assertNull(parseHealthFullAccess(""))
    }

    @Test
    fun parseSsaQueryResponse_completedWithExecutedActionsAndThinkSplit() {
        val json = """
            {
              "model_id": "gemma4:12b",
              "runtime": "Ollama",
              "session_id": "sess-100",
              "status": "completed",
              "full_access": true,
              "requires_approval": false,
              "answer": "<think>Checking active windows first.</think>Açık pencereler ızgara düzeninde sıralandı.",
              "pending_actions": [],
              "executed_actions": [
                {
                  "action_id": "act_exec_1",
                  "target_node_id": "node-win",
                  "action": "windows.sort",
                  "params": { "mode": "grid" },
                  "ok": true,
                  "exit_code": 0,
                  "summary": "Arranged 6 visible windows",
                  "output": "Window1\nWindow2",
                  "error": ""
                }
              ]
            }
        """.trimIndent()

        val parsed = parseSsaQueryResponse(json)
        assertEquals("sess-100", parsed.sessionId)
        assertEquals("completed", parsed.status)
        assertEquals(true, parsed.fullAccess)
        assertFalse(parsed.requiresApproval)
        assertEquals(0, parsed.pendingActions.size)
        assertEquals(1, parsed.executedActions.size)
        assertEquals("act_exec_1", parsed.executedActions[0].actionId)
        assertEquals("windows.sort", parsed.executedActions[0].action)
        assertEquals(0, parsed.executedActions[0].exitCode)
        assertTrue(parsed.executedActions[0].paramsJson.contains("\"mode\""))

        val (think, clean) = splitThinkAndAnswer(parsed.answer)
        assertEquals("Checking active windows first.", think)
        assertEquals("Açık pencereler ızgara düzeninde sıralandı.", clean)

        val nextState = applySsaQueryResult(
            state = MassPortalState(ssaThinkingStartMs = 1234L),
            parsed = parsed,
            thinkingText = think,
            answerText = clean,
            tr = true
        )
        assertNull(nextState.ssaThinkingStartMs)
        assertTrue(nextState.fullAccessEnabled)
        assertEquals("sess-100", nextState.ssaSessionId)
        assertEquals(1, nextState.localAiMessages.size)
        assertEquals(1, nextState.localAiMessages[0].executedActions.size)
        assertEquals(1, nextState.recentSsaActions.size)
    }

    @Test
    fun parseSsaQueryResponse_awaitingApprovalAndResponseFallback() {
        val json = """
            {
              "session_id": "sess-200",
              "status": "awaiting_approval",
              "full_access": false,
              "requires_approval": true,
              "response": "Pencereleri sıralamak için onayınız gerekiyor.",
              "pending_actions": [
                {
                  "action_id": "act_pend_1",
                  "session_id": "sess-200",
                  "target_node_id": "node-1",
                  "action": "windows.sort",
                  "params": { "mode": "grid" },
                  "description": "Sort open windows in grid layout on node-1",
                  "status": "pending",
                  "created_at": 1732360000
                }
              ],
              "executed_actions": []
            }
        """.trimIndent()

        val parsed = parseSsaQueryResponse(json)
        assertEquals("awaiting_approval", parsed.status)
        assertEquals(false, parsed.fullAccess)
        assertTrue(parsed.requiresApproval)
        assertEquals("Pencereleri sıralamak için onayınız gerekiyor.", parsed.answer)
        assertEquals(1, parsed.pendingActions.size)
        assertEquals("act_pend_1", parsed.pendingActions[0].actionId)
        assertEquals("node-1", parsed.pendingActions[0].targetNodeId)

        val nextState = applySsaQueryResult(
            state = MassPortalState(fullAccessEnabled = true, ssaThinkingStartMs = 999L),
            parsed = parsed,
            thinkingText = null,
            answerText = parsed.answer,
            tr = true
        )
        assertFalse(nextState.fullAccessEnabled)
        assertEquals(1, nextState.pendingSsaActions.size)
        assertEquals("act_pend_1", nextState.pendingSsaActions[0].actionId)
        assertEquals(1, nextState.localAiMessages[0].pendingActions.size)
    }

    @Test
    fun parseSsaApproveResponse_singleStepCompletesAndClearsInFlight() {
        val initialPending = PendingSsaAction(
            actionId = "act_1",
            sessionId = "sess-1",
            targetNodeId = "node-1",
            action = "files.mkdir",
            paramsJson = """{"path":"/tmp/demo"}""",
            description = "Create directory"
        )
        val initialState = MassPortalState(
            ssaSessionId = "sess-1",
            pendingSsaActions = listOf(initialPending),
            inFlightApprovalIds = setOf("act_1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-1",
                    senderLabel = "MASS SI",
                    text = "Approval required",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(initialPending)
                )
            )
        )

        val approveJson = """
            {
              "status": "completed",
              "full_access": false,
              "requires_approval": false,
              "answer": "Klasör oluşturuldu.",
              "action_result": {
                "action_id": "act_1",
                "target_node_id": "node-1",
                "action": "files.mkdir",
                "ok": true,
                "exit_code": 0,
                "summary": "Created /tmp/demo",
                "output": "ok",
                "error": ""
              },
              "pending_actions": [],
              "executed_actions": []
            }
        """.trimIndent()

        val parsed = parseSsaApproveResponse(approveJson)
        assertNotNull(parsed.actionResult)
        assertEquals("completed", parsed.status)

        val updated = applySsaApproveResult(initialState, "act_1", parsed, tr = true)
        assertTrue(updated.inFlightApprovalIds.isEmpty())
        assertTrue(updated.pendingSsaActions.isEmpty())
        assertEquals("approved", updated.localAiMessages[0].pendingActions[0].status)
        assertEquals(2, updated.localAiMessages.size)
        assertEquals("Klasör oluşturuldu.", updated.localAiMessages[1].text)
        assertEquals(1, updated.localAiMessages[1].executedActions.size)
        assertEquals("act_1", updated.localAiMessages[1].executedActions[0].actionId)
    }

    @Test
    fun applySsaApproveResult_multiStepRestrictedModeQueuesNextPendingAction() {
        val step1 = PendingSsaAction(
            actionId = "act_step_1",
            sessionId = "sess-multi",
            targetNodeId = "node-1",
            action = "files.list",
            description = "List Desktop files"
        )
        val initialState = MassPortalState(
            ssaSessionId = "sess-multi",
            fullAccessEnabled = false,
            pendingSsaActions = listOf(step1),
            inFlightApprovalIds = setOf("act_step_1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-step1",
                    senderLabel = "MASS SI",
                    text = "Step 1 needs approval",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(step1)
                )
            )
        )

        val step2ApproveJson = """
            {
              "status": "awaiting_approval",
              "full_access": false,
              "requires_approval": true,
              "answer": "Masaüstü listelendi. Şimdi pencere düzenlemesi için onay gerekiyor.",
              "action_result": {
                "action_id": "act_step_1",
                "target_node_id": "node-1",
                "action": "files.list",
                "ok": true,
                "exit_code": 0,
                "summary": "Listed 5 entries",
                "output": "notes.txt",
                "error": ""
              },
              "pending_actions": [
                {
                  "action_id": "act_step_2",
                  "session_id": "sess-multi",
                  "target_node_id": "node-1",
                  "action": "windows.sort",
                  "params": { "mode": "cascade" },
                  "description": "Cascade open windows",
                  "status": "pending",
                  "created_at": 1732360100
                }
              ],
              "executed_actions": [
                {
                  "action_id": "act_step_1",
                  "target_node_id": "node-1",
                  "action": "files.list",
                  "ok": true,
                  "exit_code": 0,
                  "summary": "Listed 5 entries",
                  "output": "notes.txt",
                  "error": ""
                }
              ]
            }
        """.trimIndent()

        val parsed = parseSsaApproveResponse(step2ApproveJson)
        val updated = applySsaApproveResult(initialState, "act_step_1", parsed, tr = true)

        assertTrue(updated.inFlightApprovalIds.isEmpty())
        assertEquals(1, updated.pendingSsaActions.size)
        assertEquals("act_step_2", updated.pendingSsaActions[0].actionId)
        assertEquals("approved", updated.localAiMessages[0].pendingActions[0].status)
        assertEquals(2, updated.localAiMessages.size)
        // Deduplicated executed action (actionResult + executedActions share act_step_1)
        assertEquals(1, updated.localAiMessages[1].executedActions.size)
        // Newly queued step 2 appears on the new assistant message for approval
        assertEquals(1, updated.localAiMessages[1].pendingActions.size)
        assertEquals("act_step_2", updated.localAiMessages[1].pendingActions[0].actionId)
    }

    @Test
    fun parseSsaRejectResponse_removesRejectedActionAndPreservesOthers() {
        val act1 = PendingSsaAction(actionId = "act_1", action = "shell.exec", description = "Run script")
        val act2 = PendingSsaAction(actionId = "act_2", action = "windows.sort", description = "Sort windows")
        val initialState = MassPortalState(
            pendingSsaActions = listOf(act1, act2),
            inFlightApprovalIds = setOf("act_1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-r1",
                    senderLabel = "MASS SI",
                    text = "Approve actions",
                    isFromUser = false,
                    pendingActions = listOf(act1, act2)
                )
            )
        )

        val rejectJson = """
            {
              "status": "rejected",
              "action_id": "act_1",
              "answer": "Eylem kullanıcı tarafından reddedildi.",
              "pending_actions": [
                {
                  "action_id": "act_2",
                  "action": "windows.sort",
                  "description": "Sort windows",
                  "status": "pending"
                }
              ]
            }
        """.trimIndent()

        val parsed = parseSsaRejectResponse(rejectJson)
        val updated = applySsaRejectResult(initialState, "act_1", parsed, tr = true)

        assertTrue(updated.inFlightApprovalIds.isEmpty())
        assertEquals(1, updated.pendingSsaActions.size)
        assertEquals("act_2", updated.pendingSsaActions[0].actionId)
        assertEquals("rejected", updated.localAiMessages[0].pendingActions[0].status)
        assertEquals("pending", updated.localAiMessages[0].pendingActions[1].status)
        assertEquals(2, updated.localAiMessages.size)
        assertEquals("rejected", updated.localAiMessages[1].status)
    }

    @Test
    fun parseSsaApprovalsAndSettingsSync_updatesStateCleanly() {
        val synced = applySettingsSync(
            MassPortalState(fullAccessEnabled = false, fullAccessSyncing = true, fullAccessError = "old"),
            fullAccess = true
        )
        assertTrue(synced.fullAccessEnabled)
        assertFalse(synced.fullAccessSyncing)
        assertNull(synced.fullAccessError)

        val approvalsJson = """
            {
              "full_access": false,
              "pending_actions": [
                {
                  "action_id": "act_srv_1",
                  "target_node_id": "node-linux",
                  "action": "process.list",
                  "description": "List running processes"
                }
              ],
              "recent_actions": [
                {
                  "action_id": "act_done_1",
                  "target_node_id": "node-linux",
                  "action": "files.stat",
                  "ok": true,
                  "exit_code": 0,
                  "summary": "Stat /etc/hosts"
                }
              ]
            }
        """.trimIndent()

        val parsed = parseSsaApprovalsResponse(approvalsJson)
        val next = applySsaApprovalsResult(synced, parsed)
        assertFalse(next.fullAccessEnabled)
        assertEquals(1, next.pendingSsaActions.size)
        assertEquals("act_srv_1", next.pendingSsaActions[0].actionId)
        assertEquals(1, next.recentSsaActions.size)
        assertEquals("act_done_1", next.recentSsaActions[0].actionId)
    }

    @Test
    fun parseSsaErrorMsg_extractsErrorOrFallback() {
        assertEquals("Unauthorized", parseSsaErrorMsg("""{"error":"Unauthorized"}""", "HTTP 401"))
        assertEquals("Bad request", parseSsaErrorMsg("""{"message":"Bad request"}""", "HTTP 400"))
        assertEquals("HTTP 500", parseSsaErrorMsg("plain error", "HTTP 500"))
    }

    @Test
    fun applySsaQueryResult_blankAnswerUsesFallbackAndKeepsPriorPending() {
        val existing = PendingSsaAction(actionId = "act_old", action = "process.list", description = "Old")
        val parsed = parseSsaQueryResponse(
            """
            {
              "session_id": "sess-9",
              "status": "awaiting_approval",
              "requires_approval": true,
              "answer": "",
              "pending_actions": [
                { "action_id": "act_new", "action": "windows.sort", "description": "Sort windows" }
              ]
            }
            """.trimIndent()
        )
        val next = applySsaQueryResult(
            state = MassPortalState(pendingSsaActions = listOf(existing), ssaThinkingStartMs = 10L),
            parsed = parsed,
            thinkingText = null,
            answerText = "",
            tr = false
        )
        assertNull(next.ssaThinkingStartMs)
        assertEquals(2, next.pendingSsaActions.size)
        assertTrue(next.localAiMessages[0].text.contains("approval required", ignoreCase = true))
    }

    @Test
    fun applySsaApproveResult_malformedHtmlOrTruncatedJsonPreservesPendingAndDoesNotMarkApproved() {
        val p1 = PendingSsaAction(actionId = "act_p1", action = "windows.sort", description = "Sort windows")
        val p2 = PendingSsaAction(actionId = "act_p2", action = "process.list", description = "List processes")
        val initialState = MassPortalState(
            ssaSessionId = "sess-err",
            pendingSsaActions = listOf(p1, p2),
            inFlightApprovalIds = setOf("act_p1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-p",
                    senderLabel = "MASS SI",
                    text = "Approve actions",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(p1, p2)
                )
            )
        )

        val htmlParsed = parseSsaApproveResponse("<html><head><title>502 Bad Gateway</title></head><body>502</body></html>")
        assertEquals("error", htmlParsed.status)
        assertNull(htmlParsed.actionResult)
        assertNull(htmlParsed.pendingActions)

        val afterHtml = applySsaApproveResult(initialState, "act_p1", htmlParsed, tr = false)
        assertTrue(afterHtml.inFlightApprovalIds.isEmpty())
        assertEquals(listOf(p1, p2), afterHtml.pendingSsaActions)
        assertEquals("pending", afterHtml.localAiMessages[0].pendingActions[0].status)
        assertEquals("pending", afterHtml.localAiMessages[0].pendingActions[1].status)
        assertEquals(2, afterHtml.localAiMessages.size)
        assertEquals("error", afterHtml.localAiMessages[1].status)

        val truncParsed = parseSsaApproveResponse("""{"status":"completed","action_result":{"action_id":"act_p1""")
        assertEquals("error", truncParsed.status)
        assertNull(truncParsed.actionResult)
        assertNull(truncParsed.pendingActions)

        val afterTrunc = applySsaApproveResult(initialState, "act_p1", truncParsed, tr = true)
        assertTrue(afterTrunc.inFlightApprovalIds.isEmpty())
        assertEquals(2, afterTrunc.pendingSsaActions.size)
        assertEquals("pending", afterTrunc.localAiMessages[0].pendingActions[0].status)
        assertEquals("error", afterTrunc.localAiMessages[1].status)
    }

    @Test
    fun applySsaApproveResult_omittedPendingActionsPreservesOtherPendingActions() {
        val p1 = PendingSsaAction(actionId = "act_1", action = "files.mkdir", description = "Create dir")
        val p2 = PendingSsaAction(actionId = "act_2", action = "windows.sort", description = "Sort windows")
        val initialState = MassPortalState(
            ssaSessionId = "sess-omit",
            pendingSsaActions = listOf(p1, p2),
            inFlightApprovalIds = setOf("act_1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-omit",
                    senderLabel = "MASS SI",
                    text = "Approve",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(p1, p2)
                )
            )
        )

        val jsonOmittingPending = """
            {
              "status": "awaiting_approval",
              "requires_approval": true,
              "answer": "First action completed.",
              "action_result": {
                "action_id": "act_1",
                "target_node_id": "node-1",
                "action": "files.mkdir",
                "ok": true,
                "exit_code": 0,
                "summary": "Created directory"
              }
            }
        """.trimIndent()

        val parsed = parseSsaApproveResponse(jsonOmittingPending)
        assertNull(parsed.pendingActions)
        assertNotNull(parsed.actionResult)

        val updated = applySsaApproveResult(initialState, "act_1", parsed, tr = false)
        assertTrue(updated.inFlightApprovalIds.isEmpty())
        assertEquals("approved", updated.localAiMessages[0].pendingActions[0].status)
        assertEquals("pending", updated.localAiMessages[0].pendingActions[1].status)
        assertEquals(1, updated.pendingSsaActions.size)
        assertEquals("act_2", updated.pendingSsaActions[0].actionId)
    }

    @Test
    fun parseSsaQueryResponse_nonJsonHttp200ReturnsErrorStatus() {
        val htmlParsed = parseSsaQueryResponse("<html><body><h1>502 Bad Gateway</h1></body></html>")
        assertEquals("error", htmlParsed.status)
        assertFalse(htmlParsed.requiresApproval)
        assertTrue(htmlParsed.answer.contains("502 Bad Gateway"))
        assertTrue(htmlParsed.pendingActions.isEmpty())
        assertTrue(htmlParsed.executedActions.isEmpty())

        val truncParsed = parseSsaQueryResponse("""{"status":"awaiting_approval","pending_actions":[{"action_id"""")
        assertEquals("error", truncParsed.status)
        assertFalse(truncParsed.requiresApproval)
        assertTrue(truncParsed.answer.startsWith("{"))
    }

    @Test
    fun splitThinkAndAnswer_emptyPostThinkReturnsEmptyAnswerAndQueryFallsBackToSummary() {
        val (think, answer) = splitThinkAndAnswer("<think>only reasoning</think>")
        assertEquals("only reasoning", think)
        assertEquals("", answer)

        val queryJson = """
            {
              "session_id": "sess-think",
              "status": "completed",
              "answer": "<think>only reasoning</think>",
              "pending_actions": [],
              "executed_actions": [
                {
                  "action_id": "act_t1",
                  "target_node_id": "node-1",
                  "action": "windows.sort",
                  "ok": true,
                  "exit_code": 0,
                  "summary": "Arranged 4 windows"
                }
              ]
            }
        """.trimIndent()
        val parsed = parseSsaQueryResponse(queryJson)
        val (parsedThink, parsedClean) = splitThinkAndAnswer(parsed.answer)
        assertEquals("only reasoning", parsedThink)
        assertEquals("", parsedClean)

        val next = applySsaQueryResult(
            state = MassPortalState(ssaThinkingStartMs = 100L),
            parsed = parsed,
            thinkingText = parsedThink,
            answerText = parsedClean,
            tr = false
        )
        assertEquals("only reasoning", next.localAiMessages[0].thinkingText)
        assertEquals("Arranged 4 windows", next.localAiMessages[0].text)
        assertFalse(next.localAiMessages[0].text.contains("<think>"))
    }

    @Test
    fun parseSsaApprovalsResponse_malformedOrMissingPendingPreservesExistingApprovals() {
        val existing = PendingSsaAction(
            actionId = "act_keep",
            targetNodeId = "node-1",
            action = "windows.sort",
            description = "Sort windows",
            status = "pending"
        )
        val initialState = MassPortalState(
            fullAccessEnabled = false,
            pendingSsaActions = listOf(existing),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-keep",
                    senderLabel = "MASS SI",
                    text = "Approval needed",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(existing)
                )
            )
        )

        val malformedBodies = listOf(
            "<html><head><title>502 Bad Gateway</title></head><body>502</body></html>",
            """{"full_access":false,"pending_actions":[{"action_id":"act""",
            "",
            "{}",
            """{"full_access":false,"pending_actions":"not-an-array"}"""
        )

        for (body in malformedBodies) {
            val parsed = parseSsaApprovalsResponse(body)
            assertNull("Expected null pendingActions for body=$body", parsed.pendingActions)
            val next = applySsaApprovalsResult(initialState, parsed)
            assertEquals(listOf(existing), next.pendingSsaActions)
            assertEquals("pending", next.localAiMessages[0].pendingActions[0].status)
        }

        // Valid empty array explicitly resolves pending actions
        val validEmpty = parseSsaApprovalsResponse("""{"full_access":false,"pending_actions":[]}""")
        assertNotNull(validEmpty.pendingActions)
        assertTrue(validEmpty.pendingActions!!.isEmpty())
        val afterValidEmpty = applySsaApprovalsResult(initialState, validEmpty)
        assertTrue(afterValidEmpty.pendingSsaActions.isEmpty())
        assertEquals("resolved", afterValidEmpty.localAiMessages[0].pendingActions[0].status)
    }

    @Test
    fun parseSsaRejectResponse_malformedHttp200ReturnsErrorAndPreservesPending() {
        val p1 = PendingSsaAction(actionId = "act_r1", action = "shell.exec", description = "Run command")
        val initialState = MassPortalState(
            ssaSessionId = "sess-rej",
            pendingSsaActions = listOf(p1),
            inFlightApprovalIds = setOf("act_r1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-rej",
                    senderLabel = "MASS SI",
                    text = "Approve?",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(p1)
                )
            )
        )

        val malformedBodies = listOf(
            "<html><body>502 Bad Gateway</body></html>",
            """{"status":"rejected","action_id":"act_""",
            "",
            "{}"
        )

        for (body in malformedBodies) {
            val parsed = parseSsaRejectResponse(body)
            assertEquals("error", parsed.status)
            assertFalse(parsed.answer.contains("<html", ignoreCase = true))
            assertTrue(parsed.answer.isNotBlank())

            val next = applySsaRejectResult(initialState, "act_r1", parsed, tr = false)
            assertTrue(next.inFlightApprovalIds.isEmpty())
            assertEquals(listOf(p1), next.pendingSsaActions)
            assertEquals("pending", next.localAiMessages[0].pendingActions[0].status)
            assertEquals("error", next.localAiMessages[1].status)
            assertFalse(next.localAiMessages[1].text.contains("<html", ignoreCase = true))
        }
    }

    @Test
    fun parseSsaQueryResponse_emptyOrEmptyObjectReturnsErrorNeverCompleted() {
        for (body in listOf("", "   ", "{}")) {
            val parsed = parseSsaQueryResponse(body)
            assertEquals("error", parsed.status)
            assertTrue(parsed.answer.isNotBlank())

            val (think, clean) = splitThinkAndAnswer(parsed.answer)
            val next = applySsaQueryResult(
                state = MassPortalState(ssaThinkingStartMs = 42L),
                parsed = parsed,
                thinkingText = think,
                answerText = clean,
                tr = false
            )
            assertNull(next.ssaThinkingStartMs)
            assertEquals("error", next.localAiMessages[0].status)
            assertTrue(next.localAiMessages[0].text.isNotBlank())
        }
    }

    @Test
    fun splitThinkAndAnswer_handlesMultipleNestedAndUnclosedTags() {
        val multi = "<think>first</think>visible1 <think>second</think>visible2"
        val (multiThink, multiAnswer) = splitThinkAndAnswer(multi)
        assertEquals("first\n\nsecond", multiThink)
        assertEquals("visible1 visible2", multiAnswer)
        assertFalse(multiAnswer.contains("<think>", ignoreCase = true))
        assertFalse(multiAnswer.contains("</think>", ignoreCase = true))

        val nested = "<think>outer <think>inner</think> still_think</think>final"
        val (nestedThink, nestedAnswer) = splitThinkAndAnswer(nested)
        assertEquals("final", nestedAnswer)
        assertNotNull(nestedThink)
        assertTrue(nestedThink!!.contains("outer"))
        assertTrue(nestedThink.contains("inner"))
        assertTrue(nestedThink.contains("still_think"))
        assertFalse(nestedThink.contains("<think>", ignoreCase = true))
        assertFalse(nestedThink.contains("</think>", ignoreCase = true))

        val unclosed = "<think>reasoning never closed"
        val (unclosedThink, unclosedAnswer) = splitThinkAndAnswer(unclosed)
        assertNull(unclosedThink)
        assertEquals("<think>reasoning never closed", unclosedAnswer)

        val reversed = "</think>prefix<think>inner</think>suffix"
        val (revThink, revAnswer) = splitThinkAndAnswer(reversed)
        assertEquals("inner", revThink)
        assertEquals("</think>prefixsuffix", revAnswer)
    }

    @Test
    fun parseActionResult_exitCodeOverflowDoesNotWrapToOkTrue() {
        val json = """
            {
              "session_id": "sess-ovf",
              "status": "completed",
              "answer": "Done",
              "executed_actions": [
                {
                  "action_id": "e_overflow_pos",
                  "target_node_id": "node-1",
                  "action": "shell.exec",
                  "exit_code": 4294967296,
                  "summary": "Overflow positive"
                },
                {
                  "action_id": "e_overflow_neg",
                  "target_node_id": "node-1",
                  "action": "shell.exec",
                  "exit_code": -4294967296,
                  "summary": "Overflow negative"
                }
              ]
            }
        """.trimIndent()

        val parsed = parseSsaQueryResponse(json)
        assertEquals(2, parsed.executedActions.size)
        assertFalse(parsed.executedActions[0].ok)
        assertEquals(Int.MAX_VALUE, parsed.executedActions[0].exitCode)
        assertFalse(parsed.executedActions[1].ok)
        assertEquals(Int.MIN_VALUE, parsed.executedActions[1].exitCode)
    }

    @Test
    fun parsePendingAction_blankActionIdHandledConsistentlyWithoutCountMismatch() {
        val json = """
            {
              "session_id": "sess-blank",
              "status": "awaiting_approval",
              "answer": "Please approve",
              "pending_actions": [
                { "action_id": "", "action": "windows.sort", "description": "Missing id 1" },
                { "action": "process.list", "description": "Missing id 2" },
                { "action_id": "act_valid", "action": "files.list", "description": "Valid id" }
              ]
            }
        """.trimIndent()

        val parsed = parseSsaQueryResponse(json)
        val next = applySsaQueryResult(
            state = MassPortalState(),
            parsed = parsed,
            thinkingText = null,
            answerText = parsed.answer,
            tr = false
        )
        assertEquals(1, parsed.pendingActions.size)
        assertEquals("act_valid", parsed.pendingActions[0].actionId)
        assertEquals(next.localAiMessages[0].pendingActions.size, next.pendingSsaActions.size)
        assertEquals(1, next.pendingSsaActions.size)
    }

    @Test
    fun parseSsaApproveResponse_emptyObjectUppercaseErrorAndHtmlPreservePending() {
        val pending = PendingSsaAction(actionId = "act_keep", action = "windows.sort", description = "Sort windows")
        val initialState = MassPortalState(
            ssaSessionId = "sess-app-err",
            pendingSsaActions = listOf(pending),
            inFlightApprovalIds = setOf("act_keep"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-keep",
                    senderLabel = "MASS SI",
                    text = "Approve action",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(pending)
                )
            )
        )

        val emptyParsed = parseSsaApproveResponse("{}")
        assertEquals("error", emptyParsed.status)
        assertNull(emptyParsed.actionResult)
        assertNull(emptyParsed.pendingActions)
        assertEquals("Empty server response", emptyParsed.answer)
        val afterEmpty = applySsaApproveResult(initialState, "act_keep", emptyParsed, tr = false)
        assertTrue(afterEmpty.inFlightApprovalIds.isEmpty())
        assertEquals(listOf(pending), afterEmpty.pendingSsaActions)
        assertEquals("pending", afterEmpty.localAiMessages[0].pendingActions[0].status)
        assertEquals("error", afterEmpty.localAiMessages[1].status)
        assertEquals("Empty server response", afterEmpty.localAiMessages[1].text)

        val upperParsed = parseSsaApproveResponse("""{"status":"ERROR","error":"Action failed uppercase"}""")
        assertEquals("ERROR", upperParsed.status)
        assertEquals("Action failed uppercase", upperParsed.answer)
        assertNull(upperParsed.actionResult)
        val afterUpper = applySsaApproveResult(initialState, "act_keep", upperParsed, tr = false)
        assertTrue(afterUpper.inFlightApprovalIds.isEmpty())
        assertEquals(listOf(pending), afterUpper.pendingSsaActions)
        assertEquals("pending", afterUpper.localAiMessages[0].pendingActions[0].status)
        assertEquals("error", afterUpper.localAiMessages[1].status)
        assertEquals("Action failed uppercase", afterUpper.localAiMessages[1].text)

        val htmlParsed = parseSsaApproveResponse("<html><body>502 Bad Gateway</body></html>")
        assertEquals("error", htmlParsed.status)
        assertFalse(htmlParsed.answer.contains("<html", ignoreCase = true))
        assertEquals("Invalid server response", htmlParsed.answer)
        val afterHtml = applySsaApproveResult(initialState, "act_keep", htmlParsed, tr = false)
        assertEquals(listOf(pending), afterHtml.pendingSsaActions)
        assertEquals("pending", afterHtml.localAiMessages[0].pendingActions[0].status)
        assertFalse(afterHtml.localAiMessages[1].text.contains("<html", ignoreCase = true))
    }

    @Test
    fun parsers_errorFieldWithoutStatusDefaultsToErrorAndPreservesPending() {
        val pending = PendingSsaAction(actionId = "act_1", action = "shell.exec", description = "Run command")
        val initialState = MassPortalState(
            ssaSessionId = "sess-nostatus",
            pendingSsaActions = listOf(pending),
            inFlightApprovalIds = setOf("act_1"),
            localAiMessages = listOf(
                LocalAiMessage(
                    id = "msg-ns",
                    senderLabel = "MASS SI",
                    text = "Approve?",
                    isFromUser = false,
                    status = "awaiting_approval",
                    pendingActions = listOf(pending)
                )
            )
        )

        val queryParsed = parseSsaQueryResponse("""{"error":"Model timed out"}""")
        assertEquals("error", queryParsed.status)
        assertEquals("Model timed out", queryParsed.answer)
        assertFalse(queryParsed.requiresApproval)

        // Blank error string must NOT trigger error status
        val queryEmptyErr = parseSsaQueryResponse("""{"answer":"OK","error":""}""")
        assertEquals("completed", queryEmptyErr.status)
        assertEquals("OK", queryEmptyErr.answer)

        val approveParsed = parseSsaApproveResponse("""{"error":"Action not found"}""")
        assertEquals("error", approveParsed.status)
        assertEquals("Action not found", approveParsed.answer)
        val afterApprove = applySsaApproveResult(initialState, "act_1", approveParsed, tr = false)
        assertEquals(listOf(pending), afterApprove.pendingSsaActions)
        assertEquals("pending", afterApprove.localAiMessages[0].pendingActions[0].status)
        assertEquals("error", afterApprove.localAiMessages[1].status)

        val rejectParsed = parseSsaRejectResponse("""{"error":"Cannot reject completed action"}""")
        assertEquals("error", rejectParsed.status)
        assertEquals("Cannot reject completed action", rejectParsed.answer)
        val afterReject = applySsaRejectResult(initialState, "act_1", rejectParsed, tr = false)
        assertEquals(listOf(pending), afterReject.pendingSsaActions)
        assertEquals("pending", afterReject.localAiMessages[0].pendingActions[0].status)
        assertEquals("error", afterReject.localAiMessages[1].status)
    }

    @Test
    fun parseSsaQueryAndNumericHelpers_handleErrorFallbackHugeExitCodesAndLargeNumericBool() {
        val queryErr = parseSsaQueryResponse("""{"status":"error","error":"Ollama unreachable"}""")
        assertEquals("error", queryErr.status)
        assertEquals("Ollama unreachable", queryErr.answer)

        val htmlQuery = parseSsaQueryResponse("<html><body><h1>502 Bad Gateway</h1></body></html>")
        assertEquals("error", htmlQuery.status)
        assertFalse(htmlQuery.answer.contains("<html", ignoreCase = true))
        assertFalse(htmlQuery.answer.contains("<h1>", ignoreCase = true))
        assertTrue(htmlQuery.answer.contains("502 Bad Gateway"))

        val exitJson = """
            {
              "status": "completed",
              "answer": "Done",
              "executed_actions": [
                { "action_id": "e_2pow64", "action": "shell.exec", "exit_code": 18446744073709551616, "summary": "2^64" },
                { "action_id": "e_1e1000", "action": "shell.exec", "exit_code": 1e1000, "summary": "1e1000" },
                { "action_id": "e_frac", "action": "shell.exec", "exit_code": 0.5, "summary": "0.5" },
                { "action_id": "e_zero", "action": "shell.exec", "exit_code": 0, "summary": "0" }
              ]
            }
        """.trimIndent()
        val parsedExit = parseSsaQueryResponse(exitJson)
        assertEquals(4, parsedExit.executedActions.size)
        assertFalse(parsedExit.executedActions[0].ok)
        assertEquals(Int.MAX_VALUE, parsedExit.executedActions[0].exitCode)
        assertFalse(parsedExit.executedActions[1].ok)
        assertEquals(Int.MAX_VALUE, parsedExit.executedActions[1].exitCode)
        assertFalse(parsedExit.executedActions[2].ok)
        assertEquals(1, parsedExit.executedActions[2].exitCode)
        assertTrue(parsedExit.executedActions[3].ok)
        assertEquals(0, parsedExit.executedActions[3].exitCode)

        val settingsLargeNum = parseSettingsResponse("""{"full_access": 4294967296}""")
        assertNotNull(settingsLargeNum)
        assertTrue(settingsLargeNum!!.fullAccess)
        assertEquals("full_access", settingsLargeNum.policyMode)

        val settingsZeroNum = parseSettingsResponse("""{"full_access": 0}""")
        assertNotNull(settingsZeroNum)
        assertFalse(settingsZeroNum!!.fullAccess)
        assertEquals("restricted", settingsZeroNum.policyMode)
    }

    @Test
    fun v4PayloadAndParsers_handleScreenshotFilesMonitorsAndAuditLogs() {
        val noScreenJson = JsonParser.parseString(
            buildSsaQueryPayload("gemma4:12b", "Sistem durumu", null, null, false)
        ).asJsonObject
        assertFalse(noScreenJson.has("attach_screenshot"))

        val withScreenJson = JsonParser.parseString(
            buildSsaQueryPayload("gemma4:12b", "Ekranda ne var?", "node-01", "sess-1", true)
        ).asJsonObject
        assertTrue(withScreenJson.get("attach_screenshot").asBoolean)

        val filesJson = """
            {
              "ok": true,
              "path": "C:\\Users\\demo\\Masaüstü",
              "parent_path": "C:\\Users\\demo",
              "roots": [
                {"label": "Desktop", "path": "C:\\Users\\demo\\Masaüstü"}
              ],
              "entries": [
                {"name": "rapor_ığüşöç.pdf", "path": "C:\\Users\\demo\\Masaüstü\\rapor_ığüşöç.pdf", "is_dir": false, "size": 4096, "modified_epoch": 1700000000},
                {"name": "Belgeler", "path": "C:\\Users\\demo\\Masaüstü\\Belgeler", "is_dir": true, "size": 0, "modified_epoch": 1700000001}
              ]
            }
        """.trimIndent()
        val parsedFiles = parseFilesListResponse(filesJson)
        assertTrue(parsedFiles.ok)
        assertEquals(1, parsedFiles.roots.size)
        assertEquals(2, parsedFiles.entries.size)
        assertTrue(parsedFiles.entries[0].isDir)
        assertEquals("Belgeler", parsedFiles.entries[0].name)
        assertEquals("rapor_ığüşöç.pdf", parsedFiles.entries[1].name)

        val monitors = parseMonitorsResponse(
            """{"monitors":[{"index":0,"name":"DP-1","width":2560,"height":1440,"primary":true},{"index":1,"name":"HDMI-1","width":1920,"height":1080,"primary":false}]}"""
        )
        assertEquals(2, monitors.size)
        assertEquals(0, monitors[0].index)
        assertTrue(monitors[0].primary)
        assertEquals(1920, monitors[1].width)
        assertTrue(parseMonitorsResponse("not-json").isEmpty())

        val logs = parseAuditLogsResponse(
            """{"logs":[{"id":7,"actor":"android_portal","action":"wol_wake","target_node":"node-02","status":"ok","created_at":"2026-11-24T20:00:00Z"}]}"""
        )
        assertEquals(1, logs.size)
        assertEquals(7L, logs[0].id)
        assertEquals("wol_wake", logs[0].action)
        assertEquals("node-02", logs[0].targetNode)
        assertTrue(parseAuditLogsResponse("{bad").isEmpty())
    }
}
