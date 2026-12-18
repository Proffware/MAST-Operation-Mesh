package com.mass_solutions.mass.state

import com.google.gson.Gson
import com.google.gson.GsonBuilder
import com.google.gson.JsonArray
import com.google.gson.JsonElement
import com.google.gson.JsonNull
import com.google.gson.JsonObject
import com.google.gson.JsonParser
import com.google.gson.JsonPrimitive
import java.math.BigDecimal

data class SettingsResponse(
    val fullAccess: Boolean,
    val policyMode: String
)

data class SsaQueryResponse(
    val sessionId: String?,
    val status: String,
    val fullAccess: Boolean?,
    val requiresApproval: Boolean,
    val answer: String,
    val pendingActions: List<PendingSsaAction>,
    val executedActions: List<SsaActionResult>
)

data class SsaApprovalsResponse(
    val fullAccess: Boolean?,
    val pendingActions: List<PendingSsaAction>?,
    val recentActions: List<SsaActionResult>
)

data class SsaApproveResponse(
    val status: String,
    val fullAccess: Boolean?,
    val requiresApproval: Boolean,
    val answer: String,
    val actionResult: SsaActionResult?,
    val pendingActions: List<PendingSsaAction>?,
    val executedActions: List<SsaActionResult>
)

data class SsaRejectResponse(
    val status: String,
    val actionId: String,
    val answer: String,
    val pendingActions: List<PendingSsaAction>?
)

private val compactGson: Gson = GsonBuilder().serializeNulls().create()
private val prettyGson: Gson = GsonBuilder().setPrettyPrinting().create()

fun buildSettingsPayload(fullAccess: Boolean): String =
    JsonObject().apply {
        addProperty("full_access", fullAccess)
    }.let { compactGson.toJson(it) }

fun buildSsaQueryPayload(
    modelId: String,
    query: String,
    scopeNodeId: String?,
    sessionId: String? = null,
    attachScreenshot: Boolean = false
): String =
    JsonObject().apply {
        addProperty("model_id", modelId)
        addProperty("query", query)
        if (!scopeNodeId.isNullOrBlank()) {
            addProperty("scope_node_id", scopeNodeId)
        } else {
            add("scope_node_id", JsonNull.INSTANCE)
        }
        if (!sessionId.isNullOrBlank()) {
            addProperty("session_id", sessionId)
        }
        if (attachScreenshot) {
            addProperty("attach_screenshot", true)
        }
    }.let { compactGson.toJson(it) }

fun buildSsaApprovePayload(actionId: String): String =
    JsonObject().apply {
        addProperty("action_id", actionId)
    }.let { compactGson.toJson(it) }

fun buildSsaRejectPayload(actionId: String, reason: String? = null): String =
    JsonObject().apply {
        addProperty("action_id", actionId)
        if (!reason.isNullOrBlank()) {
            addProperty("reason", reason)
        }
    }.let { compactGson.toJson(it) }

private fun parseJsonObjectOrNull(body: String): JsonObject? {
    val trimmed = body.trim()
    if (trimmed.isEmpty()) return null
    return try {
        val elem = JsonParser.parseString(trimmed)
        if (elem != null && elem.isJsonObject) elem.asJsonObject else null
    } catch (_: Exception) {
        null
    }
}

private fun JsonObject.optStr(key: String, default: String = ""): String {
    val elem = get(key) ?: return default
    if (elem.isJsonNull) return default
    return if (elem.isJsonPrimitive) {
        try {
            elem.asString
        } catch (_: Exception) {
            default
        }
    } else default
}

private fun JsonObject.optNullableStr(key: String): String? {
    val elem = get(key) ?: return null
    if (elem.isJsonNull) return null
    return if (elem.isJsonPrimitive) {
        try {
            elem.asString
        } catch (_: Exception) {
            null
        }
    } else null
}

private fun JsonPrimitive.asNonZeroBoolOrNull(): Boolean? {
    if (!isNumber) return null
    return try {
        BigDecimal(asString.trim()).compareTo(BigDecimal.ZERO) != 0
    } catch (_: Exception) {
        null
    }
}

private fun JsonObject.optBool(key: String, default: Boolean = false): Boolean {
    val elem = get(key) ?: return default
    if (elem.isJsonNull || !elem.isJsonPrimitive) return default
    val prim = elem.asJsonPrimitive
    return when {
        prim.isBoolean -> prim.asBoolean
        prim.isString -> when (prim.asString.trim().lowercase()) {
            "true", "1", "yes" -> true
            "false", "0", "no" -> false
            else -> default
        }
        prim.isNumber -> prim.asNonZeroBoolOrNull() ?: default
        else -> default
    }
}

private fun JsonObject.optNullableBool(key: String): Boolean? {
    if (!has(key)) return null
    val elem = get(key) ?: return null
    if (elem.isJsonNull || !elem.isJsonPrimitive) return null
    val prim = elem.asJsonPrimitive
    return when {
        prim.isBoolean -> prim.asBoolean
        prim.isString -> when (prim.asString.trim().lowercase()) {
            "true", "1", "yes" -> true
            "false", "0", "no" -> false
            else -> null
        }
        prim.isNumber -> prim.asNonZeroBoolOrNull()
        else -> null
    }
}

private fun JsonObject.optLongVal(key: String, default: Long = 0L): Long {
    val elem = get(key) ?: return default
    if (elem.isJsonNull || !elem.isJsonPrimitive) return default
    return try {
        elem.asLong
    } catch (_: Exception) {
        default
    }
}

private fun JsonObject.optArray(key: String): JsonArray? {
    val elem = get(key) ?: return null
    return if (elem.isJsonArray) elem.asJsonArray else null
}

fun formatParamsJson(elem: JsonElement?): String {
    if (elem == null || elem.isJsonNull) return ""
    return when {
        elem.isJsonPrimitive -> elem.asJsonPrimitive.let { if (it.isString) it.asString else it.toString() }
        elem.isJsonObject -> {
            val obj = elem.asJsonObject
            if (obj.entrySet().isEmpty()) "" else prettyGson.toJson(obj)
        }
        elem.isJsonArray -> {
            val arr = elem.asJsonArray
            if (arr.size() == 0) "" else prettyGson.toJson(arr)
        }
        else -> ""
    }
}

fun parseSsaErrorMsg(body: String, fallback: String): String {
    val obj = parseJsonObjectOrNull(body) ?: return fallback
    return obj.optStr("error").ifBlank { obj.optStr("message").ifBlank { fallback } }
}

private fun parsePendingAction(obj: JsonObject): PendingSsaAction? {
    val actionId = obj.optStr("action_id").trim()
    val action = obj.optStr("action")
    if (actionId.isBlank()) return null
    val paramsJson = formatParamsJson(obj.get("params")).ifBlank { obj.optStr("params_json") }
    return PendingSsaAction(
        actionId = actionId,
        sessionId = obj.optStr("session_id"),
        targetNodeId = obj.optStr("target_node_id"),
        action = action,
        paramsJson = paramsJson,
        description = obj.optStr("description"),
        status = obj.optStr("status", "pending").ifBlank { "pending" },
        createdAt = obj.optLongVal("created_at", 0L)
    )
}

private data class ParsedExitCode(val exitCode: Int, val isZero: Boolean)

private fun JsonObject.optExitCode(key: String = "exit_code"): ParsedExitCode {
    val elem = get(key) ?: return ParsedExitCode(0, true)
    if (elem.isJsonNull || !elem.isJsonPrimitive) return ParsedExitCode(0, true)
    val prim = elem.asJsonPrimitive
    return try {
        val bd = BigDecimal(prim.asString.trim())
        val cmpZero = bd.compareTo(BigDecimal.ZERO)
        if (cmpZero == 0) {
            ParsedExitCode(0, true)
        } else {
            val clamped = when {
                bd >= BigDecimal.valueOf(Int.MAX_VALUE.toLong()) -> Int.MAX_VALUE
                bd <= BigDecimal.valueOf(Int.MIN_VALUE.toLong()) -> Int.MIN_VALUE
                else -> {
                    val truncated = bd.toInt()
                    if (truncated != 0) truncated else if (cmpZero > 0) 1 else -1
                }
            }
            ParsedExitCode(clamped, false)
        }
    } catch (_: Exception) {
        ParsedExitCode(0, true)
    }
}

private fun parseActionResult(obj: JsonObject): SsaActionResult? {
    val actionId = obj.optStr("action_id")
    val action = obj.optStr("action")
    val summary = obj.optStr("summary")
    if (actionId.isBlank() && action.isBlank() && summary.isBlank()) return null
    val paramsJson = formatParamsJson(obj.get("params")).ifBlank { obj.optStr("params_json") }
    val parsedExit = obj.optExitCode("exit_code")
    val ok = obj.optNullableBool("ok") ?: parsedExit.isZero
    return SsaActionResult(
        actionId = actionId,
        targetNodeId = obj.optStr("target_node_id"),
        action = action,
        paramsJson = paramsJson,
        ok = ok,
        exitCode = parsedExit.exitCode,
        summary = summary,
        output = obj.optStr("output"),
        error = obj.optStr("error")
    )
}

private fun parsePendingList(arr: JsonArray?): List<PendingSsaAction> {
    if (arr == null) return emptyList()
    val out = mutableListOf<PendingSsaAction>()
    for (el in arr) {
        if (el != null && el.isJsonObject) {
            parsePendingAction(el.asJsonObject)?.let { out.add(it) }
        }
    }
    return out.distinctBy { it.actionId }
}

private fun parseExecutedList(arr: JsonArray?): List<SsaActionResult> {
    if (arr == null) return emptyList()
    val out = mutableListOf<SsaActionResult>()
    for (el in arr) {
        if (el != null && el.isJsonObject) {
            parseActionResult(el.asJsonObject)?.let { out.add(it) }
        }
    }
    return out
}

fun parseSettingsResponse(body: String): SettingsResponse? {
    val obj = parseJsonObjectOrNull(body) ?: return null
    val explicitFullAccess = obj.optNullableBool("full_access")
    val rawPolicyMode = obj.optNullableStr("policy_mode")?.trim()?.lowercase()
    val fullAccess = explicitFullAccess ?: when (rawPolicyMode) {
        "full_access" -> true
        "restricted" -> false
        else -> return null
    }
    val policyMode = obj.optStr("policy_mode").ifBlank {
        if (fullAccess) "full_access" else "restricted"
    }
    return SettingsResponse(fullAccess = fullAccess, policyMode = policyMode)
}

fun parseHealthFullAccess(body: String): Boolean? {
    val obj = parseJsonObjectOrNull(body) ?: return null
    obj.optNullableBool("full_access")?.let { return it }
    val policyMode = obj.optNullableStr("policy_mode")?.lowercase() ?: return null
    return when (policyMode) {
        "full_access" -> true
        "restricted" -> false
        else -> null
    }
}

private fun sanitizeNonJsonSsaBody(body: String, emptyFallback: String): String {
    val trimmed = body.trim()
    if (trimmed.isEmpty()) return emptyFallback
    if (trimmed.startsWith("<") || Regex("(?i)<(html|head|body|title|h1|p|div|script|style)\\b").containsMatchIn(trimmed)) {
        val stripped = trimmed
            .replace(Regex("(?is)<(script|style)\\b[^>]*>.*?</\\1>"), " ")
            .replace(Regex("<[^>]+>"), " ")
            .replace(Regex("\\s+"), " ")
            .trim()
        return stripped.take(1200).ifBlank { "Invalid server response" }
    }
    return trimmed.take(1200)
}

fun parseSsaQueryResponse(body: String): SsaQueryResponse {
    val obj = parseJsonObjectOrNull(body)
        ?: return SsaQueryResponse(
            sessionId = null,
            status = "error",
            fullAccess = null,
            requiresApproval = false,
            answer = sanitizeNonJsonSsaBody(body, "Empty response from server"),
            pendingActions = emptyList(),
            executedActions = emptyList()
        )
    if (obj.entrySet().isEmpty()) {
        return SsaQueryResponse(
            sessionId = null,
            status = "error",
            fullAccess = null,
            requiresApproval = false,
            answer = "Empty response from server",
            pendingActions = emptyList(),
            executedActions = emptyList()
        )
    }
    val rawStatus = obj.optStr("status").trim()
    val status = rawStatus.ifBlank {
        if (obj.optStr("error").isNotBlank()) "error" else "completed"
    }
    val pending = parsePendingList(obj.optArray("pending_actions"))
    val executed = parseExecutedList(obj.optArray("executed_actions"))
    val answer = obj.optStr("answer")
        .ifBlank { obj.optStr("response") }
        .ifBlank {
            if (status.equals("error", ignoreCase = true)) {
                obj.optStr("error").ifBlank { obj.optStr("message") }
            } else {
                ""
            }
        }
    return SsaQueryResponse(
        sessionId = obj.optNullableStr("session_id")?.ifBlank { null },
        status = status,
        fullAccess = obj.optNullableBool("full_access"),
        requiresApproval = obj.optBool("requires_approval", status.equals("awaiting_approval", ignoreCase = true) || pending.isNotEmpty()),
        answer = answer,
        pendingActions = pending,
        executedActions = executed
    )
}

fun parseSsaApprovalsResponse(body: String): SsaApprovalsResponse {
    val obj = parseJsonObjectOrNull(body)
        ?: return SsaApprovalsResponse(null, null, emptyList())
    val pendingArr = obj.optArray("pending_actions")
    val pending = pendingArr?.let { parsePendingList(it) }
    val recent = parseExecutedList(obj.optArray("recent_actions") ?: obj.optArray("executed_actions"))
    return SsaApprovalsResponse(
        fullAccess = obj.optNullableBool("full_access"),
        pendingActions = pending,
        recentActions = recent
    )
}

fun parseSsaApproveResponse(body: String): SsaApproveResponse {
    val obj = parseJsonObjectOrNull(body)
        ?: return SsaApproveResponse(
            status = "error",
            fullAccess = null,
            requiresApproval = false,
            answer = parseSsaErrorMsg(body, "Invalid server response"),
            actionResult = null,
            pendingActions = null,
            executedActions = emptyList()
        )
    if (obj.entrySet().isEmpty()) {
        return SsaApproveResponse(
            status = "error",
            fullAccess = null,
            requiresApproval = false,
            answer = "Empty server response",
            actionResult = null,
            pendingActions = null,
            executedActions = emptyList()
        )
    }
    val rawStatus = obj.optStr("status").trim()
    val status = rawStatus.ifBlank {
        if (obj.optStr("error").isNotBlank()) "error" else "completed"
    }
    val pendingArr = obj.optArray("pending_actions")
    val pending = pendingArr?.let { parsePendingList(it) }
    val executed = parseExecutedList(obj.optArray("executed_actions"))
    val actionResult = obj.get("action_result")
        ?.takeIf { it.isJsonObject }
        ?.asJsonObject
        ?.let(::parseActionResult)
    val answer = obj.optStr("answer")
        .ifBlank { obj.optStr("response") }
        .ifBlank {
            if (status.equals("error", ignoreCase = true)) {
                obj.optStr("error").ifBlank { obj.optStr("message") }
            } else {
                ""
            }
        }
    return SsaApproveResponse(
        status = status,
        fullAccess = obj.optNullableBool("full_access"),
        requiresApproval = obj.optBool("requires_approval", status.equals("awaiting_approval", ignoreCase = true) || !pending.isNullOrEmpty()),
        answer = answer,
        actionResult = actionResult,
        pendingActions = pending,
        executedActions = executed
    )
}

fun parseSsaRejectResponse(body: String): SsaRejectResponse {
    val obj = parseJsonObjectOrNull(body)
        ?: return SsaRejectResponse(
            status = "error",
            actionId = "",
            answer = parseSsaErrorMsg(body, "Invalid server response"),
            pendingActions = null
        )
    if (obj.entrySet().isEmpty()) {
        return SsaRejectResponse(
            status = "error",
            actionId = "",
            answer = "Empty server response",
            pendingActions = null
        )
    }
    val rawStatus = obj.optStr("status").trim()
    val status = rawStatus.ifBlank {
        if (obj.optStr("error").isNotBlank()) "error" else "rejected"
    }
    val pendingArr = obj.optArray("pending_actions")
    val answer = obj.optStr("answer")
        .ifBlank { obj.optStr("response") }
        .ifBlank {
            if (status.equals("error", ignoreCase = true)) {
                obj.optStr("error").ifBlank { obj.optStr("message") }
            } else {
                ""
            }
        }
    return SsaRejectResponse(
        status = status,
        actionId = obj.optStr("action_id"),
        answer = answer,
        pendingActions = pendingArr?.let { parsePendingList(it) }
    )
}

fun applySettingsSync(state: MassPortalState, fullAccess: Boolean): MassPortalState =
    state.copy(
        fullAccessEnabled = fullAccess,
        fullAccessSyncing = false,
        fullAccessError = null
    )

fun applySsaQueryResult(
    state: MassPortalState,
    parsed: SsaQueryResponse,
    thinkingText: String?,
    answerText: String,
    tr: Boolean
): MassPortalState {
    val finalText = when {
        answerText.isNotBlank() -> answerText
        parsed.pendingActions.isNotEmpty() ->
            if (tr) "Eylem yürütülmeden önce onayınız gerekiyor." else "Action approval required before execution."
        parsed.executedActions.isNotEmpty() ->
            parsed.executedActions.joinToString("\n") { it.summary.ifBlank { "${it.action}: exit ${it.exitCode}" } }
        !thinkingText.isNullOrBlank() ->
            if (tr) "Model yalnızca düşünme çıktısı üretti; son yanıt tamamlanmadı." else "Model only emitted reasoning without a final answer."
        else ->
            if (tr) "Model boş yanıt döndürdü; araç çağrısı yapılmadı." else "Model returned an empty response."
    }
    val nextSessionId = parsed.sessionId ?: state.ssaSessionId
    val aiMsg = LocalAiMessage(
        senderLabel = "MASS SI",
        text = finalText,
        thinkingText = thinkingText,
        isFromUser = false,
        status = parsed.status,
        sessionId = nextSessionId,
        executedActions = parsed.executedActions,
        pendingActions = parsed.pendingActions
    )
    val executedIds = parsed.executedActions.mapNotNull { it.actionId.ifBlank { null } }.toSet()
    val incomingPendingIds = parsed.pendingActions.map { it.actionId }.toSet()
    val mergedPending = (
        state.pendingSsaActions.filter { it.actionId !in executedIds && it.actionId !in incomingPendingIds } +
            parsed.pendingActions
        ).distinctBy { it.actionId }
    val mergedRecent = (parsed.executedActions + state.recentSsaActions)
        .distinctBy { it.actionId.ifBlank { "${it.action}_${it.targetNodeId}_${it.summary}" } }
        .take(30)

    return state.copy(
        localAiMessages = state.localAiMessages + aiMsg,
        ssaThinkingStartMs = null,
        ssaSessionId = nextSessionId,
        fullAccessEnabled = parsed.fullAccess ?: state.fullAccessEnabled,
        pendingSsaActions = mergedPending,
        recentSsaActions = mergedRecent
    )
}

fun applySsaApprovalsResult(
    state: MassPortalState,
    parsed: SsaApprovalsResponse
): MassPortalState {
    val incomingPending = parsed.pendingActions
    val updatedMessages = if (incomingPending == null) {
        state.localAiMessages
    } else {
        val activeById = incomingPending.associateBy { it.actionId }
        state.localAiMessages.map { msg ->
            if (msg.pendingActions.isEmpty()) msg
            else {
                val nextPending = msg.pendingActions.map { item ->
                    activeById[item.actionId] ?: if (item.status == "pending") item.copy(status = "resolved") else item
                }
                msg.copy(pendingActions = nextPending)
            }
        }
    }
    return state.copy(
        localAiMessages = updatedMessages,
        fullAccessEnabled = parsed.fullAccess ?: state.fullAccessEnabled,
        pendingSsaActions = incomingPending ?: state.pendingSsaActions,
        recentSsaActions = if (parsed.recentActions.isNotEmpty()) parsed.recentActions else state.recentSsaActions
    )
}

fun applySsaApproveResult(
    state: MassPortalState,
    actionId: String,
    parsed: SsaApproveResponse,
    tr: Boolean
): MassPortalState {
    if (parsed.status.equals("error", ignoreCase = true) && parsed.actionResult == null) {
        val (think, cleanAnswer) = splitThinkAndAnswer(parsed.answer)
        val errText = cleanAnswer.ifBlank {
            if (tr) "Eylem onayı işlenemedi." else "Action approval failed."
        }
        val errMsg = LocalAiMessage(
            senderLabel = "MASS SI",
            text = errText,
            thinkingText = think,
            isFromUser = false,
            status = "error",
            sessionId = state.ssaSessionId,
            executedActions = parsed.executedActions
        )
        return state.copy(
            localAiMessages = state.localAiMessages + errMsg,
            inFlightApprovalIds = state.inFlightApprovalIds - actionId,
            fullAccessEnabled = parsed.fullAccess ?: state.fullAccessEnabled
        )
    }

    val updatedMessages = state.localAiMessages.map { msg ->
        if (msg.pendingActions.none { it.actionId == actionId }) msg
        else msg.copy(
            pendingActions = msg.pendingActions.map { item ->
                if (item.actionId == actionId) item.copy(status = "approved") else item
            }
        )
    }

    val combinedExecuted = buildList {
        parsed.actionResult?.let { add(it) }
        parsed.executedActions.forEach { act ->
            val duplicate = act.actionId.isNotBlank() && any { it.actionId == act.actionId }
            if (!duplicate) add(act)
        }
    }

    val existingMessagePendingIds = updatedMessages
        .flatMap { it.pendingActions }
        .map { it.actionId }
        .toSet()

    val reconciledPending = (parsed.pendingActions ?: state.pendingSsaActions)
        .filterNot { it.actionId == actionId }
    val newlyQueuedPending = reconciledPending.filter { it.actionId !in existingMessagePendingIds }

    val (think, cleanAnswer) = splitThinkAndAnswer(parsed.answer)
    val displayText = cleanAnswer.ifBlank {
        parsed.actionResult?.summary?.ifBlank { null }
            ?: combinedExecuted.firstOrNull()?.summary?.ifBlank { null }
            ?: if (tr) "Onaylanan eylem işlendi." else "Approved action processed."
    }

    val resultMsg = LocalAiMessage(
        senderLabel = "MASS SI",
        text = displayText,
        thinkingText = think,
        isFromUser = false,
        status = parsed.status,
        sessionId = state.ssaSessionId,
        executedActions = combinedExecuted,
        pendingActions = newlyQueuedPending
    )

    val mergedRecent = (combinedExecuted + state.recentSsaActions)
        .distinctBy { it.actionId.ifBlank { "${it.action}_${it.targetNodeId}_${it.summary}" } }
        .take(30)

    return state.copy(
        localAiMessages = updatedMessages + resultMsg,
        inFlightApprovalIds = state.inFlightApprovalIds - actionId,
        fullAccessEnabled = parsed.fullAccess ?: state.fullAccessEnabled,
        pendingSsaActions = reconciledPending,
        recentSsaActions = mergedRecent
    )
}

fun applySsaRejectResult(
    state: MassPortalState,
    actionId: String,
    parsed: SsaRejectResponse,
    tr: Boolean
): MassPortalState {
    if (parsed.status.equals("error", ignoreCase = true)) {
        val (think, cleanAnswer) = splitThinkAndAnswer(parsed.answer)
        val errText = cleanAnswer.ifBlank {
            if (tr) "Eylem reddedilemedi." else "Action rejection failed."
        }
        val errMsg = LocalAiMessage(
            senderLabel = "MASS SI",
            text = errText,
            thinkingText = think,
            isFromUser = false,
            status = "error",
            sessionId = state.ssaSessionId
        )
        return state.copy(
            localAiMessages = state.localAiMessages + errMsg,
            inFlightApprovalIds = state.inFlightApprovalIds - actionId
        )
    }

    val targetId = parsed.actionId.ifBlank { actionId }
    val updatedMessages = state.localAiMessages.map { msg ->
        if (msg.pendingActions.none { it.actionId == targetId || it.actionId == actionId }) msg
        else msg.copy(
            pendingActions = msg.pendingActions.map { item ->
                if (item.actionId == targetId || item.actionId == actionId) item.copy(status = "rejected") else item
            }
        )
    }

    val nextPending = (parsed.pendingActions ?: state.pendingSsaActions)
        .filterNot { it.actionId == targetId || it.actionId == actionId }

    val (_, cleanAnswer) = splitThinkAndAnswer(parsed.answer)
    val displayText = cleanAnswer.ifBlank {
        if (tr) "Eylem kullanıcı tarafından reddedildi." else "Action rejected by user."
    }

    val rejectMsg = LocalAiMessage(
        senderLabel = "MASS SI",
        text = displayText,
        isFromUser = false,
        status = parsed.status,
        sessionId = state.ssaSessionId
    )

    return state.copy(
        localAiMessages = updatedMessages + rejectMsg,
        inFlightApprovalIds = state.inFlightApprovalIds - actionId - targetId,
        pendingSsaActions = nextPending
    )
}

data class ParsedFilesList(
    val ok: Boolean,
    val path: String,
    val parentPath: String,
    val roots: List<RemoteRootItem>,
    val entries: List<RemoteFileItem>,
    val truncated: Boolean,
    val error: String
)

fun parseFilesListResponse(body: String): ParsedFilesList {
    val obj = parseJsonObjectOrNull(body)
        ?: return ParsedFilesList(false, "", "", emptyList(), emptyList(), false, "Invalid server response")
    val roots = buildList {
        obj.optArray("roots")?.forEach { el ->
            if (el != null && el.isJsonObject) {
                val o = el.asJsonObject
                val path = o.optStr("path")
                if (path.isNotBlank()) {
                    add(RemoteRootItem(label = o.optStr("label", path), path = path))
                }
            }
        }
    }
    val entries = buildList {
        obj.optArray("entries")?.forEach { el ->
            if (el != null && el.isJsonObject) {
                val o = el.asJsonObject
                val path = o.optStr("path")
                val name = o.optStr("name")
                if (path.isNotBlank() || name.isNotBlank()) {
                    add(
                        RemoteFileItem(
                            name = name.ifBlank { path },
                            path = path,
                            isDir = o.optBool("is_dir", false),
                            size = o.optLongVal("size", 0L),
                            modifiedEpoch = o.optLongVal("modified_epoch", 0L)
                        )
                    )
                }
            }
        }
    }.sortedWith(compareByDescending<RemoteFileItem> { it.isDir }.thenBy { it.name.lowercase() })

    return ParsedFilesList(
        ok = obj.optBool("ok", true),
        path = obj.optStr("path"),
        parentPath = obj.optStr("parent_path"),
        roots = roots,
        entries = entries,
        truncated = obj.optBool("truncated", false),
        error = obj.optStr("error")
    )
}

fun parseMonitorsResponse(body: String): List<DesktopMonitorItem> {
    val obj = parseJsonObjectOrNull(body) ?: return emptyList()
    return buildList {
        obj.optArray("monitors")?.forEach { el ->
            if (el != null && el.isJsonObject) {
                val o = el.asJsonObject
                add(
                    DesktopMonitorItem(
                        index = o.optLongVal("index", 0L).toInt(),
                        name = o.optStr("name", "Display"),
                        width = o.optLongVal("width", 1920L).toInt(),
                        height = o.optLongVal("height", 1080L).toInt(),
                        primary = o.optBool("primary", false)
                    )
                )
            }
        }
    }
}

fun parseAuditLogsResponse(body: String): List<AuditLogItem> {
    val obj = parseJsonObjectOrNull(body) ?: return emptyList()
    return buildList {
        obj.optArray("logs")?.forEach { el ->
            if (el != null && el.isJsonObject) {
                val o = el.asJsonObject
                add(
                    AuditLogItem(
                        id = o.optLongVal("id", 0L),
                        actor = o.optStr("actor"),
                        action = o.optStr("action"),
                        targetNode = o.optStr("target_node"),
                        status = o.optStr("status"),
                        createdAt = o.optStr("created_at")
                    )
                )
            }
        }
    }
}
