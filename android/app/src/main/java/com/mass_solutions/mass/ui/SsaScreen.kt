package com.mass_solutions.mass.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.mass_solutions.mass.state.LocalAiMessage
import com.mass_solutions.mass.state.MassIntent
import com.mass_solutions.mass.state.MassPortalState
import com.mass_solutions.mass.state.NodeStatus
import com.mass_solutions.mass.state.PendingSsaAction
import com.mass_solutions.mass.state.Screen
import com.mass_solutions.mass.state.SsaActionResult
import com.mass_solutions.mass.theme.MatteButton
import com.mass_solutions.mass.theme.MatteCard
import com.mass_solutions.mass.theme.PortalPalette
import com.mass_solutions.mass.theme.PortalTypography
import kotlinx.coroutines.delay

@Composable
fun SsaScreen(
    state: MassPortalState,
    onIntent: (MassIntent) -> Unit
) {
    val tr = isTurkish()
    var queryText by remember { mutableStateOf("") }
    var modelMenuExpanded by remember { mutableStateOf(false) }
    var scopeMenuExpanded by remember { mutableStateOf(false) }
    var chatsMenuExpanded by remember { mutableStateOf(false) }
    var showPrompts by remember { mutableStateOf(true) }

    val selectedModel = state.localAiModels.find { it.id == state.selectedAiModelId }
        ?: state.localAiModels.firstOrNull()
    val selectedScopeNode = state.devices.find { it.id == state.selectedAiScopeNodeId }

    val activePendingIds = remember(state.pendingSsaActions) {
        state.pendingSsaActions.map { it.actionId }.toSet()
    }
    val messagePendingIds = remember(state.localAiMessages) {
        state.localAiMessages.flatMap { it.pendingActions }.map { it.actionId }.toSet()
    }
    val orphanPending = remember(state.pendingSsaActions, messagePendingIds) {
        state.pendingSsaActions.filter { it.actionId !in messagePendingIds }
    }
    val isThinking = state.ssaThinkingStartMs != null
    val isSsaBusy = isThinking || state.inFlightApprovalIds.isNotEmpty()

    val listState = rememberLazyListState()
    LaunchedEffect(state.localAiMessages.size, state.ssaThinkingStartMs, orphanPending.size) {
        val showEmpty = state.localAiMessages.isEmpty() && !isThinking && orphanPending.isEmpty()
        val total = (if (orphanPending.isNotEmpty()) 1 else 0) +
            (if (showEmpty) 1 else 0) +
            state.localAiMessages.size +
            (if (isThinking) 1 else 0)
        if (total > 0) listState.animateScrollToItem(total - 1)
    }

    val quickPrompts = remember(tr) {
        if (tr) listOf(
            "Açık pencereleri sırala",
            "En çok RAM kullanan işlemleri göster",
            "Açık portları ve bağlantıları göster",
            "Çalışan servisleri listele",
            "Detaylı sistem bilgisi göster",
            "Masaüstündeki dosyaları listele",
            "Ağ ve IP durumunu göster",
            "Monitörleri listele",
            "Ekranda ne görüyorsun?",
            "Not Defteri'ni başlat",
            "Sistem genel durumu nasıl?"
        ) else listOf(
            "Arrange open windows",
            "Show top memory processes",
            "Show open listening ports",
            "List running services",
            "Detailed system info",
            "List files on Desktop",
            "Show network and IP status",
            "List monitors",
            "What is on screen?",
            "Launch Notepad",
            "Summarize overall system health"
        )
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .imePadding()
            .padding(horizontal = 14.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            // V7 SI Mesh policy mode badge (always visible)
            val policyLabel = when {
                state.safeModeEnabled -> if (tr) "Salt Okunur" else "Strict"
                state.fullAccessEnabled -> if (tr) "Otonom" else "Autonomous"
                else -> if (tr) "Hibrit" else "Hybrid"
            }
            val policyBorder = when {
                state.fullAccessEnabled && !state.safeModeEnabled -> PortalPalette.StatusOffline
                else -> PortalPalette.Hairline
            }
            val policyTextColor = when {
                state.fullAccessEnabled && !state.safeModeEnabled -> PortalPalette.StatusOffline
                else -> PortalPalette.TextPrimary
            }
            Box(
                modifier = Modifier
                    .padding(end = 6.dp)
                    .clip(RoundedCornerShape(10.dp))
                    .background(PortalPalette.SurfaceCard)
                    .border(0.75.dp, policyBorder, RoundedCornerShape(10.dp))
                    .padding(horizontal = 8.dp, vertical = 6.dp)
            ) {
                Text(
                    text = policyLabel,
                    style = PortalTypography.monoCaption,
                    color = policyTextColor,
                    maxLines = 1
                )
            }
            Row(
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .weight(1f)
                    .horizontalScroll(rememberScrollState())
            ) {
                Box {
                    val shape = RoundedCornerShape(10.dp)
                    Row(
                        modifier = Modifier
                            .clip(shape)
                            .background(PortalPalette.SurfaceCard)
                            .border(0.5.dp, PortalPalette.Hairline, shape)
                            .clickable { modelMenuExpanded = true }
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            text = selectedModel?.name ?: (if (tr) "Model tara" else "Scan models"),
                            style = PortalTypography.monoCaption,
                            color = PortalPalette.TextPrimary,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(text = "▾", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary)
                    }
                    DropdownMenu(
                        expanded = modelMenuExpanded,
                        onDismissRequest = { modelMenuExpanded = false },
                        modifier = Modifier.background(PortalPalette.SurfaceElevated)
                    ) {
                        state.localAiModels.forEach { m ->
                            DropdownMenuItem(
                                text = {
                                    Text(
                                        text = "${m.name} (${m.runtime})",
                                        style = PortalTypography.monoMetric,
                                        color = PortalPalette.TextPrimary
                                    )
                                },
                                onClick = {
                                    modelMenuExpanded = false
                                    onIntent(MassIntent.SelectLocalAiModel(m.id))
                                }
                            )
                        }
                        DropdownMenuItem(
                            text = {
                                Text(
                                    text = if (tr) "Modelleri Yeniden Tara" else "Rescan Models",
                                    style = PortalTypography.monoMetric,
                                    color = PortalPalette.Accent
                                )
                            },
                            onClick = {
                                modelMenuExpanded = false
                                onIntent(MassIntent.ScanLocalAiModels)
                            }
                        )
                    }
                }

                Box {
                    val shape = RoundedCornerShape(10.dp)
                    Row(
                        modifier = Modifier
                            .clip(shape)
                            .background(PortalPalette.SurfaceCard)
                            .border(0.5.dp, PortalPalette.Hairline, shape)
                            .clickable { scopeMenuExpanded = true }
                            .padding(horizontal = 10.dp, vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(5.dp)
                    ) {
                        Text(
                            text = selectedScopeNode?.hostname ?: (if (tr) "Tüm Küme" else "All Nodes"),
                            style = PortalTypography.monoCaption,
                            color = PortalPalette.TextSecondary,
                            maxLines = 1
                        )
                        Text(text = "▾", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary)
                    }
                    DropdownMenu(
                        expanded = scopeMenuExpanded,
                        onDismissRequest = { scopeMenuExpanded = false },
                        modifier = Modifier.background(PortalPalette.SurfaceElevated)
                    ) {
                        DropdownMenuItem(
                            text = {
                                Text(
                                    text = if (tr) "Tüm Küme" else "All Nodes",
                                    style = PortalTypography.monoMetric,
                                    color = PortalPalette.TextPrimary
                                )
                            },
                            onClick = {
                                scopeMenuExpanded = false
                                onIntent(MassIntent.SelectLocalAiScopeNode(null))
                            }
                        )
                        state.devices.forEach { d ->
                            val dot = if (d.status == NodeStatus.Offline) "○ " else "● "
                            val dotColor = if (d.status == NodeStatus.Offline) PortalPalette.StatusOffline else PortalPalette.StatusOnline
                            DropdownMenuItem(
                                text = {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                                    ) {
                                        Text(
                                            text = dot,
                                            style = PortalTypography.monoMetric,
                                            color = dotColor
                                        )
                                        Text(
                                            text = if (d.status == NodeStatus.Offline) "${d.hostname} (offline)" else d.hostname,
                                            style = PortalTypography.monoMetric,
                                            color = if (d.status == NodeStatus.Offline) PortalPalette.TextSecondary else PortalPalette.TextPrimary
                                        )
                                    }
                                },
                                onClick = {
                                    scopeMenuExpanded = false
                                    onIntent(MassIntent.SelectLocalAiScopeNode(d.id))
                                }
                            )
                        }
                    }
                }

                val scrShape = RoundedCornerShape(10.dp)
                Row(
                    modifier = Modifier
                        .clip(scrShape)
                        .background(if (state.ssaAttachScreenshot) PortalPalette.AccentSoft else PortalPalette.SurfaceCard)
                        .border(
                            0.5.dp,
                            if (state.ssaAttachScreenshot) PortalPalette.Accent else PortalPalette.Hairline,
                            scrShape
                        )
                        .clickable(enabled = !isSsaBusy) {
                            onIntent(MassIntent.ToggleSsaAttachScreenshot(!state.ssaAttachScreenshot))
                        }
                        .padding(horizontal = 8.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (tr) "Ekran" else "Screen",
                        style = PortalTypography.monoCaption,
                        color = if (state.ssaAttachScreenshot) PortalPalette.Accent else PortalPalette.TextSecondary
                    )
                }

                if (state.ssaChats.isNotEmpty()) {
                    Box {
                        val cShape = RoundedCornerShape(10.dp)
                        Row(
                            modifier = Modifier
                                .clip(cShape)
                                .background(PortalPalette.SurfaceCard)
                                .border(0.5.dp, PortalPalette.Hairline, cShape)
                                .clickable(enabled = !isSsaBusy) { chatsMenuExpanded = true }
                                .padding(horizontal = 8.dp, vertical = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(4.dp)
                        ) {
                            Text(
                                text = if (tr) "Sohbetler (${state.ssaChats.size})" else "Chats (${state.ssaChats.size})",
                                style = PortalTypography.monoCaption,
                                color = PortalPalette.Accent,
                                maxLines = 1
                            )
                            Text(text = "▾", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary)
                        }
                        DropdownMenu(
                            expanded = chatsMenuExpanded,
                            onDismissRequest = { chatsMenuExpanded = false },
                            modifier = Modifier.background(PortalPalette.SurfaceElevated)
                        ) {
                            state.ssaChats.forEach { thread ->
                                val isCurrent = thread.id == state.activeSsaChatId
                                DropdownMenuItem(
                                    text = {
                                        Row(
                                            verticalAlignment = Alignment.CenterVertically,
                                            horizontalArrangement = Arrangement.spacedBy(8.dp)
                                        ) {
                                            Text(
                                                text = thread.title,
                                                style = PortalTypography.monoCaption,
                                                color = if (isCurrent) PortalPalette.Accent else PortalPalette.TextPrimary,
                                                maxLines = 1,
                                                overflow = TextOverflow.Ellipsis,
                                                modifier = Modifier.weight(1f, fill = false)
                                            )
                                            Text(
                                                text = "×",
                                                style = PortalTypography.monoMetric,
                                                color = PortalPalette.StatusOffline,
                                                modifier = Modifier
                                                    .clickable {
                                                        chatsMenuExpanded = false
                                                        onIntent(MassIntent.DeleteLocalAiChat(thread.id))
                                                    }
                                                    .padding(horizontal = 4.dp)
                                            )
                                        }
                                    },
                                    onClick = {
                                        chatsMenuExpanded = false
                                        onIntent(MassIntent.SwitchLocalAiChat(thread.id))
                                    }
                                )
                            }
                        }
                    }
                }
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (tr) "+ Yeni" else "+ New",
                    style = PortalTypography.monoCaption,
                    color = if (isSsaBusy) PortalPalette.TextSecondary.copy(alpha = 0.45f) else PortalPalette.Accent,
                    modifier = Modifier
                        .clip(RoundedCornerShape(8.dp))
                        .background(PortalPalette.AccentSoft)
                        .border(0.5.dp, PortalPalette.Accent.copy(alpha = 0.5f), RoundedCornerShape(8.dp))
                        .clickable(enabled = !isSsaBusy) { onIntent(MassIntent.NewLocalAiChat) }
                        .padding(horizontal = 7.dp, vertical = 4.dp)
                )
                Text(
                    text = if (showPrompts) (if (tr) "Gizle" else "Hide") else (if (tr) "Öneriler" else "Prompts"),
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.Accent,
                    modifier = Modifier
                        .clickable { showPrompts = !showPrompts }
                        .padding(horizontal = 4.dp, vertical = 4.dp)
                )
                Text(
                    text = if (tr) "Temizle" else "Clear",
                    style = PortalTypography.monoCaption,
                    color = if (isSsaBusy) PortalPalette.TextSecondary.copy(alpha = 0.45f) else PortalPalette.TextSecondary,
                    modifier = Modifier
                        .clickable(enabled = !isSsaBusy) { onIntent(MassIntent.ClearLocalAiChat) }
                        .padding(horizontal = 4.dp, vertical = 4.dp)
                )
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            val policyShape = RoundedCornerShape(8.dp)
            val policyColor = if (state.fullAccessEnabled) PortalPalette.StatusDegraded else PortalPalette.StatusOnline
            Row(
                modifier = Modifier
                    .clip(policyShape)
                    .background(PortalPalette.SurfaceCard)
                    .border(0.5.dp, PortalPalette.Hairline, policyShape)
                    .clickable { onIntent(MassIntent.Navigate(Screen.Settings)) }
                    .padding(horizontal = 9.dp, vertical = 5.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(policyColor)
                )
                Text(
                    text = if (state.fullAccessEnabled) {
                        if (tr) "Tam Erişim • Doğrudan Yürütme" else "Full Access • Direct Execution"
                    } else {
                        if (tr) "Kısıtlı Mod • Onay Gerekli" else "Restricted Mode • Approval Required"
                    },
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.TextPrimary
                )
            }

            Row(
                horizontalArrangement = Arrangement.spacedBy(10.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (state.pendingSsaActions.isNotEmpty()) {
                    Text(
                        text = "${state.pendingSsaActions.size} " + (if (tr) "onay bekliyor" else "pending"),
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.StatusDegraded
                    )
                }
                Text(
                    text = if (tr) "Yenile" else "Sync",
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.Accent,
                    modifier = Modifier
                        .clickable {
                            onIntent(MassIntent.FetchPendingApprovals)
                            onIntent(MassIntent.FetchPortalSettings)
                        }
                        .padding(horizontal = 4.dp, vertical = 2.dp)
                )
            }
        }

        if (showPrompts) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                quickPrompts.forEach { p ->
                    val shape = RoundedCornerShape(8.dp)
                    Box(
                        modifier = Modifier
                            .clip(shape)
                            .background(PortalPalette.SurfaceElevated)
                            .border(0.5.dp, PortalPalette.Hairline, shape)
                            .clickable(enabled = !isSsaBusy) {
                                onIntent(MassIntent.SendLocalAiQuery(p))
                            }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = p,
                            style = PortalTypography.monoCaption,
                            color = if (isSsaBusy) PortalPalette.TextSecondary else PortalPalette.TextPrimary
                        )
                    }
                }
            }
        }

        LazyColumn(
            state = listState,
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth(),
            verticalArrangement = Arrangement.spacedBy(10.dp),
            contentPadding = PaddingValues(vertical = 4.dp)
        ) {
            if (orphanPending.isNotEmpty()) {
                item(key = "orphan-pending-approvals") {
                    MatteCard(
                        modifier = Modifier.fillMaxWidth(),
                        containerColor = PortalPalette.SurfaceElevated,
                        contentPadding = PaddingValues(12.dp)
                    ) {
                        Text(
                            text = if (tr) "BEKLEYEN EYLEM ONAYLARI (${orphanPending.size})"
                            else "PENDING ACTION APPROVALS (${orphanPending.size})",
                            style = PortalTypography.sectionOverline,
                            color = PortalPalette.StatusDegraded
                        )
                        Spacer(modifier = Modifier.height(8.dp))
                        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            orphanPending.forEach { pending ->
                                PendingActionCard(
                                    pending = pending,
                                    isActivePending = true,
                                    isInFlight = pending.actionId in state.inFlightApprovalIds,
                                    isThinking = isSsaBusy,
                                    tr = tr,
                                    onApprove = { onIntent(MassIntent.ApproveSsaAction(pending.actionId)) },
                                    onReject = { onIntent(MassIntent.RejectSsaAction(pending.actionId)) }
                                )
                            }
                        }
                    }
                }
            }

            if (state.localAiMessages.isEmpty() && !isThinking && orphanPending.isEmpty()) {
                item {
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 36.dp),
                        contentAlignment = Alignment.Center
                    ) {
                        Column(horizontalAlignment = Alignment.CenterHorizontally) {
                            Text(
                                text = "SI Mesh",
                                style = PortalTypography.brandTitle,
                                color = PortalPalette.TextPrimary
                            )
                            Spacer(modifier = Modifier.height(6.dp))
                            Text(
                                text = if (tr) "Yerel Ollama asistanı. Pencere, dosya, süreç ve kabuk komutları veya canlı telemetri analizi isteyebilirsiniz."
                                else "Local Ollama assistant. Ask for window, file, process, and shell control or live telemetry diagnostics.",
                                style = PortalTypography.bodyThin,
                                color = PortalPalette.TextSecondary
                            )
                        }
                    }
                }
            }

            items(state.localAiMessages, key = { it.id }) { msg ->
                SsaMessageRow(
                    msg = msg,
                    activePendingIds = activePendingIds,
                    inFlightApprovalIds = state.inFlightApprovalIds,
                    isThinking = isSsaBusy,
                    onApprove = { actionId -> onIntent(MassIntent.ApproveSsaAction(actionId)) },
                    onReject = { actionId -> onIntent(MassIntent.RejectSsaAction(actionId)) }
                )
            }

            if (state.ssaThinkingStartMs != null) {
                item(key = "ssa-thinking") {
                    SsaThinkingBubble(
                        startTimeMs = state.ssaThinkingStartMs,
                        liveThinking = state.ssaLiveThinking,
                        liveAnswer = state.ssaLiveAnswer,
                        livePhase = state.ssaLivePhase
                    )
                }
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = queryText,
                onValueChange = { queryText = it },
                placeholder = {
                    Text(
                        text = if (tr) "Bir şey sorun..." else "Ask something...",
                        style = PortalTypography.bodyThin,
                        color = PortalPalette.TextSecondary
                    )
                },
                singleLine = true,
                textStyle = PortalTypography.bodyThin.copy(color = PortalPalette.TextPrimary),
                keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                keyboardActions = KeyboardActions(
                    onSend = {
                        val trimmed = queryText.trim()
                        if (trimmed.isNotEmpty() && !isSsaBusy) {
                            queryText = ""
                            onIntent(MassIntent.SendLocalAiQuery(trimmed))
                        }
                    }
                ),
                shape = RoundedCornerShape(12.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent.copy(alpha = 0.7f),
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.SurfaceCard,
                    unfocusedContainerColor = PortalPalette.SurfaceCard,
                    cursorColor = PortalPalette.Accent
                ),
                modifier = Modifier.weight(1f)
            )

            MatteButton(
                onClick = {
                    val trimmed = queryText.trim()
                    if (trimmed.isNotEmpty() && !isSsaBusy) {
                        queryText = ""
                        onIntent(MassIntent.SendLocalAiQuery(trimmed))
                    }
                },
                enabled = queryText.isNotBlank() && !isSsaBusy,
                containerColor = PortalPalette.Accent,
                contentColor = PortalPalette.Background,
                contentPadding = PaddingValues(horizontal = 16.dp, vertical = 14.dp)
            ) {
                Text(text = if (tr) "Gönder" else "Send", style = PortalTypography.monoMetric)
            }
        }
    }
}

@Composable
private fun SsaMessageRow(
    msg: LocalAiMessage,
    activePendingIds: Set<String>,
    inFlightApprovalIds: Set<String>,
    isThinking: Boolean,
    onApprove: (String) -> Unit,
    onReject: (String) -> Unit
) {
    val tr = isTurkish()
    var showThink by remember(msg.id) { mutableStateOf(false) }
    val hasThink = !msg.thinkingText.isNullOrBlank()
    val shape = RoundedCornerShape(12.dp)
    val bg = if (msg.isFromUser) PortalPalette.AccentSoft else PortalPalette.SurfaceCard
    val borderColor = if (!msg.isFromUser && showThink) PortalPalette.Accent.copy(alpha = 0.55f) else PortalPalette.Hairline

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(bg)
            .border(0.5.dp, borderColor, shape)
            .then(
                if (!msg.isFromUser && hasThink) {
                    Modifier.clickable { showThink = !showThink }
                } else {
                    Modifier
                }
            )
            .animateContentSize()
            .padding(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = msg.senderLabel,
                style = PortalTypography.sectionOverline,
                color = if (msg.isFromUser) PortalPalette.Accent else PortalPalette.TextSecondary
            )
            Row(
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (!msg.isFromUser && hasThink) {
                    Text(
                        text = (if (showThink) "▾ " else "▸ ") +
                            (if (tr) "Düşünce Süreci • Dokun" else "Reasoning • Tap"),
                        style = PortalTypography.monoCaption,
                        color = if (showThink) PortalPalette.Accent else PortalPalette.TextSecondary,
                        modifier = Modifier.clickable { showThink = !showThink }
                    )
                }
                if (!msg.isFromUser && msg.status == "error") {
                    Text(
                        text = if (tr) "HATA" else "ERROR",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.StatusOffline
                    )
                }
            }
        }
        if (!msg.thinkingText.isNullOrBlank() && showThink) {
            Spacer(modifier = Modifier.height(6.dp))
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(8.dp))
                    .background(PortalPalette.Background)
                    .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(8.dp))
                    .padding(10.dp),
                verticalArrangement = Arrangement.spacedBy(4.dp)
            ) {
                Text(
                    text = if (tr) "SI DÜŞÜNME SÜRECİ / PROMPT ANALİZİ" else "SI REASONING / PROMPT TRACE",
                    style = PortalTypography.sectionOverline,
                    color = PortalPalette.Accent
                )
                SelectionContainer {
                    Text(
                        text = msg.thinkingText,
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary
                    )
                }
            }
        }
        if (msg.text.isNotBlank()) {
            Spacer(modifier = Modifier.height(5.dp))
            Text(
                text = msg.text,
                style = PortalTypography.bodyThin,
                color = if (msg.status == "error") PortalPalette.StatusOffline else PortalPalette.TextPrimary
            )
        }
        if (msg.executedActions.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                msg.executedActions.forEach { act ->
                    ExecutedActionCard(act = act, tr = tr)
                }
            }
        }
        if (msg.pendingActions.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                msg.pendingActions.forEach { pending ->
                    PendingActionCard(
                        pending = pending,
                        isActivePending = pending.actionId in activePendingIds,
                        isInFlight = pending.actionId in inFlightApprovalIds,
                        isThinking = isThinking,
                        tr = tr,
                        onApprove = { onApprove(pending.actionId) },
                        onReject = { onReject(pending.actionId) }
                    )
                }
            }
        }
    }
}

private fun ssaToolSubtitle(action: String, tr: Boolean): String = when (action.lowercase()) {
    "shell.exec" -> if (tr) "Kabuk Komutu" else "Shell Exec"
    "files.roots" -> if (tr) "Disk & Kök Dizinler" else "Filesystem Roots"
    "files.list" -> if (tr) "Dizin Listeleme" else "Directory Listing"
    "files.search" -> if (tr) "Dosya & İçerik Arama" else "File & Content Search"
    "files.read" -> if (tr) "Dosya Okuma" else "File Read"
    "files.tail" -> if (tr) "Log / Satır Sonu Okuma" else "Log / File Tail"
    "files.write" -> if (tr) "Dosya Yazma" else "File Write"
    "files.edit" -> if (tr) "Hassas Metin Düzenleme" else "In-Place File Edit"
    "files.hash" -> if (tr) "SHA-256 Doğrulama" else "SHA-256 Hash"
    "files.stat" -> if (tr) "Dosya Meta Verisi" else "Path Metadata"
    "files.mkdir" -> if (tr) "Klasör Oluşturma" else "Create Directory"
    "files.move" -> if (tr) "Taşı / Yeniden Adlandır" else "Move / Rename"
    "files.copy" -> if (tr) "Kopyalama" else "Copy"
    "files.delete" -> if (tr) "Silme" else "Delete"
    "system.info" -> if (tr) "Sistem & Donanım Özeti" else "System & Hardware Info"
    "system.top" -> if (tr) "Canlı Kaynak Sıralaması" else "Top Resource Snapshot"
    "system.services" -> if (tr) "Sistem Servisleri" else "OS Services"
    "system.env" -> if (tr) "Ortam Değişkenleri" else "Environment Variables"
    "system.open_url" -> if (tr) "Tarayıcıda URL Aç" else "Open Browser URL"
    "network.status" -> if (tr) "Ağ Arayüzleri & IP" else "Network Interfaces"
    "network.connections" -> if (tr) "Portlar & Bağlantılar" else "Ports & Sockets"
    "network.ping" -> if (tr) "Ping & Port Gecikmesi" else "Ping & TCP Probe"
    "network.http_check" -> if (tr) "HTTP Sağlık Kontrolü" else "HTTP Health Check"
    "process.list" -> if (tr) "Çalışan Süreçler" else "Process List"
    "process.launch" -> if (tr) "Uygulama Başlatma" else "Launch Process"
    "process.kill" -> if (tr) "Süreç Sonlandırma" else "Terminate Process"
    "windows.list" -> if (tr) "Açık Pencereler" else "Window List"
    "windows.sort" -> if (tr) "Pencere Düzenleme" else "Tile Windows"
    "windows.move_resize" -> if (tr) "Pencere Hizalama / Boyut" else "Snap / Resize Window"
    "windows.focus" -> if (tr) "Pencere Odaklama" else "Focus Window"
    "windows.minimize" -> if (tr) "Pencere Küçültme" else "Minimize Window"
    "windows.maximize" -> if (tr) "Pencere Büyütme" else "Maximize Window"
    "windows.restore" -> if (tr) "Pencere Geri Yükleme" else "Restore Window"
    "windows.close" -> if (tr) "Pencere Kapatma" else "Close Window"
    "desktop.monitors" -> if (tr) "Ekran / Monitör Listesi" else "Display Monitors"
    "desktop.input" -> if (tr) "Fare / Klavye Girişi" else "Desktop Input"
    "clipboard.get" -> if (tr) "Pano Okuma" else "Read Clipboard"
    "clipboard.set" -> if (tr) "Pano Yazma" else "Write Clipboard"
    "power.control" -> if (tr) "Güç Yönetimi" else "Power Control"
    else -> ""
}

@Composable
private fun ExecutedActionCard(
    act: SsaActionResult,
    tr: Boolean
) {
    val keySuffix = act.actionId.ifBlank { "${act.action}_${act.targetNodeId}_${act.exitCode}" }
    var showOutput by remember(keySuffix) {
        mutableStateOf(act.error.isNotBlank() || act.output.trim().length in 1..1200)
    }
    val shape = RoundedCornerShape(10.dp)
    val statusColor = if (act.ok) PortalPalette.StatusOnline else PortalPalette.StatusOffline
    val hasLogs = act.output.isNotBlank() || act.error.isNotBlank()
    val subtitle = ssaToolSubtitle(act.action, tr)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(PortalPalette.SurfaceElevated)
            .border(0.5.dp, PortalPalette.Hairline, shape)
            .animateContentSize()
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(5.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                modifier = Modifier.weight(1f)
            ) {
                Box(
                    modifier = Modifier
                        .size(7.dp)
                        .clip(CircleShape)
                        .background(statusColor)
                )
                Text(
                    text = act.action.ifBlank { "action" },
                    style = PortalTypography.monoMetric,
                    color = PortalPalette.TextPrimary,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
                if (subtitle.isNotBlank()) {
                    Text(
                        text = "· $subtitle",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.Accent,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis
                    )
                }
                if (act.targetNodeId.isNotBlank()) {
                    Text(
                        text = act.targetNodeId,
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary,
                        maxLines = 1
                    )
                }
            }
            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(statusColor.copy(alpha = 0.14f))
                    .padding(horizontal = 6.dp, vertical = 2.dp)
            ) {
                Text(
                    text = "exit ${act.exitCode}",
                    style = PortalTypography.monoCaption,
                    color = statusColor
                )
            }
        }

        if (act.paramsJson.isNotBlank() && act.paramsJson != "{}") {
            Text(
                text = act.paramsJson,
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary,
                maxLines = 2,
                overflow = TextOverflow.Ellipsis
            )
        }

        if (act.summary.isNotBlank()) {
            Text(
                text = act.summary,
                style = PortalTypography.bodyThin,
                color = PortalPalette.TextPrimary
            )
        }

        if (hasLogs) {
            Text(
                text = (if (showOutput) "▾ " else "▸ ") + (if (tr) "Çıktı / Hata" else "Output / Error"),
                style = PortalTypography.monoCaption,
                color = PortalPalette.Accent,
                modifier = Modifier
                    .clickable { showOutput = !showOutput }
                    .padding(vertical = 2.dp)
            )
            if (showOutput) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(PortalPalette.Background)
                        .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(8.dp))
                        .padding(8.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    if (act.output.isNotBlank()) {
                        SelectionContainer {
                            Text(
                                text = act.output.trimEnd(),
                                style = PortalTypography.terminalLine,
                                color = PortalPalette.TextPrimary
                            )
                        }
                    }
                    if (act.error.isNotBlank()) {
                        SelectionContainer {
                            Text(
                                text = act.error.trimEnd(),
                                style = PortalTypography.terminalLine,
                                color = PortalPalette.StatusOffline
                            )
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun PendingActionCard(
    pending: PendingSsaAction,
    isActivePending: Boolean,
    isInFlight: Boolean,
    isThinking: Boolean,
    tr: Boolean,
    onApprove: () -> Unit,
    onReject: () -> Unit
) {
    val shape = RoundedCornerShape(10.dp)
    val borderColor = if (isActivePending) PortalPalette.StatusDegraded.copy(alpha = 0.55f) else PortalPalette.Hairline

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(PortalPalette.SurfaceElevated)
            .border(0.5.dp, borderColor, shape)
            .padding(10.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = pending.action.ifBlank { "action" },
                style = PortalTypography.monoMetric,
                color = if (isActivePending) PortalPalette.StatusDegraded else PortalPalette.TextSecondary,
                modifier = Modifier.weight(1f),
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )
            if (pending.targetNodeId.isNotBlank()) {
                Text(
                    text = pending.targetNodeId,
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.TextSecondary
                )
            }
        }

        if (pending.description.isNotBlank()) {
            Text(
                text = pending.description,
                style = PortalTypography.bodyThin,
                color = PortalPalette.TextPrimary
            )
        }

        if (pending.paramsJson.isNotBlank() && pending.paramsJson != "{}") {
            SelectionContainer {
                Text(
                    text = pending.paramsJson,
                    style = PortalTypography.terminalLine,
                    color = PortalPalette.TextSecondary,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(PortalPalette.Background)
                        .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(8.dp))
                        .padding(8.dp)
                )
            }
        }

        if (isActivePending) {
            val locked = isInFlight || isThinking
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                MatteButton(
                    onClick = onApprove,
                    enabled = !locked,
                    containerColor = PortalPalette.StatusOnline,
                    contentColor = PortalPalette.Background,
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = if (tr) "Onayla" else "Approve",
                        style = PortalTypography.monoMetric
                    )
                }
                MatteButton(
                    onClick = onReject,
                    enabled = !locked,
                    containerColor = PortalPalette.SurfaceCard,
                    contentColor = PortalPalette.StatusOffline,
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = if (tr) "Reddet" else "Reject",
                        style = PortalTypography.monoMetric
                    )
                }
            }
        } else {
            val resolvedText = when (pending.status.lowercase()) {
                "rejected" -> if (tr) "Reddedildi" else "Rejected"
                "approved" -> if (tr) "Onaylandı" else "Approved"
                else -> if (tr) "Süresi doldu / sunucu yeniden başlatıldı" else "Expired / server restarted"
            }
            Text(
                text = resolvedText,
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary
            )
        }
    }
}

@Composable
private fun SsaThinkingBubble(
    startTimeMs: Long,
    liveThinking: String = "",
    liveAnswer: String = "",
    livePhase: String = ""
) {
    val tr = isTurkish()
    var elapsedSec by remember(startTimeMs) {
        mutableStateOf(((System.currentTimeMillis() - startTimeMs) / 1000L).coerceAtLeast(0L))
    }
    LaunchedEffect(startTimeMs) {
        while (true) {
            elapsedSec = ((System.currentTimeMillis() - startTimeMs) / 1000L).coerceAtLeast(0L)
            delay(1000L)
        }
    }
    val shape = RoundedCornerShape(12.dp)
    val phaseLabel = when (livePhase) {
        "capturing_screen" -> if (tr) "Ekran yakalanıyor..." else "Capturing screen..."
        "executing_tools" -> if (tr) "Araç yürütülüyor..." else "Executing tools..."
        "react_observation" -> if (tr) "Çıktı analiz ediliyor..." else "Analyzing observation..."
        else -> if (tr) "SI yanıt hazırlıyor..." else "SI is thinking..."
    }
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(PortalPalette.SurfaceCard)
            .border(0.5.dp, PortalPalette.Hairline, shape)
            .padding(12.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = phaseLabel,
                style = PortalTypography.monoCaption,
                color = PortalPalette.Accent
            )
            Text(
                text = "${elapsedSec}s",
                style = PortalTypography.monoCaption,
                color = PortalPalette.Accent
            )
        }
        if (liveThinking.isNotBlank()) {
            Text(
                text = liveThinking.takeLast(600),
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary
            )
        }
        if (liveAnswer.isNotBlank()) {
            Text(
                text = liveAnswer,
                style = PortalTypography.bodyThin,
                color = PortalPalette.TextPrimary
            )
        }
    }
}
