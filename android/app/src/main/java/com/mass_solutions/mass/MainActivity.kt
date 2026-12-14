package com.mass_solutions.mass

import android.Manifest
import android.app.KeyguardManager
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.CancellationSignal
import android.provider.DocumentsContract
import android.provider.OpenableColumns
import android.util.Base64
import java.security.SecureRandom
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import com.mass_solutions.mass.animations.MassRippleLoader
import com.mass_solutions.mass.network.ApiResponse
import com.mass_solutions.mass.network.MassApiClient
import com.mass_solutions.mass.security.MassE2eCrypto
import com.mass_solutions.mass.security.MassKeystoreManager
import com.mass_solutions.mass.security.PortalPrefs
import com.mass_solutions.mass.security.SecurityGuard
import com.mass_solutions.mass.state.*
import com.mass_solutions.mass.theme.PortalDarkColorScheme
import com.mass_solutions.mass.theme.PortalPalette
import com.mass_solutions.mass.theme.PortalTypography
import com.mass_solutions.mass.ui.ConsoleScreen
import com.mass_solutions.mass.ui.DashboardScreen
import com.mass_solutions.mass.ui.DesktopRemoteDialog
import com.mass_solutions.mass.ui.FilesScreen
import com.mass_solutions.mass.ui.PortalGuideDialog
import com.mass_solutions.mass.ui.PrivacyPolicyScreen
import com.mass_solutions.mass.ui.SettingsScreen
import com.mass_solutions.mass.ui.SsaScreen
import com.mass_solutions.mass.ui.WelcomeScreen
import com.mass_solutions.mass.ui.isTurkish
import com.mass_solutions.mass.ui.theme.MASSTheme
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.IOException
import java.net.URI
import java.net.URLEncoder
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            MASSTheme {
                MaterialTheme(colorScheme = PortalDarkColorScheme) {
                    MassPortalApp()
                }
            }
        }
    }
}

@Composable
fun MassPortalApp() {
    val context = LocalContext.current
    val tr = isTurkish()
    val scope = rememberCoroutineScope()
    val snackbarHostState = remember { SnackbarHostState() }

    MassPortalSession.ensureInitialized(context)
    var state by MassPortalSession.stateHolder
    LaunchedEffect(state.cfAccessClientId, state.cfAccessClientSecret) {
        MassApiClient.cfAccessClientId = state.cfAccessClientId
        MassApiClient.cfAccessClientSecret = state.cfAccessClientSecret
    }

    fun isDeviceSecureNow(): Boolean {
        val km = context.getSystemService(Context.KEYGUARD_SERVICE) as? KeyguardManager
        return km?.isDeviceSecure == true
    }

    fun authenticateWithBiometrics(
        title: String,
        subtitle: String,
        onAuthorized: () -> Unit,
        onDenied: (String) -> Unit
    ) {
        if (!isDeviceSecureNow()) {
            onDenied("Cihaz ekran kilidi (PIN/biyometri) ayarlı değil; güvenlik nedeniyle işlem reddedildi.")
            return
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) {
            onDenied("Bu işlem için Android 9+ biyometrik/cihaz kimlik doğrulaması gereklidir.")
            return
        }
        val executor = ContextCompat.getMainExecutor(context)
        val builder = BiometricPrompt.Builder(context)
            .setTitle(title)
            .setSubtitle(subtitle)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or
                    BiometricManager.Authenticators.DEVICE_CREDENTIAL
            )
        } else {
            builder.setNegativeButton(
                if (tr) "İptal" else "Cancel",
                executor
            ) { _, _ -> onDenied(if (tr) "Biyometrik doğrulama iptal edildi" else "Biometric verification cancelled") }
        }
        val cipher = runCatching { MassKeystoreManager.createBiometricGateCipher() }.getOrNull()
        if (cipher == null) {
            onDenied(
                if (tr) "Donanım destekli biyometrik anahtar başlatılamadı"
                else "Hardware-backed biometric key could not be initialized"
            )
            return
        }
        val challenge = ByteArray(32).also { SecureRandom().nextBytes(it) }
        val cryptoObject = BiometricPrompt.CryptoObject(cipher)
        val prompt = builder.build()
        prompt.authenticate(
            cryptoObject,
            CancellationSignal(),
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult?) {
                    val unlockedCipher = result?.cryptoObject?.cipher
                    if (unlockedCipher == null) {
                        onDenied(if (tr) "Kriptografik doğrulama nesnesi eksik" else "Missing cryptographic authentication object")
                        return
                    }
                    val sealed = try {
                        unlockedCipher.doFinal(challenge)
                    } catch (_: Exception) {
                        null
                    }
                    if (sealed == null || sealed.isEmpty()) {
                        onDenied(if (tr) "Kriptografik doğrulama başarısız" else "Cryptographic verification failed")
                        return
                    }
                    onAuthorized()
                }
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence?) {
                    onDenied(errString?.toString() ?: (if (tr) "Doğrulama başarısız" else "Authentication failed"))
                }
            }
        )
    }
    var desktopNodeId by MassPortalSession.desktopNodeIdHolder
    var showGuide by remember { mutableStateOf(false) }
    val settingsMutationEpoch = remember { AtomicLong(0L) }
    val approvalsMutationEpoch = remember { AtomicLong(0L) }
    val ssaChatEpoch = remember { AtomicLong(0L) }
    val knownOnlineIds = remember { mutableStateOf<Set<String>?>(null) }
    val lastThermalAlertMs = remember { AtomicLong(0L) }
    val lastNotifiedPendingCount = remember { mutableIntStateOf(0) }
    val activeTransferJob = remember { AtomicReference<Job?>(null) }
    val browseJob = remember { AtomicReference<Job?>(null) }
    val browseEpoch = remember { AtomicLong(0L) }
    val consecutiveFetchFailures = remember { AtomicInteger(0) }
    val fetchDevicesInFlight = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
    val fetchFleetInFlight = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
    val lanProbeInFlight = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
    val lastLanProbeMs = remember { AtomicLong(0L) }
    val keyUnlockPromptInFlight = remember { java.util.concurrent.atomic.AtomicBoolean(false) }
    val masterWakeWatchJob = remember { AtomicReference<Job?>(null) }
    var requestedNotifPerm by remember { mutableStateOf(false) }
    val notifPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { _ -> }

    LaunchedEffect(state.isDevicePaired) {
        if (state.isDevicePaired && !requestedNotifPerm && Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            requestedNotifPerm = true
            if (ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) != PackageManager.PERMISSION_GRANTED) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
    }

    // Coalescing uzak masaüstü giriş kuyruğu
    val inputQueue = remember { Channel<JSONObject>(capacity = Channel.UNLIMITED) }
    LaunchedEffect(Unit) {
        for (first in inputQueue) {
            var current = first
            // Peş peşe gelen move/drag_move paketlerinde eski ara noktaları atla, en son konumu gönder
            if (current.optString("type") in setOf("move", "drag_move")) {
                while (true) {
                    val next = inputQueue.tryReceive().getOrNull() ?: break
                    val nextType = next.optString("type")
                    if (nextType == "move" || nextType == "drag_move") {
                        current = next
                    } else {
                        val s0 = state
                        runCatching {
                            MassApiClient.signedRequest(
                                baseUrl = s0.effectiveEndpoint,
                                path = "/v1/desktop/input",
                                method = "POST",
                                caCertPem = s0.caCertPem,
                                jsonBody = current.toString()
                            )
                        }
                        current = next
                        break
                    }
                }
            }
            val s = state
            runCatching {
                MassApiClient.signedRequest(
                    baseUrl = s.effectiveEndpoint,
                    path = "/v1/desktop/input",
                    method = "POST",
                    caCertPem = s.caCertPem,
                    jsonBody = current.toString()
                )
            }
        }
    }

    fun showToast(msg: String) {
        scope.launch { snackbarHostState.showSnackbar(msg) }
    }

    fun extractHostFromUrl(rawUrl: String): String =
        runCatching { URI(rawUrl.trim()).host.orEmpty() }.getOrDefault("")

    fun isKeystoreAuthExpired(t: Throwable): Boolean {
        var cur: Throwable? = t
        while (cur != null) {
            if (cur is android.security.keystore.UserNotAuthenticatedException) return true
            if (cur.javaClass.name.contains("UserNotAuthenticatedException")) return true
            cur = cur.cause
        }
        return false
    }

    fun handleKeystoreUnlockNeeded(onUnlocked: () -> Unit) {
        val msg = if (tr) {
            "Cihaz anahtarı kilitlendi (30 sn zaman aşımı). Kilit açılıyor — kalıcı çözüm için Ayarlar'dan bir kez yeniden eşleştirin."
        } else {
            "Device signing key locked (30s auth timeout). Unlocking — re-pair once in Settings for permanent background sync."
        }
        state = state.copy(lastSyncError = msg)
        if (!keyUnlockPromptInFlight.compareAndSet(false, true)) return
        authenticateWithBiometrics(
            title = if (tr) "Mast Mesh Anahtarını Aç" else "Unlock Mast Mesh Key",
            subtitle = if (tr) "Kalıcı senkronizasyon için bir kez yeniden eşleştirin" else "Re-pair once in Settings for uninterrupted sync",
            onAuthorized = {
                keyUnlockPromptInFlight.set(false)
                state = state.copy(lastSyncError = null)
                consecutiveFetchFailures.set(0)
                onUnlocked()
            },
            onDenied = { err ->
                keyUnlockPromptInFlight.set(false)
                state = state.copy(lastSyncError = err)
            }
        )
    }

    fun markClusterOffline(clearBusy: Boolean = false, reason: String? = null) {
        val offlineDevices = state.devices.map { dev ->
            if (dev.status == NodeStatus.Offline && dev.cpuPercent == 0 && dev.gpuPercent == 0) {
                dev
            } else {
                dev.copy(status = NodeStatus.Offline, cpuPercent = 0, gpuPercent = 0)
            }
        }
        state = state.copy(
            isConnected = false,
            devices = offlineDevices,
            lastSyncError = reason ?: state.lastSyncError,
            isBusy = if (clearBusy) false else state.isBusy
        )
    }

    suspend fun signedWithFailover(
        path: String,
        method: String,
        jsonBody: String? = null,
        cmdSigner: ((String) -> String)? = null
    ): ApiResponse {
        val activeUrl = state.effectiveEndpoint
        return try {
            val res = MassApiClient.signedRequest(
                baseUrl = activeUrl,
                path = path,
                method = method,
                caCertPem = state.caCertPem,
                jsonBody = jsonBody,
                cmdSigner = cmdSigner
            )
            // Keep nonce pool warm in background so tunnel calls take 1 RTT instead of 2
            if (MassApiClient.countValidNonces(activeUrl) < 2) {
                MassPortalSession.appScope.launch(Dispatchers.IO) {
                    MassApiClient.prefetchNonces(activeUrl, state.caCertPem, targetCount = 5)
                }
            }
            res
        } catch (e: IOException) {
            if (!state.usingRemoteRoute && state.remoteEndpoint.isNotBlank() &&
                MassApiClient.quickProbe(state.remoteEndpoint, state.caCertPem, 4000)
            ) {
                state = state.copy(usingRemoteRoute = true)
                MassApiClient.signedRequest(
                    baseUrl = state.remoteEndpoint,
                    path = path,
                    method = method,
                    caCertPem = state.caCertPem,
                    jsonBody = jsonBody,
                    cmdSigner = cmdSigner
                )
            } else if (state.usingRemoteRoute &&
                MassApiClient.quickProbe(state.apiEndpoint, state.caCertPem, 1800)
            ) {
                state = state.copy(usingRemoteRoute = false)
                MassApiClient.signedRequest(
                    baseUrl = state.apiEndpoint,
                    path = path,
                    method = method,
                    caCertPem = state.caCertPem,
                    jsonBody = jsonBody,
                    cmdSigner = cmdSigner
                )
            } else {
                throw e
            }
        }
    }

    fun dispatch(intent: MassIntent) {
        when (intent) {
            is MassIntent.Navigate -> state = state.copy(currentScreen = intent.screen)
            is MassIntent.UpdateSearchQuery -> state = state.copy(searchQuery = intent.query)
            is MassIntent.UpdateNodeFilter -> state = state.copy(nodeFilter = intent.filter)
            is MassIntent.SelectNodeForConsole -> {
                val updatedTerms = state.terminals.map {
                    if (it.id == state.activeTerminalId) it.copy(targetNodeId = intent.nodeId) else it
                }
                state = state.copy(selectedNodeId = intent.nodeId, terminals = updatedTerms)
            }
            is MassIntent.ClearConsole -> {
                val updatedTerms = state.terminals.map {
                    if (it.id == state.activeTerminalId) it.copy(entries = emptyList(), pendingSudoCommand = null) else it
                }
                state = state.copy(terminals = updatedTerms)
            }
            is MassIntent.CancelSudoPrompt -> {
                val updatedTerms = state.terminals.map {
                    if (it.id == state.activeTerminalId) it.copy(pendingSudoCommand = null) else it
                }
                state = state.copy(terminals = updatedTerms)
            }
            is MassIntent.CreateTerminal -> {
                val num = state.nextTerminalNumber
                val newTerm = TerminalSession(
                    id = "term-$num",
                    title = "Terminal $num",
                    targetNodeId = state.selectedNodeId
                )
                state = state.copy(
                    terminals = state.terminals + newTerm,
                    activeTerminalId = newTerm.id,
                    nextTerminalNumber = num + 1
                )
            }
            is MassIntent.SelectTerminal -> state = state.copy(activeTerminalId = intent.terminalId)
            is MassIntent.CloseTerminal -> {
                if (state.terminals.size > 1) {
                    val remaining = state.terminals.filterNot { it.id == intent.terminalId }
                    val newActive = if (state.activeTerminalId == intent.terminalId) remaining.first().id else state.activeTerminalId
                    state = state.copy(terminals = remaining, activeTerminalId = newActive)
                }
            }
            is MassIntent.SelectLocalAiModel -> state = state.copy(selectedAiModelId = intent.modelId)
            is MassIntent.SelectLocalAiScopeNode -> state = state.copy(selectedAiScopeNodeId = intent.nodeId)
            is MassIntent.ClearLocalAiChat -> {
                if (state.ssaThinkingStartMs != null || state.inFlightApprovalIds.isNotEmpty()) return
                ssaChatEpoch.incrementAndGet()
                state = state.copy(
                    ssaChats = state.ssaChats.filterNot { it.id == state.activeSsaChatId },
                    localAiMessages = emptyList(),
                    ssaSessionId = null,
                    ssaThinkingStartMs = null,
                    ssaLiveThinking = "",
                    ssaLiveAnswer = "",
                    ssaLivePhase = ""
                )
            }
            is MassIntent.NewLocalAiChat -> {
                if (state.ssaThinkingStartMs != null || state.inFlightApprovalIds.isNotEmpty()) return
                ssaChatEpoch.incrementAndGet()
                val archived = archiveActiveSsaChat(state)
                val num = state.nextSsaChatNumber
                state = state.copy(
                    ssaChats = archived,
                    activeSsaChatId = "chat-$num",
                    nextSsaChatNumber = num + 1,
                    localAiMessages = emptyList(),
                    ssaSessionId = null,
                    ssaThinkingStartMs = null,
                    ssaLiveThinking = "",
                    ssaLiveAnswer = "",
                    ssaLivePhase = ""
                )
            }
            is MassIntent.SwitchLocalAiChat -> {
                if (state.ssaThinkingStartMs != null || state.inFlightApprovalIds.isNotEmpty()) return
                if (intent.chatId == state.activeSsaChatId) return
                val archived = archiveActiveSsaChat(state)
                val target = archived.find { it.id == intent.chatId } ?: return
                ssaChatEpoch.incrementAndGet()
                state = state.copy(
                    ssaChats = archived,
                    activeSsaChatId = target.id,
                    localAiMessages = target.messages,
                    ssaSessionId = target.sessionId,
                    ssaThinkingStartMs = null,
                    ssaLiveThinking = "",
                    ssaLiveAnswer = "",
                    ssaLivePhase = ""
                )
            }
            is MassIntent.DeleteLocalAiChat -> {
                if (state.ssaThinkingStartMs != null || state.inFlightApprovalIds.isNotEmpty()) return
                val remaining = state.ssaChats.filterNot { it.id == intent.chatId }
                if (intent.chatId == state.activeSsaChatId) {
                    ssaChatEpoch.incrementAndGet()
                    val fallback = remaining.firstOrNull()
                    if (fallback != null) {
                        state = state.copy(
                            ssaChats = remaining,
                            activeSsaChatId = fallback.id,
                            localAiMessages = fallback.messages,
                            ssaSessionId = fallback.sessionId,
                            ssaThinkingStartMs = null,
                            ssaLiveThinking = "",
                            ssaLiveAnswer = "",
                            ssaLivePhase = ""
                        )
                    } else {
                        val num = state.nextSsaChatNumber
                        state = state.copy(
                            ssaChats = emptyList(),
                            activeSsaChatId = "chat-$num",
                            nextSsaChatNumber = num + 1,
                            localAiMessages = emptyList(),
                            ssaSessionId = null,
                            ssaThinkingStartMs = null,
                            ssaLiveThinking = "",
                            ssaLiveAnswer = "",
                            ssaLivePhase = ""
                        )
                    }
                } else {
                    state = state.copy(ssaChats = remaining)
                }
            }
            is MassIntent.ToggleSafeMode -> state = state.copy(safeModeEnabled = intent.enabled)

            is MassIntent.FetchPortalSettings -> {
                if (!state.isDevicePaired || state.fullAccessSyncing) return
                val capturedSettingsEpoch = settingsMutationEpoch.get()
                state = state.copy(fullAccessSyncing = true, fullAccessError = null)
                MassPortalSession.appScope.launch {
                    try {
                        val res = MassApiClient.signedRequest(
                            baseUrl = state.effectiveEndpoint,
                            path = "/v1/settings",
                            method = "GET",
                            caCertPem = state.caCertPem
                        )
                        if (capturedSettingsEpoch != settingsMutationEpoch.get()) return@launch
                        if (res.statusCode in 200..299) {
                            val parsed = parseSettingsResponse(res.body)
                            if (parsed != null) {
                                PortalPrefs.saveFullAccess(context, parsed.fullAccess)
                                state = applySettingsSync(state, parsed.fullAccess)
                            } else {
                                state = state.copy(
                                    fullAccessSyncing = false,
                                    fullAccessError = if (tr) "Geçersiz ayar yanıtı" else "Invalid settings response"
                                )
                            }
                        } else {
                            val err = parseSsaErrorMsg(res.body, "HTTP ${res.statusCode}")
                            state = state.copy(fullAccessSyncing = false, fullAccessError = err)
                        }
                    } catch (e: Throwable) {
                        if (e is CancellationException) throw e
                        if (capturedSettingsEpoch == settingsMutationEpoch.get()) {
                            state = state.copy(
                                fullAccessSyncing = false,
                                fullAccessError = e.message ?: (if (tr) "Ayarlar alınamadı" else "Failed to fetch settings")
                            )
                        }
                    }
                }
            }

            is MassIntent.ToggleFullAccess -> {
                if (state.fullAccessSyncing) return
                val runToggle: () -> Unit = {
                    val prev = state.fullAccessEnabled
                    settingsMutationEpoch.incrementAndGet()
                    state = state.copy(
                        fullAccessEnabled = intent.enabled,
                        fullAccessSyncing = true,
                        fullAccessError = null
                    )
                    MassPortalSession.appScope.launch {
                        try {
                            val res = MassApiClient.signedRequest(
                                baseUrl = state.effectiveEndpoint,
                                path = "/v1/settings",
                                method = "POST",
                                caCertPem = state.caCertPem,
                                jsonBody = buildSettingsPayload(intent.enabled)
                            )
                            if (res.statusCode in 200..299) {
                                val parsed = parseSettingsResponse(res.body)
                                if (parsed != null) {
                                    PortalPrefs.saveFullAccess(context, parsed.fullAccess)
                                    state = applySettingsSync(state, parsed.fullAccess)
                                    showToast(
                                        if (parsed.fullAccess) {
                                            if (tr) "Tam Erişim etkinleştirildi" else "Full Access enabled"
                                        } else {
                                            if (tr) "Kısıtlı Mod etkinleştirildi" else "Restricted Mode enabled"
                                        }
                                    )
                                } else {
                                    val err = if (tr) "Geçersiz ayar yanıtı" else "Invalid settings response"
                                    state = state.copy(
                                        fullAccessEnabled = prev,
                                        fullAccessSyncing = false,
                                        fullAccessError = err
                                    )
                                    showToast(err)
                                }
                            } else {
                                val err = parseSsaErrorMsg(res.body, "HTTP ${res.statusCode}")
                                state = state.copy(fullAccessEnabled = prev, fullAccessSyncing = false, fullAccessError = err)
                                showToast(err)
                            }
                        } catch (e: Throwable) {
                            if (e is CancellationException) throw e
                            val err = e.message ?: (if (tr) "Ayar güncellenemedi" else "Failed to update setting")
                            state = state.copy(fullAccessEnabled = prev, fullAccessSyncing = false, fullAccessError = err)
                            showToast(err)
                        } finally {
                            settingsMutationEpoch.incrementAndGet()
                        }
                    }
                }
                if (intent.enabled) {
                    authenticateWithBiometrics(
                        title = if (tr) "Tam Erişimi Onayla" else "Confirm Full Access",
                        subtitle = if (tr) "AI ajanının otonom sistem komutları çalıştırmasına izin ver" else "Allow AI agent to execute system actions automatically",
                        onAuthorized = runToggle,
                        onDenied = { showToast(it) }
                    )
                } else {
                    runToggle()
                }
            }

            is MassIntent.FetchPendingApprovals -> {
                if (!state.isDevicePaired) return
                val capturedApprovalsEpoch = approvalsMutationEpoch.get()
                val capturedSettingsEpoch = settingsMutationEpoch.get()
                val capturedChatEpoch = ssaChatEpoch.get()
                MassPortalSession.appScope.launch {
                    runCatching {
                        val res = MassApiClient.signedRequest(
                            baseUrl = state.effectiveEndpoint,
                            path = "/v1/ssa/approvals",
                            method = "GET",
                            caCertPem = state.caCertPem
                        )
                        if (res.statusCode in 200..299) {
                            if (capturedApprovalsEpoch != approvalsMutationEpoch.get() ||
                                capturedChatEpoch != ssaChatEpoch.get()
                            ) {
                                return@launch
                            }
                            val parsed = parseSsaApprovalsResponse(res.body)
                            if (parsed.pendingActions == null) {
                                return@launch
                            }
                            val canSyncFullAccess = !state.fullAccessSyncing &&
                                capturedSettingsEpoch == settingsMutationEpoch.get()
                            if (canSyncFullAccess) {
                                parsed.fullAccess?.let { PortalPrefs.saveFullAccess(context, it) }
                            }
                            val effectiveParsed = if (canSyncFullAccess) parsed else parsed.copy(fullAccess = null)
                            state = applySsaApprovalsResult(state, effectiveParsed)
                            val pCount = parsed.pendingActions.size
                            if (pCount > lastNotifiedPendingCount.intValue) {
                                postMassAlertNotification(
                                    context = context,
                                    notifId = 3001,
                                    title = if (tr) "SI Eylem Onayı Bekliyor" else "SI Approval Required",
                                    message = if (tr) "$pCount bekleyen eylem onayınızı bekliyor." else "$pCount pending action(s) await approval."
                                )
                            }
                            lastNotifiedPendingCount.intValue = pCount
                        }
                    }
                }
            }

            is MassIntent.ApproveSsaAction -> {
                if (intent.actionId in state.inFlightApprovalIds ||
                    state.inFlightApprovalIds.isNotEmpty() ||
                    state.ssaThinkingStartMs != null
                ) return
                authenticateWithBiometrics(
                    title = if (tr) "Sistem Eylemini Onayla" else "Approve System Action",
                    subtitle = if (tr) "Eylem imzalanıp hedef düğümde çalıştırılacak" else "Action will be signed and executed on target node",
                    onAuthorized = {
                val capturedChatEpoch = ssaChatEpoch.get()
                val capturedSettingsEpoch = settingsMutationEpoch.get()
                approvalsMutationEpoch.incrementAndGet()
                state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds + intent.actionId)
                MassPortalSession.appScope.launch {
                    try {
                        val res = MassApiClient.signedRequest(
                            baseUrl = state.effectiveEndpoint,
                            path = "/v1/ssa/approve",
                            method = "POST",
                            caCertPem = state.caCertPem,
                            jsonBody = buildSsaApprovePayload(intent.actionId)
                        )
                        if (capturedChatEpoch != ssaChatEpoch.get()) {
                            return@launch
                        }
                        if (res.statusCode in 200..299) {
                            val parsed = parseSsaApproveResponse(res.body)
                            val canSyncFullAccess = !state.fullAccessSyncing &&
                                capturedSettingsEpoch == settingsMutationEpoch.get()
                            if (canSyncFullAccess) {
                                parsed.fullAccess?.let { PortalPrefs.saveFullAccess(context, it) }
                            }
                            val effectiveParsed = if (canSyncFullAccess) parsed else parsed.copy(fullAccess = null)
                            state = applySsaApproveResult(state, intent.actionId, effectiveParsed, tr)
                            if (effectiveParsed.status.equals("error", ignoreCase = true) && effectiveParsed.actionResult == null) {
                                showToast(
                                    effectiveParsed.answer.ifBlank {
                                        if (tr) "Eylem onaylanamadı" else "Failed to approve action"
                                    }
                                )
                            }
                        } else {
                            val err = parseSsaErrorMsg(res.body, "HTTP ${res.statusCode}")
                            state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds - intent.actionId)
                            showToast(err)
                        }
                    } catch (e: Throwable) {
                        if (e is CancellationException) throw e
                        state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds - intent.actionId)
                        showToast(e.message ?: (if (tr) "Eylem onaylanamadı" else "Failed to approve action"))
                    } finally {
                        if (intent.actionId in state.inFlightApprovalIds) {
                            state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds - intent.actionId)
                        }
                        approvalsMutationEpoch.incrementAndGet()
                    }
                }
                    },
                    onDenied = { showToast(it) }
                )
            }

            is MassIntent.RejectSsaAction -> {
                if (intent.actionId in state.inFlightApprovalIds ||
                    state.inFlightApprovalIds.isNotEmpty() ||
                    state.ssaThinkingStartMs != null
                ) return
                val capturedChatEpoch = ssaChatEpoch.get()
                approvalsMutationEpoch.incrementAndGet()
                state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds + intent.actionId)
                MassPortalSession.appScope.launch {
                    try {
                        val res = MassApiClient.signedRequest(
                            baseUrl = state.effectiveEndpoint,
                            path = "/v1/ssa/reject",
                            method = "POST",
                            caCertPem = state.caCertPem,
                            jsonBody = buildSsaRejectPayload(intent.actionId, intent.reason)
                        )
                        if (capturedChatEpoch != ssaChatEpoch.get()) {
                            return@launch
                        }
                        if (res.statusCode in 200..299) {
                            val parsed = parseSsaRejectResponse(res.body)
                            state = applySsaRejectResult(state, intent.actionId, parsed, tr)
                            if (parsed.status.equals("error", ignoreCase = true)) {
                                showToast(
                                    parsed.answer.ifBlank {
                                        if (tr) "Eylem reddedilemedi" else "Failed to reject action"
                                    }
                                )
                            }
                        } else {
                            val err = parseSsaErrorMsg(res.body, "HTTP ${res.statusCode}")
                            state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds - intent.actionId)
                            showToast(err)
                        }
                    } catch (e: Throwable) {
                        if (e is CancellationException) throw e
                        state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds - intent.actionId)
                        showToast(e.message ?: (if (tr) "Eylem reddedilemedi" else "Failed to reject action"))
                    } finally {
                        if (intent.actionId in state.inFlightApprovalIds) {
                            state = state.copy(inFlightApprovalIds = state.inFlightApprovalIds - intent.actionId)
                        }
                        approvalsMutationEpoch.incrementAndGet()
                    }
                }
            }

            is MassIntent.UpdateEndpoint -> {
                val norm = SecurityGuard.normalizeServerAddress(intent.endpoint)
                val err = SecurityGuard.validateHttpsEndpoint(norm, tr)
                if (err != null) {
                    state = state.copy(endpointError = err)
                } else {
                    PortalPrefs.saveEndpoint(context, norm)
                    state = state.copy(apiEndpoint = norm, endpointError = null, usingRemoteRoute = false)
                }
            }
            is MassIntent.UpdateRemoteEndpoint -> {
                val trimmed = intent.endpoint.trim()
                val norm = if (trimmed.isEmpty()) "" else SecurityGuard.normalizeServerAddress(trimmed)
                PortalPrefs.saveRemoteEndpoint(context, norm)
                state = state.copy(remoteEndpoint = norm)
            }
            is MassIntent.UpdateCfAccessCredentials -> {
                val cleanId = intent.clientId.trim()
                val cleanSecret = intent.clientSecret.trim()
                PortalPrefs.saveCfAccessCredentials(context, cleanId, cleanSecret)
                MassApiClient.cfAccessClientId = cleanId
                MassApiClient.cfAccessClientSecret = cleanSecret
                state = state.copy(cfAccessClientId = cleanId, cfAccessClientSecret = cleanSecret)
            }
            is MassIntent.UpdateCaCertPem -> {
                val trimmed = intent.pem.trim()
                if (trimmed.isNotEmpty() && MassE2eCrypto.certSha256Fingerprint(trimmed) == null) {
                    showToast(if (tr) "Geçersiz X.509 CA PEM sertifikası" else "Invalid X.509 CA PEM certificate")
                } else {
                    PortalPrefs.saveCaPem(context, trimmed)
                    MassApiClient.clearCachedSecurityState()
                    state = state.copy(caCertPem = trimmed)
                    showToast(
                        if (trimmed.isEmpty()) {
                            if (tr) "CA sertifikası temizlendi (LAN TOFU aktif)" else "CA certificate cleared (LAN TOFU active)"
                        } else {
                            if (tr) "CA sertifikası kaydedildi" else "CA certificate saved"
                        }
                    )
                }
            }
            is MassIntent.UpdateMasterMac -> {
                val trimmed = intent.mac.trim()
                if (trimmed.isEmpty()) {
                    PortalPrefs.saveMasterMac(context, "")
                    state = state.copy(masterMacAddress = "")
                    showToast(if (tr) "Ana sunucu MAC adresi temizlendi" else "Master MAC address cleared")
                } else {
                    val normalized = SecurityGuard.normalizeMacAddress(trimmed)
                    if (normalized == null) {
                        showToast(if (tr) "Geçersiz MAC adresi (örn: AA:BB:CC:DD:EE:FF)" else "Invalid MAC address (e.g. AA:BB:CC:DD:EE:FF)")
                    } else {
                        PortalPrefs.saveMasterMac(context, normalized)
                        state = state.copy(masterMacAddress = normalized)
                        showToast(if (tr) "Ana sunucu MAC kaydedildi: $normalized" else "Master MAC saved: $normalized")
                    }
                }
            }
            is MassIntent.ResetLocalPairing -> {
                PortalPrefs.savePaired(context, false)
                PortalPrefs.saveCaPem(context, "")
                MassApiClient.clearCachedSecurityState()
                state = state.copy(
                    isDevicePaired = false,
                    isConnected = false,
                    usingRemoteRoute = false,
                    caCertPem = "",
                    devices = emptyList()
                )
                showToast(if (tr) "Yerel eşleştirme ve kayıtlı CA sıfırlandı" else "Local pairing and pinned CA reset")
            }

            is MassIntent.PairDevice -> {
                scope.launch {
                    state = state.copy(isBusy = true)
                    runCatching {
                        val attNonce = MassApiClient.fetchAttestationChallenge(
                            baseUrl = state.effectiveEndpoint,
                            caCertPem = state.caCertPem
                        )
                        val (pubPem, attChain) = MassKeystoreManager.generateAttestedKeyPairForPairing(
                            attestationChallenge = attNonce,
                            // Transport identity key stays hardware-backed in TEE/StrongBox without 30s lockouts
                            // so live telemetry, health checks, and remote desktop never drop every 30s.
                            // Destructive/mutating commands remain hardware-gated by BIOMETRIC_KEY_ALIAS.
                            requireUserAuth = false
                        )
                        val payload = JSONObject().apply {
                            put("pair_code", intent.pairCode)
                            put("device_public_key", pubPem)
                            if (!attNonce.isNullOrBlank() && attChain.isNotEmpty()) {
                                put("attestation_nonce", attNonce)
                                put("attestation_chain", JSONArray(attChain))
                            }
                        }
                        val res = MassApiClient.pairDeviceWithTofu(
                            baseUrl = state.effectiveEndpoint,
                            caCertPem = state.caCertPem,
                            jsonBody = payload.toString(),
                            expectedCaFingerprintSha256 = intent.expectedCaFingerprint
                        )
                        if (res.statusCode in 200..299) {
                            val updatedCa = res.pinnedCaCertPem?.takeIf { it.isNotBlank() } ?: state.caCertPem
                            if (!res.pinnedCaCertPem.isNullOrBlank()) {
                                PortalPrefs.saveCaPem(context, res.pinnedCaCertPem)
                            }
                            PortalPrefs.savePaired(context, true)
                            state = state.copy(
                                isDevicePaired = true,
                                isConnected = true,
                                isBusy = false,
                                caCertPem = updatedCa,
                                currentScreen = Screen.Dashboard
                            )
                            showToast(if (tr) "Cihaz başarıyla eşleştirildi" else "Device paired successfully")
                            dispatch(MassIntent.CheckServerHealth)
                            dispatch(MassIntent.FetchDevices)
                            dispatch(MassIntent.FetchPortalSettings)
                            dispatch(MassIntent.FetchPendingApprovals)
                        } else {
                            state = state.copy(isBusy = false)
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        state = state.copy(isBusy = false)
                        showToast(e.message ?: (if (tr) "Eşleştirme hatası" else "Pairing error"))
                    }
                }
            }

            is MassIntent.CheckServerHealth -> {
                val capturedSettingsEpoch = settingsMutationEpoch.get()
                scope.launch {
                    state = state.copy(isBusy = true)
                    val lanOk = MassApiClient.quickProbe(state.apiEndpoint, state.caCertPem, 1800)
                    val targetRouteRemote = if (lanOk) {
                        false
                    } else if (state.remoteEndpoint.isNotBlank() && MassApiClient.quickProbe(state.remoteEndpoint, state.caCertPem, 2500)) {
                        true
                    } else {
                        state.usingRemoteRoute
                    }
                    state = state.copy(usingRemoteRoute = targetRouteRemote)

                    runCatching {
                        val res = MassApiClient.signedRequest(
                            baseUrl = state.effectiveEndpoint,
                            path = "/v1/health",
                            method = "GET",
                            caCertPem = state.caCertPem
                        )
                        if (res.statusCode in 200..299) {
                            consecutiveFetchFailures.set(0)
                            masterWakeWatchJob.getAndSet(null)?.cancel()
                            val obj = JSONObject(res.body)
                            val remoteUrl = obj.optString("remote_url", "").trim()
                            if (state.remoteEndpoint.isBlank() && remoteUrl.startsWith("https://")) {
                                PortalPrefs.saveRemoteEndpoint(context, remoteUrl)
                                state = state.copy(remoteEndpoint = remoteUrl)
                            }
                            val detectedMasterMac = SecurityGuard.normalizeMacAddress(obj.optString("master_mac_address", ""))
                            val detectedMasterHost = obj.optString("master_hostname", "").trim()
                            val detectedMasterIp = obj.optString("master_ip", "").trim()
                                .ifBlank { extractHostFromUrl(state.apiEndpoint) }
                            var nextMasterMac = state.masterMacAddress
                            if (detectedMasterMac != null && (nextMasterMac.isBlank() || (detectedMasterIp.isNotBlank() && state.masterIpAddress.isNotBlank() && state.masterIpAddress != detectedMasterIp))) {
                                nextMasterMac = detectedMasterMac
                                PortalPrefs.saveMasterMac(context, detectedMasterMac)
                            }
                            if (detectedMasterHost.isNotBlank() && detectedMasterHost != state.masterHostname) {
                                PortalPrefs.saveMasterHostname(context, detectedMasterHost)
                            }
                            if (detectedMasterIp.isNotBlank() && detectedMasterIp != state.masterIpAddress) {
                                PortalPrefs.saveMasterIp(context, detectedMasterIp)
                            }
                            val quotaObj = obj.optJSONObject("quota")
                            val quotaTxt = if (quotaObj != null) {
                                val used = quotaObj.optInt("used_nodes", 0)
                                "Nodes: $used"
                            } else "OK"
                            parseHealthFullAccess(res.body)?.let { fa ->
                                if (!state.fullAccessSyncing && capturedSettingsEpoch == settingsMutationEpoch.get()) {
                                    PortalPrefs.saveFullAccess(context, fa)
                                    state = state.copy(fullAccessEnabled = fa, fullAccessError = null)
                                }
                            }
                            state = state.copy(
                                isConnected = true,
                                lastSyncError = null,
                                masterWakePending = false,
                                masterMacAddress = nextMasterMac,
                                masterHostname = detectedMasterHost.ifBlank { state.masterHostname },
                                masterIpAddress = detectedMasterIp.ifBlank { state.masterIpAddress },
                                licenseQuotaText = quotaTxt,
                                isBusy = false
                            )
                            MassApiClient.prefetchNonces(state.effectiveEndpoint, state.caCertPem)
                        } else {
                            val err = parseErrorMsg(res.body, "HTTP ${res.statusCode}")
                            android.util.Log.w("MassSync", "CheckServerHealth failed: HTTP ${res.statusCode} $err")
                            markClusterOffline(clearBusy = true, reason = "HTTP ${res.statusCode}: $err")
                        }
                    }.onFailure { e ->
                        android.util.Log.w("MassSync", "CheckServerHealth exception: ${e.javaClass.simpleName}: ${e.message}")
                        if (isKeystoreAuthExpired(e)) {
                            state = state.copy(isBusy = false)
                            handleKeystoreUnlockNeeded { dispatch(MassIntent.CheckServerHealth) }
                        } else {
                            markClusterOffline(clearBusy = true, reason = "${e.javaClass.simpleName}: ${e.message ?: "connection failed"}")
                        }
                    }
                }
            }

            is MassIntent.FetchDevices -> {
                if (!fetchDevicesInFlight.compareAndSet(false, true)) return
                scope.launch {
                    try {
                    runCatching {
                        val res = signedWithFailover(
                            path = "/v1/nodes",
                            method = "GET"
                        )
                        if (res.statusCode in 200..299) {
                            consecutiveFetchFailures.set(0)
                            masterWakeWatchJob.getAndSet(null)?.cancel()
                            val nodes = parseNodesFromJson(res.body)
                            val nextCpuHist = state.cpuHistory.toMutableMap()
                            val nextGpuHist = state.gpuHistory.toMutableMap()
                            nodes.forEach { n ->
                                nextCpuHist[n.id] = (nextCpuHist[n.id].orEmpty() + n.cpuPercent.toFloat()).takeLast(20)
                                nextGpuHist[n.id] = (nextGpuHist[n.id].orEmpty() + n.gpuPercent.toFloat()).takeLast(20)
                            }
                            val prevOnline = knownOnlineIds.value
                            val currOnline = nodes.filter { it.status != NodeStatus.Offline }.map { it.id }.toSet()
                            val currOffline = nodes.filter { it.status == NodeStatus.Offline }.map { it.id }.toSet()
                            if (prevOnline != null) {
                                nodes.filter { it.id in prevOnline && it.status == NodeStatus.Offline }.forEach { dropped ->
                                    postMassAlertNotification(
                                        context = context,
                                        notifId = 1000 + (dropped.id.hashCode() and 0x3FF),
                                        title = if (tr) "Cihaz Çevrimdışı" else "Node Offline",
                                        message = if (tr) "${dropped.hostname} bağlantısı kesildi." else "${dropped.hostname} went offline."
                                    )
                                }
                            }
                            knownOnlineIds.value = (prevOnline?.union(currOnline)?.minus(currOffline)) ?: currOnline

                            val hotNode = nodes.firstOrNull {
                                it.status != NodeStatus.Offline && (it.tempCelsius >= 85 || it.gpuTempCelsius >= 85)
                            }
                            if (hotNode != null) {
                                val nowMs = System.currentTimeMillis()
                                if (nowMs - lastThermalAlertMs.get() >= 300_000L) {
                                    lastThermalAlertMs.set(nowMs)
                                    val maxT = maxOf(hotNode.tempCelsius, hotNode.gpuTempCelsius)
                                    postMassAlertNotification(
                                        context = context,
                                        notifId = 2001,
                                        title = if (tr) "Yüksek Sıcaklık Uyarısı" else "High Temperature Alert",
                                        message = "${hotNode.hostname}: ${maxT}°C"
                                    )
                                }
                            }

                            val firstOnline = nodes.firstOrNull { it.status != NodeStatus.Offline }?.id
                                ?: nodes.firstOrNull()?.id ?: ""
                            PortalPrefs.saveCachedNodes(context, serializeNodesForCache(nodes))
                            val apiHost = extractHostFromUrl(state.apiEndpoint)
                            var nextMasterMac = state.masterMacAddress
                            var nextMasterHost = state.masterHostname
                            var nextMasterIp = state.masterIpAddress
                            if (nextMasterMac.isBlank()) {
                                val matchedNode = nodes.firstOrNull {
                                    it.macAddress.isNotBlank() && (
                                        (apiHost.isNotBlank() && it.ipAddress == apiHost) ||
                                            it.role.equals("master", ignoreCase = true)
                                        )
                                } ?: nodes.singleOrNull { it.macAddress.isNotBlank() }
                                val normMac = matchedNode?.let { SecurityGuard.normalizeMacAddress(it.macAddress) }
                                if (normMac != null) {
                                    nextMasterMac = normMac
                                    PortalPrefs.saveMasterMac(context, normMac)
                                    if (nextMasterHost.isBlank() && matchedNode.hostname.isNotBlank()) {
                                        nextMasterHost = matchedNode.hostname
                                        PortalPrefs.saveMasterHostname(context, nextMasterHost)
                                    }
                                    if (nextMasterIp.isBlank() && matchedNode.ipAddress.isNotBlank()) {
                                        nextMasterIp = matchedNode.ipAddress
                                        PortalPrefs.saveMasterIp(context, nextMasterIp)
                                    }
                                }
                            }
                            state = state.copy(
                                devices = nodes,
                                cpuHistory = nextCpuHist,
                                gpuHistory = nextGpuHist,
                                isConnected = true,
                                lastSyncError = null,
                                masterWakePending = false,
                                masterMacAddress = nextMasterMac,
                                masterHostname = nextMasterHost,
                                masterIpAddress = nextMasterIp,
                                selectedNodeId = state.selectedNodeId.ifBlank { nodes.firstOrNull()?.id ?: "" },
                                filesNodeId = state.filesNodeId.ifBlank { firstOnline }
                            )
                        } else {
                            val err = parseErrorMsg(res.body, "HTTP ${res.statusCode}")
                            android.util.Log.w("MassSync", "FetchDevices failed: HTTP ${res.statusCode} $err")
                            val maxFails = if (state.usingRemoteRoute) 4 else 3
                            if (consecutiveFetchFailures.incrementAndGet() >= maxFails) {
                                markClusterOffline(reason = "HTTP ${res.statusCode}: $err")
                            }
                        }
                    }.onFailure { e ->
                        android.util.Log.w("MassSync", "FetchDevices exception: ${e.javaClass.simpleName}: ${e.message}")
                        if (isKeystoreAuthExpired(e)) {
                            handleKeystoreUnlockNeeded { dispatch(MassIntent.FetchDevices) }
                        } else {
                            val maxFails = if (state.usingRemoteRoute) 4 else 3
                            if (consecutiveFetchFailures.incrementAndGet() >= maxFails) {
                                markClusterOffline(reason = "${e.javaClass.simpleName}: ${e.message ?: "connection failed"}")
                            }
                        }
                    }
                    } finally {
                        fetchDevicesInFlight.set(false)
                    }
                }
            }

            is MassIntent.ExecuteCommand -> {
                if (state.safeModeEnabled) {
                    showToast(if (tr) "Güvenli mod aktif" else "Safe mode is active")
                    return
                }
                authenticateWithBiometrics(
                    title = if (tr) "Komut İmzalamayı Onayla" else "Confirm Command Signature",
                    subtitle = intent.command.take(80),
                    onDenied = { showToast(it) },
                    onAuthorized = {
                val termId = state.activeTerminalId
                val nodeName = state.devices.find { it.id == intent.targetNodeId }?.hostname ?: intent.targetNodeId
                if (intent.sudoPassword == null) {
                    val cmdEntry = ConsoleEntry(targetHostname = nodeName, text = intent.command, type = LogEntryType.Command)
                    state = state.copy(
                        terminals = state.terminals.map {
                            if (it.id == termId) it.copy(entries = (it.entries + cmdEntry).takeLast(200), pendingSudoCommand = null) else it
                        }
                    )
                }
                MassPortalSession.appScope.launch {
                    state = state.copy(isBusy = true)
                    runCatching {
                        val payload = JSONObject().apply {
                            put("target_node_id", intent.targetNodeId)
                            put("session_id", termId)
                            put("command", intent.command)
                            if (intent.sudoPassword != null) put("sudo_password", intent.sudoPassword)
                        }
                        val res = MassApiClient.signedRequest(
                            baseUrl = state.effectiveEndpoint,
                            path = "/v1/console/exec",
                            method = "POST",
                            caCertPem = state.caCertPem,
                            jsonBody = payload.toString(),
                            cmdSigner = { nonce ->
                                MassKeystoreManager.signCommandAuthorityBase64(
                                    intent.targetNodeId,
                                    intent.command,
                                    nonce
                                )
                            }
                        )
                        if (res.statusCode in 200..299) {
                            val obj = JSONObject(res.body)
                            val requiresPw = obj.optBoolean("requires_password", false)
                            val newCwd = obj.optString("cwd", "~").ifBlank { "~" }
                            val output = obj.optString("output", "")
                            val prompt = obj.optString("prompt", "[sudo] password:")
                            state = state.copy(
                                isBusy = false,
                                terminals = state.terminals.map { term ->
                                    if (term.id != termId) term
                                    else if (requiresPw) {
                                        term.copy(cwd = newCwd, pendingSudoCommand = intent.command, sudoPromptLabel = prompt)
                                    } else {
                                        val nextEntries = if (output.isNotBlank()) {
                                            (term.entries + ConsoleEntry(targetHostname = nodeName, text = output.trimEnd(), type = LogEntryType.Response)).takeLast(200)
                                        } else term.entries
                                        term.copy(cwd = newCwd, entries = nextEntries, pendingSudoCommand = null)
                                    }
                                }
                            )
                        } else {
                            val err = parseErrorMsg(res.body, "HTTP ${res.statusCode}")
                            state = state.copy(
                                isBusy = false,
                                terminals = state.terminals.map { term ->
                                    if (term.id == termId) term.copy(
                                        entries = (term.entries + ConsoleEntry(targetHostname = nodeName, text = "Hata: $err", type = LogEntryType.Response)).takeLast(200),
                                        pendingSudoCommand = null
                                    ) else term
                                }
                            )
                        }
                    }.onFailure { e ->
                        state = state.copy(isBusy = false)
                        showToast(e.message ?: "Terminal error")
                    }
                }
                    }
                )
            }

            is MassIntent.ScanLocalAiModels -> {
                scope.launch {
                    state = state.copy(isBusy = true)
                    runCatching {
                        val res = signedWithFailover("/v1/ssa/models", "GET")
                        if (res.statusCode in 200..299) {
                            val models = parseModelsFromJson(res.body)
                            state = state.copy(
                                localAiAvailable = models.isNotEmpty(),
                                localAiModels = models,
                                selectedAiModelId = state.selectedAiModelId.ifBlank { models.firstOrNull()?.id ?: "" },
                                isBusy = false
                            )
                        } else {
                            state = state.copy(isBusy = false)
                        }
                    }.onFailure { state = state.copy(isBusy = false) }
                }
            }

            is MassIntent.SendLocalAiQuery -> {
                val trimmedQuery = intent.query.trim()
                if (trimmedQuery.isEmpty() ||
                    state.ssaThinkingStartMs != null ||
                    state.inFlightApprovalIds.isNotEmpty()
                ) return
                val capturedChatEpoch = ssaChatEpoch.get()
                val capturedSettingsEpoch = settingsMutationEpoch.get()
                val wantScreenshot = state.ssaAttachScreenshot
                approvalsMutationEpoch.incrementAndGet()
                val userMsg = LocalAiMessage(
                    senderLabel = if (tr) "Sen" else "You",
                    text = trimmedQuery,
                    isFromUser = true
                )
                state = state.copy(
                    localAiMessages = state.localAiMessages + userMsg,
                    ssaThinkingStartMs = System.currentTimeMillis(),
                    ssaLiveThinking = "",
                    ssaLiveAnswer = "",
                    ssaLivePhase = "",
                    ssaAttachScreenshot = false
                )
                MassPortalSession.appScope.launch {
                    try {
                        var activeModelId = state.selectedAiModelId.ifBlank { state.localAiModels.firstOrNull()?.id ?: "" }
                        if (activeModelId.isBlank()) {
                            val mRes = signedWithFailover(
                                path = "/v1/ssa/models",
                                method = "GET"
                            )
                            if (capturedChatEpoch != ssaChatEpoch.get()) return@launch
                            if (mRes.statusCode in 200..299) {
                                val models = parseModelsFromJson(mRes.body)
                                activeModelId = models.firstOrNull()?.id ?: ""
                                if (models.isNotEmpty()) {
                                    state = state.copy(
                                        localAiAvailable = true,
                                        localAiModels = models,
                                        selectedAiModelId = activeModelId
                                    )
                                }
                            }
                        }
                        if (activeModelId.isBlank()) {
                            throw IllegalStateException(if (tr) "Ollama üzerinde aktif model bulunamadı." else "No active Ollama model found.")
                        }
                        val bodyJson = buildSsaQueryPayload(
                            modelId = activeModelId,
                            query = trimmedQuery,
                            scopeNodeId = state.selectedAiScopeNodeId,
                            sessionId = state.ssaSessionId,
                            attachScreenshot = wantScreenshot
                        )

                        val thinkBuf = StringBuilder()
                        val ansBuf = StringBuilder()
                        var lastUiPushMs = 0L
                        var streamStatus = 0
                        var streamBody = ""

                        MassApiClient.streamSsaQuery(
                            baseUrl = state.effectiveEndpoint,
                            caCertPem = state.caCertPem,
                            jsonBody = bodyJson,
                            onDelta = { tDelta, rDelta ->
                                var tSnap: String? = null
                                var aSnap: String? = null
                                val nowMs = System.currentTimeMillis()
                                synchronized(thinkBuf) {
                                    if (tDelta.isNotEmpty()) thinkBuf.append(tDelta)
                                    if (rDelta.isNotEmpty()) ansBuf.append(rDelta)
                                    if (nowMs - lastUiPushMs >= 60L || lastUiPushMs == 0L) {
                                        lastUiPushMs = nowMs
                                        tSnap = thinkBuf.toString()
                                        aSnap = sanitizeLiveSsaAnswer(ansBuf.toString())
                                    }
                                }
                                val tVal = tSnap
                                val aVal = aSnap
                                if (tVal != null && aVal != null) {
                                    MassPortalSession.appScope.launch {
                                        if (capturedChatEpoch == ssaChatEpoch.get() && state.ssaThinkingStartMs != null) {
                                            state = state.copy(ssaLiveThinking = tVal, ssaLiveAnswer = aVal)
                                        }
                                    }
                                }
                            },
                            onPhase = { phase ->
                                MassPortalSession.appScope.launch {
                                    if (capturedChatEpoch == ssaChatEpoch.get() && state.ssaThinkingStartMs != null) {
                                        state = state.copy(ssaLivePhase = phase)
                                    }
                                }
                            },
                            onDone = { code, body ->
                                streamStatus = code
                                streamBody = body
                            }
                        )

                        if (capturedChatEpoch != ssaChatEpoch.get()) return@launch
                        val res = if (streamStatus == 404 || (streamStatus == 0 && streamBody.isBlank())) {
                            signedWithFailover(
                                path = "/v1/ssa/query",
                                method = "POST",
                                jsonBody = bodyJson
                            )
                        } else {
                            ApiResponse(streamStatus, streamBody)
                        }
                        if (capturedChatEpoch != ssaChatEpoch.get()) return@launch
                        if (res.statusCode in 200..299) {
                            val parsed = parseSsaQueryResponse(res.body)
                            val (think, answer) = splitThinkAndAnswer(parsed.answer)
                            val canSyncFullAccess = !state.fullAccessSyncing &&
                                capturedSettingsEpoch == settingsMutationEpoch.get()
                            if (canSyncFullAccess) {
                                parsed.fullAccess?.let { PortalPrefs.saveFullAccess(context, it) }
                            }
                            val effectiveParsed = if (canSyncFullAccess) parsed else parsed.copy(fullAccess = null)
                            state = applySsaQueryResult(state, effectiveParsed, think, answer, tr).copy(
                                ssaLiveThinking = "",
                                ssaLiveAnswer = "",
                                ssaLivePhase = ""
                            )
                        } else {
                            val errText = parseSsaErrorMsg(res.body, "HTTP ${res.statusCode}")
                            val errMsg = LocalAiMessage(
                                senderLabel = "MASS SI",
                                text = errText,
                                isFromUser = false,
                                status = "error"
                            )
                            state = state.copy(
                                localAiMessages = state.localAiMessages + errMsg,
                                ssaThinkingStartMs = null,
                                ssaLiveThinking = "",
                                ssaLiveAnswer = "",
                                ssaLivePhase = ""
                            )
                        }
                    } catch (e: Throwable) {
                        if (e is CancellationException) throw e
                        if (capturedChatEpoch == ssaChatEpoch.get()) {
                            val errMsg = LocalAiMessage(
                                senderLabel = "MASS SI",
                                text = e.message ?: (if (tr) "Yanıt alınamadı" else "Failed to query SI"),
                                isFromUser = false,
                                status = "error"
                            )
                            state = state.copy(
                                localAiMessages = state.localAiMessages + errMsg,
                                ssaThinkingStartMs = null,
                                ssaLiveThinking = "",
                                ssaLiveAnswer = "",
                                ssaLivePhase = ""
                            )
                        }
                    } finally {
                        if (capturedChatEpoch == ssaChatEpoch.get()) {
                            state = state.copy(
                                ssaThinkingStartMs = null,
                                ssaLiveThinking = "",
                                ssaLiveAnswer = "",
                                ssaLivePhase = ""
                            )
                        }
                        approvalsMutationEpoch.incrementAndGet()
                    }
                }
            }

            is MassIntent.ToggleSsaAttachScreenshot -> {
                state = state.copy(ssaAttachScreenshot = intent.enabled)
            }

            is MassIntent.SelectFilesNode -> {
                browseJob.getAndSet(null)?.cancel()
                browseEpoch.incrementAndGet()
                state = state.copy(
                    filesNodeId = intent.nodeId,
                    filesCurrentPath = "",
                    filesParentPath = "",
                    filesRoots = emptyList(),
                    filesEntries = emptyList(),
                    filesTruncated = false,
                    filesLoading = false,
                    filesError = null
                )
            }

            is MassIntent.BrowseFiles -> {
                val targetNode = (intent.nodeId ?: state.filesNodeId).ifBlank {
                    state.devices.firstOrNull { it.status != NodeStatus.Offline }?.id ?: state.selectedNodeId
                }
                if (targetNode.isBlank()) {
                    state = state.copy(
                        filesLoading = false,
                        filesError = if (tr) "Çevrimiçi cihaz bulunamadı" else "No node available"
                    )
                    return
                }
                val myEpoch = browseEpoch.incrementAndGet()
                browseJob.getAndSet(null)?.cancel()
                state = state.copy(filesNodeId = targetNode, filesLoading = true, filesError = null)
                val job = MassPortalSession.appScope.launch {
                    try {
                        val reqBody = JSONObject().apply {
                            put("node_id", targetNode)
                            put("path", intent.path)
                        }.toString()
                        val res = signedWithFailover("/v1/files/list", "POST", reqBody)
                        if (browseEpoch.get() != myEpoch) return@launch
                        if (res.statusCode in 200..299) {
                            val parsed = parseFilesListResponse(res.body)
                            val nextRoots = if (parsed.roots.isNotEmpty()) parsed.roots else state.filesRoots
                            if (parsed.ok) {
                                state = state.copy(
                                    filesNodeId = targetNode,
                                    filesCurrentPath = parsed.path.ifBlank { intent.path },
                                    filesParentPath = parsed.parentPath,
                                    filesRoots = nextRoots,
                                    filesEntries = parsed.entries,
                                    filesTruncated = parsed.truncated,
                                    filesLoading = false,
                                    filesError = null
                                )
                            } else {
                                state = state.copy(
                                    filesNodeId = targetNode,
                                    filesRoots = nextRoots,
                                    filesLoading = false,
                                    filesError = parsed.error.ifBlank { if (tr) "Dizin açılamadı" else "Unable to open directory" }
                                )
                            }
                        } else {
                            state = state.copy(
                                filesLoading = false,
                                filesError = parseErrorMsg(res.body, "HTTP ${res.statusCode}")
                            )
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        if (browseEpoch.get() != myEpoch) return@launch
                        state = state.copy(
                            filesLoading = false,
                            filesError = e.message ?: (if (tr) "Dizin listelenemedi" else "Failed to list files")
                        )
                    }
                }
                browseJob.set(job)
            }

            is MassIntent.CreateRemoteFolder -> {
                val targetNode = state.filesNodeId.ifBlank {
                    state.devices.firstOrNull { it.status != NodeStatus.Offline }?.id ?: state.selectedNodeId
                }
                val cleanFolder = intent.folderName.trim()
                if (targetNode.isBlank() || state.filesCurrentPath.isBlank()) return
                if (cleanFolder.isEmpty() || cleanFolder == "." || cleanFolder == ".." ||
                    cleanFolder.contains('/') || cleanFolder.contains('\\')
                ) {
                    showToast(if (tr) "Geçersiz klasör adı" else "Invalid folder name")
                    return
                }
                val fullPath = joinRemotePath(state.filesCurrentPath, cleanFolder)
                MassPortalSession.appScope.launch {
                    runCatching {
                        val payload = JSONObject().apply {
                            put("node_id", targetNode)
                            put("path", fullPath)
                        }.toString()
                        val res = signedWithFailover("/v1/files/mkdir", "POST", payload)
                        val ok = res.statusCode in 200..299 && JSONObject(res.body).optBoolean("ok", true)
                        if (ok) {
                            showToast(if (tr) "Klasör oluşturuldu" else "Folder created")
                            dispatch(MassIntent.BrowseFiles(path = state.filesCurrentPath, nodeId = targetNode))
                        } else {
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        showToast(e.message ?: (if (tr) "Klasör oluşturulamadı" else "Failed to create folder"))
                    }
                }
            }

            is MassIntent.RenameRemoteItem -> {
                val targetNode = state.filesNodeId.ifBlank {
                    state.devices.firstOrNull { it.status != NodeStatus.Offline }?.id ?: state.selectedNodeId
                }
                val cleanNew = intent.newName.trim()
                if (targetNode.isBlank() || intent.sourcePath.isBlank()) return
                if (cleanNew.isEmpty() || cleanNew == "." || cleanNew == ".." ||
                    cleanNew.contains('/') || cleanNew.contains('\\')
                ) {
                    showToast(if (tr) "Geçersiz dosya/klasör adı" else "Invalid item name")
                    return
                }
                val trimmedOld = intent.sourcePath.trimEnd('/', '\\')
                val sepIdx = trimmedOld.lastIndexOfAny(charArrayOf('/', '\\'))
                val parentDir = when {
                    sepIdx < 0 -> ""
                    sepIdx == 0 && trimmedOld.startsWith("/") -> "/"
                    sepIdx == 2 && trimmedOld.length >= 3 && trimmedOld[1] == ':' -> trimmedOld.substring(0, 3)
                    else -> trimmedOld.substring(0, sepIdx)
                }
                val newPath = if (parentDir.isBlank()) cleanNew else joinRemotePath(parentDir, cleanNew)
                if (newPath == intent.sourcePath) return
                MassPortalSession.appScope.launch {
                    runCatching {
                        val payload = JSONObject().apply {
                            put("node_id", targetNode)
                            put("source", intent.sourcePath)
                            put("destination", newPath)
                        }.toString()
                        val res = signedWithFailover("/v1/files/rename", "POST", payload)
                        val ok = res.statusCode in 200..299 && JSONObject(res.body).optBoolean("ok", true)
                        if (ok) {
                            showToast(if (tr) "Yeniden adlandırıldı" else "Renamed")
                            dispatch(MassIntent.BrowseFiles(path = state.filesCurrentPath, nodeId = targetNode))
                        } else {
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        showToast(e.message ?: (if (tr) "Yeniden adlandırılamadı" else "Rename failed"))
                    }
                }
            }

            is MassIntent.DismissFileTransfer -> {
                if (!state.fileTransfer.active) {
                    state = state.copy(fileTransfer = FileTransferProgress())
                }
            }

            is MassIntent.DeleteRemoteItem -> {
                val targetNode = state.filesNodeId.ifBlank {
                    state.devices.firstOrNull { it.status != NodeStatus.Offline }?.id ?: state.selectedNodeId
                }
                if (targetNode.isBlank() || intent.path.isBlank()) return
                MassPortalSession.appScope.launch {
                    runCatching {
                        val payload = JSONObject().apply {
                            put("node_id", targetNode)
                            put("path", intent.path)
                            put("recursive", intent.isDir)
                        }.toString()
                        val res = signedWithFailover(
                            path = "/v1/files/delete",
                            method = "POST",
                            jsonBody = payload,
                            cmdSigner = { nonce ->
                                MassKeystoreManager.signCommandAuthorityBase64(
                                    targetNode,
                                    "files.delete",
                                    nonce
                                )
                            }
                        )
                        val ok = res.statusCode in 200..299 && JSONObject(res.body).optBoolean("ok", true)
                        if (ok) {
                            showToast(if (tr) "Silindi" else "Deleted")
                            dispatch(MassIntent.BrowseFiles(path = state.filesCurrentPath, nodeId = targetNode))
                        } else {
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        showToast(e.message ?: (if (tr) "Silme hatası" else "Delete failed"))
                    }
                }
            }

            is MassIntent.UploadUriToRemote -> {
                val targetNode = state.filesNodeId.ifBlank {
                    state.devices.firstOrNull { it.status != NodeStatus.Offline }?.id ?: state.selectedNodeId
                }
                if (targetNode.isBlank()) {
                    showToast(if (tr) "Hedef cihaz seçili değil" else "No target node selected")
                    return
                }
                val rawClean = intent.displayName
                    .let { if (it.startsWith("primary:", ignoreCase = true) || it.startsWith("raw:", ignoreCase = true)) it.substringAfter(':') else it }
                    .substringAfterLast('/')
                    .substringAfterLast('\\')
                    .ifBlank { "upload.bin" }
                val cleanName = rawClean.replace("..", "_")
                val destDir = intent.targetDir.ifBlank { state.filesCurrentPath }
                if (destDir.isBlank()) {
                    showToast(if (tr) "Hedef klasör açın" else "Open a destination folder first")
                    return
                }
                val remoteDest = joinRemotePath(destDir, cleanName)
                val uri = Uri.parse(intent.uriString)
                val capturedBaseUrl = state.effectiveEndpoint
                val capturedRemoteUrl = state.remoteEndpoint
                val capturedUsingRemote = state.usingRemoteRoute
                val capturedCaPem = state.caCertPem

                activeTransferJob.getAndSet(null)?.cancel()
                state = state.copy(
                    fileTransfer = FileTransferProgress(
                        active = true,
                        direction = "upload",
                        fileName = cleanName,
                        bytesDone = 0L,
                        totalBytes = 0L,
                        statusText = if (tr) "Yükleniyor..." else "Uploading..."
                    )
                )

                lateinit var uploadJob: Job
                uploadJob = MassPortalSession.appScope.launch {
                    try {
                        val finalSha = withContext(Dispatchers.IO) {
                            val sizeHint = runCatching {
                                var qSize = 0L
                                context.contentResolver.query(uri, arrayOf(OpenableColumns.SIZE), null, null, null)?.use { c ->
                                    val idx = c.getColumnIndex(OpenableColumns.SIZE)
                                    if (idx >= 0 && c.moveToFirst() && !c.isNull(idx)) {
                                        qSize = c.getLong(idx)
                                    }
                                }
                                if (qSize > 0L) qSize
                                else context.contentResolver.openAssetFileDescriptor(uri, "r")?.use { it.length } ?: 0L
                            }.getOrDefault(0L).coerceAtLeast(0L)

                            if (sizeHint > 0L) {
                                withContext(Dispatchers.Main) {
                                    if (activeTransferJob.get() == uploadJob) {
                                        state = state.copy(
                                            fileTransfer = state.fileTransfer.copy(totalBytes = sizeHint)
                                        )
                                    }
                                }
                            }

                            var activeBaseUrl = capturedBaseUrl
                            var switchedRemote = capturedUsingRemote
                            val chunkSize = if (capturedUsingRemote) 1_048_576 else 2_097_152
                            val retryDelaysMs = longArrayOf(600L, 1500L, 3000L, 5000L)

                            suspend fun uploadWithRetry(path: String, bytes: ByteArray, hdrs: Map<String, String>, canFailover: Boolean): ApiResponse {
                                var attempt = 0
                                while (true) {
                                    ensureActive()
                                    try {
                                        val res = MassApiClient.signedBinaryUpload(
                                            baseUrl = activeBaseUrl,
                                            path = path,
                                            caCertPem = capturedCaPem,
                                            bodyBytes = bytes,
                                            extraHeaders = hdrs
                                        )
                                        if ((res.statusCode == 429 || res.statusCode == 503) && attempt < retryDelaysMs.size) {
                                            delay(retryDelaysMs[attempt++])
                                            continue
                                        }
                                        return res
                                    } catch (e: IOException) {
                                        if (canFailover && !switchedRemote && capturedRemoteUrl.isNotBlank() &&
                                            MassApiClient.quickProbe(capturedRemoteUrl, capturedCaPem, 2500)
                                        ) {
                                            switchedRemote = true
                                            activeBaseUrl = capturedRemoteUrl
                                            withContext(Dispatchers.Main) {
                                                state = state.copy(usingRemoteRoute = true)
                                            }
                                            continue
                                        }
                                        if (attempt >= retryDelaysMs.size) throw e
                                        delay(retryDelaysMs[attempt++])
                                    }
                                }
                            }

                            val input = context.contentResolver.openInputStream(uri)
                                ?: throw IllegalStateException(if (tr) "Dosya açılamadı" else "Unable to read selected file")
                            val pathB64 = Base64.encodeToString(remoteDest.toByteArray(Charsets.UTF_8), Base64.NO_WRAP)
                            val uploadPath = "/v1/files/upload_chunk?node_id=" + URLEncoder.encode(targetNode, "UTF-8")
                            val fileDigest = MessageDigest.getInstance("SHA-256")
                            var offset = 0L
                            var completedSha = ""
                            var lastUiMs = 0L
                            input.use { stream ->
                                var cur = readChunkFull(stream, chunkSize)
                                if (cur.isEmpty()) {
                                    val chunkSha = MessageDigest.getInstance("SHA-256").digest(cur).joinToString("") { "%02x".format(it) }
                                    completedSha = chunkSha
                                    val res = uploadWithRetry(
                                        uploadPath,
                                        cur,
                                        mapOf(
                                            "X-MASS-Path-B64" to pathB64,
                                            "X-MASS-Offset" to "0",
                                            "X-MASS-Truncate" to "1",
                                            "X-MASS-Chunk-SHA256" to chunkSha,
                                            "X-MASS-Finalize" to "1",
                                            "X-MASS-Expected-SHA256" to chunkSha
                                        ),
                                        canFailover = true
                                    )
                                    if (res.statusCode !in 200..299) {
                                        throw IllegalStateException(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                                    }
                                } else {
                                    while (cur.isNotEmpty()) {
                                        ensureActive()
                                        val next = readChunkFull(stream, chunkSize)
                                        val isFinal = next.isEmpty()
                                        fileDigest.update(cur)
                                        val chunkSha = MessageDigest.getInstance("SHA-256").digest(cur).joinToString("") { "%02x".format(it) }
                                        val hdrs = mutableMapOf(
                                            "X-MASS-Path-B64" to pathB64,
                                            "X-MASS-Offset" to offset.toString(),
                                            "X-MASS-Truncate" to if (offset == 0L) "1" else "0",
                                            "X-MASS-Chunk-SHA256" to chunkSha
                                        )
                                        if (isFinal) {
                                            completedSha = fileDigest.digest().joinToString("") { "%02x".format(it) }
                                            hdrs["X-MASS-Finalize"] = "1"
                                            hdrs["X-MASS-Expected-SHA256"] = completedSha
                                        }
                                        val res = uploadWithRetry(uploadPath, cur, hdrs, canFailover = (offset == 0L))
                                        if (res.statusCode !in 200..299) {
                                            throw IllegalStateException(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                                        }
                                        offset += cur.size.toLong()
                                        val nowMs = System.currentTimeMillis()
                                        if (isFinal || nowMs - lastUiMs >= 120L) {
                                            lastUiMs = nowMs
                                            val doneSnap = offset
                                            val totalSnap = maxOf(sizeHint, offset)
                                            withContext(Dispatchers.Main) {
                                                if (activeTransferJob.get() == uploadJob) {
                                                    state = state.copy(
                                                        fileTransfer = state.fileTransfer.copy(
                                                            bytesDone = doneSnap,
                                                            totalBytes = totalSnap
                                                        )
                                                    )
                                                }
                                            }
                                        }
                                        cur = next
                                    }
                                }
                            }
                            offset to completedSha
                        }
                        if (activeTransferJob.get() == uploadJob) {
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "upload",
                                    fileName = cleanName,
                                    bytesDone = finalSha.first,
                                    totalBytes = finalSha.first,
                                    statusText = if (tr) "Yüklendi" else "Uploaded",
                                    sha256 = finalSha.second
                                )
                            )
                            showToast(if (tr) "Dosya doğrulandı: $cleanName" else "Upload verified: $cleanName")
                            dispatch(MassIntent.BrowseFiles(path = destDir, nodeId = targetNode))
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        if (activeTransferJob.get() == uploadJob) {
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "upload",
                                    fileName = cleanName,
                                    statusText = e.message ?: (if (tr) "Yükleme hatası" else "Upload failed"),
                                    isError = true
                                )
                            )
                            showToast(e.message ?: (if (tr) "Yükleme hatası" else "Upload failed"))
                        }
                    }
                }
                activeTransferJob.set(uploadJob)
            }

            is MassIntent.CancelFileTransfer -> {
                activeTransferJob.getAndSet(null)?.cancel()
                state = state.copy(
                    fileTransfer = state.fileTransfer.copy(
                        active = false,
                        statusText = if (tr) "İptal edildi" else "Cancelled",
                        isError = true
                    )
                )
            }

            is MassIntent.DownloadRemoteToUri -> {
                val targetNode = state.filesNodeId.ifBlank {
                    state.devices.firstOrNull { it.status != NodeStatus.Offline }?.id ?: state.selectedNodeId
                }
                if (targetNode.isBlank()) return
                val destUri = Uri.parse(intent.destUriString)
                val capturedBaseUrl = state.effectiveEndpoint
                val capturedRemoteUrl = state.remoteEndpoint
                val capturedUsingRemote = state.usingRemoteRoute
                val capturedCaPem = state.caCertPem
                activeTransferJob.getAndSet(null)?.cancel()
                state = state.copy(
                    fileTransfer = FileTransferProgress(
                        active = true,
                        direction = "download",
                        fileName = intent.fileName,
                        bytesDone = 0L,
                        totalBytes = intent.sizeHint,
                        statusText = if (tr) "İndiriliyor..." else "Downloading..."
                    )
                )
                lateinit var downloadJob: Job
                downloadJob = MassPortalSession.appScope.launch {
                    var completed = false
                    try {
                        val (bytesRead, shaHex) = withContext(Dispatchers.IO) {
                            val out = context.contentResolver.openOutputStream(destUri, "w")
                                ?: throw IllegalStateException(if (tr) "Hedef dosya açılamadı" else "Unable to open output stream")
                            var lastUiMs = 0L
                            var writtenTotal = 0L
                            var activeBaseUrl = capturedBaseUrl
                            var switchedRemote = capturedUsingRemote
                            val sharedDigest = MessageDigest.getInstance("SHA-256")
                            val retryDelaysMs = longArrayOf(600L, 1500L, 3000L)
                            out.use { os ->
                                var attempt = 0
                                while (true) {
                                    ensureActive()
                                    try {
                                        val (doneNow, _) = MassApiClient.downloadToStream(
                                            baseUrl = activeBaseUrl,
                                            nodeId = targetNode,
                                            remotePath = intent.remotePath,
                                            totalSizeHint = intent.sizeHint,
                                            caCertPem = capturedCaPem,
                                            outStream = os,
                                            onProgress = { done, total ->
                                                writtenTotal = done
                                                val nowMs = System.currentTimeMillis()
                                                if (nowMs - lastUiMs >= 120L || done >= total) {
                                                    lastUiMs = nowMs
                                                    MassPortalSession.appScope.launch {
                                                        if (activeTransferJob.get() == downloadJob && state.fileTransfer.active) {
                                                            state = state.copy(
                                                                fileTransfer = state.fileTransfer.copy(
                                                                    bytesDone = done,
                                                                    totalBytes = maxOf(total, done)
                                                                )
                                                            )
                                                        }
                                                    }
                                                }
                                            },
                                            resumeOffset = writtenTotal,
                                            sharedDigest = sharedDigest
                                        )
                                        writtenTotal = doneNow
                                        break
                                    } catch (e: IOException) {
                                        os.flush()
                                        if (writtenTotal == 0L && !switchedRemote && capturedRemoteUrl.isNotBlank() &&
                                            MassApiClient.quickProbe(capturedRemoteUrl, capturedCaPem, 2500)
                                        ) {
                                            switchedRemote = true
                                            activeBaseUrl = capturedRemoteUrl
                                            withContext(Dispatchers.Main) {
                                                state = state.copy(usingRemoteRoute = true)
                                            }
                                            continue
                                        }
                                        if (attempt >= retryDelaysMs.size) throw e
                                        delay(retryDelaysMs[attempt++])
                                    }
                                }
                            }
                            writtenTotal to sharedDigest.digest().joinToString("") { "%02x".format(it) }
                        }
                        completed = true
                        if (activeTransferJob.get() == downloadJob) {
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "download",
                                    fileName = intent.fileName,
                                    bytesDone = bytesRead,
                                    totalBytes = bytesRead,
                                    statusText = if (tr) "İndirildi" else "Downloaded",
                                    sha256 = shaHex
                                )
                            )
                            showToast(if (tr) "İndirme tamamlandı (SHA-256: ${shaHex.take(10)})" else "Downloaded (SHA-256: ${shaHex.take(10)})")
                        }
                    } catch (e: CancellationException) {
                        if (!completed) {
                            runCatching { DocumentsContract.deleteDocument(context.contentResolver, destUri) }
                        }
                        throw e
                    } catch (e: Throwable) {
                        if (!completed) {
                            runCatching { DocumentsContract.deleteDocument(context.contentResolver, destUri) }
                        }
                        if (activeTransferJob.get() == downloadJob) {
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "download",
                                    fileName = intent.fileName,
                                    statusText = e.message ?: (if (tr) "İndirme hatası" else "Download failed"),
                                    isError = true
                                )
                            )
                            showToast(e.message ?: (if (tr) "İndirme hatası" else "Download failed"))
                        }
                    }
                }
                activeTransferJob.set(downloadJob)
            }

            is MassIntent.TransferBetweenNodes -> {
                val fileName = intent.sourcePath.substringAfterLast('/').substringAfterLast('\\').ifBlank { intent.sourcePath }
                activeTransferJob.getAndSet(null)?.cancel()
                state = state.copy(
                    fileTransfer = FileTransferProgress(
                        active = true,
                        direction = "pc2pc",
                        fileName = fileName,
                        statusText = if (tr) "Cihazlar arası aktarım..." else "Node-to-node transfer..."
                    )
                )
                lateinit var pc2pcJob: Job
                pc2pcJob = MassPortalSession.appScope.launch {
                    try {
                        val payload = JSONObject().apply {
                            put("source_node_id", intent.sourceNodeId)
                            put("target_node_id", intent.targetNodeId)
                            put("source_path", intent.sourcePath)
                            put("target_path", intent.targetPath)
                        }.toString()
                        val res = signedWithFailover("/v1/files/transfer", "POST", payload)
                        if (activeTransferJob.get() != pc2pcJob) return@launch
                        if (res.statusCode in 200..299) {
                            val obj = JSONObject(res.body)
                            val sha = obj.optString("sha256", "")
                            val bytes = obj.optLong("bytes_transferred", 0L)
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "pc2pc",
                                    fileName = fileName,
                                    bytesDone = bytes,
                                    totalBytes = bytes,
                                    statusText = if (tr) "Aktarım doğrulandı" else "Transfer verified",
                                    sha256 = sha
                                )
                            )
                            showToast(if (tr) "PC arası aktarım tamamlandı" else "PC-to-PC transfer completed")
                            if (state.filesNodeId == intent.targetNodeId && state.filesCurrentPath.isNotBlank()) {
                                dispatch(MassIntent.BrowseFiles(path = state.filesCurrentPath, nodeId = intent.targetNodeId))
                            }
                        } else {
                            val err = parseErrorMsg(res.body, "HTTP ${res.statusCode}")
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "pc2pc",
                                    fileName = fileName,
                                    statusText = err,
                                    isError = true
                                )
                            )
                            showToast(err)
                        }
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        if (activeTransferJob.get() == pc2pcJob) {
                            state = state.copy(
                                fileTransfer = FileTransferProgress(
                                    active = false,
                                    direction = "pc2pc",
                                    fileName = fileName,
                                    statusText = e.message ?: "Transfer failed",
                                    isError = true
                                )
                            )
                            showToast(e.message ?: (if (tr) "Aktarım hatası" else "Transfer failed"))
                        }
                    }
                }
                activeTransferJob.set(pc2pcJob)
            }

            is MassIntent.WakeMasterWol -> {
                val apiHost = extractHostFromUrl(state.apiEndpoint)
                val fallbackNode = state.devices.firstOrNull {
                    it.macAddress.isNotBlank() && (apiHost.isNotBlank() && it.ipAddress == apiHost)
                } ?: state.devices.firstOrNull { it.macAddress.isNotBlank() }
                val targetMac = state.masterMacAddress.ifBlank { fallbackNode?.macAddress.orEmpty() }
                val targetIp = state.masterIpAddress.ifBlank { apiHost.ifBlank { fallbackNode?.ipAddress.orEmpty() } }

                if (targetMac.isBlank()) {
                    showToast(
                        if (tr) "Ana sunucu MAC adresi kayıtlı değil. Ayarlar'dan MAC girin."
                        else "Master MAC address is not saved. Enter it in Settings."
                    )
                    return
                }

                state = state.copy(masterWakePending = true)
                MassPortalSession.appScope.launch {
                    val localRes = MassApiClient.sendLocalWolMagicPacket(
                        macAddress = targetMac,
                        ipHint = targetIp,
                        context = context
                    )
                    if (localRes.sent) {
                        val msg = if (localRes.onWifi) {
                            if (tr) "Ana sunucu için Wi-Fi WoL gönderildi (${localRes.normalizedMac}, ${localRes.packetCount} paket)"
                            else "Master Wi-Fi WoL sent (${localRes.normalizedMac}, ${localRes.packetCount} packets)"
                        } else {
                            if (tr) "WoL gönderildi (${localRes.normalizedMac}) — yerel ağ için telefon Wi-Fi'a bağlı olmalı"
                            else "WoL sent (${localRes.normalizedMac}) — connect phone to local Wi-Fi"
                        }
                        showToast(msg)
                    } else {
                        state = state.copy(masterWakePending = false)
                        showToast(
                            if (tr) "Ana sunucuya WoL gönderilemedi (Wi-Fi / MAC kontrol edin)"
                            else "Failed to send Master WoL (check Wi-Fi / MAC)"
                        )
                        return@launch
                    }

                    // Master uyanana kadar arka planda 45 sn boyunca her 3 sn'de bir yokla
                    masterWakeWatchJob.getAndSet(null)?.cancel()
                    val watchJob = MassPortalSession.appScope.launch {
                        repeat(15) {
                            delay(3000L)
                            val reachable = MassApiClient.quickProbe(state.apiEndpoint, state.caCertPem, 1800) ||
                                (state.remoteEndpoint.isNotBlank() && MassApiClient.quickProbe(state.remoteEndpoint, state.caCertPem, 2200))
                            if (reachable) {
                                state = state.copy(masterWakePending = false)
                                showToast(if (tr) "Ana sunucu uyandı — yeniden bağlanılıyor" else "Master server is awake — reconnecting")
                                dispatch(MassIntent.CheckServerHealth)
                                dispatch(MassIntent.FetchDevices)
                                return@launch
                            }
                        }
                        state = state.copy(masterWakePending = false)
                    }
                    masterWakeWatchJob.set(watchJob)
                }
            }

            is MassIntent.WakeNodeWol -> {
                val dev = state.devices.find { it.id == intent.nodeId }
                val masterCurrentlyConnected = state.isConnected
                MassPortalSession.appScope.launch {
                    val localRes = if (dev != null && dev.macAddress.isNotBlank()) {
                        MassApiClient.sendLocalWolMagicPacket(dev.macAddress, dev.ipAddress, context)
                    } else null

                    // Master kapalıyken zaman aşımını beklemeden UI kilidini önle
                    if (!masterCurrentlyConnected) {
                        if (localRes != null && localRes.sent) {
                            val msg = if (localRes.onWifi) {
                                if (tr) "Doğrudan Wi-Fi WoL gönderildi (${localRes.normalizedMac}, ${localRes.packetCount} paket)"
                                else "Direct Wi-Fi WoL sent (${localRes.normalizedMac}, ${localRes.packetCount} packets)"
                            } else {
                                if (tr) "WoL gönderildi (${localRes.normalizedMac}) — telefonun yerel Wi-Fi'da olduğundan emin olun"
                                else "WoL sent (${localRes.normalizedMac}) — ensure phone is on local Wi-Fi"
                            }
                            showToast(msg)
                            // Uyandırılan cihaz Master PC olabilir — arka planda bağlantı yokla
                            masterWakeWatchJob.getAndSet(null)?.cancel()
                            val watchJob = MassPortalSession.appScope.launch {
                                repeat(12) {
                                    delay(3000L)
                                    if (MassApiClient.quickProbe(state.apiEndpoint, state.caCertPem, 1800)) {
                                        dispatch(MassIntent.CheckServerHealth)
                                        dispatch(MassIntent.FetchDevices)
                                        return@launch
                                    }
                                }
                            }
                            masterWakeWatchJob.set(watchJob)
                        } else {
                            showToast(
                                if (tr) "WoL gönderilemedi (Master kapalı — geçerli MAC ve Wi-Fi gerekli)"
                                else "Wake-on-LAN failed (Master offline — valid MAC and Wi-Fi required)"
                            )
                        }
                        return@launch
                    }

                    val masterRes = runCatching {
                        val payload = JSONObject().apply {
                            put("node_id", intent.nodeId)
                            if (dev != null && dev.macAddress.isNotBlank()) {
                                put("mac_address", dev.macAddress)
                            }
                        }.toString()
                        signedWithFailover("/v1/nodes/wol", "POST", payload)
                    }.getOrNull()
                    if (masterRes != null && masterRes.statusCode in 200..299) {
                        val mac = runCatching { JSONObject(masterRes.body).optString("mac_address", "") }
                            .getOrDefault("").ifBlank { dev?.macAddress.orEmpty() }
                        showToast(if (tr) "Wake-on-LAN paketi gönderildi ($mac)" else "Wake-on-LAN magic packet sent ($mac)")
                    } else if (localRes != null && localRes.sent) {
                        showToast(
                            if (tr) "Doğrudan Wi-Fi WoL gönderildi (${localRes.normalizedMac}, ${localRes.packetCount} paket)"
                            else "Direct Wi-Fi WoL sent (${localRes.normalizedMac}, ${localRes.packetCount} packets)"
                        )
                    } else if (masterRes != null) {
                        showToast(parseErrorMsg(masterRes.body, "HTTP ${masterRes.statusCode}"))
                    } else {
                        showToast(if (tr) "WoL gönderilemedi (Master kapalı ve geçerli MAC yok)" else "Wake-on-LAN failed (Master offline / no valid MAC)")
                    }
                }
            }

            is MassIntent.DeleteNode -> {
                MassPortalSession.appScope.launch {
                    val res = runCatching {
                        val payload = JSONObject().apply { put("node_id", intent.nodeId) }.toString()
                        signedWithFailover("/v1/nodes/delete", "POST", payload)
                    }.getOrNull()
                    val deletedOnServer = res != null && res.statusCode in 200..299
                    val missingOnServer = res != null && res.statusCode == 404
                    if (deletedOnServer || missingOnServer) {
                        val remaining = state.devices.filterNot { it.id == intent.nodeId }
                        PortalPrefs.saveCachedNodes(context, serializeNodesForCache(remaining))
                        if (desktopNodeId == intent.nodeId) desktopNodeId = null
                        val nextFirst = remaining.firstOrNull { it.status != NodeStatus.Offline }?.id
                            ?: remaining.firstOrNull()?.id ?: ""
                        state = state.copy(
                            devices = remaining,
                            cpuHistory = state.cpuHistory - intent.nodeId,
                            gpuHistory = state.gpuHistory - intent.nodeId,
                            selectedNodeId = if (state.selectedNodeId == intent.nodeId) nextFirst else state.selectedNodeId,
                            filesNodeId = if (state.filesNodeId == intent.nodeId) nextFirst else state.filesNodeId,
                            selectedAiScopeNodeId = if (state.selectedAiScopeNodeId == intent.nodeId) null else state.selectedAiScopeNodeId
                        )
                        showToast(if (tr) "Cihaz silindi" else "Device removed")
                        if (deletedOnServer) dispatch(MassIntent.FetchDevices)
                    } else if (res != null) {
                        showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                    } else {
                        showToast(if (tr) "Sunucuya ulaşılamadı, cihaz silinemedi" else "Server unreachable, failed to remove device")
                    }
                }
            }

            is MassIntent.ControlNodePower -> {
                MassPortalSession.appScope.launch {
                    runCatching {
                        val payload = JSONObject().apply {
                            put("node_id", intent.nodeId)
                            put("mode", intent.mode)
                        }.toString()
                        val res = signedWithFailover(
                            path = "/v1/nodes/power",
                            method = "POST",
                            jsonBody = payload,
                            cmdSigner = { nonce ->
                                MassKeystoreManager.signCommandAuthorityBase64(
                                    intent.nodeId,
                                    "power.control",
                                    nonce
                                )
                            }
                        )
                        if (res.statusCode in 200..299) {
                            showToast(if (tr) "Güç komutu gönderildi: ${intent.mode}" else "Power command sent: ${intent.mode}")
                            dispatch(MassIntent.FetchDevices)
                        } else {
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        showToast(e.message ?: (if (tr) "Güç komutu hatası" else "Power control error"))
                    }
                }
            }

            is MassIntent.FetchAuditLogs -> {
                state = state.copy(auditLogsLoading = true)
                MassPortalSession.appScope.launch {
                    runCatching {
                        val res = signedWithFailover("/v1/audit/logs?limit=${intent.limit}", "GET")
                        if (res.statusCode in 200..299) {
                            state = state.copy(
                                auditLogs = parseAuditLogsResponse(res.body),
                                auditLogsLoading = false
                            )
                        } else {
                            state = state.copy(auditLogsLoading = false)
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        state = state.copy(auditLogsLoading = false)
                        showToast(e.message ?: (if (tr) "Denetim kayıtları alınamadı" else "Failed to load audit logs"))
                    }
                }
            }

            is MassIntent.FetchFleetStatus -> {
                if (!state.isDevicePaired) return
                if (!fetchFleetInFlight.compareAndSet(false, true)) return
                MassPortalSession.appScope.launch {
                    try {
                        runCatching {
                            val res = signedWithFailover("/v1/fleet/status", "GET")
                            if (res.statusCode in 200..299) {
                                val obj = JSONObject(res.body)
                                val nowEp = obj.optLong("now_epoch", System.currentTimeMillis() / 1000L)
                                val ppArr = obj.optJSONArray("pending_power") ?: JSONArray()
                                val ppList = buildList {
                                    for (i in 0 until ppArr.length()) {
                                        val o = ppArr.optJSONObject(i) ?: continue
                                        add(
                                            PendingPowerItem(
                                                id = o.optLong("id", 0L),
                                                nodeId = o.optString("node_id", ""),
                                                mode = o.optString("mode", "shutdown"),
                                                executeAtEpoch = o.optLong("execute_at_epoch", o.optLong("execute_at", 0L)),
                                                approvedBy = o.optString("approved_by", ""),
                                                status = o.optString("status", "scheduled")
                                            )
                                        )
                                    }
                                }
                                val alArr = obj.optJSONArray("alerts") ?: JSONArray()
                                val alList = buildList {
                                    for (i in 0 until alArr.length()) {
                                        val o = alArr.optJSONObject(i) ?: continue
                                        add(
                                            FleetAlertItem(
                                                id = o.optLong("id", 0L),
                                                nodeId = o.optString("node_id", ""),
                                                severity = o.optString("severity", "warn"),
                                                metric = o.optString("metric", ""),
                                                message = o.optString("message", ""),
                                                createdAt = o.optString("created_at", "")
                                            )
                                        )
                                    }
                                }
                                state = state.copy(
                                    pendingPowerActions = ppList,
                                    fleetAlerts = alList,
                                    serverNowEpoch = nowEp
                                )
                            }
                        }
                    } finally {
                        fetchFleetInFlight.set(false)
                    }
                }
            }

            is MassIntent.CancelPendingPower -> {
                MassPortalSession.appScope.launch {
                    runCatching {
                        val payload = JSONObject().apply {
                            put("id", intent.id)
                            put("node_id", intent.nodeId)
                        }.toString()
                        val res = signedWithFailover("/v1/fleet/pending-power/cancel", "POST", jsonBody = payload)
                        if (res.statusCode in 200..299) {
                            showToast(if (tr) "Zamanlı güç işlemi iptal edildi: ${intent.nodeId}" else "Scheduled power cancelled: ${intent.nodeId}")
                            dispatch(MassIntent.FetchFleetStatus)
                        } else {
                            showToast(parseErrorMsg(res.body, "HTTP ${res.statusCode}"))
                        }
                    }.onFailure { e ->
                        showToast(e.message ?: (if (tr) "İptal hatası" else "Cancel failed"))
                    }
                }
            }
        }
    }

    LaunchedEffect(Unit) {
        if (state.isDevicePaired) {
            state = state.copy(currentScreen = Screen.Dashboard)
            dispatch(MassIntent.CheckServerHealth)
            dispatch(MassIntent.FetchDevices)
            dispatch(MassIntent.ScanLocalAiModels)
            dispatch(MassIntent.FetchPortalSettings)
            dispatch(MassIntent.FetchPendingApprovals)
            dispatch(MassIntent.FetchFleetStatus)
        }
    }

    LaunchedEffect(state.currentScreen, state.isDevicePaired) {
        if (!state.isDevicePaired) return@LaunchedEffect
        when (state.currentScreen) {
            Screen.Settings -> dispatch(MassIntent.FetchPortalSettings)
            Screen.Files -> {
                if (state.filesCurrentPath.isBlank() && state.filesRoots.isEmpty() && !state.filesLoading) {
                    dispatch(MassIntent.BrowseFiles())
                }
            }
            Screen.SsaAgent -> {
                dispatch(MassIntent.FetchPortalSettings)
                dispatch(MassIntent.FetchPendingApprovals)
                if (state.localAiModels.isEmpty()) {
                    dispatch(MassIntent.ScanLocalAiModels)
                }
            }
            else -> Unit
        }
    }

    // Uyarlamalı canlı telemetri döngüsü (LAN 3 sn / Tünel 6.5 sn) ve arka planda Wi-Fi dönüş kontrolü (30 sn)
    LaunchedEffect(state.isDevicePaired, state.currentScreen) {
        if (!state.isDevicePaired) return@LaunchedEffect
        var tick = 0
        while (isActive) {
            delay(if (state.usingRemoteRoute) 6500L else 3000L)
            tick++
            val nowMs = System.currentTimeMillis()
            if (state.usingRemoteRoute && nowMs - lastLanProbeMs.get() >= 30_000L && lanProbeInFlight.compareAndSet(false, true)) {
                lastLanProbeMs.set(nowMs)
                MassPortalSession.appScope.launch(Dispatchers.IO) {
                    try {
                        if (MassApiClient.quickProbe(state.apiEndpoint, state.caCertPem, 1200)) {
                            state = state.copy(usingRemoteRoute = false)
                        }
                    } finally {
                        lanProbeInFlight.set(false)
                    }
                }
            }
            if (state.currentScreen == Screen.Dashboard) {
                dispatch(MassIntent.FetchDevices)
                val fleetEvery = if (state.usingRemoteRoute) 3 else 4
                if (tick % fleetEvery == 0) {
                    dispatch(MassIntent.FetchFleetStatus)
                }
            }
        }
    }

    if (desktopNodeId != null) {
        DesktopRemoteDialog(
            nodeId = desktopNodeId!!,
            state = state,
            onSendInput = { inputQueue.trySend(it) },
            onDismiss = { desktopNodeId = null }
        )
    }

    if (showGuide) {
        PortalGuideDialog(onDismiss = { showGuide = false })
    }

    val showChrome = state.currentScreen != Screen.Welcome && state.currentScreen != Screen.PrivacyPolicy

    Scaffold(
        containerColor = PortalPalette.Background,
        snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
        topBar = {
            if (showChrome) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .background(PortalPalette.Background)
                        .statusBarsPadding()
                        .padding(horizontal = 16.dp, vertical = 10.dp)
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = "MAST MESH",
                            style = PortalTypography.brandTitle,
                            color = PortalPalette.TextPrimary
                        )
                        Text(
                            text = "${stringResource(R.string.mass_version_short)} · ${if (state.usingRemoteRoute) "TUNNEL" else "LAN"}",
                            style = PortalTypography.monoCaption,
                            color = PortalPalette.TextSecondary
                        )
                    }
                    AnimatedVisibility(
                        visible = state.isBusy || state.filesLoading || state.ssaThinkingStartMs != null || state.inFlightApprovalIds.isNotEmpty(),
                        enter = fadeIn(),
                        exit = fadeOut()
                    ) {
                        MassRippleLoader(modifier = Modifier.padding(top = 6.dp))
                    }
                }
            }
        },
        bottomBar = {
            if (showChrome) {
                FlatMatteBottomBar(
                    current = state.currentScreen,
                    pendingApprovalCount = state.pendingSsaActions.size,
                    onSelect = { dispatch(MassIntent.Navigate(it)) }
                )
            }
        }
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .background(PortalPalette.Background)
        ) {
            when (state.currentScreen) {
                Screen.Welcome -> WelcomeScreen(
                    state = state,
                    onContinue = {
                        dispatch(MassIntent.Navigate(Screen.Dashboard))
                        dispatch(MassIntent.CheckServerHealth)
                        dispatch(MassIntent.FetchDevices)
                    },
                    onOpenSettings = { dispatch(MassIntent.Navigate(Screen.Settings)) },
                    onOpenPrivacy = { dispatch(MassIntent.Navigate(Screen.PrivacyPolicy)) }
                )
                Screen.Dashboard -> DashboardScreen(
                    state = state,
                    onIntent = ::dispatch,
                    onOpenDesktop = { desktopNodeId = it },
                    onOpenGuide = { showGuide = true }
                )
                Screen.Files -> FilesScreen(state = state, onIntent = ::dispatch)
                Screen.Console -> ConsoleScreen(state = state, onIntent = ::dispatch)
                Screen.SsaAgent -> SsaScreen(state = state, onIntent = ::dispatch)
                Screen.Settings -> SettingsScreen(
                    state = state,
                    onIntent = ::dispatch,
                    onOpenGuide = { showGuide = true }
                )
                Screen.PrivacyPolicy -> PrivacyPolicyScreen(
                    onBack = { dispatch(MassIntent.Navigate(if (state.isDevicePaired) Screen.Settings else Screen.Welcome)) }
                )
            }
        }
    }
}

@Composable
private fun FlatMatteBottomBar(
    current: Screen,
    pendingApprovalCount: Int = 0,
    onSelect: (Screen) -> Unit
) {
    val tr = isTurkish()
    val haptic = LocalHapticFeedback.current
    val tabs = remember(tr, pendingApprovalCount) {
        val siLabel = if (pendingApprovalCount > 0) "SI Mesh ($pendingApprovalCount)" else "SI Mesh"
        listOf(
            Screen.Dashboard to (if (tr) "Filo" else "Fleet"),
            Screen.Files to (if (tr) "Dosya" else "Files"),
            Screen.Console to (if (tr) "Terminal" else "Console"),
            Screen.SsaAgent to siLabel,
            Screen.Settings to (if (tr) "Ayarlar" else "Settings")
        )
    }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .background(PortalPalette.SurfaceCard)
            .navigationBarsPadding()
    ) {
        HorizontalDivider(thickness = 0.5.dp, color = PortalPalette.Hairline)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(56.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            tabs.forEach { (screen, label) ->
                val selected = current == screen
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clickable {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onSelect(screen)
                        },
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.SpaceBetween
                ) {
                    Box(
                        modifier = Modifier
                            .width(28.dp)
                            .height(2.dp)
                            .background(if (selected) PortalPalette.Accent else PortalPalette.SurfaceCard)
                    )
                    Text(
                        text = label,
                        style = PortalTypography.monoMetric,
                        color = if (selected) PortalPalette.TextPrimary else PortalPalette.TextSecondary
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                }
            }
        }
    }
}

private fun archiveActiveSsaChat(cur: MassPortalState): List<SsaChatThread> {
    if (cur.localAiMessages.isEmpty()) return cur.ssaChats
    val title = cur.localAiMessages.firstOrNull { it.isFromUser }?.text
        ?.trim()?.replace('\n', ' ')?.take(36)?.ifBlank { "Sohbet" } ?: "Sohbet"
    val entry = SsaChatThread(
        id = cur.activeSsaChatId,
        title = title,
        sessionId = cur.ssaSessionId,
        messages = cur.localAiMessages,
        updatedAtMs = System.currentTimeMillis()
    )
    return (listOf(entry) + cur.ssaChats.filterNot { it.id == entry.id }).take(20)
}

private fun serializeNodesForCache(nodes: List<DeviceInfo>): String {
    val arr = JSONArray()
    nodes.forEach { d ->
        arr.put(
            JSONObject().apply {
                put("node_id", d.id)
                put("hostname", d.hostname)
                put("ip", d.ipAddress)
                put("role", d.role)
                put("status", "offline")
                put("mac_address", d.macAddress)
                put("last_seen", d.lastSync)
            }
        )
    }
    return JSONObject().put("nodes", arr).toString()
}

private fun sanitizeLiveSsaAnswer(raw: String): String {
    var out = raw
        .replace(Regex("""(?is)<mass_action>.*?</mass_action>"""), "")
        .replace(Regex("""(?is)<tool_call>.*?</tool_call>"""), "")
        .replace(Regex("""(?is)<function_call>.*?</function_call>"""), "")
    for (openTag in listOf("<mass_action", "<tool_call", "<function_call")) {
        val idx = out.lastIndexOf(openTag, ignoreCase = true)
        if (idx >= 0) out = out.substring(0, idx)
    }
    return out.trim()
}

private fun joinRemotePath(baseDir: String, name: String): String {
    if (baseDir == "/") return "/$name"
    val cleanBase = baseDir.trimEnd('/', '\\')
    val sep = if (baseDir.contains('\\')) '\\' else '/'
    return if (cleanBase.isEmpty()) name else "$cleanBase$sep$name"
}

private fun readChunkFull(stream: java.io.InputStream, maxBytes: Int): ByteArray {
    val buf = ByteArray(maxBytes)
    var total = 0
    while (total < maxBytes) {
        val n = stream.read(buf, total, maxBytes - total)
        if (n <= 0) break
        total += n
    }
    return if (total == maxBytes) buf else buf.copyOf(total)
}

private fun postMassAlertNotification(context: Context, notifId: Int, title: String, message: String) {
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
        val granted = ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.POST_NOTIFICATIONS
        ) == PackageManager.PERMISSION_GRANTED
        if (!granted) return
    }
    val nm = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
        val ch = NotificationChannel("mass_alerts", "Mast Operation Mesh Alerts", NotificationManager.IMPORTANCE_HIGH)
        nm.createNotificationChannel(ch)
    }
    val n = NotificationCompat.Builder(context, "mass_alerts")
        .setSmallIcon(android.R.drawable.stat_notify_error)
        .setContentTitle(title)
        .setContentText(message)
        .setStyle(NotificationCompat.BigTextStyle().bigText(message))
        .setPriority(NotificationCompat.PRIORITY_HIGH)
        .setAutoCancel(true)
        .build()
    nm.notify(notifId, n)
}
