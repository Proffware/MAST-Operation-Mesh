package com.mass_solutions.mass.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.mass_solutions.mass.R
import com.mass_solutions.mass.security.MassE2eCrypto
import com.mass_solutions.mass.state.MassIntent
import com.mass_solutions.mass.state.MassPortalState
import com.mass_solutions.mass.state.Screen
import com.mass_solutions.mass.theme.MatteButton
import com.mass_solutions.mass.theme.MatteCard
import com.mass_solutions.mass.theme.PortalPalette
import com.mass_solutions.mass.theme.PortalTypography

@Composable
fun WelcomeScreen(
    state: MassPortalState,
    onContinue: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenPrivacy: () -> Unit
) {
    val tr = isTurkish()
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(PortalPalette.Background)
            .padding(horizontal = 24.dp),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp),
            modifier = Modifier.fillMaxWidth()
        ) {
            Text(
                text = "MAST",
                style = PortalTypography.heroBrand,
                color = PortalPalette.TextPrimary
            )
            Text(
                text = if (tr) "Mast Operation Mesh V7 · Filo Operasyonları, SI Mesh & Uzak Masaüstü"
                else "Mast Operation Mesh V7 · Fleet Operations, SI Mesh & Remote Desktop",
                style = PortalTypography.bodyThin,
                color = PortalPalette.TextSecondary,
                textAlign = TextAlign.Center
            )

            Spacer(modifier = Modifier.height(12.dp))

            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = if (state.isDevicePaired) {
                        if (tr) "Eşleştirilmiş Cihaz Hazır" else "Paired Device Ready"
                    } else {
                        if (tr) "İlk Kurulum Gerekli" else "Initial Pairing Required"
                    },
                    style = PortalTypography.nodeTitle,
                    color = PortalPalette.TextPrimary
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = state.effectiveEndpoint,
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.TextSecondary
                )
                Spacer(modifier = Modifier.height(14.dp))
                MatteButton(
                    onClick = if (state.isDevicePaired) onContinue else onOpenSettings,
                    containerColor = PortalPalette.Accent,
                    contentColor = PortalPalette.Background,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = if (state.isDevicePaired) {
                            if (tr) "Ağa Gir" else "Enter Mesh"
                        } else {
                            if (tr) "Sunucuyu Eşleştir" else "Pair Server"
                        },
                        style = PortalTypography.monoMetric
                    )
                }
            }

            Text(
                text = if (tr) "Gizlilik & Güvenlik Politikası" else "Privacy & Security Policy",
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary,
                modifier = Modifier
                    .clickable(onClick = onOpenPrivacy)
                    .padding(8.dp)
            )
        }
    }
}

@Composable
fun SettingsScreen(
    state: MassPortalState,
    onIntent: (MassIntent) -> Unit,
    onOpenGuide: () -> Unit
) {
    val tr = isTurkish()
    var lanInput by remember(state.apiEndpoint) { mutableStateOf(state.apiEndpoint) }
    var remoteInput by remember(state.remoteEndpoint) { mutableStateOf(state.remoteEndpoint) }
    var cfIdInput by remember(state.cfAccessClientId) { mutableStateOf(state.cfAccessClientId) }
    var cfSecretInput by remember(state.cfAccessClientSecret) { mutableStateOf(state.cfAccessClientSecret) }
    var masterMacInput by remember(state.masterMacAddress) { mutableStateOf(state.masterMacAddress) }
    var caInput by remember(state.caCertPem) { mutableStateOf(state.caCertPem) }
    var pairCode by remember { mutableStateOf("") }
    var expectedCaFp by remember { mutableStateOf("") }
    var showAuditDialog by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 12.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = if (tr) "Ayarlar & Güvenlik" else "Settings & Security",
            style = PortalTypography.pageTitle,
            color = PortalPalette.TextPrimary
        )

        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (tr) "SUNUCU BAĞLANTISI" else "SERVER CONNECTION",
                style = PortalTypography.sectionOverline,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(10.dp))

            OutlinedTextField(
                value = lanInput,
                onValueChange = { lanInput = it },
                label = { Text(if (tr) "Yerel LAN Adresi (HTTPS)" else "Local LAN URL (HTTPS)", style = PortalTypography.monoCaption) },
                singleLine = true,
                textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(8.dp))

            OutlinedTextField(
                value = remoteInput,
                onValueChange = { remoteInput = it },
                label = { Text(if (tr) "4G/5G · VPN / Tünel HTTPS (Otomatik Geçiş)" else "4G/5G · VPN / Tunnel HTTPS (Auto Failover)", style = PortalTypography.monoCaption) },
                singleLine = true,
                textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(8.dp))

            OutlinedTextField(
                value = cfIdInput,
                onValueChange = { cfIdInput = it },
                label = { Text(if (tr) "Cloudflare Access Client ID (Opsiyonel)" else "Cloudflare Access Client ID (Optional)", style = PortalTypography.monoCaption) },
                singleLine = true,
                textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )

            Spacer(modifier = Modifier.height(8.dp))

            OutlinedTextField(
                value = cfSecretInput,
                onValueChange = { cfSecretInput = it },
                label = { Text(if (tr) "Cloudflare Access Client Secret (Opsiyonel)" else "Cloudflare Access Client Secret (Optional)", style = PortalTypography.monoCaption) },
                singleLine = true,
                visualTransformation = PasswordVisualTransformation(),
                textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )

            if (!state.endpointError.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = state.endpointError,
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.StatusOffline
                )
            }

            Spacer(modifier = Modifier.height(10.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MatteButton(
                    onClick = {
                        onIntent(MassIntent.UpdateEndpoint(lanInput))
                        onIntent(MassIntent.UpdateRemoteEndpoint(remoteInput))
                        onIntent(MassIntent.UpdateCfAccessCredentials(cfIdInput, cfSecretInput))
                        onIntent(MassIntent.CheckServerHealth)
                    },
                    containerColor = PortalPalette.Accent,
                    contentColor = PortalPalette.Background,
                    modifier = Modifier.weight(1f)
                ) {
                    Text(text = if (tr) "Kaydet & Test Et" else "Save & Test", style = PortalTypography.monoMetric)
                }
            }
        }

        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (tr) "ANA SUNUCU WAKE-ON-LAN (MASTER WOL)" else "MASTER SERVER WAKE-ON-LAN",
                style = PortalTypography.sectionOverline,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = if (tr) {
                    "Ana sunucu bağlandığında Ethernet MAC adresi otomatik kaydedilir. Sunucu kapandığında Android telefonunuz aynı Wi-Fi ağından doğrudan Magic Packet göndererek Ana Sunucuyu uyandırabilir."
                } else {
                    "Master Ethernet MAC is captured automatically on connect. When Master is offline, Android broadcasts a direct Wi-Fi Magic Packet to wake it."
                },
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary
            )
            if (state.masterHostname.isNotBlank() || state.masterIpAddress.isNotBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = listOf(state.masterHostname, state.masterIpAddress).filter { it.isNotBlank() }.joinToString(" · "),
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.Accent
                )
            }
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = masterMacInput,
                onValueChange = { if (it.length <= 24) masterMacInput = it.uppercase() },
                label = { Text(if (tr) "Ana Sunucu MAC Adresi (AA:BB:CC:DD:EE:FF)" else "Master MAC Address (AA:BB:CC:DD:EE:FF)", style = PortalTypography.monoCaption) },
                placeholder = { Text("AA:BB:CC:DD:EE:FF", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary) },
                singleLine = true,
                textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                MatteButton(
                    onClick = { onIntent(MassIntent.UpdateMasterMac(masterMacInput)) },
                    containerColor = PortalPalette.SurfaceElevated,
                    contentColor = PortalPalette.TextPrimary
                ) {
                    Text(text = if (tr) "MAC Kaydet" else "Save MAC", style = PortalTypography.monoMetric)
                }
                MatteButton(
                    onClick = {
                        if (masterMacInput.isNotBlank() && masterMacInput != state.masterMacAddress) {
                            onIntent(MassIntent.UpdateMasterMac(masterMacInput))
                        }
                        onIntent(MassIntent.WakeMasterWol)
                    },
                    enabled = masterMacInput.isNotBlank() || state.masterMacAddress.isNotBlank(),
                    containerColor = PortalPalette.AccentSoft,
                    contentColor = PortalPalette.Accent,
                    modifier = Modifier.weight(1f)
                ) {
                    Text(
                        text = if (state.masterWakePending) {
                            if (tr) "Uyanması Bekleniyor..." else "Waiting to Wake..."
                        } else {
                            if (tr) "Ana Sunucuyu Uyandır" else "Wake Master"
                        },
                        style = PortalTypography.monoMetric
                    )
                }
            }
        }

        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (tr) "DONANIM EŞLEŞTİRME (ECDSA P-256)" else "HARDWARE PAIRING (ECDSA P-256)",
                style = PortalTypography.sectionOverline,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = if (state.isDevicePaired) {
                    if (tr) "Durum: Eşleştirildi (AGPLv3 · Çevrimdışı mTLS)" else "Status: Paired (AGPLv3 · Offline mTLS)"
                } else {
                    if (tr) "Sunucu terminalindeki 6 haneli eşleştirme kodunu girin."
                    else "Enter the 6-digit pairing code shown on your server."
                },
                style = PortalTypography.bodyThin,
                color = if (state.isDevicePaired) PortalPalette.StatusOnline else PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = (if (tr) "Aktif hedef" else "Active target") +
                    " [${if (state.usingRemoteRoute && state.remoteEndpoint.isNotBlank()) "REMOTE" else "LAN"}]: ${state.effectiveEndpoint}",
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = pairCode,
                    onValueChange = { if (it.length <= 12) pairCode = it.uppercase() },
                    placeholder = { Text("6-DIGIT CODE", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary) },
                    singleLine = true,
                    textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                    shape = RoundedCornerShape(10.dp),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = PortalPalette.Accent,
                        unfocusedBorderColor = PortalPalette.Hairline,
                        focusedContainerColor = PortalPalette.Background,
                        unfocusedContainerColor = PortalPalette.Background
                    ),
                    modifier = Modifier.weight(1f)
                )
                MatteButton(
                    onClick = {
                        val code = pairCode.trim()
                        if (code.isNotEmpty()) {
                            val fp = expectedCaFp.trim()
                            pairCode = ""
                            onIntent(MassIntent.PairDevice(code, fp))
                        }
                    },
                    enabled = pairCode.isNotBlank(),
                    containerColor = PortalPalette.AccentSoft,
                    contentColor = PortalPalette.Accent
                ) {
                    Text(text = if (tr) "Eşleştir" else "Pair", style = PortalTypography.monoMetric)
                }
            }

            Spacer(modifier = Modifier.height(8.dp))
            OutlinedTextField(
                value = expectedCaFp,
                onValueChange = { if (it.length <= 96) expectedCaFp = it.uppercase() },
                label = {
                    Text(
                        if (tr) "Master CA SHA-256 Parmak İzi (LAN MITM Koruması)"
                        else "Master CA SHA-256 Fingerprint (LAN MITM Protection)",
                        style = PortalTypography.monoCaption
                    )
                },
                placeholder = { Text("AA:BB:CC:... (mass-cli device pair-code)", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary) },
                singleLine = true,
                textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )

            if (state.isDevicePaired) {
                Spacer(modifier = Modifier.height(10.dp))
                MatteButton(
                    onClick = { onIntent(MassIntent.ResetLocalPairing) },
                    containerColor = PortalPalette.SurfaceElevated,
                    contentColor = PortalPalette.StatusOffline,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(text = if (tr) "Yerel Eşleştirmeyi Sıfırla" else "Reset Local Pairing", style = PortalTypography.monoMetric)
                }
            }
        }

        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (tr) "YAPAY ZEKA ERİŞİM POLİTİKASI" else "AI ACCESS POLICY",
                style = PortalTypography.sectionOverline,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(
                    modifier = Modifier
                        .weight(1f)
                        .padding(end = 12.dp)
                ) {
                    Text(
                        text = if (tr) "Tam Erişim" else "Full Access",
                        style = PortalTypography.nodeTitle,
                        color = PortalPalette.TextPrimary
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = if (state.fullAccessEnabled) {
                            if (tr) "AI ajanı (SI) pencere, dosya, süreç ve kabuk komutlarını ek onay sormadan doğrudan yürütür."
                            else "AI agent (SI) executes window, file, process, and shell actions directly without approval."
                        } else {
                            if (tr) "Kısıtlı mod (varsayılan): AI ajanı her eylem öncesinde onayınızı ister."
                            else "Restricted mode (default): AI agent requests approval before every action."
                        },
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary
                    )
                }
                Switch(
                    checked = state.fullAccessEnabled,
                    enabled = !state.fullAccessSyncing,
                    onCheckedChange = { onIntent(MassIntent.ToggleFullAccess(it)) },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = PortalPalette.Background,
                        checkedTrackColor = PortalPalette.StatusDegraded
                    )
                )
            }

            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                val statusText = when {
                    state.fullAccessSyncing -> if (tr) "Sunucuyla senkronize ediliyor..." else "Syncing with server..."
                    state.fullAccessEnabled -> if (tr) "Aktif Politika: Tam Erişim" else "Active Policy: Full Access"
                    else -> if (tr) "Aktif Politika: Kısıtlı Mod" else "Active Policy: Restricted Mode"
                }
                val statusColor = when {
                    state.fullAccessSyncing -> PortalPalette.Accent
                    state.fullAccessEnabled -> PortalPalette.StatusDegraded
                    else -> PortalPalette.StatusOnline
                }
                Text(
                    text = statusText,
                    style = PortalTypography.monoCaption,
                    color = statusColor
                )
                Text(
                    text = if (tr) "Senkronize Et" else "Sync",
                    style = PortalTypography.monoCaption,
                    color = if (state.fullAccessSyncing) PortalPalette.TextSecondary else PortalPalette.Accent,
                    modifier = Modifier
                        .clickable(enabled = !state.fullAccessSyncing) {
                            onIntent(MassIntent.FetchPortalSettings)
                        }
                        .padding(horizontal = 4.dp, vertical = 2.dp)
                )
            }

            if (!state.fullAccessError.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = state.fullAccessError,
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.StatusOffline
                )
            }
        }

        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = if (tr) "Salt Okunur Güvenli Mod" else "Read-Only Safe Mode",
                        style = PortalTypography.nodeTitle,
                        color = PortalPalette.TextPrimary
                    )
                    Text(
                        text = if (tr) "Terminal komut yürütmeyi geçici olarak kilitler."
                        else "Temporarily blocks remote terminal execution.",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary
                    )
                }
                Switch(
                    checked = state.safeModeEnabled,
                    onCheckedChange = { onIntent(MassIntent.ToggleSafeMode(it)) },
                    colors = SwitchDefaults.colors(
                        checkedThumbColor = PortalPalette.Background,
                        checkedTrackColor = PortalPalette.Accent
                    )
                )
            }

            Spacer(modifier = Modifier.height(12.dp))

            OutlinedTextField(
                value = caInput,
                onValueChange = { caInput = it },
                label = { Text(if (tr) "Özel CA Sertifikası (PEM, isteğe bağlı)" else "Custom CA Certificate (PEM, optional)", style = PortalTypography.monoCaption) },
                minLines = 2,
                maxLines = 4,
                textStyle = PortalTypography.monoCaption.copy(color = PortalPalette.TextPrimary),
                shape = RoundedCornerShape(10.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = PortalPalette.Accent,
                    unfocusedBorderColor = PortalPalette.Hairline,
                    focusedContainerColor = PortalPalette.Background,
                    unfocusedContainerColor = PortalPalette.Background
                ),
                modifier = Modifier.fillMaxWidth()
            )
            val savedCaFp = remember(state.caCertPem) {
                if (state.caCertPem.isBlank()) null else MassE2eCrypto.certSha256Fingerprint(state.caCertPem)
            }
            Text(
                text = when {
                    state.caCertPem.isBlank() ->
                        if (tr) "Kayıtlı CA: Yok (LAN eşleştirmede otomatik TOFU)" else "Pinned CA: None (auto LAN TOFU on pairing)"
                    savedCaFp != null ->
                        (if (tr) "Kayıtlı CA SHA-256: " else "Pinned CA SHA-256: ") + savedCaFp.take(23) + "…"
                    else ->
                        if (tr) "Kayıtlı CA: Geçersiz PEM (temizleyin)" else "Pinned CA: Invalid PEM (clear it)"
                },
                style = PortalTypography.monoCaption,
                color = if (state.caCertPem.isNotBlank() && savedCaFp == null) PortalPalette.StatusOffline else PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                MatteButton(
                    onClick = { onIntent(MassIntent.UpdateCaCertPem(caInput)) },
                    containerColor = PortalPalette.SurfaceElevated,
                    contentColor = PortalPalette.TextPrimary
                ) {
                    Text(text = if (tr) "CA Sertifikasını Kaydet" else "Save CA PEM", style = PortalTypography.monoMetric)
                }
                if (state.caCertPem.isNotBlank() || caInput.isNotBlank()) {
                    MatteButton(
                        onClick = {
                            caInput = ""
                            onIntent(MassIntent.UpdateCaCertPem(""))
                        },
                        containerColor = PortalPalette.SurfaceElevated,
                        contentColor = PortalPalette.StatusOffline
                    ) {
                        Text(text = if (tr) "CA'yı Temizle" else "Clear CA", style = PortalTypography.monoMetric)
                    }
                }
            }
        }

        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (tr) "DENETİM KAYITLARI (AUDIT LOG)" else "SECURITY AUDIT LOGS",
                style = PortalTypography.sectionOverline,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = if (tr) "Tüm kimlik doğrulama, SI, güç ve dosya aktarım kayıtlarını inceleyin."
                else "Inspect pairing, SI tool executions, power, and file transfer audit records.",
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary
            )
            Spacer(modifier = Modifier.height(10.dp))
            MatteButton(
                onClick = {
                    onIntent(MassIntent.FetchAuditLogs(80))
                    showAuditDialog = true
                },
                containerColor = PortalPalette.AccentSoft,
                contentColor = PortalPalette.Accent,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(text = if (tr) "Kayıtları Görüntüle" else "View Audit Logs", style = PortalTypography.monoMetric)
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Text(
                text = if (tr) "Kullanım Kılavuzu" else "User Guide",
                style = PortalTypography.monoCaption,
                color = PortalPalette.Accent,
                modifier = Modifier
                    .clickable(onClick = onOpenGuide)
                    .padding(6.dp)
            )
            Text(
                text = if (tr) "Gizlilik Politikası" else "Privacy Policy",
                style = PortalTypography.monoCaption,
                color = PortalPalette.TextSecondary,
                modifier = Modifier
                    .clickable { onIntent(MassIntent.Navigate(Screen.PrivacyPolicy)) }
                    .padding(6.dp)
            )
        }

        Spacer(modifier = Modifier.height(24.dp))
    }

    if (showAuditDialog) {
        Dialog(onDismissRequest = { showAuditDialog = false }) {
            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = if (tr) "Denetim Kayıtları" else "Audit Logs",
                        style = PortalTypography.nodeTitle,
                        color = PortalPalette.TextPrimary
                    )
                    Text(
                        text = if (tr) "Kapat" else "Close",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.Accent,
                        modifier = Modifier
                            .clickable { showAuditDialog = false }
                            .padding(4.dp)
                    )
                }
                Spacer(modifier = Modifier.height(8.dp))
                if (state.auditLogsLoading) {
                    Text(
                        text = if (tr) "Yükleniyor..." else "Loading...",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary
                    )
                } else if (state.auditLogs.isEmpty()) {
                    Text(
                        text = if (tr) "Kayıt bulunamadı" else "No logs recorded",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary
                    )
                } else {
                    LazyColumn(
                        modifier = Modifier
                            .fillMaxWidth()
                            .heightIn(max = 360.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        items(state.auditLogs, key = { it.id }) { log ->
                            Column(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .clip(RoundedCornerShape(8.dp))
                                    .background(PortalPalette.Background)
                                    .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(8.dp))
                                    .padding(8.dp)
                            ) {
                                Text(
                                    text = "${log.action} · ${log.status}",
                                    style = PortalTypography.monoMetric,
                                    color = if (log.status == "ok" || log.status == "success") PortalPalette.StatusOnline else PortalPalette.StatusDegraded
                                )
                                Text(
                                    text = "${log.actor} -> ${log.targetNode} · ${log.createdAt}",
                                    style = PortalTypography.monoCaption,
                                    color = PortalPalette.TextSecondary
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
fun PrivacyPolicyScreen(onBack: () -> Unit) {
    val tr = isTurkish()
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = if (tr) "Gizlilik & Güvenlik" else "Privacy & Security",
            style = PortalTypography.pageTitle,
            color = PortalPalette.TextPrimary
        )
        MatteCard(modifier = Modifier.fillMaxWidth()) {
            Text(
                text = if (tr) {
                    "• Tüm iletişim TLS 1.3 üzerinden şifrelenir ve Android Keystore içindeki ECDSA P-256 anahtarıyla imzalanır.\n" +
                    "• Her istek 30 saniyelik tek kullanımlık nonce ile tekrar saldırılarına karşı korunur.\n" +
                    "• Sudo parolaları bellekte veya diskte asla saklanmaz, yalnızca ilgili oturuma iletilir.\n" +
                    "• Üçüncü taraf analitik, reklam veya takip kütüphanesi bulunmaz."
                } else {
                    "• All traffic is encrypted via TLS 1.3 and signed using an Android Keystore ECDSA P-256 key.\n" +
                    "• Every request is protected against replay attacks with a single-use 30-second nonce.\n" +
                    "• Sudo passwords are never stored or logged.\n" +
                    "• Zero third-party analytics, ads, or tracking SDKs."
                },
                style = PortalTypography.bodyThin,
                color = PortalPalette.TextPrimary
            )
        }
        MatteButton(
            onClick = onBack,
            containerColor = PortalPalette.SurfaceElevated,
            contentColor = PortalPalette.TextPrimary
        ) {
            Text(text = if (tr) "Geri Dön" else "Back", style = PortalTypography.monoMetric)
        }
    }
}

@Composable
fun PortalGuideDialog(onDismiss: () -> Unit) {
    val tr = isTurkish()
    Dialog(onDismissRequest = onDismiss) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(16.dp))
                .background(PortalPalette.SurfaceCard)
                .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(16.dp))
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            val verShort = stringResource(R.string.mass_version_short)
            Text(
                text = if (tr) "Mast Operation Mesh $verShort Kılavuzu" else "Mast Operation Mesh $verShort Guide",
                style = PortalTypography.nodeTitle,
                color = PortalPalette.TextPrimary
            )
            Text(
                text = if (tr) {
                    "• Filo: Cihaz kartlarındaki ince çizgiler canlı CPU/GPU trendini gösterir. Zamanlı güç geri sayımlarını ve açık uyarıları doğrudan yönetebilirsiniz.\n" +
                    "• SI Mesh: Yerel yapay zeka ajanına doğal dille görev verin; yazma/yıkıcı aksiyonlar politika kapısı gereği onay kartı ile doğrulanır.\n" +
                    "• Masaüstü: Tek dokunuş sol tık, çift dokunuş çift tık, uzun basış veya iki parmak sağ tık, iki parmak kaydırma, üç parmak Alt+Tab gönderir.\n" +
                    "• Akıllı Rota: Ev ağına döndüğünüzde 40 Mbps yerel LAN'a, dışarıda uyarlamalı tünele geçer."
                } else {
                    "• Fleet: Sparklines display the last 20 CPU/GPU readings. Manage scheduled power countdowns and open alerts directly.\n" +
                    "• SI Mesh: Direct local AI agents in natural language; mutating/destructive actions pause for approval under policy.\n" +
                    "• Desktop: 1-tap click, double-tap, long-press or 2-finger right-click, 2-finger scroll, 3-finger Alt+Tab.\n" +
                    "• Smart Route: Automatically switches between 40 Mbps LAN and adaptive remote tunnel."
                },
                style = PortalTypography.bodyThin,
                color = PortalPalette.TextSecondary
            )
            MatteButton(
                onClick = onDismiss,
                containerColor = PortalPalette.AccentSoft,
                contentColor = PortalPalette.Accent,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text(text = if (tr) "Kapat" else "Close", style = PortalTypography.monoMetric)
            }
        }
    }
}
