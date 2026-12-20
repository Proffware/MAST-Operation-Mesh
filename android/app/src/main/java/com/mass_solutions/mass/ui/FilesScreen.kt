package com.mass_solutions.mass.ui

import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog
import com.mass_solutions.mass.animations.ThinMetricBar
import com.mass_solutions.mass.state.MassIntent
import com.mass_solutions.mass.state.MassPortalState
import com.mass_solutions.mass.state.NodeStatus
import com.mass_solutions.mass.state.RemoteFileItem
import com.mass_solutions.mass.theme.MatteButton
import com.mass_solutions.mass.theme.MatteCard
import com.mass_solutions.mass.theme.PortalPalette
import com.mass_solutions.mass.theme.PortalTypography
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

private enum class FileSortMode { Name, Size, Type }

private data class BreadcrumbSegment(val label: String, val path: String)

private fun formatFileBytes(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return String.format(Locale.US, "%.1f KB", kb)
    val mb = kb / 1024.0
    if (mb < 1024.0) return String.format(Locale.US, "%.1f MB", mb)
    return String.format(Locale.US, "%.2f GB", mb / 1024.0)
}

private fun formatEpochShort(epochSec: Long): String {
    if (epochSec <= 0L) return ""
    return runCatching {
        SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(epochSec * 1000L))
    }.getOrDefault("")
}

private fun buildBreadcrumbs(fullPath: String): List<BreadcrumbSegment> {
    if (fullPath.isBlank()) return emptyList()
    val segments = mutableListOf<BreadcrumbSegment>()
    if (fullPath.contains('\\') || (fullPath.length >= 2 && fullPath[1] == ':')) {
        val norm = fullPath.trimEnd('\\')
        val driveEnd = if (norm.length >= 2 && norm[1] == ':') 2 else 0
        if (driveEnd == 2) {
            val root = norm.substring(0, 2) + "\\"
            segments.add(BreadcrumbSegment(norm.substring(0, 2), root))
            val rest = norm.substring(2).trimStart('\\')
            if (rest.isNotEmpty()) {
                var acc = norm.substring(0, 2)
                rest.split('\\').filter { it.isNotEmpty() }.forEach { part ->
                    acc = "$acc\\$part"
                    segments.add(BreadcrumbSegment(part, acc))
                }
            }
        } else {
            segments.add(BreadcrumbSegment(fullPath, fullPath))
        }
    } else {
        segments.add(BreadcrumbSegment("/", "/"))
        var acc = ""
        fullPath.split('/').filter { it.isNotEmpty() }.forEach { part ->
            acc = "$acc/$part"
            segments.add(BreadcrumbSegment(part, acc))
        }
    }
    return segments
}

@Composable
fun FilesScreen(
    state: MassPortalState,
    onIntent: (MassIntent) -> Unit
) {
    val tr = isTurkish()
    val context = LocalContext.current
    val onlineNodes = remember(state.devices) { state.devices.filter { it.status != NodeStatus.Offline } }
    val activeNodeId = state.filesNodeId.ifBlank {
        onlineNodes.firstOrNull()?.id ?: state.devices.firstOrNull()?.id ?: ""
    }
    val activeDevice = state.devices.find { it.id == activeNodeId }
    val activeNodeName = activeDevice?.hostname ?: activeNodeId
    val activeOnline = activeDevice != null && activeDevice.status != NodeStatus.Offline

    var nodeMenuOpen by remember { mutableStateOf(false) }
    var selectedEntry by remember { mutableStateOf<RemoteFileItem?>(null) }
    var pendingDownloadPath by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingDownloadName by rememberSaveable { mutableStateOf<String?>(null) }
    var pendingDownloadSize by rememberSaveable { mutableLongStateOf(0L) }
    var showNewFolderDialog by remember { mutableStateOf(false) }
    var newFolderName by remember { mutableStateOf("") }
    var renameTargetItem by remember { mutableStateOf<RemoteFileItem?>(null) }
    var renameInput by remember { mutableStateOf("") }
    var confirmDeleteItem by remember { mutableStateOf<RemoteFileItem?>(null) }
    var pc2pcSourceItem by remember { mutableStateOf<RemoteFileItem?>(null) }
    var filterQuery by remember { mutableStateOf("") }
    var sortMode by remember { mutableStateOf(FileSortMode.Type) }

    BackHandler(enabled = state.filesParentPath.isNotBlank() && !state.filesLoading && activeNodeId.isNotBlank()) {
        onIntent(MassIntent.BrowseFiles(path = state.filesParentPath, nodeId = activeNodeId))
    }

    LaunchedEffect(activeNodeId, state.isConnected) {
        if (state.isConnected && activeNodeId.isNotBlank() &&
            state.filesEntries.isEmpty() && state.filesRoots.isEmpty() &&
            !state.filesLoading && state.filesError == null
        ) {
            onIntent(MassIntent.BrowseFiles(path = "", nodeId = activeNodeId))
        }
    }

    val displayedEntries = remember(state.filesEntries, filterQuery, sortMode) {
        val q = filterQuery.trim().lowercase(Locale.ROOT)
        val filtered = if (q.isEmpty()) state.filesEntries else {
            state.filesEntries.filter { it.name.lowercase(Locale.ROOT).contains(q) }
        }
        when (sortMode) {
            FileSortMode.Name -> filtered.sortedWith(compareBy<RemoteFileItem> { !it.isDir }.thenBy { it.name.lowercase(Locale.ROOT) })
            FileSortMode.Size -> filtered.sortedWith(compareBy<RemoteFileItem> { !it.isDir }.thenByDescending { it.size }.thenBy { it.name.lowercase(Locale.ROOT) })
            FileSortMode.Type -> filtered.sortedWith(
                compareBy<RemoteFileItem> { !it.isDir }
                    .thenBy { if (it.isDir) "" else it.name.substringAfterLast('.', "").lowercase(Locale.ROOT) }
                    .thenBy { it.name.lowercase(Locale.ROOT) }
            )
        }
    }

    val uploadPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri != null && state.filesCurrentPath.isNotBlank()) {
            var displayName = uri.lastPathSegment?.substringAfterLast('/') ?: "upload.bin"
            context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
                val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0 && c.moveToFirst()) {
                    val colName = c.getString(idx)
                    if (!colName.isNullOrBlank()) displayName = colName
                }
            }
            onIntent(
                MassIntent.UploadUriToRemote(
                    uriString = uri.toString(),
                    displayName = displayName,
                    targetDir = state.filesCurrentPath
                )
            )
        }
    }

    val downloadCreator = rememberLauncherForActivityResult(ActivityResultContracts.CreateDocument("application/octet-stream")) { uri: Uri? ->
        val dPath = pendingDownloadPath
        val dName = pendingDownloadName
        val dSize = pendingDownloadSize
        pendingDownloadPath = null
        pendingDownloadName = null
        pendingDownloadSize = 0L
        if (uri != null && !dPath.isNullOrBlank() && !dName.isNullOrBlank()) {
            onIntent(
                MassIntent.DownloadRemoteToUri(
                    remotePath = dPath,
                    fileName = dName,
                    sizeHint = dSize,
                    destUriString = uri.toString()
                )
            )
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            Box(modifier = Modifier.weight(1f, fill = false)) {
                val shape = RoundedCornerShape(10.dp)
                Row(
                    modifier = Modifier
                        .clip(shape)
                        .background(PortalPalette.SurfaceCard)
                        .border(0.5.dp, PortalPalette.Hairline, shape)
                        .clickable { nodeMenuOpen = true }
                        .padding(horizontal = 10.dp, vertical = 7.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(if (activeOnline) PortalPalette.StatusOnline else PortalPalette.StatusOffline)
                    )
                    Text(
                        text = activeNodeName.ifBlank { if (tr) "Cihaz Seç" else "Select Node" },
                        style = PortalTypography.monoMetric,
                        color = PortalPalette.TextPrimary,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                        modifier = Modifier.weight(1f, fill = false)
                    )
                    Text(text = "▾", style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary)
                }
                DropdownMenu(
                    expanded = nodeMenuOpen,
                    onDismissRequest = { nodeMenuOpen = false },
                    modifier = Modifier.background(PortalPalette.SurfaceElevated)
                ) {
                    state.devices.forEach { dev ->
                        DropdownMenuItem(
                            text = {
                                val offlineTag = if (dev.status == NodeStatus.Offline) " (offline)" else ""
                                Text(
                                    text = dev.hostname + offlineTag,
                                    style = PortalTypography.monoMetric,
                                    color = if (dev.status == NodeStatus.Offline) PortalPalette.TextSecondary else PortalPalette.TextPrimary
                                )
                            },
                            onClick = {
                                nodeMenuOpen = false
                                onIntent(MassIntent.SelectFilesNode(dev.id))
                            }
                        )
                    }
                }
            }

            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                MatteButton(
                    onClick = { uploadPicker.launch(arrayOf("*/*")) },
                    enabled = activeNodeId.isNotBlank() && state.filesCurrentPath.isNotBlank() && !state.fileTransfer.active,
                    containerColor = PortalPalette.AccentSoft,
                    contentColor = PortalPalette.Accent,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 7.dp)
                ) {
                    Text(text = if (tr) "Yükle" else "Upload", style = PortalTypography.monoMetric)
                }
                MatteButton(
                    onClick = { showNewFolderDialog = true },
                    enabled = activeNodeId.isNotBlank() && state.filesCurrentPath.isNotBlank(),
                    containerColor = PortalPalette.SurfaceCard,
                    contentColor = PortalPalette.TextPrimary,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 7.dp)
                ) {
                    Text(text = if (tr) "+Klasör" else "+Folder", style = PortalTypography.monoMetric)
                }
                MatteButton(
                    onClick = {
                        if (activeNodeId.isNotBlank()) {
                            onIntent(MassIntent.BrowseFiles(path = state.filesCurrentPath, nodeId = activeNodeId))
                        }
                    },
                    enabled = activeNodeId.isNotBlank() && !state.filesLoading,
                    containerColor = PortalPalette.SurfaceCard,
                    contentColor = PortalPalette.TextPrimary,
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 7.dp)
                ) {
                    Text(text = if (tr) "Yenile" else "Sync", style = PortalTypography.monoMetric)
                }
            }
        }

        if (state.filesRoots.isNotEmpty()) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .horizontalScroll(rememberScrollState()),
                horizontalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                state.filesRoots.forEach { root ->
                    val active = state.filesCurrentPath.equals(root.path, ignoreCase = true)
                    val shape = RoundedCornerShape(8.dp)
                    Box(
                        modifier = Modifier
                            .clip(shape)
                            .background(if (active) PortalPalette.AccentSoft else PortalPalette.SurfaceCard)
                            .border(
                                0.5.dp,
                                if (active) PortalPalette.Accent.copy(alpha = 0.6f) else PortalPalette.Hairline,
                                shape
                            )
                            .clickable {
                                onIntent(MassIntent.BrowseFiles(path = root.path, nodeId = activeNodeId))
                            }
                            .padding(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(
                            text = root.label,
                            style = PortalTypography.monoCaption,
                            color = if (active) PortalPalette.Accent else PortalPalette.TextPrimary
                        )
                    }
                }
            }
        }

        val breadcrumbs = remember(state.filesCurrentPath) { buildBreadcrumbs(state.filesCurrentPath) }
        val crumbScroll = rememberScrollState()
        LaunchedEffect(breadcrumbs.size) {
            if (breadcrumbs.isNotEmpty()) crumbScroll.scrollTo(crumbScroll.maxValue)
        }
        MatteCard(
            modifier = Modifier.fillMaxWidth(),
            cornerRadius = 10.dp,
            contentPadding = PaddingValues(horizontal = 12.dp, vertical = 8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                if (breadcrumbs.isEmpty()) {
                    Text(
                        text = if (tr) "Dizin seçin veya yenileyin" else "Select or sync a folder",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary,
                        modifier = Modifier.weight(1f)
                    )
                } else {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .horizontalScroll(crumbScroll),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        breadcrumbs.forEachIndexed { idx, seg ->
                            val isLast = idx == breadcrumbs.lastIndex
                            Text(
                                text = seg.label,
                                style = PortalTypography.monoCaption,
                                color = if (isLast) PortalPalette.Accent else PortalPalette.TextSecondary,
                                modifier = Modifier
                                    .clip(RoundedCornerShape(4.dp))
                                    .clickable(enabled = !isLast && activeNodeId.isNotBlank()) {
                                        onIntent(MassIntent.BrowseFiles(path = seg.path, nodeId = activeNodeId))
                                    }
                                    .padding(horizontal = 3.dp, vertical = 2.dp)
                            )
                            if (!isLast) {
                                Text(
                                    text = "›",
                                    style = PortalTypography.monoCaption,
                                    color = PortalPalette.Hairline,
                                    modifier = Modifier.padding(horizontal = 2.dp)
                                )
                            }
                        }
                    }
                }
                if (state.filesParentPath.isNotBlank()) {
                    Spacer(modifier = Modifier.width(8.dp))
                    Text(
                        text = if (tr) "↑ Üst" else "↑ Up",
                        style = PortalTypography.monoMetric,
                        color = PortalPalette.Accent,
                        modifier = Modifier
                            .clickable(enabled = !state.filesLoading) {
                                onIntent(MassIntent.BrowseFiles(path = state.filesParentPath, nodeId = activeNodeId))
                            }
                            .padding(horizontal = 6.dp, vertical = 2.dp)
                    )
                }
            }
        }

        if (state.filesCurrentPath.isNotBlank()) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                OutlinedTextField(
                    value = filterQuery,
                    onValueChange = { filterQuery = it },
                    placeholder = {
                        Text(
                            text = if (tr) "Klasör içinde ara..." else "Filter files...",
                            style = PortalTypography.monoCaption,
                            color = PortalPalette.TextSecondary
                        )
                    },
                    singleLine = true,
                    textStyle = PortalTypography.monoCaption.copy(color = PortalPalette.TextPrimary),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = PortalPalette.Accent,
                        unfocusedBorderColor = PortalPalette.Hairline,
                        focusedContainerColor = PortalPalette.SurfaceCard,
                        unfocusedContainerColor = PortalPalette.SurfaceCard
                    ),
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f)
                )
                val sortLabel = when (sortMode) {
                    FileSortMode.Type -> if (tr) "Tür" else "Type"
                    FileSortMode.Name -> if (tr) "Ad" else "Name"
                    FileSortMode.Size -> if (tr) "Boyut" else "Size"
                }
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(10.dp))
                        .background(PortalPalette.SurfaceCard)
                        .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(10.dp))
                        .clickable {
                            sortMode = when (sortMode) {
                                FileSortMode.Type -> FileSortMode.Name
                                FileSortMode.Name -> FileSortMode.Size
                                FileSortMode.Size -> FileSortMode.Type
                            }
                        }
                        .padding(horizontal = 12.dp, vertical = 12.dp)
                ) {
                    Text(
                        text = if (tr) "Sıra: $sortLabel" else "Sort: $sortLabel",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.Accent
                    )
                }
            }
        }

        val xfer = state.fileTransfer
        if (xfer.active || xfer.statusText.isNotBlank()) {
            MatteCard(
                modifier = Modifier.fillMaxWidth(),
                containerColor = PortalPalette.SurfaceElevated,
                cornerRadius = 10.dp,
                contentPadding = PaddingValues(12.dp)
            ) {
                val pct = if (xfer.totalBytes > 0) ((xfer.bytesDone * 100L) / xfer.totalBytes).toInt().coerceIn(0, 100) else 0
                ThinMetricBar(
                    label = "${xfer.fileName} (${xfer.direction.uppercase(Locale.ROOT)})",
                    valueText = if (xfer.totalBytes > 0) "${formatFileBytes(xfer.bytesDone)} / ${formatFileBytes(xfer.totalBytes)} (%$pct)" else xfer.statusText,
                    progress = if (xfer.totalBytes > 0) pct / 100f else if (xfer.active) 0.5f else 1f,
                    isWarning = xfer.isError
                )
                if (xfer.statusText.isNotBlank() || xfer.active) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text(
                            text = xfer.statusText + if (xfer.sha256.isNotBlank()) " · SHA256:${xfer.sha256.take(12)}" else "",
                            style = PortalTypography.monoCaption,
                            color = if (xfer.isError) PortalPalette.StatusOffline else PortalPalette.StatusOnline,
                            modifier = Modifier.weight(1f)
                        )
                        if (xfer.active) {
                            Text(
                                text = if (tr) "İptal" else "Cancel",
                                style = PortalTypography.monoCaption,
                                color = PortalPalette.StatusOffline,
                                modifier = Modifier
                                    .clickable { onIntent(MassIntent.CancelFileTransfer) }
                                    .padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        } else {
                            Text(
                                text = "✕",
                                style = PortalTypography.monoCaption,
                                color = PortalPalette.TextSecondary,
                                modifier = Modifier
                                    .clickable { onIntent(MassIntent.DismissFileTransfer) }
                                    .padding(horizontal = 8.dp, vertical = 2.dp)
                            )
                        }
                    }
                }
            }
        }

        if (!state.filesError.isNullOrBlank()) {
            MatteCard(
                modifier = Modifier.fillMaxWidth(),
                containerColor = PortalPalette.SurfaceElevated,
                cornerRadius = 10.dp,
                contentPadding = PaddingValues(12.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = state.filesError,
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.StatusOffline,
                        modifier = Modifier.weight(1f)
                    )
                    Spacer(modifier = Modifier.width(8.dp))
                    MatteButton(
                        onClick = {
                            if (activeNodeId.isNotBlank()) {
                                onIntent(MassIntent.BrowseFiles(path = state.filesCurrentPath, nodeId = activeNodeId))
                            }
                        },
                        containerColor = PortalPalette.AccentSoft,
                        contentColor = PortalPalette.Accent,
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp)
                    ) {
                        Text(text = if (tr) "Tekrar Dene" else "Retry", style = PortalTypography.monoCaption)
                    }
                }
            }
        }

        if (state.filesTruncated) {
            Text(
                text = if (tr) "Bu klasör 500+ öğe içeriyor; ilk 500 öğe listelendi." else "Showing first 500 entries (directory truncated).",
                style = PortalTypography.monoCaption,
                color = PortalPalette.Accent
            )
        }

        if (state.filesLoading && state.filesEntries.isEmpty()) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentAlignment = Alignment.Center
            ) {
                Column(
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    CircularProgressIndicator(
                        color = PortalPalette.Accent,
                        strokeWidth = 2.dp,
                        modifier = Modifier.size(28.dp)
                    )
                    Text(
                        text = if (tr) "Klasör yükleniyor..." else "Loading directory...",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary
                    )
                }
            }
        } else if (displayedEntries.isEmpty()) {
            Box(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                contentAlignment = Alignment.Center
            ) {
                Text(
                    text = when {
                        state.filesCurrentPath.isBlank() && !state.filesError.isNullOrBlank() ->
                            if (tr) "Dizinlere erişilemedi. Yukarıdan tekrar deneyin." else "Could not load folders. Tap Retry above."
                        filterQuery.isNotBlank() ->
                            if (tr) "Eşleşen öğe bulunamadı." else "No matching items."
                        else ->
                            if (tr) "Bu klasör boş." else "This folder is empty."
                    },
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.TextSecondary
                )
            }
        } else {
            LazyColumn(
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(6.dp),
                contentPadding = PaddingValues(bottom = 16.dp)
            ) {
                items(displayedEntries, key = { it.path }) { entry ->
                    val shape = RoundedCornerShape(10.dp)
                    val dateStr = remember(entry.modifiedEpoch) { formatEpochShort(entry.modifiedEpoch) }
                    val metaLine = buildString {
                        if (!entry.isDir) append(formatFileBytes(entry.size))
                        else append(if (tr) "Klasör" else "Folder")
                        if (dateStr.isNotEmpty()) {
                            append(" · ")
                            append(dateStr)
                        }
                    }
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(shape)
                            .background(PortalPalette.SurfaceCard)
                            .border(0.5.dp, PortalPalette.Hairline, shape)
                            .clickable {
                                if (entry.isDir) {
                                    onIntent(MassIntent.BrowseFiles(path = entry.path, nodeId = activeNodeId))
                                } else {
                                    selectedEntry = entry
                                }
                            }
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(
                                text = (if (entry.isDir) "[DIR] " else "") + entry.name,
                                style = PortalTypography.bodyThin,
                                color = if (entry.isDir) PortalPalette.Accent else PortalPalette.TextPrimary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            Text(
                                text = metaLine,
                                style = PortalTypography.monoCaption,
                                color = PortalPalette.TextSecondary,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = if (tr) "İşlemler" else "Actions",
                            style = PortalTypography.monoCaption,
                            color = PortalPalette.Accent,
                            modifier = Modifier
                                .clip(RoundedCornerShape(6.dp))
                                .clickable { selectedEntry = entry }
                                .padding(horizontal = 8.dp, vertical = 4.dp)
                        )
                    }
                }
            }
        }
    }

    selectedEntry?.let { entry ->
        Dialog(onDismissRequest = { selectedEntry = null }) {
            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Text(text = entry.name, style = PortalTypography.nodeTitle, color = PortalPalette.TextPrimary)
                Spacer(modifier = Modifier.height(4.dp))
                val infoMeta = buildString {
                    append(if (entry.isDir) (if (tr) "Klasör" else "Folder") else formatFileBytes(entry.size))
                    val dt = formatEpochShort(entry.modifiedEpoch)
                    if (dt.isNotEmpty()) append(" · $dt")
                    append("\n${entry.path}")
                }
                Text(
                    text = infoMeta,
                    style = PortalTypography.monoCaption,
                    color = PortalPalette.TextSecondary
                )
                Spacer(modifier = Modifier.height(14.dp))
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    if (entry.isDir) {
                        MatteButton(
                            onClick = {
                                selectedEntry = null
                                onIntent(MassIntent.BrowseFiles(path = entry.path, nodeId = activeNodeId))
                            },
                            containerColor = PortalPalette.Accent,
                            contentColor = PortalPalette.Background,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(text = if (tr) "Klasörü Aç" else "Open Folder", style = PortalTypography.monoMetric)
                        }
                    } else {
                        MatteButton(
                            onClick = {
                                selectedEntry = null
                                pendingDownloadPath = entry.path
                                pendingDownloadName = entry.name
                                pendingDownloadSize = entry.size
                                downloadCreator.launch(entry.name)
                            },
                            enabled = !state.fileTransfer.active,
                            containerColor = PortalPalette.Accent,
                            contentColor = PortalPalette.Background,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = if (tr) "Telefona İndir (Akışlı SHA-256)" else "Download to Phone",
                                style = PortalTypography.monoMetric
                            )
                        }

                        if (onlineNodes.size >= 2) {
                            MatteButton(
                                onClick = {
                                    selectedEntry = null
                                    pc2pcSourceItem = entry
                                },
                                enabled = !state.fileTransfer.active,
                                containerColor = PortalPalette.AccentSoft,
                                contentColor = PortalPalette.Accent,
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text(
                                    text = if (tr) "Diğer PC'ye Aktar (mTLS)" else "Transfer to Another PC",
                                    style = PortalTypography.monoMetric
                                )
                            }
                        }
                    }

                    MatteButton(
                        onClick = {
                            selectedEntry = null
                            renameTargetItem = entry
                            renameInput = entry.name
                        },
                        containerColor = PortalPalette.SurfaceElevated,
                        contentColor = PortalPalette.TextPrimary,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(text = if (tr) "Yeniden Adlandır" else "Rename", style = PortalTypography.monoMetric)
                    }

                    MatteButton(
                        onClick = {
                            selectedEntry = null
                            confirmDeleteItem = entry
                        },
                        containerColor = PortalPalette.SurfaceElevated,
                        contentColor = PortalPalette.StatusOffline,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = if (entry.isDir) (if (tr) "Klasörü Sil" else "Delete Folder") else (if (tr) "Dosyayı Sil" else "Delete File"),
                            style = PortalTypography.monoMetric
                        )
                    }
                }
            }
        }
    }

    renameTargetItem?.let { item ->
        Dialog(onDismissRequest = { renameTargetItem = null }) {
            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = if (tr) "Yeniden Adlandır" else "Rename Item",
                    style = PortalTypography.nodeTitle,
                    color = PortalPalette.TextPrimary
                )
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = renameInput,
                    onValueChange = { renameInput = it },
                    singleLine = true,
                    placeholder = { Text(if (tr) "Yeni ad" else "New name", style = PortalTypography.monoCaption) },
                    textStyle = PortalTypography.bodyThin.copy(color = PortalPalette.TextPrimary),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MatteButton(
                        onClick = { renameTargetItem = null },
                        containerColor = PortalPalette.SurfaceElevated,
                        contentColor = PortalPalette.TextPrimary,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(text = if (tr) "İptal" else "Cancel", style = PortalTypography.monoMetric)
                    }
                    MatteButton(
                        onClick = {
                            val trimmed = renameInput.trim()
                            if (trimmed.isNotEmpty() && trimmed != item.name) {
                                renameTargetItem = null
                                onIntent(MassIntent.RenameRemoteItem(item.path, trimmed))
                            }
                        },
                        enabled = renameInput.trim().isNotEmpty() && renameInput.trim() != item.name,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(text = if (tr) "Kaydet" else "Save", style = PortalTypography.monoMetric)
                    }
                }
            }
        }
    }

    pc2pcSourceItem?.let { srcEntry ->
        val peerNodes = onlineNodes.filter { it.id != activeNodeId }
        var dstNodeId by remember(srcEntry) { mutableStateOf(peerNodes.firstOrNull()?.id ?: activeNodeId) }
        var dstPathInput by remember(srcEntry) { mutableStateOf(srcEntry.path) }
        Dialog(onDismissRequest = { pc2pcSourceItem = null }) {
            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = if (tr) "PC -> PC Akışlı Aktarım" else "PC -> PC Chunked Transfer",
                    style = PortalTypography.nodeTitle,
                    color = PortalPalette.TextPrimary
                )
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.horizontalScroll(rememberScrollState()),
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    peerNodes.forEach { peer ->
                        val picked = dstNodeId == peer.id
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(8.dp))
                                .background(if (picked) PortalPalette.AccentSoft else PortalPalette.SurfaceElevated)
                                .border(0.5.dp, if (picked) PortalPalette.Accent else PortalPalette.Hairline, RoundedCornerShape(8.dp))
                                .clickable { dstNodeId = peer.id }
                                .padding(horizontal = 10.dp, vertical = 6.dp)
                        ) {
                            Text(text = peer.hostname, style = PortalTypography.monoCaption, color = PortalPalette.TextPrimary)
                        }
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = dstPathInput,
                    onValueChange = { dstPathInput = it },
                    label = { Text(if (tr) "Hedef Tam Yol" else "Target Full Path", style = PortalTypography.monoCaption) },
                    singleLine = true,
                    textStyle = PortalTypography.monoMetric.copy(color = PortalPalette.TextPrimary),
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedBorderColor = PortalPalette.Accent,
                        unfocusedBorderColor = PortalPalette.Hairline
                    ),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                MatteButton(
                    onClick = {
                        pc2pcSourceItem = null
                        onIntent(
                            MassIntent.TransferBetweenNodes(
                                sourceNodeId = activeNodeId,
                                targetNodeId = dstNodeId,
                                sourcePath = srcEntry.path,
                                targetPath = dstPathInput.trim()
                            )
                        )
                    },
                    enabled = dstNodeId.isNotBlank() && dstPathInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(text = if (tr) "Aktarımı Başlat" else "Start Transfer", style = PortalTypography.monoMetric)
                }
            }
        }
    }

    if (showNewFolderDialog) {
        Dialog(onDismissRequest = { showNewFolderDialog = false }) {
            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = if (tr) "Yeni Klasör Oluştur" else "New Folder",
                    style = PortalTypography.nodeTitle,
                    color = PortalPalette.TextPrimary
                )
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = newFolderName,
                    onValueChange = { newFolderName = it },
                    singleLine = true,
                    placeholder = { Text(if (tr) "Klasör adı" else "Folder name", style = PortalTypography.monoCaption) },
                    textStyle = PortalTypography.bodyThin.copy(color = PortalPalette.TextPrimary),
                    modifier = Modifier.fillMaxWidth()
                )
                Spacer(modifier = Modifier.height(10.dp))
                MatteButton(
                    onClick = {
                        val trimmed = newFolderName.trim()
                        if (trimmed.isNotEmpty() && state.filesCurrentPath.isNotBlank()) {
                            onIntent(MassIntent.CreateRemoteFolder(trimmed))
                            newFolderName = ""
                            showNewFolderDialog = false
                        }
                    },
                    enabled = newFolderName.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(text = if (tr) "Oluştur" else "Create", style = PortalTypography.monoMetric)
                }
            }
        }
    }

    confirmDeleteItem?.let { item ->
        Dialog(onDismissRequest = { confirmDeleteItem = null }) {
            MatteCard(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = if (tr) "Silmeyi Onayla" else "Confirm Delete",
                    style = PortalTypography.nodeTitle,
                    color = PortalPalette.StatusOffline
                )
                Spacer(modifier = Modifier.height(6.dp))
                Text(text = item.path, style = PortalTypography.monoCaption, color = PortalPalette.TextSecondary)
                Spacer(modifier = Modifier.height(12.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    MatteButton(
                        onClick = { confirmDeleteItem = null },
                        containerColor = PortalPalette.SurfaceElevated,
                        contentColor = PortalPalette.TextPrimary,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(text = if (tr) "İptal" else "Cancel", style = PortalTypography.monoMetric)
                    }
                    MatteButton(
                        onClick = {
                            confirmDeleteItem = null
                            onIntent(MassIntent.DeleteRemoteItem(item.path, item.isDir))
                        },
                        containerColor = PortalPalette.StatusOffline,
                        contentColor = PortalPalette.Background,
                        modifier = Modifier.weight(1f)
                    ) {
                        Text(text = if (tr) "Sil" else "Delete", style = PortalTypography.monoMetric)
                    }
                }
            }
        }
    }
}
