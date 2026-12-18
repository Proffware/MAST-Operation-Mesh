package com.mass_solutions.mass.ui

import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.ActivityInfo
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.SurfaceTexture
import android.util.Base64
import android.view.Surface
import android.view.TextureView
import android.view.WindowManager
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.detectVerticalDragGestures
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.clipToBounds
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.FilterQuality
import androidx.compose.ui.graphics.TransformOrigin
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.layout.onSizeChanged
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.IntSize
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import androidx.compose.ui.window.DialogWindowProvider
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.mass_solutions.mass.network.DynamicBandWidth
import com.mass_solutions.mass.network.MassApiClient
import com.mass_solutions.mass.state.DesktopMonitorItem
import com.mass_solutions.mass.state.MassPortalState
import com.mass_solutions.mass.state.parseMonitorsResponse
import com.mass_solutions.mass.theme.MatteButton
import com.mass_solutions.mass.theme.PortalPalette
import com.mass_solutions.mass.theme.PortalTypography
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.URLEncoder
import java.util.Locale
import kotlin.math.abs
import kotlin.math.hypot

@Composable
fun DesktopRemoteDialog(
    nodeId: String,
    state: MassPortalState,
    onSendInput: (JSONObject) -> Unit,
    onDismiss: () -> Unit
) {
    val tr = isTurkish()
    val context = LocalContext.current
    val hostView = LocalView.current

    // Yön değiştirme sırasında Activity yeniden oluşursa yönü geri alma (sonsuz döngüyü önler)
    DisposableEffect(Unit) {
        val activity = context as? Activity
        activity?.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_SENSOR_LANDSCAPE
        activity?.window?.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        val controller = activity?.window?.let { WindowCompat.getInsetsController(it, hostView) }
        controller?.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        controller?.hide(WindowInsetsCompat.Type.systemBars())
        onDispose {
            if (activity != null && !activity.isChangingConfigurations) {
                activity.window?.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                controller?.show(WindowInsetsCompat.Type.systemBars())
                activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
            }
        }
    }

    var targetFps by remember { mutableStateOf(60) }
    var useH264 by remember { mutableStateOf(true) }
    var activeSurface by remember { mutableStateOf<Surface?>(null) }
    var fallbackBitmap by remember { mutableStateOf<Bitmap?>(null) }
    var streamStatus by remember { mutableStateOf(if (tr) "Akış başlatılıyor..." else "Starting stream...") }
    var liveFps by remember { mutableStateOf(0) }
    var bwLabel by remember { mutableStateOf(DynamicBandWidth.currentProfile(state.usingRemoteRoute, 60).label) }
    var bwEpoch by remember { mutableStateOf(0) }

    var showKeyboardDock by remember { mutableStateOf(false) }
    var showScrollStrip by remember { mutableStateOf(false) }
    var keyboardText by remember { mutableStateOf("") }
    var viewportSize by remember { mutableStateOf(IntSize(1, 1)) }
    var monitors by remember { mutableStateOf<List<DesktopMonitorItem>>(emptyList()) }
    var selectedMonitorIndex by remember { mutableIntStateOf(0) }
    var clipboardFeedback by remember { mutableStateOf<String?>(null) }
    var scaleMode by remember { mutableStateOf(DesktopScaleMode.Fit) }
    var zoomScale by remember { mutableFloatStateOf(1f) }
    var panX by remember { mutableFloatStateOf(0f) }
    var panY by remember { mutableFloatStateOf(0f) }
    var panLockMode by remember { mutableStateOf(false) }
    val dialogScope = rememberCoroutineScope()

    val frameCounter = remember { java.util.concurrent.atomic.AtomicInteger(0) }

    fun emitInput(payload: JSONObject) {
        payload.put("monitor", selectedMonitorIndex)
        onSendInput(payload)
    }

    LaunchedEffect(nodeId, state.effectiveEndpoint, state.caCertPem) {
        runCatching {
            val enc = URLEncoder.encode(nodeId, "UTF-8")
            val mRes = MassApiClient.signedRequest(
                baseUrl = state.effectiveEndpoint,
                path = "/v1/desktop/monitors?node_id=$enc",
                method = "GET",
                caCertPem = state.caCertPem
            )
            if (mRes.statusCode in 200..299) {
                monitors = parseMonitorsResponse(mRes.body)
                if (selectedMonitorIndex >= monitors.size && monitors.isNotEmpty()) {
                    selectedMonitorIndex = 0
                }
            }
        }
    }

    // Dokunma/fare gecikmesini azaltmak için 6'lı sıcak nonce havuzu
    LaunchedEffect(state.effectiveEndpoint, state.caCertPem) {
        while (isActive) {
            MassApiClient.prefetchNonces(state.effectiveEndpoint, state.caCertPem, targetCount = 6)
            delay(1000L)
        }
    }

    // FPS sayacı + 4G/5G dinamik bant genişliği uyarlaması
    LaunchedEffect(state.usingRemoteRoute, targetFps, useH264, selectedMonitorIndex) {
        var lowTicks = 0
        var sawFirstFrame = false
        while (isActive) {
            delay(1000L)
            val fpsNow = frameCounter.getAndSet(0)
            liveFps = fpsNow
            if (fpsNow > 0) sawFirstFrame = true
            if (state.usingRemoteRoute && sawFirstFrame) {
                if (fpsNow < (targetFps * 0.65).toInt()) lowTicks++ else lowTicks = 0
                val changed = DynamicBandWidth.adaptMobile(
                    measuredFps = fpsNow,
                    targetFps = targetFps,
                    stalled = lowTicks >= 3
                )
                bwLabel = DynamicBandWidth.currentProfile(true, targetFps).label
                if (changed) bwEpoch++
            } else {
                bwLabel = DynamicBandWidth.currentProfile(state.usingRemoteRoute, targetFps).label
            }
        }
    }

    val hasActiveSurface = activeSurface != null

    // H.264 -> MJPEG -> Tek Kare (/v1/desktop/frame) dayanıklı akış döngüsü
    LaunchedEffect(nodeId, state.effectiveEndpoint, state.caCertPem, targetFps, useH264, hasActiveSurface, state.usingRemoteRoute, bwEpoch, selectedMonitorIndex) {
        var useFallbackPolling = false
        var h264Failures = 0
        var mjpegFailures = 0
        while (isActive) {
            val profile = DynamicBandWidth.currentProfile(state.usingRemoteRoute, targetFps)
            bwLabel = profile.label

            if (useH264) {
                val surf = activeSurface
                if (surf == null || !surf.isValid) {
                    delay(50L)
                    continue
                }
                val monItem = monitors.getOrNull(selectedMonitorIndex)
                val monW = monItem?.width?.takeIf { it > 0 } ?: 1920
                val monH = monItem?.height?.takeIf { it > 0 } ?: 1080
                val requestedScale = if (!state.usingRemoteRoute) 0 else profile.scaleWidth
                val streamW = (if (requestedScale > 0) minOf(monW, requestedScale) else monW)
                    .let { (it / 2) * 2 }
                    .coerceIn(320, 3840)
                val streamH = (((streamW.toLong() * monH) / monW).toInt() / 2 * 2)
                    .coerceIn(240, 2160)
                streamStatus = "H.264 · ${profile.label}"
                val beforeFrames = frameCounter.get()
                try {
                    MassApiClient.streamDesktopH264(
                        baseUrl = state.effectiveEndpoint,
                        nodeId = nodeId,
                        fps = profile.fps,
                        bitrateKbps = profile.bitrateKbps,
                        scaleWidth = requestedScale,
                        caCertPem = state.caCertPem,
                        surface = surf,
                        onFrameRendered = {
                            h264Failures = 0
                            frameCounter.incrementAndGet()
                        },
                        monitorIndex = selectedMonitorIndex,
                        videoWidth = streamW,
                        videoHeight = streamH
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    val msg = e.localizedMessage ?: e.javaClass.simpleName
                    val nodeOffline = msg.contains("not connected", ignoreCase = true) ||
                        msg.contains("HTTP 502", ignoreCase = true)
                    if (frameCounter.get() != beforeFrames) h264Failures = 0
                    val unsupported = msg.contains("404") || msg.contains("503")
                    if (!nodeOffline && (unsupported || ++h264Failures >= 2)) {
                        useH264 = false
                        streamStatus = if (tr) "MJPEG moduna geçiliyor..." else "Switching to MJPEG..."
                        delay(200L)
                    } else {
                        if (state.usingRemoteRoute && DynamicBandWidth.adaptMobile(0, profile.fps, stalled = true)) {
                            bwEpoch++
                        }
                        streamStatus = if (nodeOffline) {
                            if (tr) "Düğüm (:8445) bağlı değil — yeniden deneniyor..." else "Node (:8445) not connected — retrying..."
                        } else {
                            if (tr) "H.264 yeniden bağlanıyor... (${msg.take(48)})" else "H.264 reconnecting... (${msg.take(48)})"
                        }
                        delay(1200L)
                    }
                }
                continue
            }

            if (!useFallbackPolling) {
                val mjpegFps = if (state.usingRemoteRoute) profile.fps.coerceAtMost(30) else profile.fps.coerceAtMost(60)
                val mjpegQuality = if (state.usingRemoteRoute) 68 else 94
                val mjpegScale = if (!state.usingRemoteRoute) 0 else profile.scaleWidth
                streamStatus = "MJPEG · $mjpegFps FPS"
                val beforeFrames = frameCounter.get()
                try {
                    MassApiClient.streamDesktopMjpeg(
                        baseUrl = state.effectiveEndpoint,
                        nodeId = nodeId,
                        fps = mjpegFps,
                        quality = mjpegQuality,
                        scaleWidth = mjpegScale,
                        caCertPem = state.caCertPem,
                        onFrame = { bmp ->
                            mjpegFailures = 0
                            fallbackBitmap = bmp
                            frameCounter.incrementAndGet()
                        },
                        monitorIndex = selectedMonitorIndex
                    )
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    val msg = e.localizedMessage ?: e.javaClass.simpleName
                    val nodeOffline = msg.contains("not connected", ignoreCase = true) ||
                        msg.contains("HTTP 502", ignoreCase = true)
                    if (frameCounter.get() != beforeFrames) mjpegFailures = 0
                    if (!nodeOffline && (msg.contains("404") || ++mjpegFailures >= 3)) {
                        useFallbackPolling = true
                        streamStatus = if (tr) "Kare moduna geçildi" else "Switched to frame mode"
                        delay(200L)
                    } else {
                        streamStatus = if (nodeOffline) {
                            if (tr) "Düğüm (:8445) bağlı değil — yeniden deneniyor..." else "Node (:8445) not connected — retrying..."
                        } else {
                            if (tr) "Akış yeniden bağlanıyor... (${msg.take(48)})" else "Stream reconnecting... (${msg.take(48)})"
                        }
                        delay(1200L)
                    }
                }
            } else {
                var okFrame = false
                try {
                    val enc = URLEncoder.encode(nodeId, "UTF-8")
                    val frameQ = if (state.usingRemoteRoute) 68 else 90
                    val res = MassApiClient.signedRequest(
                        baseUrl = state.effectiveEndpoint,
                        path = "/v1/desktop/frame?node_id=$enc&quality=$frameQ&monitor=$selectedMonitorIndex",
                        method = "GET",
                        caCertPem = state.caCertPem
                    )
                    if (res.statusCode in 200..299) {
                        val b64 = JSONObject(res.body).optString("frame_b64", "")
                        if (b64.isNotEmpty()) {
                            val bytes = Base64.decode(b64, Base64.DEFAULT)
                            val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                            if (bmp != null) {
                                fallbackBitmap = bmp
                                frameCounter.incrementAndGet()
                                okFrame = true
                                streamStatus = "Frame · ${profile.label}"
                            }
                        }
                        if (!okFrame) {
                            streamStatus = if (tr) "Boş görüntü karesi alındı" else "Empty desktop frame received"
                        }
                    } else {
                        val err = runCatching { JSONObject(res.body).optString("error", "") }.getOrDefault("")
                        streamStatus = if (tr) "Kare HTTP ${res.statusCode}: ${err.take(48)}" else "Frame HTTP ${res.statusCode}: ${err.take(48)}"
                    }
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    val msg = e.localizedMessage ?: e.javaClass.simpleName
                    streamStatus = if (tr) "Kare hatası: ${msg.take(48)}" else "Frame error: ${msg.take(48)}"
                }
                delay(if (okFrame) 160L else 900L)
            }
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false
        )
    ) {
        val dialogView = LocalView.current
        SideEffect {
            val dialogWindow = (dialogView.parent as? DialogWindowProvider)?.window
            if (dialogWindow != null) {
                dialogWindow.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
                WindowCompat.setDecorFitsSystemWindows(dialogWindow, false)
                val ctrl = WindowCompat.getInsetsController(dialogWindow, dialogView)
                ctrl.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
                ctrl.hide(WindowInsetsCompat.Type.systemBars())
            }
        }

        val selectedMonitor = monitors.getOrNull(selectedMonitorIndex)
        val bmpSnap = fallbackBitmap
        val remoteW = selectedMonitor?.width?.takeIf { it > 0 } ?: bmpSnap?.width?.takeIf { it > 0 } ?: 1920
        val remoteH = selectedMonitor?.height?.takeIf { it > 0 } ?: bmpSnap?.height?.takeIf { it > 0 } ?: 1080
        val remoteAspect = remoteW.toFloat() / remoteH.toFloat()
        val vw = viewportSize.width.coerceAtLeast(1).toFloat()
        val vh = viewportSize.height.coerceAtLeast(1).toFloat()
        val viewportMetrics = DesktopViewportMath.compute(
            viewportW = vw,
            viewportH = vh,
            remoteAspect = remoteAspect,
            scaleMode = scaleMode,
            zoomScale = zoomScale,
            panX = panX,
            panY = panY
        )
        val density = LocalDensity.current

        fun resetFitView() {
            scaleMode = DesktopScaleMode.Fit
            zoomScale = 1f
            panX = 0f
            panY = 0f
            panLockMode = false
        }

        fun setZoomAroundCenter(targetZoom: Float) {
            val clampedZ = targetZoom.coerceIn(DesktopViewportMath.MIN_ZOOM, DesktopViewportMath.MAX_ZOOM)
            val (_, nx, ny) = DesktopViewportMath.applyFocalZoomAndPan(
                viewportW = vw,
                viewportH = vh,
                remoteAspect = remoteAspect,
                scaleMode = scaleMode,
                oldZoom = zoomScale,
                oldPanX = panX,
                oldPanY = panY,
                zoomFactor = clampedZ / zoomScale.coerceAtLeast(1f),
                centroidX = vw / 2f,
                centroidY = vh / 2f,
                panDeltaX = 0f,
                panDeltaY = 0f
            )
            zoomScale = clampedZ
            if (clampedZ <= 1.01f && scaleMode == DesktopScaleMode.Fit) {
                panX = 0f
                panY = 0f
                panLockMode = false
            } else {
                panX = nx
                panY = ny
            }
        }

        LaunchedEffect(selectedMonitorIndex) {
            resetFitView()
        }

        val latestZoom by rememberUpdatedState(zoomScale)
        val latestPanX by rememberUpdatedState(panX)
        val latestPanY by rememberUpdatedState(panY)
        val latestScaleMode by rememberUpdatedState(scaleMode)
        val latestPanLock by rememberUpdatedState(panLockMode)
        val latestMetrics by rememberUpdatedState(viewportMetrics)
        val latestViewport by rememberUpdatedState(viewportSize)
        val latestAspect by rememberUpdatedState(remoteAspect)

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black)
                .imePadding()
        ) {
            Box(
                modifier = Modifier
                    .fillMaxSize()
                    .clipToBounds()
                    .onSizeChanged { viewportSize = it }
                    .pointerInput(nodeId, selectedMonitorIndex) {
                        var lastTapMs = 0L
                        var lastTapX = 0f
                        var lastTapY = 0f
                        awaitEachGesture {
                            val down = awaitFirstDown(requireUnconsumed = false)
                            val downTime = System.currentTimeMillis()
                            val startPos = down.position
                            var maxPointers = 1
                            var moved = false
                            var dragging = false
                            var pannedSingle = false
                            var twoFingerMode = 0 // 0=none, 1=zoom_pan, 2=scroll
                            var lastPos = startPos
                            var lastSendMs = 0L
                            var scrollAccum = 0f
                            var prevCentroid: Offset? = null
                            var startCentroid: Offset? = null
                            var prevSpan = 0f
                            var startSpan = 0f

                            fun normPair(px: Float, py: Float): Pair<Float, Float> =
                                DesktopViewportMath.screenToRemoteNorm(px, py, latestMetrics)

                            while (true) {
                                val event = awaitPointerEvent()
                                val pressed = event.changes.filter { it.pressed }
                                if (pressed.size > maxPointers) maxPointers = pressed.size
                                if (pressed.isEmpty()) break

                                val nowMs = System.currentTimeMillis()
                                if (pressed.size >= 2) {
                                    val p0 = pressed[0].position
                                    val p1 = pressed[1].position
                                    val centroid = Offset((p0.x + p1.x) / 2f, (p0.y + p1.y) / 2f)
                                    val span = hypot(p1.x - p0.x, p1.y - p0.y)

                                    if (prevCentroid == null) {
                                        prevCentroid = centroid
                                        startCentroid = centroid
                                        prevSpan = span
                                        startSpan = span
                                    } else {
                                        val sCentroid = startCentroid ?: centroid
                                        val dcx = centroid.x - prevCentroid.x
                                        val dcy = centroid.y - prevCentroid.y
                                        val spanDeltaFromStart = abs(span - startSpan)
                                        val moveFromStart = abs(centroid.x - sCentroid.x) + abs(centroid.y - sCentroid.y)
                                        if (spanDeltaFromStart > 14f || moveFromStart > 14f) {
                                            moved = true
                                        }

                                        val alreadyTransformable = latestZoom > 1.02f || latestScaleMode == DesktopScaleMode.Fill
                                        if (twoFingerMode == 0) {
                                            if (spanDeltaFromStart > 22f || (alreadyTransformable && moveFromStart > 14f)) {
                                                twoFingerMode = 1
                                            } else if (abs(centroid.y - sCentroid.y) > 18f && spanDeltaFromStart <= 22f) {
                                                twoFingerMode = 2
                                            }
                                        }

                                        if (twoFingerMode == 1) {
                                            if (dragging) {
                                                dragging = false
                                                val (ex, ey) = normPair(lastPos.x, lastPos.y)
                                                emitInput(
                                                    JSONObject().apply {
                                                        put("target_node_id", nodeId)
                                                        put("type", "drag_end")
                                                        put("x_norm", ex)
                                                        put("y_norm", ey)
                                                    }
                                                )
                                            }
                                            val zoomFactor = if (prevSpan > 12f && span > 12f) {
                                                (span / prevSpan).coerceIn(0.5f, 2.0f)
                                            } else 1f
                                            val curVw = latestViewport.width.coerceAtLeast(1).toFloat()
                                            val curVh = latestViewport.height.coerceAtLeast(1).toFloat()
                                            val (nz, npx, npy) = DesktopViewportMath.applyFocalZoomAndPan(
                                                viewportW = curVw,
                                                viewportH = curVh,
                                                remoteAspect = latestAspect,
                                                scaleMode = latestScaleMode,
                                                oldZoom = latestZoom,
                                                oldPanX = latestPanX,
                                                oldPanY = latestPanY,
                                                zoomFactor = zoomFactor,
                                                centroidX = centroid.x,
                                                centroidY = centroid.y,
                                                panDeltaX = dcx,
                                                panDeltaY = dcy
                                            )
                                            zoomScale = nz
                                            panX = npx
                                            panY = npy
                                            if (nz <= 1.01f && latestScaleMode == DesktopScaleMode.Fit) {
                                                panLockMode = false
                                            }
                                            pressed.forEach { it.consume() }
                                        } else if (twoFingerMode == 2 && abs(dcy) > 2f) {
                                            if (dragging) {
                                                dragging = false
                                                val (ex, ey) = normPair(lastPos.x, lastPos.y)
                                                emitInput(
                                                    JSONObject().apply {
                                                        put("target_node_id", nodeId)
                                                        put("type", "drag_end")
                                                        put("x_norm", ex)
                                                        put("y_norm", ey)
                                                    }
                                                )
                                            }
                                            scrollAccum += dcy
                                            if (abs(scrollAccum) >= 18f && (nowMs - lastSendMs) >= 22L) {
                                                val steps = (scrollAccum / 18f).toInt().coerceIn(-5, 5)
                                                scrollAccum -= steps * 18f
                                                lastSendMs = nowMs
                                                val (sx, sy) = normPair(centroid.x, centroid.y)
                                                emitInput(
                                                    JSONObject().apply {
                                                        put("target_node_id", nodeId)
                                                        put("type", "scroll")
                                                        put("x_norm", sx)
                                                        put("y_norm", sy)
                                                        put("delta_y", -steps)
                                                    }
                                                )
                                            }
                                        }

                                        prevCentroid = centroid
                                        prevSpan = span
                                    }
                                    lastPos = centroid
                                } else {
                                    prevCentroid = null
                                    val cur = pressed.first().position
                                    val dx = cur.x - lastPos.x
                                    val dy = cur.y - lastPos.y
                                    val totalDist = abs(cur.x - startPos.x) + abs(cur.y - startPos.y)
                                    if (totalDist > 14f) moved = true

                                    if (maxPointers == 1 && moved && twoFingerMode == 0) {
                                        val canPanSingle = latestPanLock && (latestZoom > 1.02f || latestScaleMode == DesktopScaleMode.Fill)
                                        if (canPanSingle) {
                                            pannedSingle = true
                                            val curVw = latestViewport.width.coerceAtLeast(1).toFloat()
                                            val curVh = latestViewport.height.coerceAtLeast(1).toFloat()
                                            val m = DesktopViewportMath.compute(
                                                viewportW = curVw,
                                                viewportH = curVh,
                                                remoteAspect = latestAspect,
                                                scaleMode = latestScaleMode,
                                                zoomScale = latestZoom,
                                                panX = latestPanX + dx,
                                                panY = latestPanY + dy
                                            )
                                            panX = m.clampedPanX
                                            panY = m.clampedPanY
                                            pressed.first().consume()
                                        } else if (!dragging) {
                                            dragging = true
                                            lastSendMs = nowMs
                                            val (sx, sy) = normPair(startPos.x, startPos.y)
                                            emitInput(
                                                JSONObject().apply {
                                                    put("target_node_id", nodeId)
                                                    put("type", "drag_start")
                                                    put("x_norm", sx)
                                                    put("y_norm", sy)
                                                }
                                            )
                                        } else if ((abs(dx) > 1.5f || abs(dy) > 1.5f) && (nowMs - lastSendMs) >= 16L) {
                                            lastSendMs = nowMs
                                            val (cx, cy) = normPair(cur.x, cur.y)
                                            emitInput(
                                                JSONObject().apply {
                                                    put("target_node_id", nodeId)
                                                    put("type", "drag_move")
                                                    put("x_norm", cx)
                                                    put("y_norm", cy)
                                                }
                                            )
                                        }
                                    }
                                    lastPos = cur
                                }
                            }

                            if (twoFingerMode != 0 || pannedSingle) {
                                return@awaitEachGesture
                            }

                            val elapsed = System.currentTimeMillis() - downTime
                            val (nx, ny) = normPair(lastPos.x, lastPos.y)

                            if (dragging) {
                                emitInput(
                                    JSONObject().apply {
                                        put("target_node_id", nodeId)
                                        put("type", "drag_end")
                                        put("x_norm", nx)
                                        put("y_norm", ny)
                                    }
                                )
                            } else when {
                                maxPointers >= 3 -> {
                                    emitInput(
                                        JSONObject().apply {
                                            put("target_node_id", nodeId)
                                            put("type", "key")
                                            put("key", "alt+Tab")
                                        }
                                    )
                                }
                                maxPointers == 2 && !moved -> {
                                    emitInput(
                                        JSONObject().apply {
                                            put("target_node_id", nodeId)
                                            put("type", "right_click")
                                            put("x_norm", nx)
                                            put("y_norm", ny)
                                        }
                                    )
                                }
                                !moved && elapsed >= 420L -> {
                                    emitInput(
                                        JSONObject().apply {
                                            put("target_node_id", nodeId)
                                            put("type", "right_click")
                                            put("x_norm", nx)
                                            put("y_norm", ny)
                                        }
                                    )
                                }
                                !moved -> {
                                    val now = System.currentTimeMillis()
                                    val isDouble = (now - lastTapMs) < 300L &&
                                        abs(lastPos.x - lastTapX) < 60f &&
                                        abs(lastPos.y - lastTapY) < 60f
                                    lastTapMs = now
                                    lastTapX = lastPos.x
                                    lastTapY = lastPos.y
                                    emitInput(
                                        JSONObject().apply {
                                            put("target_node_id", nodeId)
                                            put("type", if (isDouble) "double_click" else "click")
                                            put("x_norm", nx)
                                            put("y_norm", ny)
                                        }
                                    )
                                }
                            }
                        }
                    }
            ) {
                val baseModifier = if (viewportSize.width > 1 && viewportSize.height > 1) {
                    with(density) {
                        Modifier
                            .align(Alignment.Center)
                            .requiredSize(viewportMetrics.baseWidth.toDp(), viewportMetrics.baseHeight.toDp())
                    }
                } else {
                    Modifier.fillMaxSize()
                }
                val videoModifier = baseModifier.graphicsLayer {
                    scaleX = zoomScale
                    scaleY = zoomScale
                    translationX = viewportMetrics.clampedPanX
                    translationY = viewportMetrics.clampedPanY
                    transformOrigin = TransformOrigin.Center
                }
                if (useH264) {
                    AndroidView(
                        factory = { ctx ->
                            TextureView(ctx).apply {
                                isOpaque = true
                                var ownedSurface: Surface? = null
                                surfaceTextureListener = object : TextureView.SurfaceTextureListener {
                                    override fun onSurfaceTextureAvailable(st: SurfaceTexture, w: Int, h: Int) {
                                        ownedSurface?.release()
                                        ownedSurface = Surface(st)
                                        activeSurface = ownedSurface
                                    }

                                    override fun onSurfaceTextureSizeChanged(st: SurfaceTexture, w: Int, h: Int) {
                                        // Aynı Surface korunur — Sığdır/Doldur veya yakınlaştırmada H.264 kesilmez
                                    }

                                    override fun onSurfaceTextureDestroyed(st: SurfaceTexture): Boolean {
                                        activeSurface = null
                                        ownedSurface?.release()
                                        ownedSurface = null
                                        return true
                                    }

                                    override fun onSurfaceTextureUpdated(st: SurfaceTexture) = Unit
                                }
                            }
                        },
                        modifier = videoModifier
                    )
                    if (liveFps == 0) {
                        Text(
                            text = streamStatus,
                            style = PortalTypography.monoMetric,
                            color = PortalPalette.TextSecondary,
                            modifier = Modifier
                                .align(Alignment.Center)
                                .clip(RoundedCornerShape(10.dp))
                                .background(PortalPalette.SurfaceCard.copy(alpha = 0.85f))
                                .padding(horizontal = 14.dp, vertical = 8.dp)
                        )
                    }
                } else {
                    val bmp = fallbackBitmap
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Remote Desktop",
                            contentScale = ContentScale.FillBounds,
                            filterQuality = FilterQuality.High,
                            modifier = videoModifier
                        )
                    } else {
                        Text(
                            text = streamStatus,
                            style = PortalTypography.monoMetric,
                            color = PortalPalette.TextSecondary,
                            modifier = Modifier.align(Alignment.Center)
                        )
                    }
                }
            }

            if (zoomScale > 1.02f || scaleMode == DesktopScaleMode.Fill || panLockMode) {
                Row(
                    modifier = Modifier
                        .align(Alignment.TopStart)
                        .padding(start = 12.dp, top = 10.dp)
                        .clip(RoundedCornerShape(10.dp))
                        .background(PortalPalette.SurfaceCard.copy(alpha = 0.86f))
                        .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(10.dp))
                        .padding(horizontal = 10.dp, vertical = 6.dp),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    val modeTag = if (scaleMode == DesktopScaleMode.Fill) {
                        if (tr) "Doldur" else "Fill"
                    } else {
                        if (tr) "1:1 Doğal" else "1:1 Native"
                    }
                    val zoomTxt = String.format(Locale.US, "%.1fx", zoomScale)
                    Text(
                        text = "${remoteW}×${remoteH} · $zoomTxt · $modeTag",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextPrimary
                    )
                    Text(
                        text = if (tr) "Sığdır" else "Fit",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.Accent,
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(PortalPalette.AccentSoft)
                            .clickable { resetFitView() }
                            .padding(horizontal = 7.dp, vertical = 2.dp)
                    )
                }
            }

            if (showScrollStrip) {
                Box(
                    modifier = Modifier
                        .align(Alignment.CenterEnd)
                        .padding(end = 68.dp)
                        .width(34.dp)
                        .height(210.dp)
                        .clip(RoundedCornerShape(12.dp))
                        .background(PortalPalette.SurfaceCard.copy(alpha = 0.85f))
                        .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(12.dp))
                        .pointerInput(nodeId) {
                            var accum = 0f
                            detectVerticalDragGestures { _, dragAmount ->
                                accum += dragAmount
                                if (abs(accum) >= 20f) {
                                    val steps = (accum / 20f).toInt()
                                    accum -= steps * 20f
                                    emitInput(
                                        JSONObject().apply {
                                            put("target_node_id", nodeId)
                                            put("type", "scroll")
                                            put("x_norm", 0.5)
                                            put("y_norm", 0.5)
                                            put("delta_y", -steps)
                                        }
                                    )
                                }
                            }
                        },
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "▲\n\n▼",
                        style = PortalTypography.monoCaption,
                        color = PortalPalette.TextSecondary,
                        textAlign = TextAlign.Center
                    )
                }
            }

            Column(
                modifier = Modifier
                    .align(Alignment.CenterEnd)
                    .padding(end = 10.dp, top = 8.dp, bottom = 8.dp)
                    .clip(RoundedCornerShape(14.dp))
                    .background(PortalPalette.SurfaceCard.copy(alpha = 0.88f))
                    .border(0.5.dp, PortalPalette.Hairline, RoundedCornerShape(14.dp))
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 6.dp, vertical = 8.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                Text(
                    text = bwLabel,
                    style = PortalTypography.monoCaption.copy(fontSize = 9.5.sp),
                    color = PortalPalette.Accent,
                    textAlign = TextAlign.Center
                )
                if (monitors.size > 1) {
                    HudChip(
                        label = "M${selectedMonitorIndex + 1}/${monitors.size}",
                        active = true,
                        onClick = {
                            selectedMonitorIndex = (selectedMonitorIndex + 1) % monitors.size
                        }
                    )
                }
                HudChip(
                    label = when {
                        zoomScale > 1.02f -> if (tr) "Sığdır" else "Fit"
                        scaleMode == DesktopScaleMode.Fit -> if (tr) "Sığdır" else "Fit"
                        else -> if (tr) "Doldur" else "Fill"
                    },
                    active = scaleMode == DesktopScaleMode.Fit && zoomScale <= 1.02f,
                    onClick = {
                        if (zoomScale > 1.02f) {
                            resetFitView()
                        } else if (scaleMode == DesktopScaleMode.Fit) {
                            scaleMode = DesktopScaleMode.Fill
                            panX = 0f
                            panY = 0f
                        } else {
                            resetFitView()
                        }
                    }
                )
                HudChip(
                    label = "+",
                    active = zoomScale > 1.02f,
                    onClick = {
                        val next = when {
                            zoomScale < 1.45f -> 1.5f
                            zoomScale < 1.95f -> 2.0f
                            zoomScale < 2.95f -> 3.0f
                            zoomScale < 3.95f -> 4.0f
                            zoomScale < 4.95f -> 5.0f
                            else -> 6.0f
                        }
                        setZoomAroundCenter(next)
                    }
                )
                HudChip(
                    label = String.format(Locale.US, "%.1fx", zoomScale),
                    active = zoomScale > 1.02f,
                    onClick = {
                        val next = when {
                            zoomScale < 1.5f -> 2.0f
                            zoomScale < 3.0f -> 3.5f
                            else -> 1.0f
                        }
                        if (next <= 1.01f) resetFitView() else setZoomAroundCenter(next)
                    }
                )
                if (zoomScale > 1.02f) {
                    HudChip(
                        label = "−",
                        active = false,
                        onClick = {
                            val next = (zoomScale - 0.5f).coerceAtLeast(1f)
                            if (next <= 1.01f && scaleMode == DesktopScaleMode.Fit) {
                                resetFitView()
                            } else {
                                setZoomAroundCenter(next)
                            }
                        }
                    )
                }
                if (zoomScale > 1.02f || scaleMode == DesktopScaleMode.Fill) {
                    HudChip(
                        label = if (tr) "Gez" else "Pan",
                        active = panLockMode,
                        onClick = { panLockMode = !panLockMode }
                    )
                }
                HudChip(
                    label = if (useH264) "H264" else "MJPG",
                    active = useH264,
                    onClick = { useH264 = !useH264 }
                )
                HudChip(
                    label = "$liveFps\nFPS",
                    active = targetFps == 60,
                    onClick = { targetFps = if (targetFps == 60) 30 else 60 }
                )
                HudChip(
                    label = if (tr) "Kaydır" else "Scroll",
                    active = showScrollStrip,
                    onClick = { showScrollStrip = !showScrollStrip }
                )
                HudChip(
                    label = if (tr) "Klavye" else "Keys",
                    active = showKeyboardDock,
                    onClick = { showKeyboardDock = !showKeyboardDock }
                )
                HudChip(
                    label = "×",
                    active = false,
                    textColor = PortalPalette.StatusOffline,
                    onClick = onDismiss
                )
            }

            if (showKeyboardDock) {
                Column(
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .fillMaxWidth()
                        .background(PortalPalette.Background.copy(alpha = 0.94f))
                        .border(0.5.dp, PortalPalette.Hairline)
                        .padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        listOf(
                            "Esc" to "Escape",
                            "Tab" to "Tab",
                            "Enter" to "Return",
                            "Back" to "BackSpace",
                            "Ctrl+C" to "ctrl+c",
                            "Ctrl+V" to "ctrl+v",
                            "Alt+Tab" to "alt+Tab",
                            "Super" to "Super_L"
                        ).forEach { (label, keySpec) ->
                            val shape = RoundedCornerShape(8.dp)
                            Box(
                                modifier = Modifier
                                    .clip(shape)
                                    .background(PortalPalette.SurfaceElevated)
                                    .border(0.5.dp, PortalPalette.Hairline, shape)
                                    .clickable {
                                        emitInput(
                                            JSONObject().apply {
                                                put("target_node_id", nodeId)
                                                put("type", "key")
                                                put("key", keySpec)
                                            }
                                        )
                                    }
                                    .padding(horizontal = 10.dp, vertical = 6.dp)
                            ) {
                                Text(text = label, style = PortalTypography.monoCaption, color = PortalPalette.TextPrimary)
                            }
                        }
                        listOf(
                            (if (tr) "PC→Tel" else "PC→Phone") to false,
                            (if (tr) "Tel→PC" else "Phone→PC") to true
                        ).forEach { (label, pushToPc) ->
                            val shape = RoundedCornerShape(8.dp)
                            Box(
                                modifier = Modifier
                                    .clip(shape)
                                    .background(PortalPalette.AccentSoft)
                                    .border(0.5.dp, PortalPalette.Accent.copy(alpha = 0.5f), shape)
                                    .clickable {
                                        dialogScope.launch {
                                            val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
                                            if (pushToPc) {
                                                val clipText = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString() ?: ""
                                                if (clipText.isBlank()) {
                                                    clipboardFeedback = if (tr) "Telefon panosu boş" else "Phone clipboard empty"
                                                } else {
                                                    val body = JSONObject().apply {
                                                        put("node_id", nodeId)
                                                        put("op", "set")
                                                        put("text", clipText)
                                                    }.toString()
                                                    val res = runCatching {
                                                        MassApiClient.signedRequest(
                                                            baseUrl = state.effectiveEndpoint,
                                                            path = "/v1/nodes/clipboard",
                                                            method = "POST",
                                                            caCertPem = state.caCertPem,
                                                            jsonBody = body
                                                        )
                                                    }.getOrNull()
                                                    clipboardFeedback = if (res != null && res.statusCode in 200..299) {
                                                        if (tr) "Pano PC'ye gönderildi" else "Sent clipboard to PC"
                                                    } else {
                                                        if (tr) "Pano gönderilemedi" else "Clipboard push failed"
                                                    }
                                                }
                                            } else {
                                                val body = JSONObject().apply {
                                                    put("node_id", nodeId)
                                                    put("op", "get")
                                                }.toString()
                                                val res = runCatching {
                                                    MassApiClient.signedRequest(
                                                        baseUrl = state.effectiveEndpoint,
                                                        path = "/v1/nodes/clipboard",
                                                        method = "POST",
                                                        caCertPem = state.caCertPem,
                                                        jsonBody = body
                                                    )
                                                }.getOrNull()
                                                if (res != null && res.statusCode in 200..299) {
                                                    val txt = JSONObject(res.body).optJSONObject("data")?.optString("text", "") ?: ""
                                                    cm?.setPrimaryClip(ClipData.newPlainText("MASS", txt))
                                                    clipboardFeedback = if (txt.isEmpty()) {
                                                        if (tr) "PC panosu boş" else "PC clipboard empty"
                                                    } else {
                                                        if (tr) "PC panosu kopyalandı (${txt.length} kr)" else "Copied PC clipboard (${txt.length} ch)"
                                                    }
                                                } else {
                                                    clipboardFeedback = if (tr) "PC panosu okunamadı" else "Clipboard pull failed"
                                                }
                                            }
                                        }
                                    }
                                    .padding(horizontal = 10.dp, vertical = 6.dp)
                            ) {
                                Text(text = label, style = PortalTypography.monoCaption, color = PortalPalette.Accent)
                            }
                        }
                    }

                    if (!clipboardFeedback.isNullOrBlank()) {
                        Text(
                            text = clipboardFeedback!!,
                            style = PortalTypography.monoCaption,
                            color = PortalPalette.Accent
                        )
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        OutlinedTextField(
                            value = keyboardText,
                            onValueChange = { keyboardText = it },
                            placeholder = {
                                Text(
                                    text = if (tr) "Metin gönder..." else "Send text...",
                                    style = PortalTypography.monoCaption,
                                    color = PortalPalette.TextSecondary
                                )
                            },
                            singleLine = true,
                            textStyle = PortalTypography.bodyThin.copy(color = PortalPalette.TextPrimary),
                            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
                            keyboardActions = KeyboardActions(
                                onSend = {
                                    if (keyboardText.isNotEmpty()) {
                                        emitInput(
                                            JSONObject().apply {
                                                put("target_node_id", nodeId)
                                                put("type", "text")
                                                put("text", keyboardText)
                                            }
                                        )
                                        keyboardText = ""
                                    }
                                }
                            ),
                            shape = RoundedCornerShape(10.dp),
                            colors = OutlinedTextFieldDefaults.colors(
                                focusedBorderColor = PortalPalette.Accent,
                                unfocusedBorderColor = PortalPalette.Hairline,
                                focusedContainerColor = PortalPalette.SurfaceCard,
                                unfocusedContainerColor = PortalPalette.SurfaceCard
                            ),
                            modifier = Modifier.weight(1f)
                        )
                        MatteButton(
                            onClick = {
                                if (keyboardText.isNotEmpty()) {
                                    emitInput(
                                        JSONObject().apply {
                                            put("target_node_id", nodeId)
                                            put("type", "text")
                                            put("text", keyboardText)
                                        }
                                    )
                                    keyboardText = ""
                                }
                            },
                            containerColor = PortalPalette.Accent,
                            contentColor = PortalPalette.Background
                        ) {
                            Text(text = if (tr) "Gönder" else "Send", style = PortalTypography.monoMetric)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HudChip(
    label: String,
    active: Boolean,
    textColor: Color = if (active) PortalPalette.Accent else PortalPalette.TextPrimary,
    onClick: () -> Unit
) {
    val shape = RoundedCornerShape(10.dp)
    Box(
        modifier = Modifier
            .width(46.dp)
            .clip(shape)
            .background(if (active) PortalPalette.AccentSoft else PortalPalette.SurfaceElevated)
            .border(0.5.dp, if (active) PortalPalette.Accent.copy(alpha = 0.6f) else PortalPalette.Hairline, shape)
            .clickable(onClick = onClick)
            .padding(vertical = 7.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            style = PortalTypography.monoCaption.copy(fontSize = 10.sp),
            color = textColor,
            textAlign = TextAlign.Center
        )
    }
}
