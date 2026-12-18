package com.mass_solutions.mass.ui

import kotlin.math.max

enum class DesktopScaleMode { Fit, Fill }

data class DesktopViewportMetrics(
    val baseWidth: Float,
    val baseHeight: Float,
    val displayWidth: Float,
    val displayHeight: Float,
    val displayLeft: Float,
    val displayTop: Float,
    val clampedPanX: Float,
    val clampedPanY: Float,
    val maxPanX: Float,
    val maxPanY: Float
)

object DesktopViewportMath {
    const val MIN_ZOOM = 1f
    const val MAX_ZOOM = 6f

    fun compute(
        viewportW: Float,
        viewportH: Float,
        remoteAspect: Float,
        scaleMode: DesktopScaleMode,
        zoomScale: Float,
        panX: Float,
        panY: Float
    ): DesktopViewportMetrics {
        val vw = viewportW.coerceAtLeast(1f)
        val vh = viewportH.coerceAtLeast(1f)
        val aspect = remoteAspect.coerceIn(0.2f, 5f)
        val viewAspect = vw / vh

        val baseW: Float
        val baseH: Float
        when (scaleMode) {
            DesktopScaleMode.Fit -> {
                if (viewAspect > aspect) {
                    baseH = vh
                    baseW = vh * aspect
                } else {
                    baseW = vw
                    baseH = vw / aspect
                }
            }
            DesktopScaleMode.Fill -> {
                if (viewAspect > aspect) {
                    baseW = vw
                    baseH = vw / aspect
                } else {
                    baseH = vh
                    baseW = vh * aspect
                }
            }
        }

        val z = zoomScale.coerceIn(MIN_ZOOM, MAX_ZOOM)
        val dispW = baseW * z
        val dispH = baseH * z
        val maxPanX = max(0f, (dispW - vw) / 2f)
        val maxPanY = max(0f, (dispH - vh) / 2f)
        val clampedX = panX.coerceIn(-maxPanX, maxPanX)
        val clampedY = panY.coerceIn(-maxPanY, maxPanY)
        val dispLeft = (vw - dispW) / 2f + clampedX
        val dispTop = (vh - dispH) / 2f + clampedY

        return DesktopViewportMetrics(
            baseWidth = baseW,
            baseHeight = baseH,
            displayWidth = dispW,
            displayHeight = dispH,
            displayLeft = dispLeft,
            displayTop = dispTop,
            clampedPanX = clampedX,
            clampedPanY = clampedY,
            maxPanX = maxPanX,
            maxPanY = maxPanY
        )
    }

    fun applyFocalZoomAndPan(
        viewportW: Float,
        viewportH: Float,
        remoteAspect: Float,
        scaleMode: DesktopScaleMode,
        oldZoom: Float,
        oldPanX: Float,
        oldPanY: Float,
        zoomFactor: Float,
        centroidX: Float,
        centroidY: Float,
        panDeltaX: Float,
        panDeltaY: Float
    ): Triple<Float, Float, Float> {
        val safeOldZoom = oldZoom.coerceIn(MIN_ZOOM, MAX_ZOOM)
        val newZoom = (safeOldZoom * zoomFactor).coerceIn(MIN_ZOOM, MAX_ZOOM)
        val ratio = newZoom / safeOldZoom
        val relX = centroidX - viewportW / 2f
        val relY = centroidY - viewportH / 2f
        val rawPanX = relX - (relX - oldPanX) * ratio + panDeltaX
        val rawPanY = relY - (relY - oldPanY) * ratio + panDeltaY
        val metrics = compute(viewportW, viewportH, remoteAspect, scaleMode, newZoom, rawPanX, rawPanY)
        return Triple(newZoom, metrics.clampedPanX, metrics.clampedPanY)
    }

    fun screenToRemoteNorm(
        px: Float,
        py: Float,
        metrics: DesktopViewportMetrics
    ): Pair<Float, Float> {
        val nx = ((px - metrics.displayLeft) / metrics.displayWidth.coerceAtLeast(1f)).coerceIn(0f, 1f)
        val ny = ((py - metrics.displayTop) / metrics.displayHeight.coerceAtLeast(1f)).coerceIn(0f, 1f)
        return nx to ny
    }
}
