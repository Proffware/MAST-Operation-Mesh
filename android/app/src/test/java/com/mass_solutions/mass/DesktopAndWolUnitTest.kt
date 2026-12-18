package com.mass_solutions.mass

import com.mass_solutions.mass.security.SecurityGuard
import com.mass_solutions.mass.ui.DesktopScaleMode
import com.mass_solutions.mass.ui.DesktopViewportMath
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DesktopAndWolUnitTest {

    @Test
    fun normalizeMacAddressAcceptsCommonFormatsAndRejectsInvalid() {
        assertEquals("AA:BB:CC:11:22:33", SecurityGuard.normalizeMacAddress("aa-bb-cc-11-22-33"))
        assertEquals("DE:AD:BE:EF:01:23", SecurityGuard.normalizeMacAddress("deadbeef0123"))
        assertEquals("00:11:22:33:44:55", SecurityGuard.normalizeMacAddress(" 00:11:22:33:44:55 "))
        assertNull(SecurityGuard.normalizeMacAddress("00:00:00:00:00:00"))
        assertNull(SecurityGuard.normalizeMacAddress("FF:FF:FF:FF:FF:FF"))
        assertNull(SecurityGuard.normalizeMacAddress("not-a-mac"))
        assertNull(SecurityGuard.normalizeMacAddress(""))
    }

    @Test
    fun fitModePreservesAspectRatioAndCentersContent() {
        // 2400x1080 wide phone showing 16:9 desktop (1920x1080)
        val m = DesktopViewportMath.compute(
            viewportW = 2400f,
            viewportH = 1080f,
            remoteAspect = 16f / 9f,
            scaleMode = DesktopScaleMode.Fit,
            zoomScale = 1f,
            panX = 0f,
            panY = 0f
        )
        assertEquals(1920f, m.baseWidth, 0.5f)
        assertEquals(1080f, m.baseHeight, 0.5f)
        assertEquals(240f, m.displayLeft, 0.5f)
        assertEquals(0f, m.displayTop, 0.5f)
        assertEquals(0f, m.maxPanX, 0.01f)
        assertEquals(0f, m.maxPanY, 0.01f)

        val (cx, cy) = DesktopViewportMath.screenToRemoteNorm(1200f, 540f, m)
        assertEquals(0.5f, cx, 0.001f)
        assertEquals(0.5f, cy, 0.001f)
    }

    @Test
    fun fillModeCoversViewportWithoutDistortionAndAllowsPan() {
        val m = DesktopViewportMath.compute(
            viewportW = 2400f,
            viewportH = 1080f,
            remoteAspect = 16f / 9f,
            scaleMode = DesktopScaleMode.Fill,
            zoomScale = 1f,
            panX = 999f,
            panY = 999f
        )
        assertEquals(2400f, m.baseWidth, 0.5f)
        assertEquals(1350f, m.baseHeight, 0.5f)
        assertEquals(0f, m.clampedPanX, 0.01f)
        assertEquals(135f, m.clampedPanY, 0.5f)
    }

    @Test
    fun focalZoomPreservesContentPointUnderFingersAndMapsCoordinatesAccurately() {
        val vw = 1920f
        val vh = 1080f
        val aspect = 16f / 9f

        val initial = DesktopViewportMath.compute(vw, vh, aspect, DesktopScaleMode.Fit, 1f, 0f, 0f)
        val focalX = 1440f // 0.75 of width
        val focalY = 270f  // 0.25 of height
        val (beforeNx, beforeNy) = DesktopViewportMath.screenToRemoteNorm(focalX, focalY, initial)
        assertEquals(0.75f, beforeNx, 0.001f)
        assertEquals(0.25f, beforeNy, 0.001f)

        val (newZoom, newPanX, newPanY) = DesktopViewportMath.applyFocalZoomAndPan(
            viewportW = vw,
            viewportH = vh,
            remoteAspect = aspect,
            scaleMode = DesktopScaleMode.Fit,
            oldZoom = 1f,
            oldPanX = 0f,
            oldPanY = 0f,
            zoomFactor = 3f,
            centroidX = focalX,
            centroidY = focalY,
            panDeltaX = 0f,
            panDeltaY = 0f
        )
        assertEquals(3f, newZoom, 0.001f)

        val zoomed = DesktopViewportMath.compute(vw, vh, aspect, DesktopScaleMode.Fit, newZoom, newPanX, newPanY)
        val (afterNx, afterNy) = DesktopViewportMath.screenToRemoteNorm(focalX, focalY, zoomed)
        assertEquals(beforeNx, afterNx, 0.002f)
        assertEquals(beforeNy, afterNy, 0.002f)
        assertTrue(zoomed.displayWidth > vw)
        assertTrue(zoomed.displayHeight > vh)
    }
}
