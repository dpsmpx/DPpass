package com.dpsmpx.dppass.app.ui

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class PersonalVpnQrTest {
    @Test fun boundedQrRoundTrip() {
        val text = "synthetic client assignment"
        val pixels = PersonalVpnQr.pixels(text)
        assertEquals(512 * 512, pixels.size)
        assertEquals(text, QrImage.decode(pixels, 512, 512).valueOrNull())
    }

    @Test fun rejectsOversizedInput() {
        assertFailsWith<IllegalArgumentException> { PersonalVpnQr.pixels("x".repeat(2049)) }
    }
}
