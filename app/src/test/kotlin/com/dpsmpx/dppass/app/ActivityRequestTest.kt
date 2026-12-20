package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class ActivityRequestTest {
    @Test
    fun pickerAndVpnCallbacksHaveDistinctCodes() {
        val codes = ActivityRequest.entries.map { it.code }
        assertTrue(codes.all { it in 1..65535 })
        assertEquals(codes.size, codes.toSet().size)
        assertEquals(8, ActivityRequest.ARCHIVE_EXPORT.code)
        assertEquals(9, ActivityRequest.ARCHIVE_IMPORT.code)
    }
}
