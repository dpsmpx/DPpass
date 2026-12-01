package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PendingDocumentExportTest {
    @Test fun overlappingRequestsCannotReplaceTheFirstDocument() {
        val slot = PendingDocumentExport()
        assertTrue(slot.offer("first"))
        assertFalse(slot.offer("second"))
        assertEquals("first", slot.take())
        assertNull(slot.take())
        assertTrue(slot.offer("second"))
        assertEquals("second", slot.take())
    }

    @Test fun cancellationAndNewActivityDoNotRetainDocument() {
        val slot = PendingDocumentExport()
        assertTrue(slot.offer("private"))
        assertNull(PendingDocumentExport().take())
        slot.clear()
        slot.clear()
        assertNull(slot.take())
        assertTrue(slot.offer(""))
        assertFalse(slot.offer("other"))
        assertEquals("", slot.take())
    }
}
