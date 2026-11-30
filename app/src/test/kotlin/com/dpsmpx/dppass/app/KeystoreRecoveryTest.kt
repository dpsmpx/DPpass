package com.dpsmpx.dppass.app

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class KeystoreRecoveryTest {
    private class Invalidated : Exception()
    private fun run(probe: () -> Unit, events: MutableList<String>, remove: () -> Unit = {}) =
        KeystoreRecovery.prepare(probe, { it is Invalidated }, {
            events += "remove"
            remove()
        }, { events += "create" })

    @Test fun validKeyIsKeptForArchivedEnvelopes() {
        val events = mutableListOf<String>()
        run({ events += "probe" }, events)
        assertEquals(listOf("probe"), events)
    }

    @Test fun temporaryErrorNeverRemovesAlias() {
        val events = mutableListOf<String>()
        assertFailsWith<IllegalStateException> { run({ throw IllegalStateException("busy") }, events) }
        assertEquals(emptyList(), events)
    }

    @Test fun onlyConfirmedPermanentInvalidationRecreates() {
        val events = mutableListOf<String>()
        run({ throw Invalidated() }, events)
        assertEquals(listOf("remove", "create"), events)
    }

    @Test fun failureToRemoveNeverCreatesReplacement() {
        val events = mutableListOf<String>()
        assertFailsWith<IllegalStateException> {
            run({ throw Invalidated() }, events) { error("delete denied") }
        }
        assertEquals(listOf("remove"), events)
    }
}
