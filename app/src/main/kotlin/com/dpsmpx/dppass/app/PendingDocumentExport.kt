package com.dpsmpx.dppass.app

/** Activity-local, main-thread-only slot; never persisted because exports may contain secrets. */
internal class PendingDocumentExport {
    private var text: String? = null

    fun offer(value: String): Boolean {
        if (text != null) return false
        text = value
        return true
    }

    fun take(): String? = text.also { clear() }

    fun clear() { text = null }
}
