package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsPlan
import com.dpsmpx.dppass.engine.xray.DptsScript
import java.io.InputStream

/** Portable UTF-8 source files and offline plans; no diagnostic execution. */
internal object DptsWorkspace {
    private const val MAX_BYTES = DptsScript.MAX_SOURCE_LENGTH * 4 + 3

    enum class Document { SCRIPT, ARCHIVE }

    /** File-picker results belong only to the same live editor and unchanged draft. */
    class ImportRequest<T : Any>(
        val owner: T,
        private val snapshot: DptsSavedScripts.EditorSnapshot,
        val document: Document = Document.SCRIPT,
    ) {
        fun matches(currentOwner: T?, currentSnapshot: DptsSavedScripts.EditorSnapshot?): Boolean =
            currentOwner === owner && currentSnapshot == snapshot
    }

    fun read(input: InputStream): String? {
        val text = input.readUtf8Document(MAX_BYTES) ?: return null
        // Unfinished scripts are editable; import never runs or saves them.
        return text.takeIf { it.length <= DptsScript.MAX_SOURCE_LENGTH && '\u0000' !in it }
    }

    fun preview(plan: DptsPlan): String = buildString {
        appendLine(plan.title)
        appendLine("Host: ${plan.host}")
        appendLine("Learn: ${if (plan.observeLearning) "observe" else "off"}")
        if (plan.suite != null) {
            appendLine("Suite: ${plan.suite}")
            if (plan.budgetMs > 0) appendLine("Probe budget: ${plan.budgetMs} ms")
            return@buildString
        }
        appendLine("Probes: ${plan.probes.size}")
        appendLine("Probe budget: ${plan.budgetMs} ms")
        appendLine()
        plan.probes.forEachIndexed { index, probe ->
            appendLine(
                "${index + 1}. ${probe.phase} / ${probe.protocol} / ${probe.method}" +
                    " · IP #${probe.ipIndex + 1} · #${probe.attempt} · ${probe.timeoutMs} ms",
            )
        }
    }
}
