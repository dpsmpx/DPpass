package com.dpsmpx.dppass.app.ui

import android.app.AlertDialog
import android.content.Context
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.DptsMatrixComparison

internal object DptsMatrixComparisonDialog {
    fun show(context: Context, review: DptsMatrixComparison.Review, export: (String) -> Unit) {
        val text = render(context, review)
        Ui.secure(
            AlertDialog.Builder(context)
                .setTitle(R.string.dpts_compare_title)
                .setMessage(text)
                .setNeutralButton(R.string.dpts_compare_export) { _, _ -> export(text) }
                .setPositiveButton(android.R.string.ok, null)
                .show(),
        )
    }

    private fun render(context: Context, review: DptsMatrixComparison.Review): String = buildString {
        val reference = review.reference
        val repeat = review.repeat
        val limitation = review.limitation
        if (limitation != null) {
            appendLine(context.getString(limitationLabel(limitation)))
            reference?.let { appendSummary(context, R.string.dpts_compare_reference, it) }
            repeat?.let { appendSummary(context, R.string.dpts_compare_repeat, it) }
        } else {
            val repeatGroups = requireNotNull(repeat).groups
            for ((group, base) in requireNotNull(reference).groups) {
                val next = repeatGroups.getValue(group)
                appendLine()
                appendLine(group.label())
                appendLine(context.getString(R.string.dpts_compare_label, context.getString(R.string.dpts_compare_reference), base.label(context)))
                appendLine(context.getString(R.string.dpts_compare_label, context.getString(R.string.dpts_compare_repeat), next.label(context)))
                appendLine(
                    context.getString(
                        R.string.dpts_compare_delta,
                        next.handshake - base.handshake, next.transport - base.transport,
                        next.http - base.http, next.content - base.content,
                    ),
                )
            }
        }
        appendLine()
        append(context.getString(R.string.dpts_compare_scope))
    }.trimStart()

    private fun StringBuilder.appendSummary(context: Context, label: Int, summary: DptsMatrixComparison.Summary) {
        val state = when (summary.state) {
            DptsMatrixComparison.State.COMPLETE -> R.string.dpts_compare_complete
            DptsMatrixComparison.State.INCOMPLETE -> R.string.dpts_compare_incomplete
            DptsMatrixComparison.State.INTERRUPTED -> R.string.dpts_compare_interrupted
        }
        appendLine()
        appendLine(context.getString(R.string.dpts_compare_label, context.getString(label), context.getString(state)))
        for ((group, counts) in summary.groups) {
            appendLine(group.label())
            appendLine(counts.label(context))
        }
    }

    private fun DptsMatrixComparison.Group.label(): String = "$phase / $protocol / $method"

    private fun DptsMatrixComparison.Counts.label(context: Context): String {
        val observed = context.getString(R.string.dpts_compare_observed, matched, planned)
        if (matched == 0) return observed
        return "$observed · " + context.getString(R.string.dpts_compare_evidence, handshake, transport, http, content)
    }

    private fun limitationLabel(limitation: DptsMatrixComparison.Limitation): Int = when (limitation) {
        DptsMatrixComparison.Limitation.INVALID_REFERENCE -> R.string.dpts_compare_invalid_reference
        DptsMatrixComparison.Limitation.INVALID_REPEAT -> R.string.dpts_compare_invalid_repeat
        DptsMatrixComparison.Limitation.UNFINISHED -> R.string.dpts_compare_unfinished
        DptsMatrixComparison.Limitation.CONTEXT -> R.string.dpts_compare_context
        DptsMatrixComparison.Limitation.PLAN -> R.string.dpts_compare_plan
    }
}
