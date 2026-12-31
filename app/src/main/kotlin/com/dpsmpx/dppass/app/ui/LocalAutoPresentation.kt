package com.dpsmpx.dppass.app.ui

import android.content.Context
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.LocalAutoExecutor
import com.dpsmpx.dppass.app.LocalAutoSnapshot
import com.dpsmpx.dppass.app.LocalAutoTransport

internal object LocalAutoPresentation {
    fun observations(context: Context, snapshot: LocalAutoSnapshot?): String {
        val observed = snapshot?.takeIf { it.validFor(it.executor) }?.rows.orEmpty().filter { it.observed }
        if (observed.isEmpty()) return context.getString(R.string.local_auto_no_observations)
        return observed.joinToString("\n") { row ->
            context.getString(R.string.local_auto_observation_row, row.transport.name, row.method, row.delivered, row.timedOut)
        }
    }

    fun report(context: Context, executor: LocalAutoExecutor, snapshot: LocalAutoSnapshot?): String = buildString {
        appendLine(context.getString(R.string.local_auto_report_title))
        appendLine(context.getString(R.string.local_auto_active_executor, context.getString(LocalBackendChoice.label(executor.backend))))
        appendLine(
            context.getString(
                when (executor) {
                    LocalAutoExecutor.VPN -> R.string.local_auto_policy_vpn
                    LocalAutoExecutor.ROOT_SOCKET -> R.string.local_auto_policy_root
                },
            ),
        )
        for (transport in LocalAutoTransport.entries) {
            val methods = executor.methods(transport)
            if (methods.isNotEmpty()) appendLine(context.getString(R.string.local_auto_catalogue_row, transport.name, methods.joinToString(", ")))
        }
        appendLine()
        appendLine(observations(context, snapshot?.takeIf { it.validFor(executor) }))
        append(context.getString(R.string.local_auto_transport_note))
    }

    fun csv(executor: LocalAutoExecutor, snapshot: LocalAutoSnapshot?): String = buildString {
        append("format,executor,transport,method,observation,delivered,first_reply_timeout,training_eligible\r\n")
        val current = snapshot?.takeIf { it.validFor(executor) } ?: LocalAutoSnapshot.empty(executor)
        for (row in current.rows) {
            val status = if (row.observed) "observed" else "unobserved"
            append("dpts_auto1,${executor.backend.wire},${row.transport.name},${row.method},$status,")
            if (row.observed) append("${row.delivered},${row.timedOut}") else append(",")
            append(",false\r\n")
        }
    }
}
