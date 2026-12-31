package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsInterruption
import com.dpsmpx.dppass.engine.xray.Zapret2GoogleProbe

internal data class DptsLocalCase(
    val label: String,
    val method: String,
    val target: String,
    val outcome: String,
) {
    fun verified(row: Zapret2GoogleProbe): Boolean =
        row.outcome == outcome && row.httpStatus == 0 && row.bodyBytes == 0L &&
            row.appliedDelta == (if (method == "plain") 0L else 1L) &&
            row.skippedDelta == 0L && row.elapsedMillis >= 0L &&
            row.dnsFingerprint.isEmpty() && row.dnsAnswers == 0 &&
            row.protocol.isEmpty() && row.ipIndex == 0 &&
            row.tlsStage.isEmpty() && row.alpn.isEmpty()
}

/** Fixed local cases only. Rows are admitted sequentially by the UI. */
internal enum class DptsLocalSuite(
    val reportLabel: String,
    val cases: List<DptsLocalCase>,
) {
    HTTP(
        "DPpass local HTTP",
        listOf("plain", "http-hostcase", "http-hostows").map {
            DptsLocalCase("HTTP / $it", it, "local_http_hostcase", "local_http_verified")
        },
    ),
    HTTP_COMBINED(
        "DPpass combined local HTTP",
        listOf("plain", "http-host-combined").map {
            DptsLocalCase("HTTP / $it", it, "local_http_hostcase", "local_http_verified")
        },
    ),
    TLS(
        "DPpass local TLS",
        listOf("1.2" to "local_tls12", "1.3" to "local_tls13").flatMap { (version, target) ->
            listOf("plain", "multisplit", "tlsrec-split").map {
                DptsLocalCase("TLS $version / $it", it, target, "local_tls_verified")
            }
        },
    ),
    TLS_CHAIN(
        "DPpass local TLS chain",
        listOf("1.2" to "local_tls12", "1.3" to "local_tls13").flatMap { (version, target) ->
            listOf("plain", "tlsrec-chain").map {
                DptsLocalCase("TLS $version / $it", it, target, "local_tls_verified")
            }
        },
    ),
    ACCEPTANCE(
        "DPpass local HTTP/TLS",
        (HTTP.cases + HTTP_COMBINED.cases).distinct() +
            listOf("local_tls12", "local_tls13").flatMap { target ->
                (TLS.cases + TLS_CHAIN.cases).filter { it.target == target }.distinct()
            },
    ),
    ;

    companion object {
        fun fromScript(source: String): DptsLocalSuite? {
            val plan = try {
                com.dpsmpx.dppass.engine.xray.DptsScript.compile(source)
            } catch (_: IllegalArgumentException) { return null }
            return fromId(plan.suite)
        }

        fun fromId(id: String?): DptsLocalSuite? = when (id) {
            "local_http_hostcase" -> HTTP
            "local_http_combined" -> HTTP_COMBINED
            "local_tls" -> TLS
            "local_tls_chain" -> TLS_CHAIN
            "local_acceptance" -> ACCEPTANCE
            else -> null
        }

        fun allowsOfflineProbe(method: String, target: String): Boolean =
            entries.any { suite -> suite.cases.any { it.method == method && it.target == target } }
    }

    val budgetMs: Long get() = cases.size * 5000L
    fun mayStartProbe(elapsedMs: Long): Boolean = elapsedMs in 0 until budgetMs
    fun mayFinishProbe(elapsedMs: Long): Boolean = elapsedMs in 0 until (budgetMs + 5000L)

    // Native durations exclude scheduling and JNI overhead. They can disprove
    // a completed run but cannot replace the runner's monotonic clock.
    private fun timingFailure(rows: List<Zapret2GoogleProbe>): DptsInterruption? {
        if (rows.size != cases.size) return null
        var elapsed = 0L
        for (row in rows) {
            if (row.elapsedMillis < 0) return DptsInterruption.EXECUTION_ERROR
            if (!mayStartProbe(elapsed) || !mayFinishProbe(row.elapsedMillis)) return DptsInterruption.BUDGET_EXPIRED
            elapsed += row.elapsedMillis
            if (!mayFinishProbe(elapsed)) return DptsInterruption.BUDGET_EXPIRED
        }
        return null
    }

    /** Separate schema from network matrices: local fixtures are never live evidence. */
    fun csv(
        rows: List<Zapret2GoogleProbe>, interruption: DptsInterruption? = null,
        buildIdentity: DptsBuildIdentity? = null,
    ): String = buildString {
        val failure = interruption ?: timingFailure(rows)
        val completed = failure == null && rows.size == cases.size
        val state = if (completed) "completed" else "interrupted"
        val reason = if (completed) "" else failure?.wire ?: "incomplete_rows"
        val extra = (rows.size - cases.size).coerceAtLeast(0)
        val acceptance = completed && cases.indices.all { cases[it].verified(rows[it]) }
        val singleApk = buildIdentity?.let {
            it.splitCount == 0 && it.baseDigest != null && it.arm64JniDigest != null
        }
        val safeOutcome = Regex("[a-z0-9_]{1,80}")
        append("format,suite,run_state,interruption,budget_ms,extra_rows,acceptance,")
        append("training_eligible,physical_network_acceptance,version,split_count,base_apk_sha256,")
        append("apk_arm64_jni_sha256,single_apk_identity,case_index,label,method,target,")
        append("expected_outcome,observation,outcome,applied_delta,skipped_delta,elapsed_ms,verified\r\n")
        for ((index, case) in cases.withIndex()) {
            val row = rows.getOrNull(index)
            val verified = row?.let(case::verified)
            val fields = listOf(
                "dpts_local1", name, state, reason, budgetMs.toString(),
                extra.toString(), if (acceptance) "PASS" else "NOT_VERIFIED",
                "false", "not_measured", buildIdentity?.version.orEmpty(),
                buildIdentity?.splitCount?.toString().orEmpty(),
                buildIdentity?.baseDigest.orEmpty(), buildIdentity?.arm64JniDigest.orEmpty(),
                singleApk?.toString().orEmpty(), (index + 1).toString(), case.label,
                case.method, case.target, case.outcome,
                if (row == null) "missing" else "observed",
                row?.outcome?.takeIf { safeOutcome.matches(it) }.orEmpty(),
                row?.appliedDelta?.toString().orEmpty(), row?.skippedDelta?.toString().orEmpty(),
                row?.elapsedMillis?.toString().orEmpty(), verified?.toString().orEmpty(),
            )
            append(fields.joinToString(",")).append("\r\n")
        }
    }

    fun report(
        rows: List<Zapret2GoogleProbe>, interruption: DptsInterruption? = null,
        buildIdentity: DptsBuildIdentity? = null,
    ): String =
        buildString {
            appendLine("=== $reportLabel self-test ===")
            appendLine(buildIdentity?.report() ?: "BUILD: identity_unavailable")
            appendLine("Loopback only; no DNS, Internet or system trust changes.")
            if (cases.any { it.target == "local_http_hostcase" }) appendLine("Exact HTTP request bytes, Host value and body.")
            if (cases.any { it.target.startsWith("local_tls") }) appendLine("Fresh private trust anchor, fixed TLS versions and application bytes.")
            appendLine("budget_ms=$budgetMs")
            val failure = interruption ?: timingFailure(rows)
            val completed = failure == null && rows.size == cases.size
            appendLine(
                if (completed) {
                    "RUN: completed; training_eligible=false"
                } else {
                    "RUN: interrupted; reason=${failure?.wire ?: "incomplete_rows"}; training_eligible=false"
                },
            )
            appendLine(
                "Executed: ${minOf(rows.size, cases.size)}/${cases.size};" +
                    " missing=${(cases.size - rows.size).coerceAtLeast(0)};" +
                    " extra=${(rows.size - cases.size).coerceAtLeast(0)}",
            )
            var verified = 0
            for ((case, row) in cases.zip(rows)) {
                val ok = case.verified(row)
                if (ok) verified++
                appendLine(
                    "${case.label}: ${if (ok) "verified" else row.outcome + " / unconfirmed"};" +
                        " applied=${row.appliedDelta}; skipped=${row.skippedDelta}; elapsed_ms=${row.elapsedMillis}",
                )
            }
            appendLine("Verified: $verified/${cases.size}")
            for (group in cases.map { it.label.substringBefore(" / ") }.distinct()) {
                val indices = cases.indices.filter { cases[it].label.substringBefore(" / ") == group }
                val count = indices.count { i -> rows.getOrNull(i)?.let { cases[i].verified(it) } == true }
                appendLine("$group: $count/${indices.size}")
            }
            appendLine("ACCEPTANCE: " + if (completed && verified == cases.size) "PASS" else "NOT_VERIFIED")
            appendLine("AUTO and training unchanged. No proof of remote access or packet segmentation.")
        }
}
