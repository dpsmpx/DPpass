package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsInterruption
import com.dpsmpx.dppass.engine.xray.DptsScript
import com.dpsmpx.dppass.engine.xray.Zapret2SiteSearch

/** Offline comparison of the evidence flags in two bounded DPTS/1 exports. */
internal object DptsMatrixComparison {
    enum class State(val wire: String) {
        COMPLETE("complete"),
        INCOMPLETE("incomplete"),
        INTERRUPTED("interrupted"),
    }

    enum class Limitation { INVALID_REFERENCE, INVALID_REPEAT, UNFINISHED, CONTEXT, PLAN }

    data class Group(val phase: String, val protocol: String, val method: String)
    data class Counts(
        val planned: Int, val matched: Int, val handshake: Int, val transport: Int, val http: Int, val content: Int,
    )
    data class Summary(val state: State, val groups: Map<Group, Counts>)
    data class Review(val reference: Summary?, val repeat: Summary?, val limitation: Limitation?)

    private data class Context(val network: String, val host: String, val dns: String, val addresses: Int?) {
        val known: Boolean get() = network.isNotEmpty() && host.isNotEmpty() && addresses != null
    }

    private data class Metadata(val state: State, val interruption: String, val context: Context)
    private data class Probe(val group: Group, val ipIndex: Int, val attempt: Int)
    private data class Evidence(val handshake: Boolean, val transport: Boolean, val http: Boolean, val content: Boolean)
    private data class Row(val probe: Probe, val timeout: Int, val evidence: Evidence?)
    private data class Run(val metadata: Metadata, val rows: List<Row>) {
        fun summary(): Summary = Summary(
            metadata.state,
            rows.groupBy { it.probe.group }.mapValues { (_, rows) ->
                val matched = rows.mapNotNull { it.evidence }
                Counts(
                    rows.size, matched.size, matched.count { it.handshake }, matched.count { it.transport },
                    matched.count { it.http }, matched.count { it.content },
                )
            },
        )
    }

    private val protocols = mapOf(
        "https" to setOf("h1", "h2"), "quic" to setOf("quic"), "tls" to setOf("tls12", "tls13"),
        "sni_api" to setOf("h1"), "sni_google" to setOf("h1"), "tls_google" to setOf("tls12", "tls13"),
    )
    private val hostName = Regex("[a-z0-9][a-z0-9.-]{0,127}")
    private val dnsFingerprint = Regex("[0-9a-f]{8}")
    private val decimal = Regex("0|[1-9][0-9]{0,18}")
    private val observations = listOf("outcome", "tls_stage", "alpn")
    private val measurements = listOf("http_status", "body_bytes_bounded", "elapsed_ms", "applied_delta", "skipped_delta")
    private val flags = listOf("handshake_verified", "transport_verified", "bounded_http_success", "content_verified")

    fun hasHeader(csv: String?): Boolean = csv?.lineSequence()?.first() == DptsCsv.header

    fun review(referenceCsv: String, repeatCsv: String): Review {
        val reference = parse(referenceCsv)
        val repeat = parse(repeatCsv)
        val limitation = when {
            reference == null -> Limitation.INVALID_REFERENCE
            repeat == null -> Limitation.INVALID_REPEAT
            reference.metadata.state != State.COMPLETE || repeat.metadata.state != State.COMPLETE -> Limitation.UNFINISHED
            !reference.metadata.context.known || reference.metadata.context != repeat.metadata.context -> Limitation.CONTEXT
            reference.rows.map { it.probe to it.timeout } != repeat.rows.map { it.probe to it.timeout } -> Limitation.PLAN
            else -> null
        }
        return Review(reference?.summary(), repeat?.summary(), limitation)
    }

    private fun parse(text: String): Run? = try {
        // All accepted fields are ASCII, so the character bound also bounds valid UTF-8 bytes.
        require(text.length <= DptsReportArchive.MAX_FIELD_BYTES)
        val lines = text.removeSuffix("\n").removeSuffix("\r").lineSequence().iterator()
        require(lines.next() == DptsCsv.header)
        val rows = mutableListOf<Row>()
        val probes = mutableSetOf<Probe>()
        var expected: Metadata? = null
        var budget = 0L
        while (lines.hasNext()) {
            require(rows.size < DptsScript.MAX_PROBES)
            val fields = lines.next().split(',', limit = DptsCsv.columns.size + 1)
            require(fields.size == DptsCsv.columns.size)
            val row = DptsCsv.columns.zip(fields).toMap()
            require(row.getValue("format") == "dpts1" && row.getValue("step") == rows.size.toString())
            val current = metadata(row)
            require(expected == null || expected == current)
            expected = current

            val group = Group(row.getValue("phase"), row.getValue("protocol"), row.getValue("method"))
            require(group.protocol in protocols[group.phase].orEmpty() && DptsCsv.isToken(group.method))
            val ipIndex = row.getValue("ip_index").integer(0..7)
            val attempt = row.getValue("attempt").integer(1..3)
            val timeout = row.getValue("timeout_ms").integer(1_000..12_000)
            budget += timeout
            require(budget <= DptsScript.MAX_BUDGET_MS)
            require(current.context.addresses == null || ipIndex < current.context.addresses)
            val probe = Probe(group, ipIndex, attempt)
            require(probes.add(probe))

            val evidence = when (row.getValue("binding")) {
                "matched" -> {
                    require(current.context.addresses != null)
                    evidence(row, group, current.context.host)
                }
                "missing", "unbound" -> {
                    require(current.state != State.COMPLETE)
                    require((observations + measurements + flags).all { row.getValue(it).isEmpty() })
                    null
                }
                else -> throw IllegalArgumentException("Invalid binding")
            }
            rows += Row(probe, timeout, evidence)
        }
        Run(requireNotNull(expected), rows)
    } catch (_: IllegalArgumentException) {
        null
    }

    private fun metadata(row: Map<String, String>): Metadata {
        val state = requireNotNull(State.entries.firstOrNull { it.wire == row.getValue("run_state") })
        val interruption = row.getValue("interruption")
        require(
            if (state == State.INTERRUPTED) DptsInterruption.entries.any { it.wire == interruption } else interruption.isEmpty(),
        )
        val network = row.getValue("network")
        val host = row.getValue("host")
        require(network.isEmpty() || DptsCsv.isToken(network))
        require(host.isEmpty() || hostName.matches(host))
        val dns = row.getValue("dns_fingerprint")
        val answers = row.getValue("dns_answers")
        val addresses = if (dns.isEmpty() && answers.isEmpty()) {
            null
        } else {
            require(dnsFingerprint.matches(dns))
            answers.integer(1..8)
        }
        return Metadata(state, interruption, Context(network, host, dns, addresses))
    }

    private fun evidence(row: Map<String, String>, group: Group, host: String): Evidence {
        require(observations.all { row.getValue(it).let { value -> value.isEmpty() || DptsCsv.isToken(value) } })
        require(measurements.all { row.getValue(it).let { value -> decimal.matches(value) && value.toLongOrNull() != null } })
        val values = flags.map { row.getValue(it) }
        require(values.all { it == "true" || it == "false" })
        val (handshake, transport, http, content) = values.map { it == "true" }
        require(!transport || handshake)
        require(!http || (transport && group.phase == "https" && host != Zapret2SiteSearch.YOUTUBE_API_HOST))
        require(!content || (http && host in setOf("www.youtube.com", "i.ytimg.com")))
        return Evidence(handshake, transport, http, content)
    }

    private fun String.integer(range: IntRange): Int {
        require(decimal.matches(this))
        return requireNotNull(toIntOrNull()).also { require(it in range) }
    }
}
