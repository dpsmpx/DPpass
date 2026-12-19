package com.dpsmpx.dppass.app

import android.content.Context
import com.dpsmpx.dppass.engine.Zapret2ProbeCatalog
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
import java.security.SecureRandom
import kotlin.math.sqrt

/**
 * On-device MLP with optional sparse, lazily materialized parameter capacity.
 * A 100M budget does NOT allocate 100M Doubles: the dense 1–2-layer core
 * remains bounded, while only the sparse weights touched by training are
 * stored. Network/transport-specific heads keep their observations separately.
 * No subscription addresses, raw traffic, model downloads or remote AI.
 */
object Zapret2NeuralModel {
    enum class Kind(
        val filename: String, val format: String,
        val outputs: Int, val contexts: Int,
    ) {
        STRATEGY("strategy-v5.json", Zapret2ProbeCatalog.modelFormat, Zapret2ProbeCatalog.modelOutputs, 9),
        SERVER("server-v1.json", "dppass-server-mlp-v4", 1, ServerContextHead.CONTEXTS),
        ROOT_SOCKET(
            "strategy-root-socket-v6.json", Zapret2ProbeCatalog.rootSocketModelFormat,
            Zapret2ProbeCatalog.modelOutputs, 9,
        ),
        ROOT_PACKET(
            "strategy-root-packet-v5.json", Zapret2ProbeCatalog.rootPacketModelFormat,
            Zapret2ProbeCatalog.modelOutputs, 9,
        ),
        ;

        val outputRows: Int get() = if (this == SERVER) contexts else outputs
        val contextHeadWidth: Int get() = if (this == SERVER) 0 else outputs * 9
        val extraContextBiases: Int get() = contexts * contextHeadWidth
    }

    val SIZES: List<Int> = listOf(32, 128, 512, 1024)
    const val DEFAULT_HIDDEN = 128
    const val MAX_BYTES = 1_048_576
    const val MAX_PARAMETERS = 1_000_000_000L
    const val MAX_SPARSE_ENTRIES = 4096
    private const val INPUTS = 8
    private const val DIRECTORY = "local-models"
    private val random = SecureRandom()
    private val storageGuard = Any()

    private fun directory(context: Context) = File(context.filesDir, DIRECTORY)

    private fun file(directory: File, kind: Kind) = File(directory, kind.filename)

    private fun gaussianWeight(fanIn: Int): Double =
        (random.nextGaussian() * (0.10 / sqrt(fanIn.toDouble())))
            .coerceIn(-0.25, 0.25)

    private fun vector(size: Int, fanIn: Int): JSONArray = JSONArray().also { row ->
        repeat(size) { row.put(gaussianWeight(fanIn)) }
    }

    /** Exact count of trainable dense weights and scenario-head biases. */
    internal fun denseCount(kind: Kind, first: Int, second: Int): Long {
        val last = if (second > 0) second else first
        return first.toLong() * (INPUTS + 1) +
            (if (second > 0) second.toLong() * (first + 1) else 0L) +
            kind.outputRows.toLong() * (last + 1) +
            kind.extraContextBiases
    }

    fun minParameters(kind: Kind): Long = denseCount(kind, 8, 0)

    /**
     * Auto-design: bounded one layer on small budgets and two layers for
     * larger ones, to avoid interactive VPN inference latency and OOMs.
     * Remaining requested capacity is available as sparse hashed weights.
     */
    fun architecture(kind: Kind, parameters: Long): Pair<Int, Int> {
        require(parameters in minParameters(kind)..MAX_PARAMETERS) { "Unsupported parameter budget" }
        if (parameters >= 1_000_000) return 128 to 64
        if (parameters >= 50_000) return 96 to 48
        val maxFirst = (
            parameters - kind.outputRows -
                kind.extraContextBiases
            ) / (INPUTS + 1 + kind.outputRows)
        return maxFirst.coerceIn(8L, 128L).toInt() to 0
    }

    private fun create(kind: Kind, first: Int, second: Int, budget: Long): ByteArray {
        require(first in 8..1024 && second in 0..512)
        require(budget in denseCount(kind, first, second)..MAX_PARAMETERS)
        val hidden = JSONArray().also { rows ->
            repeat(first) { rows.put(vector(INPUTS, INPUTS)) }
        }
        val deep = JSONArray().also { rows ->
            repeat(second) { rows.put(vector(first, first)) }
        }
        val output = JSONArray().also { rows ->
            repeat(kind.outputRows) { index ->
                val width = if (second > 0) second else first
                // ROOT TCP pass has a neutral initial prior, independent
                // of the randomly generated strategy outputs.
                rows.put(
                    if (kind == Kind.ROOT_SOCKET && index == kind.outputs - 1) {
                        JSONArray().apply { repeat(width) { put(0.0) } }
                    } else {
                        vector(width, width)
                    },
                )
            }
        }
        val obj = JSONObject()
            .put("format", kind.format)
            .put("parameters", budget)
            .put("seed", java.lang.Long.toHexString(random.nextLong()).padStart(16, '0'))
            .put("hidden", hidden)
            .put("bias", JSONArray().apply { repeat(first) { put(0.0) } })
            .put("deep_hidden", deep)
            .put("deep_bias", JSONArray().apply { repeat(second) { put(0.0) } })
            .put("output", output)
            .put("output_bias", JSONArray().apply { repeat(kind.outputRows) { put(0.0) } })
            .put(
                "context_bias",
                JSONArray().apply {
                    repeat(if (kind == Kind.SERVER) 0 else kind.contexts) {
                        put(JSONArray().apply { repeat(kind.contextHeadWidth) { put(0.0) } })
                    }
                },
            )
            .put("context_observations", JSONArray().apply { repeat(kind.contexts) { put(0) } })
            .put("sparse", JSONObject())
            .put("observations", 0)
        return obj.toString().encodeToByteArray().also {
            check(it.size <= MAX_BYTES) { "Generated dense model exceeds 1 MiB" }
        }
    }

    /** Preset sizes with contextual heads. */
    fun build(kind: Kind, hidden: Int): ByteArray {
        require(hidden in SIZES) { "Unsupported hidden size" }
        return create(kind, hidden, 0, denseCount(kind, hidden, 0))
    }

    /** A requested 100,000,000 is a 100M-slot trainable budget, not RAM use. */
    fun buildParameters(kind: Kind, parameters: Long): ByteArray {
        val (first, second) = architecture(kind, parameters)
        return create(kind, first, second, parameters)
    }

    /** Independent bounded validation before storage, then repeated in Go. */
    fun verify(raw: ByteArray, kind: Kind): Boolean {
        if (!ModelJsonPreflight.accepts(raw, MAX_BYTES)) return false
        return runCatching {
            val obj = JSONObject(raw.decodeToString())
            if (obj.getString("format") != kind.format) return@runCatching false
            val h = obj.getJSONArray("hidden")
            val b = obj.getJSONArray("bias")
            val o = obj.getJSONArray("output")
            val ob = obj.getJSONArray("output_bias")
            if (h.length() !in 8..1024 || b.length() != h.length() ||
                o.length() != kind.outputRows || ob.length() != kind.outputRows
            ) {
                return@runCatching false
            }
            fun valid(row: JSONArray, count: Int): Boolean {
                if (row.length() != count) return false
                for (i in 0 until count) if (!ModelNumericFields.weight(row.get(i))) return false
                return true
            }
            if (!valid(b, h.length()) || !valid(ob, kind.outputRows) ||
                !(0 until h.length()).all { valid(h.getJSONArray(it), INPUTS) }
            ) {
                return@runCatching false
            }
            val deep = obj.getJSONArray("deep_hidden")
            val deepBias = obj.getJSONArray("deep_bias")
            if (deep.length() > 512 || deepBias.length() != deep.length() ||
                !valid(deepBias, deep.length()) ||
                !(0 until deep.length()).all { valid(deep.getJSONArray(it), h.length()) }
            ) {
                return@runCatching false
            }
            val last = if (deep.length() > 0) deep.length() else h.length()
            if (!(0 until kind.outputRows).all { valid(o.getJSONArray(it), last) }) {
                return@runCatching false
            }
            if (obj.has("observations") && !ModelNumericFields.observation(obj.get("observations"))) {
                return@runCatching false
            }
            if (obj.has("trained_millis")) {
                if (kind != Kind.SERVER || (ModelNumericFields.integer(obj.get("trained_millis")) ?: 0L) <= 0L ||
                    (ModelNumericFields.integer(obj.opt("observations")) ?: 0L) <= 0L
                ) {
                    return@runCatching false
                }
            }
            val budget = ModelNumericFields.integer(obj.get("parameters")) ?: return@runCatching false
            val used = denseCount(kind, h.length(), deep.length())
            if (budget !in used..MAX_PARAMETERS ||
                !obj.getString("seed").matches(Regex("[0-9a-f]{16}"))
            ) {
                return@runCatching false
            }
            val context = obj.getJSONArray("context_bias")
            val counts = obj.getJSONArray("context_observations")
            val contextRows = if (kind == Kind.SERVER) 0 else kind.contexts
            if (context.length() != contextRows || counts.length() != kind.contexts ||
                !(0 until contextRows).all { i -> valid(context.getJSONArray(i), kind.contextHeadWidth) } ||
                !(0 until kind.contexts).all { i -> ModelNumericFields.observation(counts.get(i)) }
            ) {
                return@runCatching false
            }
            if (obj.has("context_trained_millis")) {
                if (kind != Kind.STRATEGY && kind != Kind.ROOT_SOCKET) return@runCatching false
                val timestamps = obj.getJSONArray("context_trained_millis")
                if (timestamps.length() != kind.contexts) return@runCatching false
                for (i in 0 until kind.contexts) {
                    val trained = ModelNumericFields.integer(timestamps.get(i)) ?: return@runCatching false
                    if (trained < 0 || (trained > 0 && counts.getLong(i) == 0L)) return@runCatching false
                }
            }
            if (obj.has("portable_context_bias") || obj.has("portable_context_trained_millis")) {
                val executor = portableContextExecutor(kind) ?: return@runCatching false
                val imported = obj.getJSONArray("portable_context_bias")
                val timestamps = obj.getJSONArray("portable_context_trained_millis")
                if (imported.length() != kind.contexts || timestamps.length() != kind.contexts) return@runCatching false
                var any = false
                for (i in 0 until kind.contexts) {
                    val trained = ModelNumericFields.integer(timestamps.get(i)) ?: return@runCatching false
                    val row = imported.getJSONArray(i)
                    if (trained < 0 || !valid(row, kind.contextHeadWidth)) return@runCatching false
                    var nonzero = false
                    for (j in 0 until row.length()) {
                        val value = row.getDouble(j)
                        if (kotlin.math.abs(value) > 1.0 ||
                            (value != 0.0 && !com.dpsmpx.dppass.connection.PortableContextPrior.allowedCoefficient(executor, i, j))
                        ) {
                            return@runCatching false
                        }
                        nonzero = nonzero || value != 0.0
                    }
                    if (nonzero != (trained > 0)) return@runCatching false
                    any = any || nonzero
                }
                if (!any) return@runCatching false
            }
            // The optional, fixed 3×6 HTML calibration is separate from the
            // MLP parameter budget.
            if (obj.has("verified_html_bias") || obj.has("verified_html_observations")) {
                if (kind != Kind.STRATEGY) return@runCatching false
                val html = obj.getJSONArray("verified_html_bias")
                val htmlCounts = obj.getJSONArray("verified_html_observations")
                if (html.length() != 3 || htmlCounts.length() != 3 ||
                    !(0 until 3).all { i ->
                        valid(html.getJSONArray(i), Zapret2ProbeCatalog.verifiedHtmlMethods.size) &&
                            ModelNumericFields.observation(htmlCounts.get(i))
                    }
                ) {
                    return@runCatching false
                }
            }
            val sparse = obj.getJSONObject("sparse")
            if (sparse.length() > MAX_SPARSE_ENTRIES) return@runCatching false
            val capacity = budget - used
            val strategyCounts = IntArray(kind.contexts)
            for (key in sparse.keys()) {
                val slot = ModelNumericFields.sparseIndex(key, capacity) ?: return@runCatching false
                if (!ModelNumericFields.weight(sparse.get(key))) return@runCatching false
                if (kind != Kind.SERVER) {
                    val head = (slot % kind.contexts).toInt()
                    val bounded = minOf(capacity, MAX_SPARSE_ENTRIES.toLong())
                    val quota = if (bounded <= head) 0L else 1L + (bounded - 1L - head) / kind.contexts
                    if (++strategyCounts[head] > quota) return@runCatching false
                }
            }
            if (obj.has("sparse_recency")) {
                if (kind != Kind.SERVER) return@runCatching false
                val recency = obj.getJSONArray("sparse_recency")
                if (recency.length() != sparse.length()) return@runCatching false
                val seen = HashSet<Long>()
                val perContext = IntArray(kind.contexts)
                for (i in 0 until recency.length()) {
                    val index = ModelNumericFields.integer(recency.get(i)) ?: return@runCatching false
                    if (!seen.add(index) || !sparse.has(index.toString())) return@runCatching false
                    val context = ServerContextHead.sparseContext(index)
                    if (++perContext[context] > ServerSparseWeights.quota(context, capacity)) {
                        return@runCatching false
                    }
                }
            }
            true
        }.getOrDefault(false)
    }

    fun readVerified(context: Context, kind: Kind = Kind.STRATEGY): ByteArray? =
        readVerified(directory(context), kind)

    internal fun readVerified(directory: File, kind: Kind): ByteArray? =
        synchronized(storageGuard) {
            ModelSnapshotFile.readBounded(file(directory, kind), MAX_BYTES)?.takeIf { verify(it, kind) }
        }

    /** Projection only: no export, file write, install or network activity. */
    internal fun portableServerPrior(context: Context, nowMillis: Long): com.dpsmpx.dppass.core.JsonObject? =
        portableServerPrior(directory(context), nowMillis)

    internal fun portableServerPrior(directory: File, nowMillis: Long): com.dpsmpx.dppass.core.JsonObject? =
        readVerified(directory, Kind.SERVER)?.let { raw ->
            try {
                com.dpsmpx.dppass.connection.PortableServerPrior.project(raw, nowMillis)
            } finally {
                raw.fill(0)
            }
        }

    private fun portableContextExecutor(kind: Kind): com.dpsmpx.dppass.connection.PortableContextPrior.Executor? =
        when (kind) {
            Kind.STRATEGY -> com.dpsmpx.dppass.connection.PortableContextPrior.Executor.VPN
            Kind.ROOT_SOCKET -> com.dpsmpx.dppass.connection.PortableContextPrior.Executor.ROOT_SOCKET
            else -> null
        }

    internal fun portableContextPrior(context: Context, kind: Kind, nowMillis: Long): com.dpsmpx.dppass.core.JsonObject? =
        portableContextPrior(directory(context), kind, nowMillis)

    internal fun portableContextPrior(directory: File, kind: Kind, nowMillis: Long): com.dpsmpx.dppass.core.JsonObject? {
        val executor = portableContextExecutor(kind) ?: return null
        val raw = readVerified(directory, kind) ?: return null
        return try {
            com.dpsmpx.dppass.connection.PortableContextPrior.project(raw, executor, nowMillis)
        } finally {
            raw.fill(0)
        }
    }

    /** Generate a new candidate only; never publish it to the runtime or disk. */
    internal fun portableContextCandidate(kind: Kind, prior: com.dpsmpx.dppass.core.JsonObject, nowMillis: Long): ByteArray? {
        val executor = portableContextExecutor(kind) ?: return null
        val baseline = build(kind, DEFAULT_HIDDEN)
        return try {
            if (!verify(baseline, kind)) return null
            val candidate = com.dpsmpx.dppass.connection.PortableContextPrior.candidate(prior, executor, baseline, nowMillis)
                ?: return null
            if (verify(candidate, kind)) {
                candidate
            } else {
                candidate.fill(0)
                null
            }
        } finally {
            baseline.fill(0)
        }
    }

    /** Caller holds the disconnected-session/storage recovery gate. */
    internal fun installPortableContextPrior(
        context: Context, kind: Kind,
        preview: com.dpsmpx.dppass.connection.PortableSubscriptionPreview, nowMillis: Long,
    ): Boolean =
        installPortableContextPrior(directory(context), kind, preview, nowMillis)

    internal fun installPortableContextPrior(
        directory: File, kind: Kind,
        preview: com.dpsmpx.dppass.connection.PortableSubscriptionPreview, nowMillis: Long,
    ): Boolean = synchronized(storageGuard) {
        val executor = portableContextExecutor(kind) ?: return@synchronized false
        val token = editToken(directory, kind) ?: return@synchronized false
        if (token.present) return@synchronized false
        val baseline = build(kind, DEFAULT_HIDDEN)
        try {
            if (!verify(baseline, kind)) return@synchronized false
            val candidate = preview.contextPriorCandidate(executor, baseline, nowMillis) ?: return@synchronized false
            try {
                replaceForEdit(directory, token, candidate)
            } finally {
                candidate.fill(0)
            }
        } finally {
            baseline.fill(0)
        }
    }

    /** Requires a caller-held disconnected-session/storage recovery gate.
     * Never overwrite even a corrupt file or a different model generation. */
    internal fun installPortableServerPrior(
        context: Context, preview: com.dpsmpx.dppass.connection.PortableSubscriptionPreview, nowMillis: Long,
    ): Boolean = installPortableServerPrior(directory(context), preview, nowMillis)

    internal fun installPortableServerPrior(
        directory: File, preview: com.dpsmpx.dppass.connection.PortableSubscriptionPreview, nowMillis: Long,
    ): Boolean = synchronized(storageGuard) {
        val token = editToken(directory, Kind.SERVER) ?: return@synchronized false
        if (token.present) return@synchronized false
        val seed = java.lang.Long.toHexString(random.nextLong()).padStart(16, '0')
        val candidate = preview.serverPriorCandidate(seed, nowMillis) ?: return@synchronized false
        try {
            replaceForEdit(directory, token, candidate)
        } finally {
            candidate.fill(0)
        }
    }

    internal data class StrategyStatus(
        val parameters: Long, val dense: Long, val bytes: Int, val observations: Long,
        val hidden: Int, val deep: Int, val contexts: List<ContextStatus>, val html: List<Long>,
    )
    internal data class ContextStatus(val observations: Long, val sparse: Int, val quota: Long)

    /** One consistent durable snapshot, not live counters or a network quality claim. */
    internal fun strategyStatus(context: Context, kind: Kind = Kind.STRATEGY): StrategyStatus? =
        readVerified(context, kind)?.let { strategyStatus(it, kind) }

    internal fun strategyStatus(raw: ByteArray, kind: Kind = Kind.STRATEGY): StrategyStatus? {
        if (kind == Kind.ROOT_PACKET || !verify(raw, kind)) return null
        return runCatching {
            val model = JSONObject(raw.decodeToString())
            val hidden = model.getJSONArray("hidden").length()
            val deep = model.getJSONArray("deep_hidden").length()
            val dense = denseCount(kind, hidden, deep)
            val budget = model.getLong("parameters")
            val cap = minOf(budget - dense, MAX_SPARSE_ENTRIES.toLong())
            val count = kind.contexts
            val occupied = IntArray(count)
            for (key in model.getJSONObject("sparse").keys()) occupied[(key.toLong() % count).toInt()]++
            val observed = model.getJSONArray("context_observations")
            val html = model.optJSONArray("verified_html_observations")
            StrategyStatus(
                budget, dense, raw.size, model.optLong("observations", 0), hidden, deep,
                List(count) { i ->
                    val quota = if (cap <= i) 0L else 1L + (cap - 1L - i) / count
                    ContextStatus(observed.getLong(i), occupied[i], quota)
                },
                if (kind == Kind.STRATEGY) List(3) { i -> html?.getLong(i) ?: 0L } else emptyList(),
            )
        }.getOrNull()
    }

    fun size(context: Context, kind: Kind = Kind.STRATEGY): Int? =
        readVerified(context, kind)?.let { raw ->
            runCatching { JSONObject(raw.decodeToString()).getJSONArray("hidden").length() }.getOrNull()
        }

    fun parameters(context: Context, kind: Kind = Kind.STRATEGY): Long? =
        readVerified(context, kind)?.let { raw ->
            runCatching {
                val obj = JSONObject(raw.decodeToString())
                obj.getLong("parameters")
            }.getOrNull()
        }

    fun isInstalled(context: Context, kind: Kind = Kind.STRATEGY) =
        readVerified(context, kind) != null

    fun store(context: Context, kind: Kind, raw: ByteArray): Boolean =
        store(directory(context), kind, raw)

    internal fun store(directory: File, kind: Kind, raw: ByteArray): Boolean =
        synchronized(storageGuard) { verify(raw, kind) && ModelSnapshotFile.replace(file(directory, kind), raw) }

    private fun stamp(model: JSONObject): ModelSnapshotStamp {
        fun counts(key: String): List<Long> {
            val values = model.optJSONArray(key) ?: return emptyList()
            return List(values.length()) { values.getLong(it) }
        }
        return ModelSnapshotStamp(
            format = model.getString("format"),
            seed = model.getString("seed"),
            parameters = model.getLong("parameters"),
            hidden = model.getJSONArray("hidden").length(),
            deep = model.getJSONArray("deep_hidden").length(),
            observations = model.optLong("observations", 0),
            contextCounts = counts("context_observations"),
            calibrationCounts = counts("verified_html_observations"),
            contextualProvenance = model.has("context_trained_millis"),
        )
    }

    /** Compare immutable imported residuals numerically (Go may reformat JSON). */
    private fun samePortableContext(before: JSONObject, after: JSONObject): Boolean {
        val key = "portable_context_bias"
        if (before.has(key) != after.has(key)) return false
        if (!before.has(key)) return true
        val a = before.getJSONArray(key)
        val b = after.getJSONArray(key)
        val ta = before.getJSONArray("portable_context_trained_millis")
        val tb = after.getJSONArray("portable_context_trained_millis")
        return (0 until a.length()).all { i ->
            val x = a.getJSONArray(i)
            val y = b.getJSONArray(i)
            ta.getLong(i) == tb.getLong(i) && (0 until x.length()).all { j -> x.getDouble(j) == y.getDouble(j) }
        }
    }

    /**
     * JNI snapshots must not overwrite a user-regenerated model. The seed
     * identifies the immutable architecture, whereas learned weights differ.
     */
    fun storeLearnedSnapshot(
        context: Context, kind: Kind, raw: ByteArray, expected: ByteArray,
    ): Boolean = storeLearnedSnapshot(directory(context), kind, raw, expected)

    internal fun storeLearnedSnapshot(
        directory: File, kind: Kind, raw: ByteArray, expected: ByteArray,
    ): Boolean = synchronized(storageGuard) {
        if (!verify(raw, kind)) return@synchronized false
        val now = readVerified(directory, kind) ?: return@synchronized false
        if (!now.contentEquals(expected)) return@synchronized false
        val latest = JSONObject(now.decodeToString())
        val snapshot = JSONObject(raw.decodeToString())
        if (latest.optString("format") != kind.format ||
            snapshot.optString("format") != kind.format ||
            !stamp(latest).canReplaceWith(stamp(snapshot)) || !samePortableContext(latest, snapshot)
        ) {
            return@synchronized false
        }
        ModelSnapshotFile.replaceIfUnchanged(file(directory, kind), expected, raw, MAX_BYTES)
    }

    /** Reject stale local computations even when model dimensions match.
     * The expected bytes must be the exact snapshot used by the caller.
     */
    internal fun storeIfUnchanged(
        context: Context, kind: Kind, expected: ByteArray, raw: ByteArray,
    ): Boolean = synchronized(storageGuard) {
        if (!verify(raw, kind)) return@synchronized false
        ModelSnapshotFile.replaceIfUnchanged(file(directory(context), kind), expected, raw, MAX_BYTES)
    }

    /** Identity of the generation shown to the user, not its changing learned weights. */
    internal data class EditToken(
        val kind: Kind, val identity: String, val present: Boolean,
        val hidden: Int?, val parameters: Long?,
    )

    internal fun editToken(context: Context, kind: Kind): EditToken? = editToken(directory(context), kind)

    internal fun editToken(directory: File, kind: Kind): EditToken? = synchronized(storageGuard) {
        runCatching {
            val source = file(directory, kind)
            val path = source.toPath()
            if (Files.notExists(path, LinkOption.NOFOLLOW_LINKS)) {
                return@synchronized EditToken(kind, "absent", false, null, null)
            }
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return@synchronized null
            val raw = ModelSnapshotFile.readBounded(source, MAX_BYTES) ?: return@synchronized null
            if (verify(raw, kind)) {
                val obj = JSONObject(raw.decodeToString())
                EditToken(
                    kind, "seed:" + obj.getString("seed"), true,
                    obj.getJSONArray("hidden").length(), obj.getLong("parameters"),
                )
            } else {
                // An invalid bounded file can be replaced only after explicit confirmation.
                val digest = MessageDigest.getInstance("SHA-256").digest(raw)
                    .joinToString("") { "%02x".format(it.toInt() and 255) }
                EditToken(kind, "invalid:" + digest, true, null, null)
            }
        }.getOrNull()
    }

    internal fun replaceForEdit(directory: File, expected: EditToken, raw: ByteArray): Boolean =
        synchronized(storageGuard) {
            if (editToken(directory, expected.kind) != expected || !verify(raw, expected.kind)) return@synchronized false
            ModelSnapshotFile.replace(file(directory, expected.kind), raw)
        }

    internal fun generateForEdit(context: Context, expected: EditToken, hidden: Int?, parameters: Long?): Result<ByteArray> =
        runCatching {
            val kind = expected.kind
            val raw = if (parameters != null) buildParameters(kind, parameters) else build(kind, requireNotNull(hidden))
            check(replaceForEdit(directory(context), expected, raw))
            raw
        }

    internal fun deleteForEdit(context: Context, expected: EditToken): Boolean =
        deleteForEdit(directory(context), expected)

    internal fun deleteForEdit(directory: File, expected: EditToken): Boolean = synchronized(storageGuard) {
        if (!expected.present || editToken(directory, expected.kind) != expected) return@synchronized false
        runCatching { Files.deleteIfExists(file(directory, expected.kind).toPath()) }.getOrDefault(false)
    }

    /** A failed read is not permission to replace a damaged or newly installed model. */
    internal fun createForDptsIfAbsent(context: Context, current: () -> Boolean): ByteArray? =
        createForDptsIfAbsent(directory(context), current)

    internal fun createForDptsIfAbsent(directory: File, current: () -> Boolean): ByteArray? {
        val token = editToken(directory, Kind.STRATEGY) ?: return null
        if (token.present || !current()) return null
        val raw = runCatching { build(Kind.STRATEGY, DEFAULT_HIDDEN) }.getOrNull() ?: return null
        return raw.takeIf { current() && replaceForEdit(directory, token, it) }
    }

    fun generate(context: Context, kind: Kind, hidden: Int): Result<ByteArray> = runCatching {
        build(kind, hidden).also { check(store(context, kind, it)) }
    }

    fun generateParameters(context: Context, kind: Kind, parameters: Long): Result<ByteArray> =
        runCatching { buildParameters(kind, parameters).also { check(store(context, kind, it)) } }

    internal fun previewObsolete(context: Context): List<ObsoleteModelFiles.Entry>? =
        synchronized(storageGuard) {
            ObsoleteModelFiles.scan(directory(context))
        }

    internal fun cleanObsolete(context: Context, expected: List<ObsoleteModelFiles.Entry>): ObsoleteModelFiles.Result =
        synchronized(storageGuard) {
            ObsoleteModelFiles.clean(directory(context), expected)
        }

    fun delete(context: Context, kind: Kind = Kind.STRATEGY): Boolean =
        synchronized(storageGuard) {
            val model = file(directory(context), kind)
            !model.exists() || model.delete()
        }
}
