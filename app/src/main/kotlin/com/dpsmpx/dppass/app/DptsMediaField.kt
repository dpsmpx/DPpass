package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption

/** Ручные наблюдения для офлайн-сводки A8, в формате summarize_media_field.py. */
internal object DptsMediaField {
    const val FORMAT = "dppass_media_field_v2"
    const val LEGACY_FORMAT = "dppass_media_field_v1"
    const val MAX_BYTES = 16 * 1024

    interface Choice {
        val wire: String
        val label: Int
    }

    enum class Network(override val wire: String, override val label: Int) : Choice {
        WIFI("wifi", R.string.dpts_field_wifi),
        MOBILE("mobile", R.string.dpts_field_mobile),
        ETHERNET("ethernet", R.string.dpts_field_ethernet),
        OTHER("other", R.string.dpts_field_other),
        UNKNOWN("unknown", R.string.dpts_field_unknown),
    }

    enum class PrivateDns(override val wire: String, override val label: Int) : Choice {
        OFF("off", R.string.dpts_field_off),
        AUTOMATIC("automatic", R.string.dpts_field_automatic),
        PROVIDER("provider", R.string.dpts_field_dns_provider),
        UNKNOWN("unknown", R.string.dpts_field_unknown),
    }

    enum class Stability(override val wire: String, override val label: Int) : Choice {
        YES("yes", R.string.dpts_field_yes),
        NO("no", R.string.dpts_field_no),
        UNKNOWN("unknown", R.string.dpts_field_unknown),
    }

    enum class QuicToTcp(override val wire: String, override val label: Int) : Choice {
        ON("on", R.string.dpts_field_on),
        OFF("off", R.string.dpts_field_off),
        UNKNOWN("unknown", R.string.dpts_field_unknown),
    }

    enum class Mode(override val wire: String, override val label: Int) : Choice {
        DIRECT("direct", R.string.dpts_field_direct),
        ZAPRET2("zapret2_vpn", R.string.dpts_field_zapret2),
        BYEDPI("byedpi_vpn", R.string.dpts_field_byedpi),
        VPN_AUTO("vpn_auto", R.string.dpts_field_vpn_auto),
        ROOT_AUTO("root_auto", R.string.dpts_field_root_auto),
        SUBSCRIPTION("subscription", R.string.dpts_field_subscription),
    }

    enum class Check(override val wire: String, override val label: Int) : Choice {
        GOOGLE_PAGE("google_page", R.string.dpts_field_google_page),
        YOUTUBE_FEED("youtube_feed", R.string.dpts_field_youtube_feed),
        YOUTUBE_THUMBNAILS("youtube_thumbnails", R.string.dpts_field_youtube_thumbnails),
        VIDEO_START("youtube_video_start", R.string.dpts_field_video_start),
        VIDEO_30S("youtube_video_30s", R.string.dpts_field_video_30s),
        VIDEO_SEEK("youtube_seek", R.string.dpts_field_video_seek),
        MUSIC_THUMBNAILS("music_thumbnails", R.string.dpts_field_music_thumbnails),
        AUDIO_START("music_audio_start", R.string.dpts_field_audio_start),
        AUDIO_30S("music_audio_30s", R.string.dpts_field_audio_30s),
    }

    enum class Status(override val wire: String, override val label: Int) : Choice {
        PASS("pass", R.string.dpts_field_pass),
        FAIL("fail", R.string.dpts_field_fail),
        INCONCLUSIVE("inconclusive", R.string.dpts_field_inconclusive),
        NOT_RUN("not_run", R.string.dpts_field_not_run),
        ;

        val decisive: Boolean get() = this == PASS || this == FAIL
    }

    private val legacyModes = listOf(Mode.DIRECT, Mode.ZAPRET2, Mode.BYEDPI)
    private val currentModes = listOf(Mode.DIRECT, Mode.VPN_AUTO, Mode.ROOT_AUTO, Mode.SUBSCRIPTION)

    private val prerequisites = mapOf(
        Check.VIDEO_30S to Check.VIDEO_START,
        Check.VIDEO_SEEK to Check.VIDEO_START,
        Check.AUDIO_30S to Check.AUDIO_START,
    )

    data class Context(
        val network: Network = Network.UNKNOWN,
        val privateDns: PrivateDns = PrivateDns.UNKNOWN,
        val stability: Stability = Stability.UNKNOWN,
        val quicToTcp: QuicToTcp = QuicToTcp.UNKNOWN,
    )

    data class Run(val mode: Mode, val observations: Map<Check, Status> = emptyMap()) {
        operator fun get(check: Check): Status = observations[check] ?: Status.NOT_RUN

        fun allows(check: Check, status: Status): Boolean {
            val start = prerequisites[check]
            if (start != null && status.decisive && this[start] != Status.PASS) return false
            return status == Status.PASS || prerequisites.none { (followup, needed) ->
                needed == check && this[followup].decisive
            }
        }
    }

    data class Draft(
        val context: Context = Context(),
        val runs: List<Run> = currentModes.map { Run(it) },
        val format: String = FORMAT,
    ) {
        val legacy: Boolean get() = format == LEGACY_FORMAT
        fun changeContext(next: Context): Draft {
            if (legacy) return this
            val changed = next.copy(stability = context.stability) != context
            val confirmAgain = changed && context.stability == Stability.YES && runs.any { it.observations.isNotEmpty() }
            return copy(context = if (confirmAgain) next.copy(stability = Stability.UNKNOWN) else next)
        }

        fun record(mode: Mode, check: Check, status: Status): Draft? {
            if (legacy) return null
            val run = runs.firstOrNull { it.mode == mode } ?: return null
            if (!run.allows(check, status)) return null
            val observations = if (status == Status.NOT_RUN) run.observations - check else run.observations + (check to status)
            val updated = runs.map { if (it.mode == mode) run.copy(observations = observations) else it }
            // Сохраняем порядок, в котором режимы получили первые отметки.
            val (started, pending) = updated.partition { it.observations.isNotEmpty() }
            return copy(runs = started + pending)
        }
    }

    fun encode(draft: Draft): String = Json.write(
        Json.obj(
            "format" to JsonString(draft.format),
            "context" to Json.obj(
                "network" to JsonString(draft.context.network.wire),
                "private_dns" to JsonString(draft.context.privateDns.wire),
                "stable" to JsonString(draft.context.stability.wire),
                (if (draft.legacy) "zapret2_quic_to_tcp" else "vpn_auto_quic_to_tcp") to JsonString(draft.context.quicToTcp.wire),
            ),
            "runs" to JsonArray(
                draft.runs.map { run ->
                    Json.obj(
                        "mode" to JsonString(run.mode.wire),
                        "observations" to JsonObject(Check.entries.associate { it.wire to JsonString(run[it].wire) }),
                    )
                },
            ),
        ),
    ) + "\n"

    fun decode(text: String): Draft? = try {
        require(text.length <= MAX_BYTES && text.encodeToByteArray().size <= MAX_BYTES)
        val root = Json.parse(text, maxDepth = 5).exactObject("format", "context", "runs")
        val format = requireNotNull((root["format"] as? JsonString)?.value)
        require(format == FORMAT || format == LEGACY_FORMAT)
        val modes = if (format == LEGACY_FORMAT) legacyModes else currentModes
        val quicKey = if (format == LEGACY_FORMAT) "zapret2_quic_to_tcp" else "vpn_auto_quic_to_tcp"
        val contextFields = root["context"].exactObject("network", "private_dns", "stable", quicKey)
        val context = Context(
            contextFields["network"].choice(Network.entries),
            contextFields["private_dns"].choice(PrivateDns.entries),
            contextFields["stable"].choice(Stability.entries),
            contextFields[quicKey].choice(QuicToTcp.entries),
        )
        val items = requireNotNull(root["runs"] as? JsonArray).items
        require(items.size == modes.size)
        val runs = items.map { item ->
            val runFields = item.exactObject("mode", "observations")
            val observations = runFields["observations"].exactObject(*Check.entries.map { it.wire }.toTypedArray())
            val statuses = Check.entries.associateWith { observations[it.wire].choice(Status.entries) }
            Run(runFields["mode"].choice(modes), statuses.filterValues { it != Status.NOT_RUN }).also { run ->
                require(prerequisites.all { (followup, start) -> !run[followup].decisive || run[start] == Status.PASS })
            }
        }
        require(runs.map { it.mode }.distinct().size == modes.size)
        Draft(context, runs, format)
    } catch (_: IllegalArgumentException) {
        null
    } catch (_: JsonParseException) {
        null
    }

    private fun JsonValue?.exactObject(vararg keys: String): JsonObject =
        requireNotNull(this as? JsonObject).also { require(it.fields.keys == keys.toSet()) }

    private fun <T : Choice> JsonValue?.choice(options: List<T>): T =
        requireNotNull(options.firstOrNull { (this as? JsonString)?.value == it.wire })
}

/** Один черновик в noBackupFilesDir. Ни устаревшие правки, ни ошибки чтения его не заменяют. */
internal class DptsMediaFieldStore(private val file: File) {
    fun read(): DptsMediaField.Draft? = synchronized(lock) { readLocked() }

    fun save(expected: DptsMediaField.Draft, next: DptsMediaField.Draft): Boolean = synchronized(lock) {
        readLocked() == expected && ModelSnapshotFile.replace(file, DptsMediaField.encode(next).encodeToByteArray())
    }

    private fun readLocked(): DptsMediaField.Draft? = try {
        val path = file.toPath()
        when {
            Files.notExists(path, LinkOption.NOFOLLOW_LINKS) -> DptsMediaField.Draft()
            Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS) -> {
                ModelSnapshotFile.readBounded(file, DptsMediaField.MAX_BYTES)
                    ?.decodeToString(throwOnInvalidSequence = true)?.let(DptsMediaField::decode)
            }
            else -> null
        }
    } catch (_: IOException) {
        null
    } catch (_: SecurityException) {
        null
    }

    private companion object {
        val lock = Any()
    }
}
