package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.DptsMediaField.Check
import com.dpsmpx.dppass.app.DptsMediaField.Draft
import com.dpsmpx.dppass.app.DptsMediaField.Mode
import com.dpsmpx.dppass.app.DptsMediaField.Network
import com.dpsmpx.dppass.app.DptsMediaField.PrivateDns
import com.dpsmpx.dppass.app.DptsMediaField.QuicToTcp
import com.dpsmpx.dppass.app.DptsMediaField.Stability
import com.dpsmpx.dppass.app.DptsMediaField.Status
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DptsMediaFieldTest {
    @Test fun savesEveryWireKeyAndPreservesOrderOfObservedModes() {
        val initial = Draft(
            context = DptsMediaField.Context(Network.MOBILE, PrivateDns.AUTOMATIC, Stability.YES, QuicToTcp.OFF),
        )
        val first = requireNotNull(initial.record(Mode.ROOT_AUTO, Check.VIDEO_START, Status.PASS))
        val second = requireNotNull(first.record(Mode.DIRECT, Check.YOUTUBE_FEED, Status.FAIL))
        val third = requireNotNull(second.record(Mode.ROOT_AUTO, Check.VIDEO_30S, Status.INCONCLUSIVE))
        val document = DptsMediaField.encode(third)
        assertEquals(third, DptsMediaField.decode(document))

        val root = Json.parse(document) as JsonObject
        assertEquals(JsonString("dppass_media_field_v2"), root["format"])
        val context = root["context"] as JsonObject
        assertEquals(
            mapOf("network" to "mobile", "private_dns" to "automatic", "stable" to "yes", "vpn_auto_quic_to_tcp" to "off")
                .mapValues { JsonString(it.value) },
            context.fields,
        )
        val runs = (root["runs"] as JsonArray).items.map { it as JsonObject }
        assertEquals(listOf("root_auto", "direct", "vpn_auto", "subscription").map(::JsonString), runs.map { it["mode"] })
        val observations = runs[0]["observations"] as JsonObject
        assertEquals(
            setOf(
                "google_page", "youtube_feed", "youtube_thumbnails", "youtube_video_start", "youtube_video_30s",
                "youtube_seek", "music_thumbnails", "music_audio_start", "music_audio_30s",
            ),
            observations.fields.keys,
        )
        assertEquals(JsonString("pass"), observations["youtube_video_start"])
        assertEquals(JsonString("inconclusive"), observations["youtube_video_30s"])
        assertEquals(JsonString("not_run"), observations["youtube_feed"])
    }

    @Test fun playbackFollowupsRequireStartAndCannotBeSilentlyLost() {
        for ((check, start) in listOf(
            Check.VIDEO_30S to Check.VIDEO_START,
            Check.VIDEO_SEEK to Check.VIDEO_START,
            Check.AUDIO_30S to Check.AUDIO_START,
        )) {
            assertNull(Draft().record(Mode.VPN_AUTO, check, Status.PASS))
            assertNull(Draft().record(Mode.VPN_AUTO, check, Status.FAIL))
            val began = requireNotNull(Draft().record(Mode.VPN_AUTO, start, Status.PASS))
            val marked = requireNotNull(began.record(Mode.VPN_AUTO, check, Status.FAIL))
            assertNull(marked.record(Mode.VPN_AUTO, start, Status.NOT_RUN))
            assertNull(marked.record(Mode.VPN_AUTO, start, Status.FAIL))
            val cleared = requireNotNull(marked.record(Mode.VPN_AUTO, check, Status.INCONCLUSIVE))
            val corrected = requireNotNull(cleared.record(Mode.VPN_AUTO, start, Status.FAIL))
            assertEquals(Status.INCONCLUSIVE, corrected.runs.first()[check])
        }
    }

    @Test fun changingARecordedContextRequiresNewConfirmation() {
        val empty = Draft(context = DptsMediaField.Context(Network.WIFI, PrivateDns.OFF, Stability.YES, QuicToTcp.OFF))
        val observed = requireNotNull(empty.record(Mode.DIRECT, Check.GOOGLE_PAGE, Status.PASS))
        val changed = observed.changeContext(observed.context.copy(network = Network.MOBILE))
        assertEquals(Stability.UNKNOWN, changed.context.stability)
        assertEquals(observed.runs, changed.runs)
        assertEquals(observed, observed.changeContext(observed.context))
        val unstable = observed.changeContext(observed.context.copy(stability = Stability.NO))
        assertEquals(Stability.NO, unstable.changeContext(unstable.context.copy(quicToTcp = QuicToTcp.ON)).context.stability)
    }

    @Test fun rejectsUnknownAndInconsistentDocuments() {
        val empty = DptsMediaField.encode(Draft())
        val malformed = listOf(
            empty.replace("dppass_media_field_v2", "dppass_media_field_v3"),
            empty.replaceFirst("\"stable\":", "\"network\":"),
            empty.replaceFirst("\"vpn_auto\"", "\"direct\""),
            empty.replaceFirst("\"not_run\"", "false"),
            empty.replaceFirst("\"youtube_video_30s\": \"not_run\"", "\"youtube_video_30s\": \"pass\""),
            empty + "{}",
            " ".repeat(DptsMediaField.MAX_BYTES) + empty,
        )
        for (text in malformed) assertNull(DptsMediaField.decode(text), text.take(250))
    }

    @Test fun legacyJournalKeepsHistoricalModesAndIsReadOnly() {
        val legacy = Draft(
            runs = listOf(
                DptsMediaField.Run(Mode.DIRECT),
                DptsMediaField.Run(Mode.ZAPRET2),
                DptsMediaField.Run(Mode.BYEDPI, mapOf(Check.GOOGLE_PAGE to Status.PASS)),
            ),
            format = DptsMediaField.LEGACY_FORMAT,
        )
        val encoded = DptsMediaField.encode(legacy)
        assertEquals(legacy, DptsMediaField.decode(encoded))
        assertTrue(legacy.legacy)
        assertNull(legacy.record(Mode.BYEDPI, Check.GOOGLE_PAGE, Status.FAIL))
        assertEquals(legacy, legacy.changeContext(legacy.context.copy(network = Network.MOBILE)))
        assertNull(DptsMediaField.decode(encoded.replace("byedpi_vpn", "root_auto")))
        assertNull(DptsMediaField.decode(encoded.replace("dppass_media_field_v1", "dppass_media_field_v2")))
    }

    @Test fun persistsChangesAndRejectsStaleOrDamagedReplacements() {
        val directory = Files.createTempDirectory("dpts-media-field-test").toFile()
        try {
            val file = File(directory, "field.json")
            val store = DptsMediaFieldStore(file)
            val initial = requireNotNull(store.read())
            assertEquals(Draft(), initial)
            val sameFile = DptsMediaFieldStore(file)
            val updated = requireNotNull(initial.record(Mode.ROOT_AUTO, Check.GOOGLE_PAGE, Status.PASS))
            assertTrue(store.save(initial, updated))
            assertEquals(updated, sameFile.read())
            assertFalse(sameFile.save(initial, initial))
            assertEquals(updated, store.read())
            assertTrue(sameFile.save(updated, initial))
            file.writeText("{}")
            assertNull(store.read())
            assertFalse(store.save(initial, updated))
            assertEquals("{}", file.readText())
        } finally {
            directory.deleteRecursively()
        }
    }
}
