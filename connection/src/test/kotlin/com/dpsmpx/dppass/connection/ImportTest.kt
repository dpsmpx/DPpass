package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import java.io.File
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

/** Распознавание принесённого текста (D-42): только говорит, что это. */
class ImportClassifierTest {
    private fun doc(name: String) = File(System.getProperty("dppass.repoRoot"), "tests/data/$name").readText()

    @Test
    fun documentAddressLinksBase64AndGarbage() {
        assertEquals(ImportKind.Empty, ImportClassifier.classify(" \n "))
        assertEquals(ImportKind.OwnDocument, ImportClassifier.classify(doc("configs/valid-minimal.json")))
        assertEquals(
            ImportKind.SubscriptionUrl("https://sub.example.com/api/sub/t0ken"),
            ImportClassifier.classify("  https://sub.example.com/api/sub/t0ken\n"),
        )

        // Файл корпуса — список в base64, как его отдаёт панель.
        val b64 = doc("subscriptions/remnawave-links.txt")
        val links = String(Base64.getMimeDecoder().decode(b64.trim()))
        val plain = assertIs<ImportKind.Links>(ImportClassifier.classify(links))
        assertEquals(10 to 10, plain.usable to plain.total)
        assertTrue(plain.problems.isEmpty())
        val encoded = assertIs<ImportKind.Links>(ImportClassifier.classify(b64))
        assertEquals(plain.usable to plain.total, encoded.usable to encoded.total)

        assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("просто текст"))
        assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("""{"outbounds": []}"""))
        assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("http://sub.example.com/x"))
        // Адрес с текстом вокруг — не адрес подписки.
        assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("https://sub.example.com/x\nи ещё строка"))
    }

    @Test
    fun plainHttpAndOversizedTextAreRefusedWithReason() {
        val http = assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("http://sub.example.com/x"))
        assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, http.reason?.code)
        // Строка https:// с управляющим символом — не адрес подписки, и причина — правило адреса,
        // а не «схема https:// неизвестна» из разбора ссылок.
        val control = assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("https://sub.example.com/s\u0001"))
        assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, control.reason?.code)
        assertTrue("управляющих" in control.reason!!.message, control.reason.message)

        // Предел — до разбора: огромный текст не декодируется (T6).
        val huge = "vless://" + "a".repeat(ImportClassifier.MAX_BYTES)
        val big = assertIs<ImportKind.Unrecognized>(ImportClassifier.classify(huge))
        assertEquals(DiagCode.DOCUMENT_TOO_LARGE, big.reason?.code)
        // Ровно на пределе — не отказ по размеру: текст идёт в разбор.
        val edge = ImportClassifier.classify("x".repeat(ImportClassifier.MAX_BYTES))
        assertNotEquals(DiagCode.DOCUMENT_TOO_LARGE, (edge as? ImportKind.Unrecognized)?.reason?.code)
    }

    @Test
    fun rejectsHttpsAddressesThatCannotBeFetched() {
        for (raw in listOf(
            "https:///path", "https://example.test:0", "https://example.test:",
            "https://example.test:65536", "https://user@example.test/token",
            "https://example.test/token#fragment", "https://bad_host.test/token",
        )) {
            assertFalse(SubscriptionService.isSubscriptionUrl(raw))
            val invalid = assertIs<ImportKind.Unrecognized>(ImportClassifier.classify(raw))
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, invalid.reason?.code)
        }
        val valid = "https://[::1]:443/a%2Fb?q=%23"
        assertTrue(SubscriptionService.isSubscriptionUrl(valid))
        assertEquals(ImportKind.SubscriptionUrl(valid), ImportClassifier.classify(valid))
    }

    @Test
    fun manualJsonAndYamlUseSubscriptionPreview() {
        val server = """{"type":"trojan","server":"example.com","server_port":443,"password":"synthetic-password","tls":{"enabled":true}}"""
        val json = """{"outbounds":[$server,{"type":"vmess"}],"route":{}}"""
        val plain = assertIs<ImportKind.Links>(ImportClassifier.classify(json))
        assertEquals(1 to 2, plain.usable to plain.total)
        assertTrue(plain.problems.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
        assertEquals(1 to 1, assertIs<ImportKind.Links>(ImportClassifier.classify(server)).let { it.usable to it.total })
        val encoded = Base64.getEncoder().encodeToString(json.toByteArray())
        assertEquals(plain, ImportClassifier.classify(encoded))
        val yaml = """
            proxies:
              - {name: Test, type: trojan, server: example.com, port: 443, password: synthetic-password}
              - {name: Other, type: vmess, server: example.org, port: 443}
        """.trimIndent()
        val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(yaml))
        assertEquals(1 to 2, preview.usable to preview.total)
    }

    @Test
    fun mixedClashArrayPreviewCountsSkippedEntries() {
        val raw = """[{"type":"trojan","name":"Test","server":"example.com","port":443,"password":"synthetic-password"},""" +
            """{"type":"unsupported","name":"Other","port":443}]"""
        val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(raw))
        assertEquals(1 to 2, preview.usable to preview.total)
        assertTrue(preview.problems.any { it.path == "proxies[1]" })
        val wrapped = Base64.getEncoder().encodeToString(raw.toByteArray())
        assertEquals(preview, ImportClassifier.classify(wrapped))
    }

    @Test
    fun partialUriListPreviewPreservesSourceIndexesAndCounts() {
        val raw = "trojan://synthetic-password@example.com:443#First\n" +
            "broken-record-secret\n" +
            "trojan://synthetic-password@example.org:443#Second"
        val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(raw))
        assertEquals(2 to 3, preview.usable to preview.total)
        assertTrue(preview.problems.any { it.path == "entry[1]" })
        assertTrue("broken-record-secret" !in preview.problems.toString())
        assertEquals(preview, ImportClassifier.classify(Base64.getEncoder().encodeToString(raw.toByteArray())))
        assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("https://example.com/sub\nnot a profile"))
        assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("arbitrary text\n$raw"))
    }

    @Test
    fun previewDistinguishesEntryBudgetFromCompleteList() {
        val link = "trojan://synthetic-password@example.test:443#Fixture"
        val exact = List(1000) { link }.joinToString("\n")
        val partial = "$link\nbroken-record-secret\n" + List(999) { link }.joinToString("\n")
        val complete = assertIs<ImportKind.Links>(ImportClassifier.classify(exact))
        assertEquals(1000, complete.total)
        assertFalse(complete.truncated)
        assertEquals(0, complete.skipped)
        for (text in listOf(partial, Base64.getEncoder().encodeToString(partial.toByteArray()))) {
            val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(text))
            assertEquals(999, preview.usable)
            assertEquals(1000, preview.total)
            assertEquals(1, preview.skipped)
            assertTrue(preview.truncated)
            assertTrue(preview.problems.none { "broken-record-secret" in it.message })
        }
    }

    @Test
    fun externalJsonBudgetUsesSamePreviewContract() {
        val entry = """{"type":"trojan","server":"example.test","server_port":443,"password":"synthetic-password"}"""
        val raw = """{"outbounds":[${List(1001) { entry }.joinToString(",")}]}"""
        val preview = assertIs<ImportKind.Links>(ImportClassifier.classify(raw))
        assertEquals(1000, preview.total)
        assertTrue(preview.truncated)
        assertEquals(preview.total - preview.usable, preview.skipped)
        assertEquals(preview, ImportClassifier.classify(Base64.getEncoder().encodeToString(raw.toByteArray())))
    }

    @Test
    fun knownUnsupportedFilesHaveExplicitReason() {
        val wg = assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("[Interface]\nPrivateKey = synthetic\n[Peer]"))
        assertTrue("WireGuard" in wg.reason!!.message)
        val ovpn = assertIs<ImportKind.Unrecognized>(ImportClassifier.classify("client\nremote example.com 1194"))
        assertTrue("OpenVPN" in ovpn.reason!!.message)
    }
}
