package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsScript
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class DptsSavedScriptsTest {
    @Test fun draftAdmissionMatchesRestoreAndAllowsUncompiledText() {
        val source = "unfinished draft"
        val names = listOf(
            "", " ", " padded", "padded ", "a\nb", "a\u007fb",
            "a\u202eb", "a\u2028b", "a".repeat(81),
        )
        for (name in names) {
            assertFalse(DptsSavedScripts.validDraft(name, source))
            assertTrue(DptsSavedScripts.restore(mapOf("script.$name" to source)).isEmpty())
        }
        for (name in listOf("Мой черновик", "日本語", "a".repeat(80))) {
            assertTrue(DptsSavedScripts.validDraft(name, source))
            assertEquals(
                mapOf(name to source),
                DptsSavedScripts.restore(mapOf("script.$name" to source)),
            )
        }
        for (invalid in listOf("", " \n", "x".repeat(DptsScript.MAX_SOURCE_LENGTH + 1))) {
            assertFalse(DptsSavedScripts.validDraft("name", invalid))
            assertTrue(DptsSavedScripts.restore(mapOf("script.name" to invalid)).isEmpty())
        }
        assertTrue(DptsSavedScripts.validDraft("name", "x".repeat(DptsScript.MAX_SOURCE_LENGTH)))
    }

    @Test fun catalogIdentityDoesNotDependOnDisplayPrefixOrNameCollisions() {
        val builtIn = linkedMapOf("Shared" to "builtin", "Мой: Shared" to "other builtin")
        val personal = linkedMapOf("Shared" to "personal", "A" to "draft")
        val entries = DptsSavedScripts.catalog(builtIn, personal)
        val builtinId = DptsSavedScripts.ScriptId("Shared", false)
        val personalId = DptsSavedScripts.ScriptId("Shared", true)
        assertEquals(
            listOf(
                builtinId, DptsSavedScripts.ScriptId("Мой: Shared", false),
                DptsSavedScripts.ScriptId("A", true), personalId,
            ),
            entries.map { it.id },
        )
        assertEquals("builtin", entries.single { it.id == builtinId }.source)
        assertEquals("personal", entries.single { it.id == personalId }.source)
    }

    @Test fun catalogSearchPreservesIdentityOrderAndScope() {
        val entries = DptsSavedScripts.catalog(
            linkedMapOf("Google TLS" to "body", "YouTube API" to "tls only in source"),
            linkedMapOf("Google TLS" to "private draft", "Мой ТЕСТ" to "private"),
        )
        val all = DptsSavedScripts.CatalogScope.ALL
        val builtin = DptsSavedScripts.CatalogScope.BUILT_IN
        val personal = DptsSavedScripts.CatalogScope.PERSONAL
        fun search(query: String, scope: DptsSavedScripts.CatalogScope = all) =
            DptsSavedScripts.filterCatalog(entries, query, scope)
        assertEquals(entries, search(" "))
        assertEquals(listOf(entries[0], entries[2]), search("tLs GOOGLE"))
        assertEquals(listOf(entries[0]), search("google", builtin))
        assertEquals(listOf(entries[2]), search("google", personal))
        assertEquals(listOf(entries[3]), search("мой тест"))
        assertEquals(listOf(entries[2], entries[3]), search("", personal))
        assertEquals(listOf(entries[0], entries[1]), search("", builtin))
        assertTrue(search("private").isEmpty())
        assertTrue(search("only in source").isEmpty())
        assertTrue(search("google API").isEmpty())
        assertTrue(search("missing").isEmpty())
        assertTrue(DptsSavedScripts.filterCatalog(emptyList(), "", all).isEmpty())
    }

    @Test fun editorRestorePreservesEmptyAndIncompleteDraftsWithoutTruncation() {
        val fallback = "default"
        assertEquals("", DptsSavedScripts.restoreEditor("", fallback))
        assertEquals("unfinished", DptsSavedScripts.restoreEditor("unfinished", fallback))
        val max = "x".repeat(DptsScript.MAX_SOURCE_LENGTH)
        assertEquals(max, DptsSavedScripts.restoreEditor(max, fallback))
        for (invalid in listOf(null, 42, true, max + "x")) {
            assertEquals(fallback, DptsSavedScripts.restoreEditor(invalid, fallback))
        }
    }

    @Test fun editorNameRestoresUnfinishedNamesWithoutCoercingInvalidValues() {
        assertEquals(" unfinished ", DptsSavedScripts.restoreEditorName(" unfinished "))
        assertEquals("日本語", DptsSavedScripts.restoreEditorName("日本語"))
        assertEquals("x".repeat(80), DptsSavedScripts.restoreEditorName("x".repeat(80)))
        for (invalid in listOf(null, 42, "a\nb", "a\u202eb", "x".repeat(81))) {
            assertEquals("", DptsSavedScripts.restoreEditorName(invalid))
        }
    }

    @Test fun onlyValidPersonalIdentityCanAddressSavedPreference() {
        assertEquals("script.Shared", DptsSavedScripts.preferenceKey(DptsSavedScripts.ScriptId("Shared", true)))
        assertEquals(null, DptsSavedScripts.preferenceKey(DptsSavedScripts.ScriptId("Shared", false)))
        assertEquals(null, DptsSavedScripts.preferenceKey(DptsSavedScripts.ScriptId("bad\nname", true)))
        assertEquals(null, DptsSavedScripts.preferenceKey(DptsSavedScripts.ScriptId("", true)))
    }

    @Test fun restorationIsTypedBoundedAndDeterministic() {
        val values = (0..34).reversed().associate { "script.draft%02d".format(it) to "draft" }
        val mixed = values + mapOf("script.!" to 1, "script." to "bad", "other" to "ignored")
        val restored = DptsSavedScripts.restore(mixed)
        assertEquals(DptsSavedScripts.MAX_SCRIPTS, restored.size)
        assertEquals((0..29).map { "draft%02d".format(it) }, restored.keys.toList())
        assertEquals(restored, DptsSavedScripts.restore(mixed.toList().reversed().toMap()))
    }

    @Test fun saveRequiresExactExistingSourceAndRefusesHiddenOrMalformedTarget() {
        val old = mapOf("script.one" to "old")
        val ready = DptsSavedScripts.Edit.READY
        assertEquals(ready, DptsSavedScripts.saveAdmission(old, "one", "new", "old"))
        assertEquals(DptsSavedScripts.Edit.CHANGED, DptsSavedScripts.saveAdmission(old, "one", "new", null))
        assertEquals(DptsSavedScripts.Edit.CHANGED, DptsSavedScripts.saveAdmission(emptyMap<String, String>(), "one", "new", "old"))
        assertEquals(DptsSavedScripts.Edit.OCCUPIED, DptsSavedScripts.saveAdmission(mapOf("script.one" to 42), "one", "new", null))
        assertEquals(DptsSavedScripts.Edit.OCCUPIED, DptsSavedScripts.saveAdmission(mapOf("script.one" to ""), "one", "new", null))
        assertEquals(DptsSavedScripts.Edit.INVALID, DptsSavedScripts.saveAdmission(old, "", "new", null))
    }

    @Test fun saveCountsAllReservedKeysButAllowsReplacingExistingDraftAtLimit() {
        val values = (0 until DptsSavedScripts.MAX_SCRIPTS).associate { "script.$it" to "draft" }
        assertEquals(DptsSavedScripts.Edit.LIMIT, DptsSavedScripts.saveAdmission(values, "new", "draft", null))
        assertEquals(DptsSavedScripts.Edit.READY, DptsSavedScripts.saveAdmission(values, "0", "updated", "draft"))
    }

    @Test fun copyUsesExactCatalogIdentityAndNeverOverwrites() {
        val builtIn = mapOf("same" to "builtin")
        val values = mapOf("script.same" to "personal", "script.hidden" to 42)
        val personal = DptsSavedScripts.ScriptEntry(DptsSavedScripts.ScriptId("same", true), "personal")
        val standard = DptsSavedScripts.ScriptEntry(DptsSavedScripts.ScriptId("same", false), "builtin")
        val ready = DptsSavedScripts.Edit.READY
        assertEquals(ready, DptsSavedScripts.copyAdmission(values, builtIn, personal, "copy"))
        assertEquals(ready, DptsSavedScripts.copyAdmission(values, builtIn, standard, "copy"))
        assertEquals(
            DptsSavedScripts.Edit.OCCUPIED,
            DptsSavedScripts.copyAdmission(values, builtIn, personal, "same"),
        )
        assertEquals(
            DptsSavedScripts.Edit.OCCUPIED,
            DptsSavedScripts.copyAdmission(values, builtIn, standard, "hidden"),
        )
        assertEquals(
            DptsSavedScripts.Edit.CHANGED,
            DptsSavedScripts.copyAdmission(values, builtIn, personal.copy(source = "old"), "copy"),
        )
        assertEquals(
            DptsSavedScripts.Edit.CHANGED,
            DptsSavedScripts.copyAdmission(values, builtIn, standard.copy(source = "old"), "copy"),
        )
        assertEquals(
            DptsSavedScripts.Edit.CHANGED,
            DptsSavedScripts.copyAdmission(emptyMap<String, String>(), builtIn, personal, "copy"),
        )
        assertEquals(
            DptsSavedScripts.Edit.INVALID,
            DptsSavedScripts.copyAdmission(values, builtIn, standard, ""),
        )
        val full = (0 until DptsSavedScripts.MAX_SCRIPTS).associate { "script.$it" to 42 }
        assertEquals(
            DptsSavedScripts.Edit.LIMIT,
            DptsSavedScripts.copyAdmission(full, builtIn, standard, "copy"),
        )
    }

    @Test fun delayedImportSnapshotIncludesNameAsWellAsSource() {
        val snapshot = DptsSavedScripts.EditorSnapshot("name", "script")
        assertEquals(snapshot, DptsSavedScripts.EditorSnapshot("name", "script"))
        assertFalse(snapshot == snapshot.copy(name = "new name"))
        assertFalse(snapshot == snapshot.copy(source = "new script"))
    }

    @Test fun loadRevalidatesExactBuiltInAndPersonalEntries() {
        val builtin = mapOf("same" to "builtin")
        val values = mapOf("script.same" to "personal", "script.bad" to 42)
        val personal = DptsSavedScripts.ScriptEntry(DptsSavedScripts.ScriptId("same", true), "personal")
        val standard = DptsSavedScripts.ScriptEntry(DptsSavedScripts.ScriptId("same", false), "builtin")
        assertTrue(DptsSavedScripts.entryAvailable(values, builtin, personal))
        assertTrue(DptsSavedScripts.entryAvailable(values, builtin, standard))
        assertFalse(DptsSavedScripts.entryAvailable(values, builtin, personal.copy(source = "builtin")))
        assertFalse(DptsSavedScripts.entryAvailable(values, builtin, standard.copy(source = "personal")))
        assertFalse(DptsSavedScripts.entryAvailable(emptyMap<String, String>(), builtin, personal))
        assertFalse(DptsSavedScripts.entryAvailable(values + ("script.same" to 42), builtin, personal))
        assertFalse(DptsSavedScripts.entryAvailable(values, emptyMap(), standard))
    }

    @Test fun replacementProtectsUnsavedNamesAndSourcesButNotExactCatalogCopies() {
        val builtin = mapOf("same" to "builtin")
        val values = mapOf("script.same" to "personal", "script.hidden" to 42)
        val blank = DptsSavedScripts.EditorSnapshot("", "")
        val personal = DptsSavedScripts.EditorSnapshot("same", "personal")
        val standard = DptsSavedScripts.EditorSnapshot("same", "builtin")
        fun confirm(current: DptsSavedScripts.EditorSnapshot, target: DptsSavedScripts.EditorSnapshot = blank) =
            DptsSavedScripts.replacementNeedsConfirmation(values, builtin, current, target)
        assertFalse(confirm(blank, personal))
        assertFalse(confirm(personal))
        assertFalse(confirm(standard, personal))
        assertFalse(confirm(personal, personal))
        assertTrue(confirm(personal.copy(name = "unsaved")))
        assertTrue(confirm(personal.copy(source = "changed")))
        assertTrue(confirm(blank.copy(name = "name only")))
        assertTrue(confirm(blank.copy(source = "unfinished")))
        assertTrue(confirm(blank.copy(source = " ")))
        assertTrue(confirm(DptsSavedScripts.EditorSnapshot("hidden", "text")))
        assertFalse(confirm(personal.copy(source = "changed"), personal.copy(source = "changed")))
        assertTrue(
            DptsSavedScripts.replacementNeedsConfirmation(
                emptyMap<String, String>(),
                builtin, personal, blank,
            ),
        )
    }

    @Test fun renameCannotOverwriteOtherDraftOrUseBuiltInIdentity() {
        val entry = DptsSavedScripts.ScriptEntry(DptsSavedScripts.ScriptId("old", true), "draft")
        val values = mapOf("script.old" to "draft", "script.used" to 42)
        assertEquals(DptsSavedScripts.Edit.READY, DptsSavedScripts.renameAdmission(values, entry, "new"))
        assertEquals(DptsSavedScripts.Edit.OCCUPIED, DptsSavedScripts.renameAdmission(values, entry, "used"))
        assertEquals(DptsSavedScripts.Edit.CHANGED, DptsSavedScripts.renameAdmission(mapOf("script.old" to "changed"), entry, "new"))
        assertEquals(DptsSavedScripts.Edit.INVALID, DptsSavedScripts.renameAdmission(values, entry, "old"))
        assertEquals(DptsSavedScripts.Edit.INVALID, DptsSavedScripts.renameAdmission(values, entry.copy(id = entry.id.copy(personal = false)), "new"))
    }
}
