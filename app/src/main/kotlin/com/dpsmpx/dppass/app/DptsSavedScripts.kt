package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.engine.xray.DptsScript

/** Consistent admission for editable drafts, including preference restoration. */
internal object DptsSavedScripts {
    const val MAX_NAME_LENGTH = 80
    const val MAX_SCRIPTS = 30
    private const val PREFIX = "script."
    private val forbiddenNameCategories = setOf(
        CharCategory.CONTROL, CharCategory.FORMAT,
        CharCategory.LINE_SEPARATOR, CharCategory.PARAGRAPH_SEPARATOR,
    )

    data class ScriptId(val name: String, val personal: Boolean)
    data class ScriptEntry(val id: ScriptId, val source: String)

    fun catalog(builtIn: Map<String, String>, personal: Map<String, String>): List<ScriptEntry> =
        builtIn.map { (name, source) -> ScriptEntry(ScriptId(name, false), source) } +
            personal.toSortedMap().map { (name, source) -> ScriptEntry(ScriptId(name, true), source) }

    enum class CatalogScope { ALL, BUILT_IN, PERSONAL }

    /** Search only catalog names; preserve order and the full source identity. */
    fun filterCatalog(entries: List<ScriptEntry>, query: String, scope: CatalogScope): List<ScriptEntry> {
        val terms = query.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
        return entries.filter { entry ->
            val inScope = when (scope) {
                CatalogScope.ALL -> true
                CatalogScope.BUILT_IN -> !entry.id.personal
                CatalogScope.PERSONAL -> entry.id.personal
            }
            inScope && terms.all { entry.id.name.contains(it, ignoreCase = true) }
        }
    }

    // An empty editor is a legitimate draft; a wrong preference type or
    // oversized value is not. Never silently truncate a script.
    fun restoreEditor(value: Any?, defaultSource: String): String =
        (value as? String)?.takeIf { it.length <= DptsScript.MAX_SOURCE_LENGTH }
            ?: defaultSource

    fun restoreEditorName(value: Any?): String =
        (value as? String)?.takeIf {
            it.length <= MAX_NAME_LENGTH &&
                it.none { char -> char.category in forbiddenNameCategories }
        }.orEmpty()

    fun preferenceKey(id: ScriptId): String? =
        if (id.personal && validName(id.name)) PREFIX + id.name else null

    private fun validName(name: String): Boolean =
        name.length in 1..MAX_NAME_LENGTH &&
            name == name.trim() && name.isNotBlank() &&
            name.none { it.category in forbiddenNameCategories }

    fun validDraft(name: String, source: String): Boolean =
        validName(name) && source.isNotBlank() && source.length <= DptsScript.MAX_SOURCE_LENGTH

    enum class Edit { READY, CHANGED, OCCUPIED, LIMIT, INVALID }

    /** Compare against actual preferences, including entries hidden by restore's limit. */
    fun saveAdmission(values: Map<String, *>, name: String, source: String, expected: String?): Edit {
        if (!validDraft(name, source)) return Edit.INVALID
        val key = PREFIX + name
        if (values.containsKey(key)) {
            val current = values[key] as? String ?: return Edit.OCCUPIED
            if (!validDraft(name, current)) return Edit.OCCUPIED
            if (current != expected) return Edit.CHANGED
        } else {
            if (expected != null) return Edit.CHANGED
            if (values.keys.count { it.startsWith(PREFIX) } >= MAX_SCRIPTS) return Edit.LIMIT
        }
        return Edit.READY
    }

    fun renameAdmission(values: Map<String, *>, entry: ScriptEntry, name: String): Edit {
        val old = preferenceKey(entry.id) ?: return Edit.INVALID
        if (!validDraft(name, entry.source) || name == entry.id.name) return Edit.INVALID
        if (values[old] != entry.source) return Edit.CHANGED
        if (values.containsKey(PREFIX + name)) return Edit.OCCUPIED
        return Edit.READY
    }

    /** Copy an exact catalog entry into a new personal slot, never replacing an existing entry. */
    fun copyAdmission(
        values: Map<String, *>, builtIn: Map<String, String>,
        entry: ScriptEntry, name: String,
    ): Edit {
        if (!validDraft(name, entry.source)) return Edit.INVALID
        val current = if (entry.id.personal) {
            val key = preferenceKey(entry.id) ?: return Edit.INVALID
            values[key]
        } else {
            builtIn[entry.id.name]
        }
        if (current != entry.source) return Edit.CHANGED
        if (values.containsKey(PREFIX + name)) return Edit.OCCUPIED
        if (values.keys.count { it.startsWith(PREFIX) } >= MAX_SCRIPTS) return Edit.LIMIT
        return Edit.READY
    }

    /** Delayed dialog decisions must still refer to the same editable draft. */
    data class EditorSnapshot(val name: String, val source: String)

    /** A catalog selection can outlive the preference entry it represented. */
    fun entryAvailable(
        values: Map<String, *>, builtIn: Map<String, String>,
        entry: ScriptEntry,
    ): Boolean {
        if (!validDraft(entry.id.name, entry.source)) return false
        return if (entry.id.personal) {
            val key = preferenceKey(entry.id) ?: return false
            values[key] == entry.source
        } else {
            builtIn[entry.id.name] == entry.source
        }
    }

    /** Preserve any unsaved name or text; only exact stored drafts may be replaced silently. */
    fun replacementNeedsConfirmation(
        values: Map<String, *>, builtIn: Map<String, String>,
        current: EditorSnapshot, target: EditorSnapshot,
    ): Boolean {
        if (current == target || (current.name.isEmpty() && current.source.isEmpty())) return false
        if (!validDraft(current.name, current.source)) return true
        val personal = ScriptEntry(ScriptId(current.name, true), current.source)
        val standard = ScriptEntry(ScriptId(current.name, false), current.source)
        return !entryAvailable(values, builtIn, personal) &&
            !entryAvailable(values, builtIn, standard)
    }

    // Ignore malformed preference values. The stable order makes the limit
    // independent of SharedPreferences iteration order. Do not delete drafts.
    fun restore(values: Map<String, *>): MutableMap<String, String> {
        val drafts = linkedMapOf<String, String>()
        for (key in values.keys.sorted()) {
            if (drafts.size >= MAX_SCRIPTS) break
            if (!key.startsWith(PREFIX)) continue
            val source = values[key] as? String ?: continue
            val name = key.removePrefix(PREFIX)
            if (validDraft(name, source)) drafts[name] = source
        }
        return drafts
    }
}
