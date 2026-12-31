package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.SiteEntry
import com.dpsmpx.dppass.routing.SiteList
import com.dpsmpx.dppass.routing.SiteListKind
import com.dpsmpx.dppass.routing.SiteLists
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.Quarantine

/**
 * Политика — одна запись `settings/policy` (D-38), документ
 * `dppass.policy` версии 3 (свои списки, D-93; их переключатель, D-94;
 * версии 1 и 2 читаются) в
 * зашифрованном хранилище (D-19). Чтение
 * строгое: не тот формат, неизвестное значение, неверный пакет — порча,
 * исходник уходит в карантин, а не затирается.
 */
class PolicyStore(private val blobs: BlobStore, private val quarantine: Quarantine) {
    private val journal = ActivationCommitJournal(blobs)

    fun load(): Outcome<UserPolicy> {
        val clear = journal.requireClear()
        if (clear is Outcome.Failure) return clear
        val bytes = when (val r = blobs.read(KEY)) {
            is Outcome.Failure -> return r
            is Outcome.Success -> r.value ?: return Outcome.Success(UserPolicy.DEFAULT)
        }
        return when (val parsed = PolicyCodec.read(String(bytes, Charsets.UTF_8))) {
            is Outcome.Success -> parsed
            is Outcome.Failure -> when (val kept = quarantine.keep("policy", bytes, parsed.errors.first())) {
                is Outcome.Failure -> Outcome.Failure(
                    listOf(
                        Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "политика не прочитана и не сохранена в карантин")
                            .copy(causes = parsed.diagnostics + kept.diagnostics),
                    ),
                )
                is Outcome.Success -> Outcome.Success(
                    UserPolicy.DEFAULT,
                    listOf(
                        Diagnostic.warning(DiagCode.STORAGE_CORRUPTED, "политика не прочитана; исходник сохранён в карантин, взята политика по умолчанию")
                            .copy(causes = parsed.diagnostics),
                    ),
                )
            }
        }
    }

    fun save(p: UserPolicy): Outcome<Unit> {
        val clear = journal.requireClear()
        if (clear is Outcome.Failure) return clear
        val bytes = encode(p)
        return try {
            blobs.writeVerified(KEY, bytes)
        } finally {
            bytes.fill(0)
        }
    }

    internal fun encode(p: UserPolicy): ByteArray = PolicyCodec.write(p).encodeToByteArray()

    internal fun saveRelated(bytes: ByteArray): Outcome<Unit> = blobs.write(KEY, bytes)

    companion object {
        const val KEY: String = "settings/policy"
    }
}

object PolicyCodec {
    const val FORMAT: String = "dppass.policy"

    /**
     * 2 — свои списки сайтов (D-93); 3 — их переключатель (D-94). Версия 1
     * читается как политика без списков, 2 — со включёнными списками.
     */
    const val VERSION: Int = 3
    val READABLE: Set<Int> = setOf(1, 2, 3)

    fun write(p: UserPolicy): String = Json.write(
        Json.obj(
            "format" to Json.str(FORMAT),
            "format_version" to Json.num(VERSION),
            "mode" to Json.str(p.mode.wire),
            "block_ads" to Json.bool(p.blockAds),
            "bypass_lan" to Json.bool(p.bypassLan),
            "apps" to Json.obj("mode" to Json.str(p.appMode.wire), "packages" to Json.strings(p.apps.sorted())),
            "dns" to Json.str(p.dns.wire),
            "lists" to Json.obj(*SiteLists.ORDER.map { k -> k.wire to Json.strings(p.lists[k].entries.map { it.text }) }.toTypedArray()),
            "lists_enabled" to Json.bool(p.listsEnabled),
        ),
        pretty = false,
    )

    fun read(text: String): Outcome<UserPolicy> {
        val root = try {
            Json.parse(text) as? JsonObject
        } catch (e: JsonParseException) {
            null
        } ?: return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "политика — не объект JSON")
        fun bad(what: String): Outcome<UserPolicy> = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "политика: $what")
        val version = (root["format_version"] as? JsonNumber)?.toIntOrNull()
        if ((root["format"] as? JsonString)?.value != FORMAT || version !in READABLE) {
            return Outcome.failure(DiagCode.FORMAT_VERSION_UNSUPPORTED, "неизвестный формат политики")
        }
        val known = setOf("format", "format_version", "mode", "block_ads", "bypass_lan", "apps", "dns") + when (version) {
            1 -> emptySet()
            2 -> setOf("lists")
            else -> setOf("lists", "lists_enabled")
        }
        root.fields.keys.firstOrNull { it !in known }?.let { return bad("неизвестное поле «$it»") }
        val mode = RoutingMode.entries.firstOrNull { it.wire == (root["mode"] as? JsonString)?.value } ?: return bad("mode")
        val ads = (root["block_ads"] as? JsonBool)?.value ?: return bad("block_ads")
        val lan = (root["bypass_lan"] as? JsonBool)?.value ?: return bad("bypass_lan")
        val apps = root["apps"] as? JsonObject ?: return bad("apps")
        val appMode = AppMode.entries.firstOrNull { it.wire == (apps["mode"] as? JsonString)?.value } ?: return bad("apps.mode")
        val packages = (apps["packages"] as? JsonArray)?.items?.map { (it as? JsonString)?.value ?: return bad("apps.packages") } ?: return bad("apps.packages")
        val dns = DnsProvider.entries.firstOrNull { it.wire == (root["dns"] as? JsonString)?.value } ?: return bad("dns")
        var lists = SiteLists.NONE
        if (version != 1) {
            val o = root["lists"] as? JsonObject ?: return bad("lists")
            o.fields.keys.firstOrNull { k -> SiteListKind.entries.none { it.wire == k } }?.let { return bad("lists: неизвестный список «$it»") }
            for (kind in SiteListKind.entries) {
                val items = (o[kind.wire] as? JsonArray)?.items ?: return bad("lists.${kind.wire}")
                val entries = items.map { item ->
                    val text = (item as? JsonString)?.value ?: return bad("lists.${kind.wire}")
                    SiteEntry.parse(text).valueOrNull()?.takeIf { it.text == text } ?: return bad("lists.${kind.wire}: запись не в нормальной форме")
                }
                lists = lists.with(kind, SiteList(entries))
            }
        }
        val listsEnabled = if (version == 3) (root["lists_enabled"] as? JsonBool)?.value ?: return bad("lists_enabled") else true
        val p = UserPolicy(mode, ads, lan, appMode, packages.toSet(), dns, lists, listsEnabled)
        val problems = PolicyBuilder.validate(p).filter { it.isError }
        if (problems.isNotEmpty()) {
            return Outcome.Failure(listOf(Diagnostic.error(DiagCode.STORAGE_CORRUPTED, "политика не прошла проверку").copy(causes = problems)))
        }
        return Outcome.Success(p)
    }
}
