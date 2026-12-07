package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.net.URLEncoder
import java.util.Base64

/** SIP008 v1: только самостоятельные Shadowsocks-профили без плагинов. */
internal object Sip008Import {
    private val uuid = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
    private val fields = setOf("id", "remarks", "server", "server_port", "password", "method", "plugin", "plugin_opts")

    fun isDocument(root: JsonObject): Boolean =
        root["format"] == null && root["servers"] != null && root["version"] != null &&
            root["proxies"] == null && root["outbounds"] == null && root["endpoints"] == null

    fun servers(root: JsonObject): JsonArray? =
        if ((root["version"] as? JsonNumber)?.toIntOrNull() == 1) root["servers"] as? JsonArray else null

    // UUID uniqueness is scoped to one SIP008 document, including nested documents.
    fun converter(): (JsonValue) -> String {
        val seen = mutableSetOf<String>()
        return { entry ->
            val item = requireNotNull(entry as? JsonObject)
            require(item.fields.keys.all { it in fields })
            val id = item.required("id")
            require(uuid.matches(id))
            val converted = link(item)
            require(seen.add(id.lowercase()))
            converted
        }
    }

    fun decode(root: JsonObject, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        if ((root["version"] as? JsonNumber)?.toIntOrNull() != 1) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "SIP008: поддерживается только версия 1")
        }
        val servers = (root["servers"] as? JsonArray)?.items
            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "SIP008: ожидался массив servers")
        val profiles = mutableListOf<ServerProfile>()
        val paths = mutableListOf<String>()
        val notes = mutableListOf<Diagnostic>()
        val convert = converter()
        if (root.fields.keys.any { it !in setOf("version", "servers") }) {
            notes += Diagnostic.warning(DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED, "SIP008: дополнительные поля документа не применяются")
        }
        for ((index, entry) in servers.withIndex()) {
            if (index >= maxEntries) {
                notes += Diagnostic.warning(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "записей больше $maxEntries — остальные не читались")
                break
            }
            val path = "servers[$index]"
            val converted = try {
                convert(entry)
            } catch (_: IllegalArgumentException) {
                null
            }
            if (converted == null) {
                notes += Diagnostic.warning(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "SIP008: неполная, повторная или неподдерживаемая запись", path)
                continue
            }
            when (val parsed = ShareLinkParser.parse(converted, prefix)) {
                is Outcome.Success -> {
                    profiles += parsed.value
                    paths += path
                    notes += parsed.diagnostics.map { it.copy(path = it.path ?: path) }
                }
                is Outcome.Failure -> notes += Diagnostic.warning(
                    DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "SIP008: профиль отклонён", path,
                ).copy(causes = parsed.diagnostics)
            }
        }
        return Outcome.Success(DecodedPayload(profiles, emptyMap(), null, null, paths), notes)
    }

    private fun JsonObject.required(key: String): String =
        requireNotNull(this[key] as? JsonString).value

    private fun link(item: JsonObject): String {
        for (key in listOf("plugin", "plugin_opts")) {
            require(item[key] == null || item[key] == JsonString(""))
        }
        val method = item.required("method")
        val password = item.required("password")
        require(method.isNotEmpty() && method.none { it == ':' || it.isWhitespace() })
        require(password.isNotEmpty() && password.none { it.isISOControl() })
        val host = item.required("server")
        require(host.isNotEmpty() && host.none { it in "@/?#%" || it.isWhitespace() })
        require(Host.parse(host) != null)
        val port = requireNotNull((item["server_port"] as? JsonNumber)?.toIntOrNull())
        require(port in 1..65535)
        val name = item.required("remarks")
        val address = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val credentials = Base64.getUrlEncoder().withoutPadding().encodeToString("$method:$password".toByteArray(Charsets.UTF_8))
        val fragment = URLEncoder.encode(name, "UTF-8").replace("+", "%20")
        return "ss://$credentials@$address:$port#$fragment"
    }
}
