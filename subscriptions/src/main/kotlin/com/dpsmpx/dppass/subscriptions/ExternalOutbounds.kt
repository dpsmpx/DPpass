package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.net.URLEncoder
import java.util.Base64

/** Импорт только самостоятельных исходящих профилей, не исполнение конфигурации ядра. */
internal object ExternalOutbounds {
    fun decode(root: JsonObject, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        val entries = (root["outbounds"] as? JsonArray)?.items
            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "ожидался массив outbounds")
        val notes = mutableListOf<Diagnostic>()
        val profiles = mutableListOf<ServerProfile>()
        val paths = mutableListOf<String>()
        if (root.fields.keys.any { it != "outbounds" }) {
            notes += Diagnostic.warning(
                DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED,
                "импортируются только самостоятельные серверы; остальные разделы внешнего документа не применяются",
            )
        }
        for ((index, entry) in entries.take(maxEntries.coerceAtLeast(0)).withIndex()) {
            val path = "outbounds[$index]"
            val link = try {
                val item = entry.obj()
                val isXray = item["protocol"] != null
                val isSingBox = item["type"] != null
                require(isXray != isSingBox)
                if (isXray) xray(item) else singBox(item)
            } catch (_: IllegalArgumentException) {
                null
            }
            if (link == null) {
                notes += Diagnostic.warning(
                    DiagCode.SUBSCRIPTION_ENTRY_SKIPPED,
                    "внешний исходящий профиль не поддерживается без потери параметров",
                    path,
                )
                continue
            }
            when (val parsed = ShareLinkParser.parse(link, prefix)) {
                is Outcome.Success -> {
                    profiles += parsed.value
                    paths += path
                    notes += parsed.diagnostics.map { it.copy(path = it.path ?: path) }
                }
                is Outcome.Failure -> notes += Diagnostic.warning(
                    DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "внешний исходящий профиль отклонён", path,
                ).copy(causes = parsed.diagnostics)
            }
        }
        if (entries.size > maxEntries) {
            notes += Diagnostic.warning(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "записей больше $maxEntries — остальные не читались")
        }
        return Outcome.Success(DecodedPayload(profiles, emptyMap(), null, null, paths), notes)
    }

    private fun xray(item: JsonObject): String {
        item.only("protocol", "tag", "settings", "streamSettings")
        val protocol = item.required("protocol")
        val settings = item["settings"].obj()
        val stream = item.optionalObject("streamSettings")
        val tag = item.string("tag")
        val q = linkedMapOf<String, String>()
        val server: JsonObject
        val password: String
        when (protocol) {
            "vless" -> {
                if (settings["vnext"] != null) {
                    settings.only("vnext")
                    server = settings.single("vnext")
                    server.only("address", "port", "users")
                    val user = server.single("users")
                    user.only("id", "encryption", "flow", "level")
                    require(user["level"] == null || user["level"] == JsonNumber("0"))
                    password = user.required("id")
                    require(user.required("encryption") == "none")
                    user.string("flow")?.let { q["flow"] = it }
                } else {
                    settings.only("address", "port", "id", "encryption", "flow")
                    server = settings
                    password = settings.required("id")
                    require(settings.required("encryption") == "none")
                    settings.string("flow")?.let { q["flow"] = it }
                }
            }
            "trojan", "shadowsocks" -> {
                server = if (settings["servers"] != null) {
                    settings.only("servers")
                    settings.single("servers")
                } else {
                    settings
                }
                if (protocol == "trojan") {
                    server.only("address", "port", "password")
                    password = server.required("password")
                } else {
                    server.only("address", "port", "password", "method")
                    password = server.required("method") + ":" + server.required("password")
                }
            }
            else -> throw IllegalArgumentException()
        }
        if (protocol == "shadowsocks") {
            stream.only("network", "security")
            require(stream.string("network") in setOf(null, "tcp", "raw"))
            require(stream.string("security") in setOf(null, "none"))
        } else {
            stream.only("network", "security", "tlsSettings", "wsSettings", "grpcSettings")
            val network = stream.string("network") ?: "tcp"
            when (network) {
                "tcp", "raw" -> require(stream["wsSettings"] == null && stream["grpcSettings"] == null)
                "ws" -> {
                    require(stream["grpcSettings"] == null)
                    val ws = stream["wsSettings"].obj()
                    ws.only("path", "host", "headers")
                    ws.string("path")?.let { q["path"] = it }
                    val headers = ws.optionalObject("headers")
                    headers.only("Host")
                    require(ws["host"] == null || headers["Host"] == null)
                    (ws.string("host") ?: headers.string("Host"))?.let { q["host"] = it }
                    q["type"] = "ws"
                }
                "grpc" -> {
                    require(stream["wsSettings"] == null)
                    val grpc = stream["grpcSettings"].obj()
                    grpc.only("serviceName")
                    q["type"] = "grpc"
                    q["servicename"] = grpc.required("serviceName")
                }
                else -> throw IllegalArgumentException()
            }
            val security = stream.string("security") ?: "none"
            require(security in setOf("tls", "none"))
            q["security"] = security
            if (security == "tls") {
                val tls = stream.optionalObject("tlsSettings")
                tls.only("serverName", "alpn", "fingerprint", "allowInsecure")
                require(tls["allowInsecure"] == null || tls["allowInsecure"] == JsonBool(false))
                tls.string("serverName")?.let { q["sni"] = it }
                tls.string("fingerprint")?.let { q["fp"] = it }
                tls.alpn()?.let { q["alpn"] = it }
            } else {
                require(stream["tlsSettings"] == null)
            }
        }
        return link(protocol, password, server.required("address"), server.port("port"), q, tag)
    }

    private fun singBox(item: JsonObject): String {
        val type = item.required("type")
        val common = arrayOf("type", "tag", "server", "server_port")
        val q = linkedMapOf<String, String>()
        val password = when (type) {
            "vless" -> {
                item.only(*common, "uuid", "flow", "tls", "transport")
                item.string("flow")?.let { q["flow"] = it }
                item.required("uuid")
            }
            "trojan" -> {
                item.only(*common, "password", "tls", "transport")
                item.required("password")
            }
            "shadowsocks" -> {
                item.only(*common, "method", "password")
                item.required("method") + ":" + item.required("password")
            }
            "hysteria2" -> {
                item.only(*common, "password", "tls", "obfs")
                val obfs = item.optionalObject("obfs")
                obfs.only("type", "password")
                if (item["obfs"] != null) {
                    require(obfs.required("type") == "salamander")
                    q["obfs"] = "salamander"
                    q["obfs-password"] = obfs.required("password")
                }
                item.required("password")
            }
            else -> throw IllegalArgumentException()
        }
        if (type != "shadowsocks") {
            val tls = item.optionalObject("tls")
            tls.only("enabled", "server_name", "insecure", "alpn", "utls")
            val enabled = tls["enabled"] == JsonBool(true)
            require(tls["enabled"] == null || tls["enabled"] is JsonBool)
            require(tls["insecure"] == null || tls["insecure"] == JsonBool(false))
            if (type == "hysteria2") {
                require(enabled && tls["utls"] == null)
                require(tls.alpn() in setOf(null, "h3"))
            } else {
                q["security"] = if (enabled) "tls" else "none"
            }
            if (enabled) {
                tls.string("server_name")?.let { q["sni"] = it }
                if (type != "hysteria2") tls.alpn()?.let { q["alpn"] = it }
                val utls = tls.optionalObject("utls")
                utls.only("enabled", "fingerprint")
                if (tls["utls"] != null) {
                    require(utls["enabled"] == JsonBool(true))
                    q["fp"] = utls.required("fingerprint")
                }
            } else {
                tls.only("enabled", "insecure")
            }
            if (item["transport"] != null) {
                val transport = item["transport"].obj()
                when (transport.required("type")) {
                    "ws" -> {
                        transport.only("type", "path", "headers")
                        q["type"] = "ws"
                        transport.string("path")?.let { q["path"] = it }
                        val headers = transport.optionalObject("headers")
                        headers.only("Host")
                        headers.string("Host")?.let { q["host"] = it }
                    }
                    "grpc" -> {
                        transport.only("type", "service_name")
                        q["type"] = "grpc"
                        q["servicename"] = transport.required("service_name")
                    }
                    else -> throw IllegalArgumentException()
                }
            }
        }
        return link(type, password, item.required("server"), item.port("server_port"), q, item.string("tag"))
    }

    private fun link(protocol: String, secret: String, host: String, port: Int, q: Map<String, String>, tag: String?): String {
        require(Host.parse(host) != null)
        require(host.none { it in "@/?#%" || it.isWhitespace() })
        val address = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val scheme = if (protocol == "shadowsocks") "ss" else protocol
        val user = if (scheme == "ss") Base64.getUrlEncoder().withoutPadding().encodeToString(secret.toByteArray(Charsets.UTF_8)) else encode(secret)
        val query = q.toSortedMap().entries.joinToString("&") { (k, v) -> "$k=${encode(v)}" }
        return "$scheme://$user@$address:$port" + (if (query.isEmpty()) "" else "?$query") + (tag?.let { "#${encode(it)}" } ?: "")
    }

    private fun encode(value: String): String = URLEncoder.encode(value, "UTF-8").replace("+", "%20")

    private fun JsonValue?.obj(): JsonObject = requireNotNull(this as? JsonObject)

    private fun JsonObject.only(vararg keys: String) {
        require(fields.keys.all { it in keys })
    }

    private fun JsonObject.string(key: String): String? =
        this[key]?.let { requireNotNull(it as? JsonString).value.also { value -> require(value.length <= 4096) } }

    private fun JsonObject.required(key: String): String = requireNotNull(string(key)).also { require(it.isNotEmpty()) }

    private fun JsonObject.port(key: String): Int =
        requireNotNull((this[key] as? JsonNumber)?.toIntOrNull()).also { require(it in 1..65535) }

    private fun JsonObject.optionalObject(key: String): JsonObject = this[key]?.obj() ?: JsonObject(emptyMap())

    private fun JsonObject.single(key: String): JsonObject = requireNotNull((this[key] as? JsonArray)?.items?.singleOrNull()).obj()

    private fun JsonObject.alpn(): String? {
        val raw = this["alpn"] ?: return null
        val values = (raw as? JsonArray)?.items ?: throw IllegalArgumentException()
        require(values.isNotEmpty() && values.size <= 16)
        return values.joinToString(",") {
            val value = requireNotNull(it as? JsonString).value
            require(value.isNotEmpty() && value.length <= 255 && value.none { c -> c == ',' || c.isWhitespace() })
            value
        }
    }
}
