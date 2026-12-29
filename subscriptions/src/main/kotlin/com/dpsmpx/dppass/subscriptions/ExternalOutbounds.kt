package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import java.util.Base64

/** Импорт только самостоятельных исходящих профилей, не исполнение конфигурации ядра. */
internal object ExternalOutbounds {
    fun decode(root: JsonObject, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        val entries = externalEntries(root)
            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "ожидался массив outbounds или endpoints")
        return decodeEntries(entries, prefix, maxEntries, root.fields.keys.any { it !in setOf("outbounds", "endpoints") })
    }

    /** A root must identify exactly one external document family. */
    fun hasMixedDocumentKinds(item: JsonObject): Boolean {
        val xrayOrSingBox = item["outbounds"] != null || item["endpoints"] != null
        val clash = item["proxies"] != null
        val sip = item["servers"] != null && item["version"] != null
        return listOf(xrayOrSingBox, clash, sip).count { it } > 1
    }

    private fun hasDocumentFields(item: JsonObject): Boolean =
        item["outbounds"] != null || item["endpoints"] != null || item["proxies"] != null ||
            (item["servers"] != null && item["version"] != null)

    private fun rejectedDocument(index: Int, value: JsonValue): Sequence<Record> =
        sequenceOf(Record("documents[$index]", value, false) { throw IllegalArgumentException() })

    /** Массив конфигураций и отдельных записей разных JSON-диалектов. */
    fun decodeArray(root: JsonArray, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        val entries = root.items.asSequence().flatMapIndexed { index, value ->
            val item = value as? JsonObject
            val records = item?.takeIf { it["format"] == null }?.let(::externalEntries)
            val proxies = item?.takeIf {
                it["format"] == null && it["outbounds"] == null && it["endpoints"] == null
            }?.get("proxies") as? JsonArray
            val sipDocument = item?.takeIf(Sip008Import::isDocument)
            val sipServers = sipDocument?.let(Sip008Import::servers)
            when {
                value is JsonString -> sequenceOf(
                    Record("links[$index]", value, false) { entry ->
                        val uri = (entry as JsonString).value
                        require(uri.none { it.isISOControl() } && ShareLinkParser.isLink(uri))
                        uri.requireValidUnicode()
                    },
                )
                item != null && hasMixedDocumentKinds(item) -> rejectedDocument(index, value)
                item != null && hasDocumentFields(item) && item["format"] != null -> rejectedDocument(index, value)
                sipDocument != null -> {
                    val convert = Sip008Import.converter()
                    sipServers?.items?.asSequence()?.mapIndexed { serverIndex, entry ->
                        Record("documents[$index].servers[$serverIndex]", entry, false, convert)
                    }?.ifEmpty { rejectedDocument(index, value) } ?: rejectedDocument(index, value)
                }
                records != null -> records.map { (path, entry) -> Record("documents[$index].$path", entry, false) }
                    .ifEmpty { rejectedDocument(index, value) }
                proxies != null -> proxies.items.asSequence().mapIndexed { proxyIndex, entry ->
                    Record("documents[$index].proxies[$proxyIndex]", entry, true)
                }.ifEmpty { rejectedDocument(index, value) }
                item != null && hasDocumentFields(item) -> rejectedDocument(index, value)
                item != null && isStandaloneClash(item) -> sequenceOf(Record("proxies[$index]", value, true))
                else -> sequenceOf(Record("outbounds[$index]", value, false))
            }
        }
        return decodeRecords(
            entries, prefix, maxEntries,
            root.items.any {
                val item = it as? JsonObject
                item != null && hasDocumentFields(item)
            },
        )
    }

    /** Не переключаем диалект по результату ошибки разбора. */
    fun isStandaloneClash(item: JsonObject): Boolean =
        item["format"] == null && item["protocol"] == null && item["type"] != null &&
            item["name"] != null && item["server_port"] == null &&
            (item["port"] != null || item["type"] == JsonString("wireguard"))

    private data class Record(
        val path: String,
        val value: JsonValue,
        val clash: Boolean,
        val convertLink: ((JsonValue) -> String)? = null,
    )

    private fun externalEntries(root: JsonObject): Sequence<Pair<String, JsonValue>>? {
        if (root["proxies"] != null || (root["outbounds"] == null && root["endpoints"] == null)) return null
        val outbounds = root["outbounds"]?.let { (it as? JsonArray)?.items ?: return null }.orEmpty()
        val endpoints = root["endpoints"]?.let { (it as? JsonArray)?.items ?: return null }.orEmpty()
        return outbounds.asSequence().mapIndexed { index, value -> "outbounds[$index]" to value } +
            endpoints.asSequence().mapIndexed { index, value -> "endpoints[$index]" to value }
    }

    fun decodeClash(root: JsonObject, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        if (hasMixedDocumentKinds(root) || root["format"] != null) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "смешаны несовместимые форматы внешнего документа")
        }
        val entries = (root["proxies"] as? JsonArray)?.items
            ?: return Outcome.failure(DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN, "ожидался массив proxies")
        return decodeRecords(
            entries.asSequence().mapIndexed { index, value -> Record("proxies[$index]", value, true) },
            prefix, maxEntries, root.fields.keys.any { it != "proxies" },
        )
    }

    private fun decodeEntries(
        entries: Sequence<Pair<String, JsonValue>>,
        prefix: String,
        maxEntries: Int,
        ignoredSections: Boolean,
    ): Outcome<DecodedPayload> = decodeRecords(
        entries.map { (path, entry) -> Record(path, entry, false) },
        prefix, maxEntries, ignoredSections,
    )

    private fun decodeRecords(
        entries: Sequence<Record>,
        prefix: String,
        maxEntries: Int,
        ignoredSections: Boolean,
    ): Outcome<DecodedPayload> {
        val notes = mutableListOf<Diagnostic>()
        val profiles = mutableListOf<ServerProfile>()
        val paths = mutableListOf<String>()
        if (ignoredSections) {
            notes += Diagnostic.warning(
                DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED,
                "импортируются только самостоятельные серверы; остальные разделы внешнего документа не применяются",
            )
        }
        for ((index, pair) in entries.withIndex()) {
            if (index >= maxEntries) {
                notes += Diagnostic.warning(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "записей больше $maxEntries — остальные не читались")
                break
            }
            val (path, entry, clashDialect) = pair
            val wireGuard = (entry as? JsonObject)?.takeIf { pair.convertLink == null }?.let { item ->
                when {
                    clashDialect && item["type"] == JsonString("wireguard") -> WireGuardImport.clash(item, prefix)
                    !clashDialect && item["protocol"] == JsonString("wireguard") && item["type"] == null -> WireGuardImport.xray(item, prefix)
                    !clashDialect && item["type"] == JsonString("wireguard") && item["protocol"] == null -> WireGuardImport.singBox(item, prefix)
                    else -> null
                }
            }
            if (wireGuard != null) {
                when (val parsed = wireGuard) {
                    is Outcome.Success -> {
                        profiles += parsed.value
                        paths += path
                    }
                    is Outcome.Failure -> notes += Diagnostic.warning(
                        DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "WireGuard-профиль отклонён", path,
                    ).copy(causes = parsed.diagnostics)
                }
                continue
            }
            val link = try {
                if (pair.convertLink != null) {
                    pair.convertLink.invoke(entry)
                } else {
                    val item = entry.obj()
                    if (clashDialect) {
                        clash(item)
                    } else {
                        val isXray = item["protocol"] != null
                        val isSingBox = item["type"] != null
                        require(isXray != isSingBox)
                        if (isXray) xray(item) else singBox(item)
                    }
                }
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
        return Outcome.Success(DecodedPayload(profiles, emptyMap(), null, null, paths), notes)
    }

    private fun xray(item: JsonObject): String {
        item.only("protocol", "tag", "settings", "streamSettings", "mux")
        val protocol = item.required("protocol")
        item["mux"]?.let {
            require(protocol in setOf("vless", "vmess", "trojan"))
            it.obj().disabledXrayMux()
        }
        val settings = item["settings"].obj()
        val stream = item.optionalObject("streamSettings")
        val tag = item.string("tag")
        if (protocol == "hysteria") return xrayHysteria(settings, stream, tag)
        if (protocol in setOf("http", "socks")) return xrayProxy(protocol, settings, stream, tag)
        val q = linkedMapOf<String, String>()
        val server: JsonObject
        val password: String
        when (protocol) {
            "vmess" -> {
                val user: JsonObject
                if (settings["vnext"] != null) {
                    settings.only("vnext")
                    server = settings.single("vnext")
                    server.only("address", "port", "users")
                    user = server.single("users")
                    user.only("id", "security", "alterId", "level", "email")
                } else {
                    settings.only("address", "port", "id", "security", "alterId", "level", "email")
                    server = settings
                    user = settings
                }
                require(user["alterId"] in setOf(null, JsonNumber("0")))
                user.defaultAccountMetadata()
                password = user.required("id")
                q["encryption"] = user.string("security") ?: "auto"
            }
            "vless" -> {
                if (settings["vnext"] != null) {
                    settings.only("vnext")
                    server = settings.single("vnext")
                    server.only("address", "port", "users")
                    val user = server.single("users")
                    user.only("id", "encryption", "flow", "level", "email")
                    user.defaultAccountMetadata()
                    password = user.required("id")
                    require(user.required("encryption") == "none")
                    user.string("flow")?.let { q["flow"] = it }
                } else {
                    settings.only("address", "port", "id", "encryption", "flow", "level", "email")
                    settings.defaultAccountMetadata()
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
                    server.only("address", "port", "password", "level", "email")
                    server.defaultAccountMetadata()
                    password = server.required("password")
                } else {
                    server.only("address", "port", "password", "method", "level", "email")
                    server.defaultAccountMetadata()
                    password = shadowsocksCredentials(server.required("method"), server.required("password"))
                }
            }
            else -> throw IllegalArgumentException()
        }
        if (protocol == "shadowsocks") {
            stream.only("network", "security")
            require(stream.string("network") in setOf(null, "tcp", "raw"))
            require(stream.string("security") in setOf(null, "none"))
        } else {
            stream.only("network", "security", "tlsSettings", "realitySettings", "wsSettings", "grpcSettings", "xhttpSettings", "httpupgradeSettings")
            val network = stream.string("network") ?: "tcp"
            val transportKey = when (network) {
                "ws" -> "wsSettings"
                "grpc" -> "grpcSettings"
                "xhttp", "splithttp" -> "xhttpSettings"
                "httpupgrade" -> "httpupgradeSettings"
                else -> null
            }
            require(listOf("wsSettings", "grpcSettings", "xhttpSettings", "httpupgradeSettings").all { it == transportKey || stream[it] == null })
            when (network) {
                "tcp", "raw" -> require(stream["wsSettings"] == null && stream["grpcSettings"] == null)
                "ws" -> {
                    require(stream["grpcSettings"] == null)
                    val ws = stream["wsSettings"].obj()
                    ws.only("path", "host", "headers")
                    ws.string("path")?.let { q["path"] = it }
                    val headers = ws.optionalObject("headers")
                    require(headers.fields.size <= 1)
                    val header = headers.fields.keys.singleOrNull()
                    if (header != null) {
                        require(header.lowercase() == "host" && ws["host"] == null)
                        headers.string(header)?.let { q["host"] = it }
                    } else {
                        ws.string("host")?.let { q["host"] = it }
                    }
                    q["type"] = "ws"
                }
                "grpc" -> {
                    require(stream["wsSettings"] == null)
                    val grpc = stream["grpcSettings"].obj()
                    grpc.defaultGrpcOptions()
                    q["type"] = "grpc"
                    q["servicename"] = grpc.required("serviceName")
                }
                "httpupgrade" -> {
                    val upgrade = stream["httpupgradeSettings"].obj()
                    upgrade.only("path", "host")
                    q["type"] = "httpupgrade"
                    upgrade.string("path")?.let { q["path"] = it }
                    upgrade.string("host")?.let { q["host"] = it }
                }
                "xhttp", "splithttp" -> {
                    val xhttp = stream["xhttpSettings"].obj()
                    val extraKeys = setOf("xPaddingBytes", "scMaxEachPostBytes", "scMinPostsIntervalMs", "noGRPCHeader", "xmux")
                    xhttp.only(*(setOf("path", "host", "mode", "extra") + extraKeys).toTypedArray())
                    q["type"] = "xhttp"
                    xhttp.string("path")?.let { q["path"] = it }
                    xhttp.string("host")?.let { q["host"] = it }
                    xhttp.string("mode")?.let { q["mode"] = it }
                    val inlineExtra = xhttp.fields.filterKeys { it in extraKeys }
                    val explicitExtra = xhttp["extra"]?.obj()
                    require(explicitExtra == null || inlineExtra.isEmpty())
                    val extra = explicitExtra ?: JsonObject(inlineExtra)
                    extra.only(*extraKeys.toTypedArray())
                    if (extra.fields.isNotEmpty()) q["extra"] = Json.write(extra, pretty = false)
                }
                else -> throw IllegalArgumentException()
            }
            val security = stream.string("security") ?: "none"
            require(security in setOf("tls", "none", "reality"))
            require(security == "tls" || stream["tlsSettings"] == null)
            require(security == "reality" || stream["realitySettings"] == null)
            q["security"] = security
            if (security == "tls") {
                val tls = stream.optionalObject("tlsSettings")
                tls.only("serverName", "alpn", "fingerprint", "allowInsecure")
                require(tls["allowInsecure"] == null || tls["allowInsecure"] == JsonBool(false))
                tls.string("serverName")?.let { q["sni"] = it }
                tls.string("fingerprint")?.let { q["fp"] = it }
                tls.alpn()?.let { q["alpn"] = it }
            } else if (security == "reality") {
                require(protocol == "vless")
                val reality = stream["realitySettings"].obj()
                reality.only("serverName", "publicKey", "password", "shortId", "fingerprint", "spiderX", "show")
                require(reality["show"] == null || reality["show"] == JsonBool(false))
                require((reality["publicKey"] == null) != (reality["password"] == null))
                q["sni"] = reality.required("serverName")
                q["pbk"] = reality.string("publicKey") ?: reality.required("password")
                q["fp"] = reality.required("fingerprint")
                reality.string("shortId")?.let { q["sid"] = it }
                reality.string("spiderX")?.let { q["spx"] = it }
            }
        }
        return link(protocol, password, server.required("address"), server.port("port"), q, tag)
    }

    private fun xrayHysteria(settings: JsonObject, stream: JsonObject, tag: String?): String {
        settings.only("version", "address", "port")
        require(settings["version"] == JsonNumber("2"))
        stream.only("network", "security", "hysteriaSettings", "tlsSettings", "finalmask")
        require(stream.required("network") == "hysteria" && stream.required("security") == "tls")
        val hy = stream["hysteriaSettings"].obj()
        hy.only("version", "auth")
        require(hy["version"] == JsonNumber("2"))
        val tls = stream.optionalObject("tlsSettings")
        tls.only("serverName", "alpn", "allowInsecure")
        require(tls["allowInsecure"] == null || tls["allowInsecure"] == JsonBool(false))
        require(tls.alpn() in setOf(null, "h3"))
        val q = linkedMapOf<String, String>()
        tls.string("serverName")?.let { q["sni"] = it }
        stream["finalmask"]?.obj()?.let { q["fm"] = Json.write(it, pretty = false) }
        return link("hysteria2", hy.required("auth"), settings.required("address"), settings.port("port"), q, tag)
    }

    private fun xrayProxy(protocol: String, settings: JsonObject, stream: JsonObject, tag: String?): String {
        val server: JsonObject
        val account: JsonObject
        if (settings["servers"] == null) {
            settings.only("address", "port", "user", "pass", "level", "email")
            settings.defaultAccountMetadata()
            server = settings
            account = settings
        } else {
            settings.only("servers")
            server = settings.single("servers")
            server.only("address", "port", "users")
            account = if (server["users"] == null || server["users"] == JsonArray(emptyList())) {
                Json.obj()
            } else {
                server.single("users").also {
                    it.only("user", "pass", "level", "email")
                    it.defaultAccountMetadata()
                    it.required("user")
                    it.required("pass")
                }
            }
        }
        val host = server.required("address")
        val port = server.port("port")
        stream.only("network", "security", "tlsSettings")
        require(stream.string("network") in setOf(null, "tcp", "raw"))
        if (protocol == "http" && stream.string("security") == "tls") {
            val tls = stream.optionalObject("tlsSettings")
            tls.only("serverName", "allowInsecure", "alpn")
            require(tls["allowInsecure"] in setOf(null, JsonBool(false)))
            return proxyLink(
                "https-proxy", account.required("user"), account.required("pass"), host, port, tag, tls.string("serverName"), tls.alpn(),
            )
        }
        require(stream.string("security") in setOf(null, "none") && stream["tlsSettings"] == null)
        val scheme = if (protocol == "socks") "socks5" else "http-proxy"
        return proxyLink(scheme, account.string("user"), account.string("pass"), host, port, tag)
    }

    private fun clash(item: JsonObject): String {
        val protocol = item.required("type")
        val common = arrayOf("type", "name", "server", "port", "udp")
        if (protocol == "http") {
            item.only(*common, "username", "password", "tls", "sni", "skip-cert-verify", "alpn")
            require(item["skip-cert-verify"] in setOf(null, JsonBool(false)))
            require(item["udp"] in setOf(null, JsonBool(false)))
            if (item["tls"] == JsonBool(true)) {
                return proxyLink(
                    "https-proxy", item.required("username"), item.required("password"), item.required("server"), item.clashPort(),
                    item.string("name"), item.string("sni"), item.alpn(),
                )
            }
            require(item["tls"] in setOf(null, JsonBool(false)) && item["sni"] == null && item["alpn"] == null)
            return proxyLink("http-proxy", item.string("username"), item.string("password"), item.required("server"), item.clashPort(), item.string("name"))
        }
        if (protocol == "socks5") {
            item.only(*common, "username", "password", "tls")
            require(item["tls"] in setOf(null, JsonBool(false)) && item["udp"] in setOf(null, JsonBool(true)))
            return proxyLink("socks5", item.string("username"), item.string("password"), item.required("server"), item.clashPort(), item.string("name"))
        }
        // udp=false нельзя потерять: IR не выражает такой запрет.
        require(item["udp"] == null || item["udp"] == JsonBool(true))
        val q = linkedMapOf<String, String>()
        val secret = when (protocol) {
            "vless", "trojan", "vmess" -> {
                val credentials = if (protocol == "trojan") {
                    arrayOf("password")
                } else if (protocol == "vmess") {
                    arrayOf("uuid", "cipher", "alterId")
                } else {
                    arrayOf("uuid")
                }
                item.only(
                    *common, *credentials,
                    "flow", "tls", "servername", "sni", "skip-cert-verify", "client-fingerprint", "alpn",
                    "network", "ws-opts", "grpc-opts", "reality-opts", "smux",
                )
                item["smux"]?.obj()?.disabledMultiplexing()
                require(protocol == "vless" || item["flow"] == null)
                if (protocol == "vmess") {
                    require(item["alterId"] in setOf(null, JsonNumber("0")))
                    q["encryption"] = item.string("cipher") ?: "auto"
                }
                item.string("flow")?.let { flow ->
                    require(flow in setOf("", "none", "xtls-rprx-vision"))
                    q["flow"] = flow
                }
                require(item["skip-cert-verify"] == null || item["skip-cert-verify"] == JsonBool(false))
                val tls = item["tls"] ?: JsonBool(protocol == "trojan")
                require(tls is JsonBool)
                require(protocol != "trojan" || tls.value)
                q["security"] = if (tls.value) "tls" else "none"
                require(item["servername"] == null || item["sni"] == null)
                val sni = item.string("servername") ?: item.string("sni")
                if (tls.value) {
                    sni?.let { q["sni"] = it }
                    item.string("client-fingerprint")?.let { q["fp"] = it }
                    item.alpn()?.let { q["alpn"] = it }
                    if (item["reality-opts"] != null) {
                        require(protocol == "vless" && sni != null && q["fp"] != null && item["alpn"] == null)
                        val reality = item["reality-opts"].obj()
                        reality.only("public-key", "short-id")
                        q["security"] = "reality"
                        q["pbk"] = reality.required("public-key")
                        reality.string("short-id")?.let { q["sid"] = it }
                    }
                } else {
                    require(sni == null && item["client-fingerprint"] == null && item["alpn"] == null && item["reality-opts"] == null)
                }
                val network = item.string("network") ?: "tcp"
                require(network == "ws" || item["ws-opts"] == null)
                require(network == "grpc" || item["grpc-opts"] == null)
                when (network) {
                    "tcp" -> Unit
                    "ws" -> {
                        val ws = item.optionalObject("ws-opts")
                        ws.only("path", "headers")
                        q["type"] = "ws"
                        ws.string("path")?.let { q["path"] = it }
                        val headers = ws.optionalObject("headers")
                        headers.only("Host")
                        headers.string("Host")?.let { q["host"] = it }
                    }
                    "grpc" -> {
                        val grpc = item["grpc-opts"].obj()
                        grpc.only("grpc-service-name")
                        q["type"] = "grpc"
                        q["servicename"] = grpc.required("grpc-service-name")
                    }
                    else -> throw IllegalArgumentException()
                }
                item.required(if (protocol == "trojan") "password" else "uuid")
            }
            "ss" -> {
                item.only(*common, "cipher", "password")
                shadowsocksCredentials(item.required("cipher"), item.required("password"))
            }
            "hysteria2" -> {
                item.only(*common, "password", "sni", "skip-cert-verify", "alpn", "obfs", "obfs-password")
                require(item["skip-cert-verify"] == null || item["skip-cert-verify"] == JsonBool(false))
                require(item.alpn() in setOf(null, "h3"))
                item.string("sni")?.let { q["sni"] = it }
                item.string("obfs")?.let { q["obfs"] = it }
                item.string("obfs-password")?.let { q["obfs-password"] = it }
                item.required("password")
            }
            else -> throw IllegalArgumentException()
        }
        return link(if (protocol == "ss") "shadowsocks" else protocol, secret, item.required("server"), item.clashPort(), q, item.string("name"))
    }

    private fun singBox(item: JsonObject): String {
        val type = item.required("type")
        val common = arrayOf("type", "tag", "server", "server_port")
        if (type == "http") {
            item.only(*common, "username", "password", "tls")
            val tls = item.optionalObject("tls")
            tls.only("enabled", "server_name", "insecure", "alpn")
            if (tls["enabled"] == JsonBool(true)) {
                require(tls["insecure"] in setOf(null, JsonBool(false)))
                return proxyLink(
                    "https-proxy", item.required("username"), item.required("password"), item.required("server"), item.port("server_port"),
                    item.string("tag"), tls.string("server_name"), tls.alpn(),
                )
            }
            require(tls["enabled"] in setOf(null, JsonBool(false)) && tls["server_name"] == null && tls["insecure"] == null && tls["alpn"] == null)
            return proxyLink(
                "http-proxy", item.string("username"), item.string("password"), item.required("server"), item.port("server_port"), item.string("tag"),
            )
        }
        if (type == "socks") {
            val version = item.string("version")
            if (version in setOf("4", "4a")) {
                // SOCKS4/4a are TCP only. Do not silently drop UDP-over-TCP,
                // passwords, resolver overrides or other dial options.
                item.only(*common, "version", "username", "network", "udp_over_tcp")
                require(item.string("network") in setOf(null, "tcp"))
                require(item["udp_over_tcp"] in setOf(null, JsonBool(false)))
                return socks4Link(
                    if (version == "4") "socks4" else "socks4a",
                    item.string("username"), item.required("server"), item.port("server_port"), item.string("tag"),
                )
            }
            item.only(*common, "version", "username", "password", "udp_over_tcp")
            require(version in setOf(null, "5"))
            // D-137: только штатный UDP ASSOCIATE, без смены транспорта.
            require(item["udp_over_tcp"] in setOf(null, JsonBool(false)))
            return proxyLink("socks5", item.string("username"), item.string("password"), item.required("server"), item.port("server_port"), item.string("tag"))
        }
        val q = linkedMapOf<String, String>()
        val password = when (type) {
            "vmess" -> {
                item.only(*common, "uuid", "security", "alter_id", "tls", "transport", "multiplex")
                require(item["alter_id"] in setOf(null, JsonNumber("0")))
                q["encryption"] = item.string("security") ?: "auto"
                item.required("uuid")
            }
            "vless" -> {
                item.only(*common, "uuid", "flow", "tls", "transport", "multiplex")
                item.string("flow")?.let { flow ->
                    require(flow in setOf("", "none", "xtls-rprx-vision"))
                    q["flow"] = flow
                }
                item.required("uuid")
            }
            "trojan" -> {
                item.only(*common, "password", "tls", "transport", "multiplex")
                item.required("password")
            }
            "shadowsocks" -> {
                item.only(*common, "method", "password")
                shadowsocksCredentials(item.required("method"), item.required("password"))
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
        item["multiplex"]?.obj()?.disabledMultiplexing()
        if (type != "shadowsocks") {
            val tls = item.optionalObject("tls")
            tls.only("enabled", "server_name", "insecure", "alpn", "utls", "reality")
            val enabled = tls["enabled"] == JsonBool(true)
            require(tls["enabled"] == null || tls["enabled"] is JsonBool)
            require(tls["insecure"] == null || tls["insecure"] == JsonBool(false))
            if (type == "hysteria2") {
                require(enabled && tls["utls"] == null && tls["reality"] == null)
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
                if (tls["reality"] != null) {
                    require(type == "vless")
                    val reality = tls["reality"].obj()
                    reality.only("enabled", "public_key", "short_id")
                    require(reality["enabled"] is JsonBool)
                    if (reality["enabled"] == JsonBool(true)) {
                        require(tls["alpn"] == null && q["fp"] != null)
                        q["security"] = "reality"
                        q["sni"] = tls.required("server_name")
                        q["pbk"] = reality.required("public_key")
                        reality.string("short_id")?.let { q["sid"] = it }
                    } else {
                        reality.only("enabled")
                    }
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
                    "httpupgrade" -> {
                        transport.only("type", "path", "host")
                        q["type"] = "httpupgrade"
                        transport.string("path")?.let { q["path"] = it }
                        transport.string("host")?.let { q["host"] = it }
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

    private fun socks4Link(scheme: String, userId: String?, host: String, port: Int, tag: String?): String {
        require(Host.parse(host) is Host.Ip && host.none { it in "@/?#%" || it.isWhitespace() })
        val address = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val credentials = userId?.let { "${encodeLinkPart(it)}@" }.orEmpty()
        return "$scheme://$credentials$address:$port" + (tag?.let { "#${encodeLinkPart(it)}" } ?: "")
    }

    private fun proxyLink(
        scheme: String, user: String?, password: String?, host: String, port: Int, tag: String?,
        sni: String? = null, alpn: String? = null,
    ): String {
        require(Host.parse(host) != null && host.none { it in "@/?#%" || it.isWhitespace() })
        require((user == null) == (password == null))
        val credentials = if (user == null) "" else "${encodeLinkPart(user)}:${encodeLinkPart(requireNotNull(password))}@"
        val address = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val query = listOfNotNull(sni?.let { "sni=${encodeLinkPart(it)}" }, alpn?.let { "alpn=${encodeLinkPart(it)}" }).joinToString("&")
        return "$scheme://$credentials$address:$port" +
            (if (query.isEmpty()) "" else "?$query") + (tag?.let { "#${encodeLinkPart(it)}" } ?: "")
    }

    private fun link(protocol: String, secret: String, host: String, port: Int, q: Map<String, String>, tag: String?): String {
        require(Host.parse(host) != null)
        require(host.none { it in "@/?#%" || it.isWhitespace() })
        val address = if (':' in host && !host.startsWith("[")) "[$host]" else host
        val scheme = if (protocol == "shadowsocks") "ss" else protocol
        val user = if (scheme == "ss") Base64.getUrlEncoder().withoutPadding().encodeToString(secret.toByteArray(Charsets.UTF_8)) else encodeLinkPart(secret)
        val query = q.toSortedMap().entries.joinToString("&") { (k, v) -> "$k=${encodeLinkPart(v)}" }
        return "$scheme://$user@$address:$port" + (if (query.isEmpty()) "" else "?$query") + (tag?.let { "#${encodeLinkPart(it)}" } ?: "")
    }

    private fun JsonValue?.obj(): JsonObject = requireNotNull(this as? JsonObject)

    private fun JsonObject.only(vararg keys: String) {
        require(fields.keys.all { it in keys })
    }

    private fun JsonObject.disabledMultiplexing() {
        only("enabled")
        require(this["enabled"] == JsonBool(false))
    }

    // Xray ignores the concurrency and UDP/443 policy when mux is disabled.
    // Still validate their wire types and ranges before dropping them.
    private fun JsonObject.disabledXrayMux() {
        only("enabled", "concurrency", "xudpConcurrency", "xudpProxyUDP443")
        require(this["enabled"] == JsonBool(false))
        for (key in listOf("concurrency", "xudpConcurrency")) {
            val value = this[key] ?: continue
            require(value is JsonNumber && value.text.toShortOrNull() != null)
        }
        require(string("xudpProxyUDP443") in setOf(null, "", "reject", "allow", "skip"))
    }

    private fun JsonObject.defaultGrpcOptions() {
        only(
            "serviceName", "multiMode", "authority", "idle_timeout", "health_check_timeout",
            "initial_windows_size", "permit_without_stream", "user_agent",
        )
        for (key in listOf("multiMode", "permit_without_stream")) require(this[key] in setOf(null, JsonBool(false)))
        for (key in listOf("authority", "user_agent")) require(this[key] in setOf(null, JsonString("")))
        for (key in listOf("idle_timeout", "health_check_timeout", "initial_windows_size")) {
            require(this[key] in setOf(null, JsonNumber("0")))
        }
    }

    private fun JsonObject.string(key: String): String? =
        this[key]?.let { requireNotNull(it as? JsonString).value.also { value -> require(value.length <= 4096) } }

    /** Only the upstream default local policy is representable. Email is
     * an optional local account label, not a credential or profile identity;
     * validate its shape and never transfer it into the canonical URI. */
    private fun JsonObject.defaultAccountMetadata() {
        require(this["level"] in setOf(null, JsonNumber("0")))
        string("email")?.let { require(it.none { char -> char.isISOControl() }) }
    }

    private fun JsonObject.required(key: String): String = requireNotNull(string(key)).also { require(it.isNotEmpty()) }

    private fun JsonObject.port(key: String): Int =
        requireNotNull((this[key] as? JsonNumber)?.toIntOrNull()).also { require(it in 1..65535) }

    private fun JsonObject.clashPort(): Int {
        val port = when (val value = this["port"]) {
            is JsonNumber -> value.toIntOrNull()
            is JsonString -> value.value.takeIf { it.matches(Regex("[1-9][0-9]{0,4}")) }?.toIntOrNull()
            else -> null
        }
        return requireNotNull(port).also { require(it in 1..65535) }
    }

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
