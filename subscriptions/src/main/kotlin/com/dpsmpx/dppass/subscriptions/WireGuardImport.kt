package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.config.ConfigLimits
import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.config.WireGuardKeys
import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.core.DisplayName
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret

/** Read-only data conversion, never interprets wg-quick commands. */
internal object WireGuardImport {
    fun looksLike(text: String): Boolean = text.lineSequence().map { it.trim() }
        .firstOrNull { it.isNotEmpty() && !it.startsWith("#") && !it.startsWith(";") }
        ?.equals("[Interface]", ignoreCase = true) == true

    fun conf(text: String, prefix: String, maxEntries: Int): Outcome<DecodedPayload> {
        if (text.toByteArray(Charsets.UTF_8).size > ConfigLimits().maxBytes) {
            return Outcome.failure(DiagCode.SUBSCRIPTION_TOO_LARGE, "WireGuard CONF превышает предел размера")
        }
        if (maxEntries < 1) return Outcome.failure(DiagCode.SUBSCRIPTION_NO_USABLE_SERVERS, "WireGuard: исчерпан лимит записей")
        return try {
            val sections = linkedMapOf<String, MutableMap<String, String>>()
            var current: MutableMap<String, String>? = null
            for (raw in text.lineSequence()) {
                val line = raw.substringBefore('#').trim()
                if (line.isEmpty() || line.startsWith(";")) continue
                if (line.startsWith("[")) {
                    require(line.lowercase() in setOf("[interface]", "[peer]"))
                    require(line.lowercase() !in sections)
                    current = linkedMapOf()
                    sections[line.lowercase()] = current
                } else {
                    val kv = line.split('=', limit = 2)
                    require(kv.size == 2)
                    val key = kv[0].trim().lowercase()
                    val value = kv[1].trim()
                    val section = requireNotNull(current)
                    require(value.isNotEmpty() && value.length <= 4096 && key !in section)
                    section[key] = value
                }
            }
            val local = requireNotNull(sections["[interface]"])
            val peer = requireNotNull(sections["[peer]"])
            require(local.keys.all { it in setOf("privatekey", "address", "mtu", "dns") })
            require(peer.keys.all { it in setOf("publickey", "presharedkey", "endpoint", "allowedips", "persistentkeepalive") })
            fun list(value: String): List<String> = value.split(',').map { it.trim() }.also { require(it.all(String::isNotEmpty)) }
            fun integer(value: String?, default: Int): Int = value?.let { requireNotNull(it.toIntOrNull()) } ?: default
            val result = build(
                prefix, null, requireNotNull(peer["endpoint"]), requireNotNull(local["privatekey"]),
                requireNotNull(peer["publickey"]), peer["presharedkey"], list(requireNotNull(local["address"])),
                list(requireNotNull(peer["allowedips"])), integer(local["mtu"], 1420),
                integer(peer["persistentkeepalive"], 0), local["dns"]?.let(::list).orEmpty(),
            )
            when (result) {
                is Outcome.Failure -> result
                is Outcome.Success -> Outcome.Success(DecodedPayload(listOf(result.value), emptyMap(), null, null, listOf("entry[0]")))
            }
        } catch (_: IllegalArgumentException) {
            refused()
        }
    }

    fun xray(item: JsonObject, prefix: String): Outcome<ServerProfile> = try {
        require(item.fields.keys.all { it in setOf("protocol", "tag", "settings") })
        val settings = requireNotNull(item["settings"] as? JsonObject)
        require(settings.fields.keys.all { it in setOf("secretKey", "address", "peers", "mtu", "noKernelTun", "remoteDNS") })
        require(settings["noKernelTun"] in setOf(null, JsonBool(true)))
        val peer = requireNotNull((settings["peers"] as? JsonArray)?.items?.singleOrNull() as? JsonObject)
        require(peer.fields.keys.all { it in setOf("publicKey", "preSharedKey", "endpoint", "allowedIPs", "keepAlive") })
        fun JsonObject.string(key: String): String? = this[key]?.let { requireNotNull(it as? JsonString).value }
        fun JsonObject.strings(key: String): List<String>? = this[key]?.let { value ->
            requireNotNull(value as? JsonArray).items.map { requireNotNull(it as? JsonString).value }
        }
        fun JsonObject.int(key: String, default: Int): Int = this[key]?.let { requireNotNull((it as? JsonNumber)?.toIntOrNull()) } ?: default
        val addresses = requireNotNull(settings.strings("address"))
        build(
            prefix, item.string("tag"), requireNotNull(peer.string("endpoint")), requireNotNull(settings.string("secretKey")),
            requireNotNull(peer.string("publicKey")), peer.string("preSharedKey"), addresses, requireNotNull(peer.strings("allowedIPs")),
            settings.int("mtu", 1420), peer.int("keepAlive", 0), settings.strings("remoteDNS").orEmpty(),
        )
    } catch (_: IllegalArgumentException) {
        refused()
    }

    private fun build(
        prefix: String,
        tag: String?,
        remote: String,
        privateKey: String,
        publicKey: String,
        psk: String?,
        addresses: List<String>,
        allowed: List<String>,
        mtu: Int,
        keepalive: Int,
        dns: List<String>,
    ): Outcome<ServerProfile> {
        val hostText = remote.substringBeforeLast(':').removeSurrounding("[", "]")
        require(hostText.isNotEmpty() && hostText.none { it in "@/?#%" || it.isWhitespace() })
        require(':' !in hostText || remote.startsWith("["))
        val endpoint = Endpoint(requireNotNull(Host.parse(hostText)), requireNotNull(remote.substringAfterLast(':').toIntOrNull()))
        val priv = requireNotNull(WireGuardKeys.canonical(privateKey))
        val pub = requireNotNull(WireGuardKeys.canonical(publicKey))
        val shared = psk?.let { requireNotNull(WireGuardKeys.canonical(it)) }
        val protocol = ProtocolSpec.WireGuard(Secret(priv), Secret(pub), shared?.let(::Secret), addresses, allowed, mtu, keepalive, dns)
        val identity = Json.write(
            Json.obj(
                "endpoint" to Json.str(endpoint.toString()), "private" to Json.str(priv), "public" to Json.str(pub), "psk" to Json.str(shared),
                "addresses" to Json.strings(addresses.sorted()), "allowed" to Json.strings(allowed.sorted()),
                "mtu" to Json.num(mtu), "keepalive" to Json.num(keepalive), "dns" to Json.strings(dns),
            ),
            pretty = false,
        )
        val name = tag?.takeIf { it.isNotBlank() && it.length <= 128 && DisplayName.safe(it) }?.trim() ?: endpoint.toString()
        val id = ProfileId("$prefix.${Checksums.sha256(identity).take(12)}")
        val profile = ServerProfile(id, name, endpoint, protocol, TransportSpec.Native, SecuritySpec.None)
        val problems = ConfigValidator.validateProfile(profile, "profile")
        return if (problems.any { it.isError }) refused() else Outcome.Success(profile)
    }

    private fun refused(): Outcome.Failure = Outcome.failure(
        DiagCode.SUBSCRIPTION_FORMAT_UNKNOWN,
        "WireGuard: неполный или неподдерживаемый профиль (один peer, полные маршруты; AmneziaWG и команды запрещены)",
    )
}
