package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ProtocolSpec
import com.dpsmpx.dppass.config.SecuritySpec
import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.config.ShadowsocksKeys
import com.dpsmpx.dppass.config.ShadowsocksMethod
import com.dpsmpx.dppass.config.TransportSpec
import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import java.net.URLDecoder
import java.net.URLEncoder

/**
 * Устройство раздачи (D-55): другой телефон с DPpass, который раздаёт свой
 * туннель (D-51). Этот телефон подключается к его входу раздачи, как к
 * серверу, — SS2022 AES-256-GCM (D-110).
 * [user] — ключ сервера; [password] — отдельный ключ клиента, не пароль SOCKS5.
 *
 * [address] — null: шлюз той сети, через которую этот телефон подключён к
 * устройству (его точка доступа Wi-Fi, Bluetooth- или USB-модем). Android
 * выбирает подсеть раздачи сам и меняет её от включения к включению, поэтому
 * адрес по умолчанию не запоминается. Явный адрес — только частный IPv4.
 */
data class RelayDevice(
    val id: String,
    val name: String,
    val address: IpAddress?,
    val port: Int,
    val user: Secret,
    val password: Secret,
    val addedAtMillis: Long,
) {
    val profileId: ProfileId get() = ProfileId("$PROFILE_PREFIX$id")

    internal fun matchesServer(canonical: String): Boolean = ShadowsocksKeys.canonical(user.reveal()) == canonical

    /** Профиль для ядра: устройство по найденному адресу [at]. */
    fun profile(at: IpAddress): ServerProfile =
        ServerProfile(
            profileId, name, Endpoint(Host.Ip(at), port),
            ProtocolSpec.Shadowsocks(ShadowsocksMethod.BLAKE3_AES_256_GCM, Secret("${user.reveal()}:${password.reveal()}")),
            TransportSpec.Tcp, SecuritySpec.None,
        )

    companion object {
        const val PROFILE_PREFIX: String = "relay."
    }
}

/** Что пользователь ввёл или принёс ссылкой; [address] пустой — шлюз сети. */
data class RelayDraft(val name: String, val address: String, val port: Int, val user: String, val password: String) {
    override fun toString(): String = "RelayDraft(…)"
}

/**
 * Ссылка на вход раздачи (D-55): `dppass-relay://ключ-сервера:ключ-клиента@адрес:порт#имя` —
 * её отдаёт «Поделиться входом» на экране раздачи. Адрес — частный IPv4
 * (по нему видно, что ссылка про сеть раздачи), имя — необязательно.
 */
data class RelayLink(val address: IpAddress, val port: Int, val user: String, val password: String, val name: String?) {
    override fun toString(): String = "RelayLink(…)"

    /** Черновик устройства: адрес — шлюз сети (подсеть раздачи меняется), имя — из ссылки или [fallbackName]. */
    fun draft(fallbackName: String): RelayDraft = RelayDraft(name?.takeIf { it.isNotBlank() } ?: fallbackName, "", port, user, password)

    fun format(): String = buildString {
        append(SCHEME).append(enc(user)).append(':').append(enc(password)).append('@').append(address).append(':').append(port)
        if (!name.isNullOrBlank()) append('#').append(enc(name))
    }

    companion object {
        const val SCHEME: String = "dppass-relay://"
        private val SHAPE = Regex("""dppass-relay://([^:@/\s]+):([^@/\s]+)@([0-9.]+):(\d{1,5})(?:#(\S*))?""", RegexOption.IGNORE_CASE)

        fun looksLike(text: String): Boolean =
            (text.trim().startsWith(SCHEME, ignoreCase = true) || text.trim().startsWith("socks5://", ignoreCase = true)) && '\n' !in text.trim()

        /** Строгий разбор: не та форма, не частный IPv4, порт вне диапазона — причина, без значений из ссылки (T3). */
        fun parse(text: String): Outcome<RelayLink> {
            if (text.trim().startsWith("socks5://", ignoreCase = true)) {
                return Outcome.failure(
                    DiagCode.FORMAT_VERSION_UNSUPPORTED,
                    "старый формат раздачи: обновите оба устройства и выполните сопряжение заново",
                )
            }
            val m = SHAPE.matchEntire(text.trim())
                ?: return Outcome.failure(DiagCode.VALUE_UNKNOWN, "ссылка защищённой раздачи — dppass-relay://ключ-сервера:ключ-клиента@адрес:порт")
            val user = dec(m.groupValues[1]) ?: return Outcome.failure(DiagCode.VALUE_UNKNOWN, "ключ сервера в ссылке не раскодирован")
            val password = dec(m.groupValues[2]) ?: return Outcome.failure(DiagCode.VALUE_UNKNOWN, "ключ клиента в ссылке не раскодирован")
            if (!validRelayKeys(user, password)) {
                return Outcome.failure(DiagCode.PASSWORD_FORMAT_INVALID, "нужны два разных ключа защищённой раздачи по 32 байта в Base64")
            }
            val address = IpAddress.parseV4(m.groupValues[3])
            if (address == null || !Cidr.isPrivateV4(address)) {
                return Outcome.failure(DiagCode.RELAY_ADDRESS_NOT_LOCAL, "адрес в ссылке — не частный IPv4 своей сети")
            }
            val port = m.groupValues[4].toInt()
            if (port !in 1..65535) return Outcome.failure(DiagCode.PORT_INVALID, "порт вне 1..65535")
            val name = m.groupValues[5].takeIf { it.isNotEmpty() }?.let {
                dec(it) ?: return Outcome.failure(DiagCode.VALUE_UNKNOWN, "имя в ссылке не раскодировано")
            }
            return Outcome.Success(RelayLink(address, port, user, password, name))
        }

        // Имя кодировки строкой: перегрузка с Charset на Android — только с API 33.
        private fun enc(s: String): String = URLEncoder.encode(s, "UTF-8").replace("+", "%20")

        private fun dec(s: String): String? = runCatching { URLDecoder.decode(s.replace("+", "%2B"), "UTF-8") }.getOrNull()
    }
}

/**
 * Документ `dppass.relays` версии 2 — запись `settings/relays` (D-55).
 * Чтение строгое: что не читается, уходит в карантин (D-06), а список
 * начинается пустым — устройство с чужим паролем не появится «само».
 */
object RelayCodec {
    const val FORMAT: String = "dppass.relays"
    const val VERSION: Int = 2

    fun write(devices: List<RelayDevice>): String = Json.write(
        Json.obj(
            "format" to Json.str(FORMAT),
            "format_version" to Json.num(VERSION),
            "devices" to Json.arr(
                devices.map { d ->
                    Json.obj(
                        "id" to Json.str(d.id),
                        "name" to Json.str(d.name),
                        "address" to Json.str(d.address?.toString()),
                        "port" to Json.num(d.port),
                        "server_key" to Json.str(d.user.reveal()),
                        "client_key" to Json.str(d.password.reveal()),
                        "added_at" to Json.num(d.addedAtMillis),
                    )
                },
            ),
        ),
        pretty = false,
    )

    fun read(text: String): Outcome<List<RelayDevice>> {
        val root = try {
            Json.parse(text) as? JsonObject
        } catch (e: JsonParseException) {
            null
        } ?: return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "устройства раздачи — не объект JSON")
        fun bad(what: String): Outcome<List<RelayDevice>> = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "устройства раздачи: $what")
        if ((root["format"] as? JsonString)?.value != FORMAT || (root["format_version"] as? JsonNumber)?.toIntOrNull() != VERSION) {
            return Outcome.failure(DiagCode.FORMAT_VERSION_UNSUPPORTED, "старый или неизвестный формат: обновите оба устройства и выполните сопряжение заново")
        }
        if (root.fields.keys.any { it !in ROOT_KEYS }) return bad("неизвестное поле")
        val items = (root["devices"] as? JsonArray)?.items ?: return bad("devices")
        if (items.size > RelayService.MAX_DEVICES) return bad("слишком много устройств")
        val out = ArrayList<RelayDevice>()
        for ((i, item) in items.withIndex()) {
            val o = item as? JsonObject ?: return bad("devices[$i]")
            if (o.fields.keys.any { it !in DEVICE_KEYS }) return bad("devices[$i]: неизвестное поле")
            val id = (o["id"] as? JsonString)?.value?.takeIf { ID.matches(it) } ?: return bad("devices[$i].id")
            val name = (o["name"] as? JsonString)?.value?.takeIf { RelayService.nameProblem(it) == null } ?: return bad("devices[$i].name")
            val address = when (val a = o["address"]) {
                null -> null
                is JsonString -> IpAddress.parseV4(a.value)?.takeIf(Cidr::isPrivateV4) ?: return bad("devices[$i].address")
                else -> return bad("devices[$i].address")
            }
            val port = (o["port"] as? JsonNumber)?.toIntOrNull()?.takeIf { it in 1..65535 } ?: return bad("devices[$i].port")
            val user = (o["server_key"] as? JsonString)?.value ?: return bad("devices[$i].user")
            val password = (o["client_key"] as? JsonString)?.value ?: return bad("devices[$i].password")
            if (!validRelayKeys(user, password)) return bad("devices[$i]: некорректная пара ключей")
            val added = (o["added_at"] as? JsonNumber)?.toLongOrNull() ?: return bad("devices[$i].added_at")
            out += RelayDevice(id, name, address, port, Secret(user), Secret(password), added)
        }
        if (out.distinctBy { it.id }.size != out.size) return bad("повтор id")
        return Outcome.Success(out)
    }

    private val ROOT_KEYS = setOf("format", "format_version", "devices")
    private val DEVICE_KEYS = setOf("id", "name", "address", "port", "server_key", "client_key", "added_at")
    internal val ID = Regex("""[0-9a-f]{12}""")
}

/** D-220. Ключи разных ролей не должны совпадать даже при разном написании Base64. */
internal fun validRelayKeys(server: String, client: String): Boolean =
    ShadowsocksKeys.valid(server) && ShadowsocksKeys.valid(client) && ShadowsocksKeys.canonical(server) != ShadowsocksKeys.canonical(client)
