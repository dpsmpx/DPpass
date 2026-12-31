package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonParseException
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.LocalProxySpec
import java.security.SecureRandom

/**
 * Подключение без VPN (D-95): включено ли, порт, логин и пароль локального
 * прокси на `127.0.0.1`. Логин и пароль — секреты: только в зашифрованном
 * хранилище (D-19) и на экране настроек (`FLAG_SECURE`), в журнал не
 * пишутся. Порт и пароль — случайные (T11): известный порт без пароля
 * достался бы любому приложению устройства.
 */
data class LocalProxySettings(val enabled: Boolean, val port: Int, val user: Secret, val password: Secret) {
    init {
        require(port in ShareSettings.PORT_FROM until ShareSettings.PORT_UNTIL) {
            "порт локального прокси вне ${ShareSettings.PORT_FROM}..${ShareSettings.PORT_UNTIL - 1}"
        }
    }

    /** Вход для ядра; выключено — null. */
    fun spec(): LocalProxySpec? = if (enabled) LocalProxySpec(port, user, password) else null

    /** Ссылка для приложений, которые принимают её целиком (`socks5://…`); пароль в ней — только на экран. */
    fun link(): String = "socks5://${user.reveal()}:${password.reveal()}@${LocalProxySpec.ADDRESS}:$port"

    companion object {
        /** Новые случайные порт, логин и пароль; режим — выключен. */
        fun generate(random: SecureRandom = SecureRandom()): LocalProxySettings = LocalProxySettings(
            false,
            ShareSettings.PORT_FROM + random.nextInt(ShareSettings.PORT_UNTIL - ShareSettings.PORT_FROM),
            Secret(ShareSettings.word(random, ShareSettings.USER_LENGTH)),
            Secret(ShareSettings.word(random, ShareSettings.PASSWORD_LENGTH)),
        )
    }
}

/**
 * Документ `dppass.local-proxy` — запись `settings/local-proxy` (D-95).
 * Чтение строгое: что не читается, уходит в карантин (D-06), а не
 * становится прокси с чужим паролем.
 */
object LocalProxyCodec {
    const val FORMAT: String = "dppass.local-proxy"
    const val VERSION: Int = 1

    fun write(s: LocalProxySettings): String = Json.write(
        Json.obj(
            "format" to Json.str(FORMAT),
            "format_version" to Json.num(VERSION),
            "enabled" to Json.bool(s.enabled),
            "port" to Json.num(s.port),
            "user" to Json.str(s.user.reveal()),
            "password" to Json.str(s.password.reveal()),
        ),
        pretty = false,
    )

    fun read(text: String): Outcome<LocalProxySettings> {
        val root = try {
            Json.parse(text) as? JsonObject
        } catch (e: JsonParseException) {
            null
        } ?: return Outcome.failure(DiagCode.STORAGE_CORRUPTED, "настройки локального прокси — не объект JSON")
        fun bad(what: String): Outcome<LocalProxySettings> = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "настройки локального прокси: $what")
        if ((root["format"] as? JsonString)?.value != FORMAT || (root["format_version"] as? JsonNumber)?.toIntOrNull() != VERSION) {
            return Outcome.failure(DiagCode.FORMAT_VERSION_UNSUPPORTED, "неизвестный формат настроек локального прокси")
        }
        if (root.fields.keys.any { it !in KEYS }) return bad("неизвестное поле")
        val enabled = (root["enabled"] as? JsonBool)?.value ?: return bad("enabled")
        val port = (root["port"] as? JsonNumber)?.toIntOrNull()?.takeIf { it in ShareSettings.PORT_FROM until ShareSettings.PORT_UNTIL } ?: return bad("port")
        val user = (root["user"] as? JsonString)?.value ?: return bad("user")
        val password = (root["password"] as? JsonString)?.value ?: return bad("password")
        if (!validCredentials(user, password)) return bad("некорректная пара логина и пароля")
        return Outcome.Success(LocalProxySettings(enabled, port, Secret(user), Secret(password)))
    }

    internal fun validCredentials(s: LocalProxySettings): Boolean = validCredentials(s.user.reveal(), s.password.reveal())

    // D-219. До перехода раздачи на SS2022 длины в том же формате v1 были 8 и 20.
    private fun validCredentials(user: String, password: String): Boolean {
        val legacy = user.length == 8 && password.length == 20
        val current = user.length == ShareSettings.USER_LENGTH && password.length == ShareSettings.PASSWORD_LENGTH
        return (legacy || current) && ShareSettings.isWord(user) && ShareSettings.isWord(password)
    }

    private val KEYS = setOf("format", "format_version", "enabled", "port", "user", "password")
}
