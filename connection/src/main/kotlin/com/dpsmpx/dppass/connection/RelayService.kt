package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigValidator
import com.dpsmpx.dppass.config.ShadowsocksKeys
import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.diagnostics.then
import java.security.SecureRandom

/**
 * Доверенные устройства раздачи (D-55): список, добавление вручную или по
 * ссылке, переименование, удаление. Каждая смена сохраняется сразу; что не
 * сохранилось, того нет. Устройство добавляет только пользователь: ни
 * документ, ни подписка его не несут (D-11).
 */
class RelayService(private val store: RelayStore, private val clock: Clock, private val random: SecureRandom = SecureRandom()) {
    private var cached: List<RelayDevice>? = null

    // D-220. Загрузка может заменить повреждённую запись после карантина.
    @Synchronized
    fun list(): Outcome<List<RelayDevice>> = cached?.let { Outcome.Success(it) } ?: store.load().map { devices ->
        java.util.Collections.unmodifiableList(devices).also { cached = it }
    }

    /** Для подписей в интерфейсе. При подключении используем [resolve] с причиной отказа. */
    fun find(id: String): RelayDevice? = resolve(id).valueOrNull()

    /** Только отсутствие выбора разрешает перейти к обычному плану подключения. */
    fun resolve(id: String?, recovering: Boolean = false): Outcome<RelayDevice?> {
        if (id == null) return Outcome.Success(null)
        if (recovering) {
            return Outcome.failure(DiagCode.RELAY_NOT_FOUND, "выбрано устройство раздачи, требуется переподключение")
        }
        return list().then { devices ->
            val selected = devices.firstOrNull { it.id == id }
                ?: return@then Outcome.failure(DiagCode.RELAY_NOT_FOUND, "устройство раздачи отсутствует в списке, проверьте выбор")
            Outcome.Success(selected)
        }
    }

    /** Проверяем выбор после блокирующих операций поиска и создания TUN. */
    fun selectionProblem(id: String?, expected: RelayDevice?): Diagnostic? = if (id == expected?.id) {
        null
    } else {
        Diagnostic.error(DiagCode.RELAY_NOT_FOUND, "выбор устройства раздачи изменился, повторите подключение")
    }

    /** Поиск шлюза идёт без замка. После него нельзя использовать отозванный вход или другой адрес. */
    internal fun checkTarget(device: RelayDevice, at: IpAddress): Outcome<Unit> = resolve(device.id).then { current ->
        when {
            current != device -> Outcome.failure(DiagCode.RELAY_NOT_FOUND, "устройство раздачи изменилось, повторите подключение")
            !Cidr.isPrivateV4(at) || (device.address != null && device.address != at) ->
                Outcome.failure(DiagCode.RELAY_ADDRESS_NOT_LOCAL, "адрес не соответствует выбранному устройству раздачи")
            else -> Outcome.Success(Unit)
        }
    }

    /** При повторном сопряжении с тем же сервером обновляем ключ клиента и имя. */
    fun add(draft: RelayDraft): Outcome<RelayDevice> {
        val problems = validate(draft)
        if (problems.isNotEmpty()) return Outcome.Failure(problems)
        val address = draft.address.trim().takeIf { it.isNotEmpty() }?.let(IpAddress::parseV4)
        val server = ShadowsocksKeys.canonical(draft.user)
        return change { now ->
            val same = now.firstOrNull { it.address == address && it.port == draft.port && it.matchesServer(server) }
            if (same == null && now.size >= MAX_DEVICES) {
                return@change Outcome.failure(DiagCode.LIMIT_EXCEEDED, "устройств раздачи не больше $MAX_DEVICES — удалите ненужное")
            }
            val device = RelayDevice(
                same?.id ?: newId(now),
                draft.name.trim(),
                address,
                draft.port,
                Secret(server),
                Secret(ShadowsocksKeys.canonical(draft.password)),
                same?.addedAtMillis ?: clock.nowMillis(),
            )
            save(if (same == null) now + device else now.map { if (it.id == same.id) device else it }).map { device }
        }
    }

    fun rename(id: String, name: String): Outcome<RelayDevice> {
        nameProblem(name)?.let { return Outcome.failure(DiagCode.NAME_INVALID, it) }
        return change { now ->
            val device = now.firstOrNull { it.id == id }?.copy(name = name.trim())
                ?: return@change Outcome.failure(DiagCode.PROFILE_NOT_FOUND, "устройства раздачи нет")
            save(now.map { if (it.id == id) device else it }).map { device }
        }
    }

    fun remove(id: String): Outcome<Unit> = change { now -> save(now.filterNot { it.id == id }) }

    @Synchronized
    private fun <T> change(update: (List<RelayDevice>) -> Outcome<T>): Outcome<T> = list().then(update)

    private fun save(next: List<RelayDevice>): Outcome<Unit> = store.save(next).also {
        cached = if (it.isSuccess) java.util.Collections.unmodifiableList(next) else null
    }

    private fun newId(taken: List<RelayDevice>): String {
        while (true) {
            val bytes = ByteArray(ID_BYTES).also(random::nextBytes)
            val id = bytes.joinToString("") { "%02x".format(it) }
            if (taken.none { it.id == id }) return id
        }
    }

    companion object {
        const val MAX_DEVICES: Int = 16
        const val MAX_NAME: Int = 64

        /** Логин и пароль SOCKS5 — не длиннее 255 байт (RFC 1929). */
        const val MAX_CREDENTIAL_BYTES: Int = 255
        private const val ID_BYTES = 6

        /** Адрес-заглушка для проверки черновика без адреса: протокол проверяется тем же [ConfigValidator]. */
        private val PLACEHOLDER = IpAddress.parseV4("192.168.0.1")!!

        fun nameProblem(name: String): String? = when {
            name.isBlank() -> "имя не задано"
            name.trim().length > MAX_NAME -> "имя длиннее $MAX_NAME символов"
            !com.dpsmpx.dppass.core.DisplayName.safe(name) -> "в имени управляющий символ"
            else -> null
        }

        /** Причины, по которым черновик не станет устройством; пусто — годен. Значений из черновика в причинах нет (T3). */
        fun validate(draft: RelayDraft): List<Diagnostic> {
            val out = ArrayList<Diagnostic>()
            nameProblem(draft.name)?.let { out += Diagnostic.error(DiagCode.NAME_INVALID, it, "name") }
            val text = draft.address.trim()
            val address = if (text.isEmpty()) {
                PLACEHOLDER
            } else {
                IpAddress.parseV4(text)?.takeIf(Cidr::isPrivateV4).also {
                    if (it == null) {
                        out += Diagnostic.error(
                            DiagCode.RELAY_ADDRESS_NOT_LOCAL,
                            "адрес — частный IPv4 своей сети (192.168.x.x, 10.x.x.x, 172.16–31.x.x) или пусто — шлюз сети",
                            "address",
                        )
                    }
                } ?: PLACEHOLDER
            }
            if (draft.port !in 1..65535) {
                out += Diagnostic.error(DiagCode.PORT_INVALID, "порт — от 1 до 65535", "port")
                return out
            }
            for ((value, field) in listOf(draft.user to "user", draft.password to "password")) {
                if (!ShadowsocksKeys.valid(value)) out += Diagnostic.error(DiagCode.PASSWORD_FORMAT_INVALID, "ключ защищённой раздачи — 32 байта base64", field)
            }
            if (out.isNotEmpty()) return out
            if (!validRelayKeys(draft.user, draft.password)) {
                return listOf(Diagnostic.error(DiagCode.PASSWORD_FORMAT_INVALID, "ключ клиента совпадает с ключом сервера", "password"))
            }
            val profile = RelayDevice("000000000000", "check", address, draft.port, Secret(draft.user), Secret(draft.password), 0).profile(address)
            out += ConfigValidator.validateProfile(profile, "relay").map { d -> d.copy(path = d.path?.substringAfterLast('.')) }
            return out.distinctBy { it.code to it.path }
        }
    }
}
