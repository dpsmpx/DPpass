package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.diagnostics.then
import com.dpsmpx.dppass.engine.LocalProxySpec
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.security.SecureRandom

/**
 * Подключение без VPN в приложении (D-95): прочитать, включить или
 * выключить, сменить порт и пароль, перед подключением — убедиться, что
 * порт свободен. Каждая смена сохраняется сразу.
 */
class LocalProxyService(
    private val store: LocalProxyStore,
    private val random: SecureRandom = SecureRandom(),
    /** Свободен ли порт на `127.0.0.1`; на хосте в тестах — подмена. */
    private val isFree: (Int) -> Boolean = LocalPorts::isFree,
) {
    // D-219. Первое чтение тоже может записать новые данные входа.
    private var cached: LocalProxySettings? = null

    @Synchronized
    fun current(): Outcome<LocalProxySettings> = cached?.let { Outcome.Success(it) } ?: store.load().also { r ->
        if (r is Outcome.Success) cached = r.value
    }

    /** Включён ли режим; хранилище не читается — нет (подключение через VPN, как по умолчанию). */
    fun enabled(): Boolean = current().valueOrNull()?.enabled == true

    fun setEnabled(on: Boolean): Outcome<LocalProxySettings> = change { it.copy(enabled = on) }

    /** Новые порт, логин и пароль: приложения, где был указан прежний, надо настроить заново. */
    fun regenerate(): Outcome<LocalProxySettings> = change { LocalProxySettings.generate(random).copy(enabled = it.enabled) }

    /**
     * Вход для подключения: режим выключен — null. Порт занят другим
     * приложением — новый случайный (он и сохраняется, пароль прежний);
     * свободного не нашлось — отказ с причиной, до попыток серверов.
     */
    fun prepare(): Outcome<LocalProxySpec?> = prepareSettings().map { it.spec() }

    /** D-222. Сохраняем владельца даже для выключенного режима до передачи сеанса. */
    @Synchronized
    internal fun owns(settings: LocalProxySettings): Boolean = cached === settings

    fun prepareSettings(): Outcome<LocalProxySettings> = current().then { now ->
        if (!now.enabled) return@then Outcome.Success(now)
        // Привязка сокета не блокирует выключение режима или смену пароля.
        if (isFree(now.port)) return@then accept(now, now.port)
        repeat(PORT_TRIES) {
            val port = ShareSettings.PORT_FROM + random.nextInt(ShareSettings.PORT_UNTIL - ShareSettings.PORT_FROM)
            if (port != now.port && isFree(port)) return@then accept(now, port)
        }
        Outcome.failure(DiagCode.LOCAL_PROXY_UNAVAILABLE, "для локального прокси не нашлось свободного порта на ${LocalProxySpec.ADDRESS}")
    }

    @Synchronized
    private fun accept(now: LocalProxySettings, port: Int): Outcome<LocalProxySettings> {
        // Смена режима туда и обратно тоже отменяет результат старой пробы.
        if (cached !== now) {
            return Outcome.failure(DiagCode.LOCAL_PROXY_UNAVAILABLE, "настройки локального прокси изменились, повторите подключение")
        }
        if (port == now.port) return Outcome.Success(now)
        return save(now.copy(port = port)).then {
            val note = Diagnostic.info(DiagCode.LOCAL_PROXY_PORT_CHANGED, "порт ${now.port} локального прокси занят — новый порт $port")
            Outcome.Success(it, listOf(note))
        }
    }

    @Synchronized
    private fun change(f: (LocalProxySettings) -> LocalProxySettings): Outcome<LocalProxySettings> = current().then { save(f(it)) }

    private fun save(next: LocalProxySettings): Outcome<LocalProxySettings> {
        val written = store.save(next)
        // При отказе чтения после записи на диске уже может быть новый пароль.
        cached = if (written.isSuccess) next else null
        return written.map { next }
    }

    private companion object {
        const val PORT_TRIES = 20
    }
}

/**
 * Когда предлагать подключение без VPN (D-95): VPN не поднялся — согласия
 * нет, «Постоянный VPN» у другого приложения, система не дала TUN (на ПК —
 * нет прав на TUN) — а режим ещё не включён. Включает его только нажатие
 * пользователя: телефон и ПК решают одинаково.
 */
object LocalProxyOffer {
    fun applies(reason: Diagnostic, enabled: Boolean): Boolean = !enabled && reason.code == DiagCode.TUN_ESTABLISH_FAILED
}

/** Порты на `127.0.0.1` (D-95): занят ли порт — пробой привязки, без соединений наружу. */
object LocalPorts {
    private val LOOPBACK: InetAddress = InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))

    fun isFree(port: Int): Boolean = try {
        ServerSocket().use { it.bind(InetSocketAddress(LOOPBACK, port)) }
        true
    } catch (e: IOException) {
        false
    }
}
