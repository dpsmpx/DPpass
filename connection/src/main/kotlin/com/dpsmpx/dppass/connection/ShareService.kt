package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.diagnostics.map
import com.dpsmpx.dppass.diagnostics.then
import java.security.SecureRandom

/**
 * Один сервис на ядро (D-51, D-217). Первое чтение может создать ключи,
 * поэтому оно под тем же замком, что изменение и проверка записи.
 * Сетевой обмен, диалог и переподключение остаются за пределами замка.
 */
class ShareService(private val store: ShareStore, private val random: SecureRandom = SecureRandom()) {
    private var cached: ShareSettings? = null

    @Synchronized
    fun current(): Outcome<ShareSettings> = cached?.let { Outcome.Success(it) } ?: store.load().also { r ->
        if (r is Outcome.Success) cached = r.value
    }

    @Synchronized
    internal fun owns(settings: ShareSettings): Boolean = cached === settings

    fun setEnabled(on: Boolean): Outcome<ShareSettings> = change { it.copy(enabled = on) }

    /** Смена ключей отзывает все ранее выданные входы. */
    fun regenerate(): Outcome<ShareSettings> = change { ShareSettings.generate(random).copy(enabled = it.enabled) }

    /** Отзыв действует на работающем входе после переподключения туннеля. */
    fun unpair(id: String): Outcome<ShareSettings> = change { s -> s.copy(paired = s.paired.filterNot { it.id == id }) }

    @Synchronized
    private fun change(f: (ShareSettings) -> ShareSettings): Outcome<ShareSettings> = current().then { save(f(it)) }

    private fun save(next: ShareSettings): Outcome<ShareSettings> {
        val written = store.save(next)
        // Даже при отказе на диске уже могут быть новые ключи или отзыв.
        cached = if (written.isSuccess) next else null
        return written.map { next }
    }

    /** D-56. Проверяем лимит, добавляем и подтверждаем собственный вход гостя за одну операцию. */
    @Synchronized
    fun pair(name: String, nowMillis: Long): Outcome<PairedDevice> = register(name, nowMillis).map { it.device }

    private fun register(name: String, nowMillis: Long): Outcome<PairedAccess> {
        RelayService.nameProblem(name)?.let { return Outcome.failure(DiagCode.NAME_INVALID, it) }
        return current().then { now ->
            if (now.paired.size >= ShareSettings.MAX_PAIRED) {
                return@then Outcome.failure(DiagCode.LIMIT_EXCEEDED, "сопряжённых устройств не больше ${ShareSettings.MAX_PAIRED} — уберите ненужное")
            }
            val user = Secret("d" + ShareSettings.word(random, 11))
            val id = ByteArray(6).also(random::nextBytes).joinToString("") { "%02x".format(it) }
            val key = Secret(ShareSettings.key(random))
            if (now.paired.any { it.id == id || it.user == user }) {
                return@then Outcome.failure(DiagCode.PAIRING_REFUSED, "не удалось создать уникальный вход, повторите сопряжение")
            }
            val device = PairedDevice(id, name.trim(), user, key, nowMillis)
            save(now.copy(paired = now.paired + device)).map { PairedAccess(it.port, it.user, device) }
        }
    }

    /** Вызывается после двух подтверждений кода. Даже выключение и возврат к тем же ключам отменяют выдачу. */
    @Synchronized
    fun issueOffer(expected: ShareSettings, name: String, nowMillis: Long, label: String): Outcome<Pairing.Offer> {
        if (cached !== expected || !expected.enabled) {
            return Outcome.failure(DiagCode.PAIRING_REFUSED, "настройки раздачи изменились, начните сопряжение заново")
        }
        return register(name, nowMillis).map { it.offer(label) }
    }
}
