package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.then
import com.dpsmpx.dppass.engine.xray.PersonalVpnRendezvous

/**
 * D-172: единственный явно запрошенный обмен. Транспорт не получает
 * приватный ключ, старое назначение или право менять настройки.
 * Сетевой адаптер обязан ограничить размер ответа, время и отмену
 * операции; здесь нет адреса по умолчанию, повторов или фоновых задач.
 */
class PersonalVpnRendezvousExchange(
    private val pairs: PersonalVpnClientPairStore,
    private val clock: Clock = Clock.MONOTONIC,
) {
    fun interface Transport {
        /**
         * Передаёт непрозрачный запрос и возвращает один ответ.
         * Не более REQUEST_BYTES на входе и MAX_RESPONSE на выходе.
         * Аутентификация транспорта не заменяет проверку ответа пары.
         * Ожидаемые сетевые отказы возвращаются как Outcome.Failure.
         */
        fun exchange(request: ByteArray): Outcome<ByteArray>
    }

    /**
     * Сначала проверяется сохранённая пара, потом одноразовый challenge.
     * Хранилище не блокируется на время I/O: refresh повторно сверяет
     * старое назначение и срок перед записью. Ошибка не меняет пару.
     * Успех означает только новое назначение, не handshake туннеля.
     */
    fun refresh(transport: Transport): Outcome<PersonalVpnClientPairStore.Pairing> =
        pairs.snapshot().then { snapshot ->
            if (snapshot == null) {
                Outcome.failure(DiagCode.PAIRING_REFUSED, "нет сохранённой клиентской пары")
            } else {
                val pair = snapshot.pair
                PersonalVpnRendezvous.begin(pair.identity, pair.assignment, pair.assignment.serverId, clock)
                    .then { request ->
                        transport.exchange(request.wire()).then { response ->
                            request.complete(response).then { pairs.refresh(snapshot, it) }
                        }
                    }
            }
        }
}
