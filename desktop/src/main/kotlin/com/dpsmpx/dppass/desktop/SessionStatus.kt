package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.config.ServerProfile
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.engine.ShareSpec

/** Состояние туннеля для окна. */
sealed interface SessionStatus {
    data object Disconnected : SessionStatus

    data class Connecting(val server: String?) : SessionStatus

    data class Connected(val profileId: ProfileId, val server: String, val sinceMillis: Long) : SessionStatus

    data object Disconnecting : SessionStatus

    data class Failed(val reason: Diagnostic) : SessionStatus

    /** Наличие TUN само по себе не подтверждает блокировку трафика. */
    enum class CleanupRequired(val message: String) : SessionStatus {
        RETRY_STOP("Ядро не подтвердило остановку. Прокси или раздача могут работать. Нажмите кнопку ещё раз для остановки."),
        RESTART_ENGINE("Состояние ядра неизвестно. Прокси или раздача могут работать. Полностью завершите DPpass и запустите снова."),
        RESTART_TUNNEL("Не удалось подтвердить закрытие туннеля. Полностью завершите DPpass и запустите снова."),
        ;

        val restartRequired: Boolean get() = this != RETRY_STOP
    }

    /**
     * Туннель стоит, а соединения нет (D-115): сеть пропала, идёт восстановление
     * или сервер не отвечает. Весь трафик заблокирован до восстановления или
     * «Отключить»; сервер — [server], сам он не меняется. [attempts] — сколько
     * попыток уже не удалось, [reason] — причина последней.
     */
    data class Blocked(
        val profileId: ProfileId,
        val server: String,
        val why: BlockReason,
        val attempts: Int = 0,
        val reason: Diagnostic? = null,
    ) : SessionStatus
}

/** Почему туннель стоит без соединения (D-115). */
enum class BlockReason {
    /** Сети ПК нет: ждём её. */
    NO_NETWORK,

    /** Сеть есть: соединяемся с тем же сервером. */
    RECONNECTING,

    /** Сеть есть, а сервер не отвечает: попытки идут дальше по расписанию. */
    UNREACHABLE,
}

/**
 * Сбой сервера сеанса (D-58, D-78): [asked] — вопрос, перейти ли с [from] на
 * [to]; иначе — сообщение, что DPpass перешёл сам (автопереключение).
 * [unreachable] — соединение не восстановилось за несколько попыток (D-115):
 * трафик заблокирован, сервер сам не меняется; [to] — замена, которую можно
 * предложить (null — предложить нечего, тогда и [asked] — false).
 */
data class ServerNotice(
    val from: ServerProfile,
    val to: ServerProfile?,
    val reason: Diagnostic,
    val asked: Boolean,
    val unreachable: Boolean = false,
)

/**
 * Раздача сеанса для окна (D-84): на каких адресах точки доступа открыт вход;
 * [refused] — ядро не открыло вход, и туннель работает без раздачи;
 * [absent] — почему точки доступа не нашлось, по словам системы (D-84, D-101).
 */
data class ShareStatus(val endpoints: List<ShareSpec.Endpoint>, val refused: Boolean, val absent: String)
