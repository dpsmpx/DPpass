package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.connection.AttemptRecord
import com.dpsmpx.dppass.connection.Exclusion
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.engine.LocalProxySpec
import com.dpsmpx.dppass.engine.ShareSpec
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.v2fly.ComparisonEngine
import com.dpsmpx.dppass.engine.xray.Ipv6Egress
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Состояние туннеля для интерфейса (D-34). Меняет его только сервис
 * туннеля; экраны, плитка и уведомление его показывают. Без Android:
 * переходы проверяются на хосте.
 */
sealed interface TunnelStatus {
    enum class Path(val comparison: ComparisonEngine? = null) {
        XRAY_TUN,
        XRAY_RELAY,
        XRAY_LOCAL_PROXY,
        PERSONAL_DIRECT,
        PERSONAL_RELAY,
        V2FLY(ComparisonEngine.V2FLY),
        XRAY_COMPARISON(ComparisonEngine.XRAY),
        UNKNOWN,
    }

    /** Туннеля нет и не было отказа с прошлого запуска. */
    data object Idle : TunnelStatus

    /** Идёт подключение; [profileName] — кого проверяет сейчас (null — план ещё составляется). */
    data class Connecting(val profileName: String?) : TunnelStatus

    /** [sinceMillis] — время суток подключения (для уведомления); [sinceMonotonic] — для длительности. */
    data class Connected(
        val profileId: ProfileId, val profileName: String, val sinceMillis: Long, val sinceMonotonic: Long = 0,
        val localBackend: Zapret2Backend? = null,
        val rootSocketLifecycle: String? = null,
        val path: Path = Path.UNKNOWN,
    ) : TunnelStatus

    data object Stopping : TunnelStatus

    /** Отказ; при [trafficBlocked] TUN сохранён до явного отключения (D-111).
     * [rootCleanupPending] means ROOT cleanup failed, not that TUN is blocking traffic.
     */
    data class Failed(
        val reason: Diagnostic,
        val trafficBlocked: Boolean = false,
        val rootCleanupPending: Boolean = false,
        val personalCleanup: PersonalCleanup = PersonalCleanup.NONE,
        val xrayCleanupPending: Boolean = false,
    ) : TunnelStatus

    /** Туннель есть или поднимается: кнопка экрана — «Отключить», выбор сервера — переподключение. */
    val busy: Boolean get() = when (this) {
        is Connecting, is Connected -> true
        is Failed -> trafficBlocked || rootCleanupPending || xrayCleanupPending || personalCleanup != PersonalCleanup.NONE
        else -> false
    }
}

/** Distinguish retained ownership from a verified traffic block. */
enum class PersonalCleanup { NONE, RETRY, RESTART_REQUIRED }

internal fun personalCleanupState(engineRetained: Boolean, restartRequired: Boolean, stopFailed: Boolean): PersonalCleanup = when {
    restartRequired -> PersonalCleanup.RESTART_REQUIRED
    engineRetained || stopFailed -> PersonalCleanup.RETRY
    else -> PersonalCleanup.NONE
}

/** Personal client UI uses the actual service state, not the draft state.
 * Failed requires explicit stop even when no TUN block was reported. */
internal data class PersonalVpnClientControls(val canConnect: Boolean, val canDisconnect: Boolean) {
    companion object {
        fun forStatus(status: TunnelStatus) = PersonalVpnClientControls(
            canConnect = status == TunnelStatus.Idle,
            canDisconnect = status is TunnelStatus.Connecting ||
                status is TunnelStatus.Connected ||
                (status is TunnelStatus.Failed && status.personalCleanup != PersonalCleanup.RESTART_REQUIRED),
        )
    }
}

/** Destruction only publishes a final state after its cleanup result is known. */
internal fun statusAfterServiceDestruction(
    previous: TunnelStatus,
    rootCleaned: Boolean,
    ownedRoot: Boolean,
    cleanupFailure: Diagnostic,
): TunnelStatus {
    if (!rootCleaned) return TunnelStatus.Failed(cleanupFailure, rootCleanupPending = true)
    if (previous !is TunnelStatus.Failed) return TunnelStatus.Idle
    // A destroyed instance that did not own ROOT cannot clear an inherited
    // pending-cleanup status merely because its own shutdown succeeded.
    if (previous.rootCleanupPending && ownedRoot) return TunnelStatus.Idle
    if (previous.personalCleanup != PersonalCleanup.NONE) return previous
    return previous.copy(trafficBlocked = false)
}

/** Трафик сессии (D-40): итоги с подключения и скорость по счётчикам ядра. */
data class Traffic(
    val upBytes: Long,
    val downBytes: Long,
    val upPerSec: Long,
    val downPerSec: Long,
    val pingMicros: Long? = null,
    val jitterMicros: Long? = null,
) {
    companion object {
        val ZERO: Traffic = Traffic(0, 0, 0, 0)
    }
}

/**
 * Скорость по накопленным счётчикам ядра (`EngineSession.stats`, D-25):
 * разница за прошедшее время. Счётчики уменьшились — это новая сессия,
 * отсчёт заново, а не «отрицательная скорость». Время — монотонное.
 */
class TrafficMeter(private val averageMillis: Long = 0) {
    private val history = ArrayDeque<Pair<Long, TrafficStats>>()
    private var lastAt: Long? = null
    private var last: TrafficStats? = null

    fun sample(stats: TrafficStats, nowMillis: Long): Traffic {
        val prev = last
        val prevAt = lastAt
        last = stats
        lastAt = nowMillis
        if (prev == null || prevAt == null || nowMillis <= prevAt || stats.uplinkBytes < prev.uplinkBytes || stats.downlinkBytes < prev.downlinkBytes) {
            history.clear()
            history.addLast(nowMillis to stats)
            return Traffic(stats.uplinkBytes, stats.downlinkBytes, 0, 0)
        }
        val (baseAt, base) = if (averageMillis > 0) {
            history.addLast(nowMillis to stats)
            while (history.size > 2 && (nowMillis - history.first().first > averageMillis || history.size > 16)) history.removeFirst()
            history.first()
        } else {
            prevAt to prev
        }
        val dt = nowMillis - baseAt
        return Traffic(
            stats.uplinkBytes,
            stats.downlinkBytes,
            (stats.uplinkBytes - base.uplinkBytes) * 1000 / dt,
            (stats.downlinkBytes - base.downlinkBytes) * 1000 / dt,
        )
    }

    fun reset() {
        last = null
        lastAt = null
        history.clear()
    }
}

/**
 * Когда обновлять уведомление туннеля (D-40, `PERFORMANCE_BUDGET.md`):
 * счётчики — раз в [TICK_MILLIS], пока экран включён; уведомление — каждый
 * [NOTIFY_EVERY]-й раз: каждое обновление стоит батареи. Экран выключен —
 * ни того, ни другого, и счёт стоит.
 */
class NotificationPace {
    private var count = 0

    /** Прошёл [TICK_MILLIS]; true — обновить уведомление. */
    fun tick(interactive: Boolean): Boolean = interactive && count++ % NOTIFY_EVERY == 0

    companion object {
        const val TICK_MILLIS: Long = 1_000

        /** Уведомление — раз в 2 с. */
        const val NOTIFY_EVERY: Int = 2
    }
}

/**
 * Вопрос о сбое выбранного сервера (D-58): «[fromName]» перестал отвечать
 * по [reason] — перейти ли на «[toName]». Пока туннель поднят и ответа нет.
 */
data class ServerOffer(val fromId: ProfileId, val fromName: String, val toId: ProfileId, val toName: String, val reason: Diagnostic)

/**
 * Последнее подключение (D-15): попытки по порядку с причинами и исходами
 * и исключённые с причинами — то, что сервис туннеля сохранил после плана,
 * для экрана «Почему этот сервер». Без сессии и без секретов.
 */
data class PlanSnapshot(
    val atMillis: Long,
    val attempts: List<AttemptRecord>,
    val excluded: List<Exclusion>,
    /** Подключение через устройство раздачи (D-55): план из одного кандидата. */
    val viaRelay: Boolean,
)

/** Итог пробы IPv6 через сервер [profileId] сессии (D-66): только в памяти, только для экрана. */
data class Ipv6Note(val profileId: ProfileId, val egress: Ipv6Egress, val atMillis: Long)

/** Одно состояние на процесс: сервис и экраны живут в одном процессе (D-30). */
object TunnelState {
    private val flow = MutableStateFlow<TunnelStatus>(TunnelStatus.Idle)
    private val trafficFlow = MutableStateFlow(Traffic.ZERO)
    private val shareFlow = MutableStateFlow<List<ShareSpec.Endpoint>>(emptyList())
    private val shareRefusedFlow = MutableStateFlow(false)
    private val offerFlow = MutableStateFlow<ServerOffer?>(null)
    private val planFlow = MutableStateFlow<PlanSnapshot?>(null)
    private val ipv6Flow = MutableStateFlow<Ipv6Note?>(null)
    private val localProxyFlow = MutableStateFlow<LocalProxySpec?>(null)
    private val localAutoFlow = MutableStateFlow<LocalAutoSnapshot?>(null)

    val status: StateFlow<TunnelStatus> = flow.asStateFlow()

    /** Трафик текущей сессии; без туннеля — нули. */
    val traffic: StateFlow<Traffic> = trafficFlow.asStateFlow()

    /** На каких адресах сейчас раздаётся туннель (D-51); без туннеля или раздачи — пусто. */
    val share: StateFlow<List<ShareSpec.Endpoint>> = shareFlow.asStateFlow()

    /** Раздача просилась, но ядро с её входами не запустилось (адрес пропал, порт занят): туннель — без неё. */
    val shareRefused: StateFlow<Boolean> = shareRefusedFlow.asStateFlow()

    /** Вопрос о сбое выбранного сервера (D-58); без туннеля или после ответа — null. */
    val offer: StateFlow<ServerOffer?> = offerFlow.asStateFlow()

    internal data class StatusSnapshot(val status: TunnelStatus, val revision: Long)
    private var statusRevision = 0L
    private var ipv6Revision = 0L

    @Synchronized
    internal fun snapshot(): StatusSnapshot = StatusSnapshot(flow.value, statusRevision)

    internal val localAuto: StateFlow<LocalAutoSnapshot?> = localAutoFlow.asStateFlow()

    @Synchronized
    internal fun localAutoFor(owner: TunnelStatus.Connected): LocalAutoSnapshot? =
        localAutoFlow.value.takeIf { flow.value === owner }

    @Synchronized
    internal fun publishLocalAuto(owner: TunnelStatus.Connected, evidence: LocalAutoSnapshot?) {
        if (flow.value !== owner || (evidence != null && evidence.executor.backend != owner.localBackend)) return
        localAutoFlow.value = evidence
    }

    internal fun setIfCurrent(snapshot: StatusSnapshot, next: TunnelStatus): Boolean = replaceIfCurrent(snapshot, next) != null

    /** Вернуть ровно свою ревизию, не захватив чужой статус между записью и чтением. */
    @Synchronized
    internal fun replaceIfCurrent(expected: StatusSnapshot, next: TunnelStatus): StatusSnapshot? {
        if (expected.revision != statusRevision) return null
        set(next)
        return snapshot()
    }

    /** Exact revision, not value equality: old route evidence must not
     * become visible after Stop or a replacement connection. */
    @Synchronized
    internal fun publishPersonalConnected(expected: StatusSnapshot, next: TunnelStatus.Connected): StatusSnapshot? {
        if (expected.revision != statusRevision || flow.value !is TunnelStatus.Connecting) return null
        trafficFlow.value = Traffic.ZERO
        set(next)
        return snapshot()
    }

    @Synchronized
    internal fun beginPersonalRecovery(expected: StatusSnapshot, next: TunnelStatus.Connecting): StatusSnapshot? {
        if (expected.revision != statusRevision || flow.value !is TunnelStatus.Connected) return null
        trafficFlow.value = Traffic.ZERO
        set(next)
        return snapshot()
    }

    @Synchronized
    internal fun failPersonal(expected: StatusSnapshot, next: TunnelStatus.Failed): Boolean {
        if (expected.revision != statusRevision ||
            (flow.value !is TunnelStatus.Connecting && flow.value !is TunnelStatus.Connected)
        ) {
            return false
        }
        trafficFlow.value = Traffic.ZERO
        set(next)
        return true
    }

    @Synchronized
    internal fun beginPersonalFailure(expected: StatusSnapshot, next: TunnelStatus.Failed): StatusSnapshot? =
        if (failPersonal(expected, next)) snapshot() else null

    @Synchronized
    internal fun finishPersonalFailure(expected: StatusSnapshot, next: TunnelStatus.Failed): Boolean {
        if (expected.revision != statusRevision || flow.value !is TunnelStatus.Failed) return false
        trafficFlow.value = Traffic.ZERO
        set(next)
        return true
    }

    @Synchronized
    internal fun personalTraffic(expected: StatusSnapshot, next: Traffic): Boolean {
        if (expected.revision != statusRevision || flow.value !is TunnelStatus.Connected) return false
        trafficFlow.value = next
        return true
    }

    @Synchronized
    fun set(next: TunnelStatus) {
        statusRevision++
        clearIpv6()
        if (flow.value !== next) localAutoFlow.value = null
        flow.value = next
        if (!next.busy) {
            trafficFlow.value = Traffic.ZERO
            shareFlow.value = emptyList()
            shareRefusedFlow.value = false
            offerFlow.value = null
            localProxyFlow.value = null
        }
    }

    /** Подключено без VPN (D-95): локальный прокси сессии; через VPN или без подключения — null. */
    val localProxy: StateFlow<LocalProxySpec?> = localProxyFlow.asStateFlow()

    fun localProxy(next: LocalProxySpec?) {
        localProxyFlow.value = next
    }

    /** Выпускает ли сервер сессии IPv6 (D-66); без туннеля, до пробы и после смены сервера — null. */
    val ipv6: StateFlow<Ipv6Note?> = ipv6Flow.asStateFlow()

    /** A probe belongs to one connected revision and one evidence generation.
     * Clearing evidence on a network change invalidates even a probe in flight. */
    internal data class Ipv6ProbeStamp(val statusRevision: Long, val evidenceRevision: Long, val profileId: ProfileId)

    @Synchronized
    internal fun captureIpv6Probe(profileId: ProfileId): Ipv6ProbeStamp? {
        val connected = flow.value as? TunnelStatus.Connected ?: return null
        if (connected.profileId != profileId) return null
        return Ipv6ProbeStamp(statusRevision, ipv6Revision, profileId)
    }

    @Synchronized
    internal fun clearIpv6() {
        ipv6Revision++
        ipv6Flow.value = null
    }

    @Synchronized
    internal fun publishIpv6(stamp: Ipv6ProbeStamp, note: Ipv6Note): Boolean {
        val connected = flow.value as? TunnelStatus.Connected ?: return false
        if (stamp.statusRevision != statusRevision || stamp.evidenceRevision != ipv6Revision ||
            stamp.profileId != connected.profileId || note.profileId != connected.profileId
        ) {
            return false
        }
        ipv6Flow.value = note
        return true
    }

    fun offer(next: ServerOffer?) {
        offerFlow.value = next
    }

    /** Последнее подключение (D-15); остаётся и после остановки — объяснить отказ. */
    val plan: StateFlow<PlanSnapshot?> = planFlow.asStateFlow()

    fun plan(next: PlanSnapshot) {
        planFlow.value = next
    }

    fun traffic(next: Traffic) {
        trafficFlow.value = next
    }

    fun share(next: List<ShareSpec.Endpoint>, refused: Boolean = false) {
        shareFlow.value = next
        shareRefusedFlow.value = refused
    }
}
