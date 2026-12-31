package com.dpsmpx.dppass.engine.xray

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.ErrorSummary
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Redactor
import com.dpsmpx.dppass.engine.ConnNetwork
import com.dpsmpx.dppass.engine.ConnState
import com.dpsmpx.dppass.engine.DesyncCounters
import com.dpsmpx.dppass.engine.EngineConnection
import com.dpsmpx.dppass.engine.EngineConnections
import com.dpsmpx.dppass.engine.InboundKind
import com.dpsmpx.dppass.engine.PersonalVpnRelaySocketProtector
import com.dpsmpx.dppass.engine.RouteKind
import com.dpsmpx.dppass.engine.ServiceEndpointMeasurement
import com.dpsmpx.dppass.engine.SocketProtector
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.Zapret2Stages
import com.dpsmpx.dppass.engine.v2fly.V2FlyCandidateConfig

/** Одна и та же версия запуска ядра для всей цепочки DNS (D-209). */
fun interface SessionDnsProbe {
    fun ask(target: String, timeoutMillis: Int): DnsProbeResult
}

/**
 * Нативная граница ядра Xray (D-25): то, что умеет мост `libdppassxray`
 * (`tools/xray/bridge`). Реализации — [JniXrayRuntime] и тестовые.
 *
 * Мост держит одно ядро на процесс; вызовы — короткие и блокирующие
 * (сборка конфигурации, запуск, остановка). Тексты отказов — сырые
 * тексты ядра, с возможными адресами и ключами из конфигурации: их
 * редактирует [XrayProxyEngine], а не реализация.
 */
interface XrayRuntime {
    /** Версия вкомпилированного ядра. */
    fun version(): String

    fun validate(config: ByteArray): XrayResult

    /**
     * Запуск. [tunFd] < 0 — без TUN. [protector] получает каждый исходящий
     * сокет ядра до соединения; с TUN он обязателен.
     */
    fun start(config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?): XrayResult

    /** Запуск личного VPN с тем же строгим подтверждением JNI. */
    fun startPersonal(config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector): XrayResult =
        start(config, tunFd, tunMtu, protector)

    /** Separate opt-in native entry. A legacy library must not use ordinary Start. */
    fun startPersonalRelay(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: PersonalVpnRelaySocketProtector,
    ): XrayResult = XrayResult.Failed(XrayFailureKind.CONTRACT, "personal relay unavailable")

    /** Explicit initial policy; legacy runtimes must refuse, never fall back to start(). */
    fun startWithServiceAdmission(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?, policy: ByteArray,
    ): XrayResult = XrayResult.Failed(XrayFailureKind.CONTRACT, "initial service firewall unavailable")

    /** Остановка; без запущенного ядра — [XrayResult.Ok]. */
    fun stop(): XrayResult

    /** Native lifecycle evidence, not proof of remote payload delivery.
     * Legacy/test runtimes may use their existing traffic-presence contract. */
    fun personalRunning(): Boolean = traffic() != null

    /** D-199. Для обоих режимов проверяем тот же единственный экземпляр ядра. */
    fun running(): Boolean = personalRunning()

    /** Трафик исходящего `proxy` с запуска; `null` — ядро не запущено. */
    fun traffic(): TrafficStats?

    /**
     * Проба здоровья (D-32): запрос DNS к [target] через исходящий `proxy`
     * работающего ядра, в обход правил. Блокирует поток не дольше
     * [timeoutMillis].
     */
    fun probeDns(target: String, timeoutMillis: Int): DnsProbeResult

    /** Без привязки к запуску нельзя подменять проверку общей пробой. */
    fun captureDnsProbe(): SessionDnsProbe? = null

    /** Optional real service measurement; legacy backends return unavailable. */
    fun serviceProbeToken(): Long = 0
    fun setServiceRoute(token: Long, host: String, slot: Int, ttlMillis: Int): Boolean = false
    fun clearServiceRoutes(token: Long): Boolean = false
    fun measureServiceEndpoint(token: Long, host: String, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? = null
    fun measureServiceCandidate(token: Long, slot: Int, host: String, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? = null

    /**
     * Замер через туннель (D-61): [pings] малых запросов к [target]
     * (`https://…`, путь с заданным объёмом ответа) и одна загрузка не
     * больше [maxBytes] и не дольше [maxTimeMillis] — по одному TLS-соединению
     * через исходящий `proxy`. Блокирует поток не дольше [timeoutMillis].
     */
    fun speedTest(target: String, pings: Int, maxBytes: Long, maxTimeMillis: Int, timeoutMillis: Int): SpeedProbeResult

    /**
     * Попадает ли [value] в `geosite:`[code] (имя байтами UTF-8) или в
     * `geoip:`[code] (адрес, 4 или 16 байт) набора геоданных (D-27) —
     * сопоставителем маршрутизатора ядра, по файлам каталога геоданных.
     * Ядро для этого не запускается. Первое обращение к коду читает файл
     * набора; потом сопоставитель берётся из памяти моста.
     */
    fun geoMatch(kind: GeoKind, code: String, value: ByteArray): GeoMatchResult

    /** Учёт соединений моста (D-106): включить или выключить; выключение стирает учтённое. */
    fun setConnectionTracking(on: Boolean)

    /** Снимок учёта соединений моста (D-106): работает и без запущенного ядра. */
    fun connections(): EngineConnections

    /** Optional narrow new-flow policy, unavailable on legacy runtimes. */
    fun setServiceAdmission(policy: ByteArray): XrayResult = XrayResult.Failed(XrayFailureKind.CONTRACT, "service firewall unavailable")

    /** Счётчики эксперимента с началом соединения (D-116): с запуска процесса. */
    fun desyncStats(): DesyncCounters = DesyncCounters(0, 0)

    /** Stages of protected experimental sockets; no URL or HTTP content. */
    fun zapret2Stages(): Zapret2Stages? = null
}

/** Вид кода геоданных; [code] — договор с `bridge.GeoKind` (Go). */
enum class GeoKind(val code: Int) {
    SITE(1),
    IP(2),
}

/** Ответ сопоставления с геоданными: [Answer] или отказ моста [XrayResult.Failed]. */
sealed interface GeoMatchResult {
    data class Answer(val matches: Boolean) : GeoMatchResult
}

/**
 * Ответ замера через туннель (D-61): исход — как у пробы DNS (тот же
 * `bridge.ProbeOutcome`), время каждого малого запроса, пришедшие байты
 * загрузки, её время и когда от её начала пришёл последний байт
 * ([lastByteMicros]); [text] — текст ядра без редактирования.
 */
class SpeedProbeResult(
    val outcome: DnsProbeOutcome,
    val pingMicros: List<Long>,
    val receivedBytes: Long,
    val transferMicros: Long,
    val text: String,
    val lastByteMicros: Long = transferMicros,
) {
    override fun toString(): String = "SpeedProbeResult($outcome, пингов ${pingMicros.size}, $receivedBytes байт за $transferMicros мкс)"
}

/** Исход пробы DNS; [code] — договор с `bridge.ProbeOutcome` (Go). */
enum class DnsProbeOutcome(val code: Int) {
    /** Ответ DNS на наш запрос пришёл через сервер профиля. */
    OK(0),

    /** Через сервер профиля не пришло ни байта. */
    UNREACHABLE(1),

    /** TLS с сервером DoH не установлен (сертификат, рукопожатие). */
    TLS(2),

    /** Байты шли, но ответа за срок нет — данные не идут (L7). */
    STALLED(3),

    /** Пришло не то: код HTTP не 200, чужой id, обрезанный ответ. */
    BAD_ANSWER(4),

    /** Ядро не запущено. */
    NOT_RUNNING(5),

    /** Цель пробы не понята. */
    CONTRACT(6),
    ;

    companion object {
        fun of(code: Int): DnsProbeOutcome = entries.firstOrNull { it.code == code } ?: CONTRACT
    }
}

/** Ответ пробы: исход, время до ответа, пришедшие байты; [text] — сырой текст ошибки (через [Redactor]). */
class DnsProbeResult(val outcome: DnsProbeOutcome, val elapsedMillis: Int, val receivedBytes: Int, val text: String) {
    override fun toString(): String = "DnsProbeResult($outcome, $elapsedMillis мс, $receivedBytes байт)"
}

/** Ответ моста. */
sealed interface XrayResult {
    data object Ok : XrayResult

    /** Проверка неполная: ядро занято, проверены только сборка и политика (D-25). */
    data object Partial : XrayResult

    /** [text] — сырой текст ядра: показывать только через [Redactor]. */
    class Failed(val kind: XrayFailureKind, val text: String) : XrayResult, GeoMatchResult {
        override fun toString(): String = "Failed($kind)"
    }
}

/** Вид отказа моста; [code] — договор с `bridge.Kind` (Go). */
enum class XrayFailureKind(val code: Int) {
    /** Конфигурация не собрана, не прошла политику моста или не принята ядром. */
    CONFIG(1),

    /** Конфигурация принята, ядро не запустилось или не остановилось. */
    START(2),

    /** Ядро уже запущено. */
    RUNNING(3),

    /** Нарушен договор вызова: fd, MTU, защитник, каталог геоданных, код или адрес сопоставления. */
    CONTRACT(4),

    /** Native cleanup was not confirmed; the process must remain quarantined. */
    CLEANUP(6),
    ;

    companion object {
        fun of(code: Int): XrayFailureKind? = entries.firstOrNull { it.code == code }
    }
}

/**
 * Объявления JNI моста (`tools/xray/jni`). Договор: строки — байтами
 * UTF-8; ответ — байты, первый — статус (0 успех, 5 неполная проверка,
 * иначе [XrayFailureKind.code]), остальное — текст ядра; у пробы DNS и
 * сопоставления с геоданными — свои ответы ([decodeProbe], [decodeGeo]).
 * Вызывается только из [JniXrayRuntime].
 */
internal object XrayJni {
    @JvmStatic external fun nativeVersion(): ByteArray

    @JvmStatic external fun nativeSetAssetDir(dir: ByteArray): ByteArray

    /** Empty clears Alpine planning; non-empty selects private Unix socket. */
    @JvmStatic external fun nativeSetZapret2Planner(path: ByteArray): ByteArray

    @JvmStatic external fun nativeValidate(config: ByteArray): ByteArray

    @JvmStatic external fun nativeStart(config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?): ByteArray

    @JvmStatic external fun nativeStartPersonalRelay(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: PersonalVpnRelaySocketProtector, relayPort: Int,
    ): ByteArray

    @JvmStatic external fun nativeStartWithServiceAdmission(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?, policy: ByteArray,
    ): ByteArray

    @JvmStatic external fun nativeStartVerifiedWorker(
        config: ByteArray, payload: ByteArray, executable: ByteArray, digest: ByteArray,
        tunFd: Int, tunMtu: Int, protector: SocketProtector,
    ): ByteArray

    @JvmStatic external fun nativeStartVerifiedWorkerWithServiceAdmission(
        config: ByteArray, payload: ByteArray, executable: ByteArray, digest: ByteArray,
        tunFd: Int, tunMtu: Int, protector: SocketProtector, policy: ByteArray,
    ): ByteArray

    @JvmStatic external fun nativePersonalVpnStart(
        payload: ByteArray, executable: ByteArray, digest: ByteArray, protector: SocketProtector,
    ): ByteArray

    @JvmStatic external fun nativePersonalVpnSnapshot(): ByteArray?

    @JvmStatic external fun nativePersonalVpnRunning(): Boolean

    @JvmStatic external fun nativePersonalVpnStop(): ByteArray

    @JvmStatic external fun nativeRunning(): Boolean

    @JvmStatic external fun nativeStop(): ByteArray

    @JvmStatic external fun nativeTraffic(): LongArray?

    @JvmStatic external fun nativePassiveQuality(): LongArray?

    @JvmStatic external fun nativeDisplayTraffic(): LongArray?

    @JvmStatic external fun nativeProbeDns(target: ByteArray, timeoutMillis: Int): ByteArray

    @JvmStatic external fun nativeDnsGeneration(): Long

    @JvmStatic external fun nativeSessionDns(generation: Long, target: ByteArray, timeoutMillis: Int): ByteArray

    @JvmStatic external fun nativeServiceProbeToken(): Long

    @JvmStatic external fun nativeServiceProbe(token: Long, host: ByteArray, maxBytes: Int, timeoutMillis: Int): ByteArray

    @JvmStatic external fun nativeSetServiceRoute(token: Long, host: ByteArray, slot: Int, ttlMillis: Int): ByteArray

    @JvmStatic external fun nativeClearServiceRoutes(token: Long): ByteArray

    @JvmStatic external fun nativeServiceCandidateProbe(token: Long, slot: Int, host: ByteArray, maxBytes: Int, timeoutMillis: Int): ByteArray

    @JvmStatic external fun nativeSpeedTest(target: ByteArray, pings: Int, maxBytes: Long, maxTimeMillis: Int, timeoutMillis: Int): ByteArray

    @JvmStatic external fun nativeGeoMatch(kind: Int, code: ByteArray, value: ByteArray): ByteArray

    @JvmStatic external fun nativeConnTracking(on: Boolean)

    @JvmStatic external fun nativeConnections(): ByteArray

    @JvmStatic external fun nativeSetServiceAdmission(policy: ByteArray): ByteArray

    @JvmStatic external fun nativeDesyncStats(): LongArray?

    /** Versioned aggregate socket-phase counters, no destinations. */
    @JvmStatic external fun nativeZapret2Stages(): ByteArray

    @JvmStatic external fun nativeLocalAutoStatus(): ByteArray

    /** One user-triggered Google HTTPS GET through the requested test outbound. */
    @JvmStatic external fun nativeProbeZapret2Google(strategy: ByteArray, targetID: ByteArray, timeoutMillis: Int): ByteArray

    /** Per-domain adaptive strategy overrides, held only in the Go process. */
    @JvmStatic external fun nativeSetZapret2AdaptiveHosts(hosts: ByteArray): ByteArray

    /** Optional local neural weights, strictly JSON numeric data, never executable code. */
    @JvmStatic external fun nativeSetZapret2NeuralModel(model: ByteArray): ByteArray

    /** Coarse physical network class only: MOBILE, WIFI, OTHER. */
    @JvmStatic external fun nativeDPTSGeneration(): Long

    @JvmStatic external fun nativeTrainZapret2NeuralFromDPTS(network: ByteArray, methods: ByteArray, generation: Long): ByteArray

    @JvmStatic external fun nativeSnapshotZapret2NeuralModel(): ByteArray

    @JvmStatic external fun nativeAckZapret2NeuralModel(snapshot: ByteArray): ByteArray

    @JvmStatic external fun nativeTrainRootSocketModel(model: ByteArray, network: ByteArray, batch: ByteArray): ByteArray

    @JvmStatic external fun nativeRankRootSocketModel(model: ByteArray): Int

    @JvmStatic external fun nativeSetZapret2NeuralNetwork(network: ByteArray): ByteArray

    /**
     * Снимок учёта соединений (D-106): текст UTF-8, строки через перевод
     * строки. Первая — `v1`, включён ли учёт (`1`/`0`) и сколько не учтено,
     * через табуляцию; остальные — по [CONN_FIELDS] полей через табуляцию:
     * номер, сеть, вход, источник, назначение, имя, протокол, маршрут,
     * состояние (`o`, `c`, `e`), с начала, длится, простой и до первого
     * байта (мс, -1 — не было), байты и порции к серверу и от него. Строка
     * не по договору не теряется молча — она в [EngineConnections.malformed].
     */
    fun decodeConnections(answer: ByteArray): EngineConnections {
        val lines = answer.decodeToString().split('\n')
        val head = lines.first().split('\t')
        if (head.size != 3 || head[0] != CONN_VERSION || head[1] !in setOf("0", "1")) {
            return EngineConnections(enabled = false, skipped = 0, connections = emptyList(), malformed = lines.size)
        }
        val skipped = head[2].toLongOrNull()?.takeIf { it >= 0 }
            ?: return EngineConnections(enabled = head[1] == "1", skipped = 0, connections = emptyList(), malformed = lines.size)
        val out = ArrayList<EngineConnection>(lines.size - 1)
        var malformed = 0
        for (line in lines.drop(1)) {
            if (line.isEmpty()) continue
            connection(line)?.let(out::add) ?: malformed++
        }
        return EngineConnections(enabled = head[1] == "1", skipped = skipped, connections = out, malformed = malformed)
    }

    private fun connection(line: String): EngineConnection? {
        val f = line.split('\t')
        if (f.size != CONN_FIELDS) return null
        val n = LongArray(CONN_FIELDS - NUMBERS_FROM)
        for (i in n.indices) n[i] = f[NUMBERS_FROM + i].toLongOrNull() ?: return null
        val network = when (f[1]) {
            "tcp" -> ConnNetwork.TCP
            "udp" -> ConnNetwork.UDP
            else -> return null
        }
        val state = when (f[8]) {
            "o" -> ConnState.OPEN
            "c" -> ConnState.CLOSED
            "e" -> ConnState.FAILED
            else -> return null
        }
        val id = f[0].toLongOrNull()?.takeIf { it > 0 } ?: return null
        if (n.withIndex().any { (i, v) -> v < if (i == FIRST_BYTE) -1 else 0 }) return null
        return EngineConnection(
            id = id, network = network, inbound = f[2], source = f[3], target = f[4], domain = f[5], protocol = f[6], route = f[7],
            state = state, ageMillis = n[0], durationMillis = n[1], idleMillis = n[2], firstByteMillis = n[3],
            upBytes = n[4], downBytes = n[5], upChunks = n[6], downChunks = n[7],
            routeKind = routeKind(f[7]), inboundKind = inboundKind(f[2]),
        )
    }

    /** Смысл тега исходящего — по тегам компилятора ([XrayBackend]). */
    fun routeKind(tag: String): RouteKind = when (tag) {
        "" -> RouteKind.NONE
        XrayBackend.TAG_PROXY, "dppass:service-probe:0", "dppass:service-probe:1", "dppass:service-probe:2", "dppass:service-probe:3" -> RouteKind.PROXY
        XrayBackend.TAG_DIRECT, XrayBackend.TAG_DIRECT_SHARE, XrayBackend.TAG_DIRECT_SPLIT -> RouteKind.DIRECT
        XrayBackend.TAG_BLOCK -> RouteKind.BLOCK
        XrayBackend.TAG_DNS_OUT -> RouteKind.DNS
        else -> RouteKind.OTHER
    }

    fun inboundKind(tag: String): InboundKind = when {
        tag == XrayBackend.TAG_TUN_IN -> InboundKind.TUN
        tag == XrayBackend.TAG_LOCAL -> InboundKind.LOCAL
        tag.startsWith(XrayBackend.SHARE_TAG_PREFIX) -> InboundKind.SHARE
        else -> InboundKind.OTHER
    }

    /** Ответ сопоставления: статус 0 и байт 1 (попадает) или 0 (нет); отказ — как у [decode]. */
    fun decodeGeo(answer: ByteArray): GeoMatchResult = when (val r = decode(answer)) {
        is XrayResult.Failed -> r
        XrayResult.Ok -> when {
            answer.size == GEO_ANSWER && answer[1].toInt() == 1 -> GeoMatchResult.Answer(true)
            answer.size == GEO_ANSWER && answer[1].toInt() == 0 -> GeoMatchResult.Answer(false)
            else -> XrayResult.Failed(XrayFailureKind.CONTRACT, "ответ сопоставления не по договору: ${answer.size} байт")
        }
        XrayResult.Partial -> XrayResult.Failed(XrayFailureKind.CONTRACT, "ответ сопоставления со статусом неполной проверки")
    }

    /** Strict fixed-width success only. No raw target or error text. */
    fun decodeServiceProbe(answer: ByteArray, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? {
        if (answer.size != 9 || answer[0] != 0.toByte()) return null
        val buf = java.nio.ByteBuffer.wrap(answer)
        buf.get()
        val elapsed = buf.getInt()
        val bytes = buf.getInt()
        if (elapsed !in 1..timeoutMillis || bytes !in 1..maxBytes) return null
        return ServiceEndpointMeasurement(elapsed.toLong(), bytes)
    }

    /** Ответ пробы: исход, по 4 байта (старшим вперёд) время в мс и пришедшие байты, текст. */
    fun decodeProbe(answer: ByteArray): DnsProbeResult {
        if (answer.size < PROBE_HEADER) return DnsProbeResult(DnsProbeOutcome.CONTRACT, 0, 0, "короткий ответ пробы")
        val buf = java.nio.ByteBuffer.wrap(answer)
        val outcome = DnsProbeOutcome.of(buf.get().toInt())
        return DnsProbeResult(outcome, buf.getInt(), buf.getInt(), answer.decodeToString(PROBE_HEADER, answer.size))
    }

    /**
     * Ответ замера: исход, число пингов, по 4 байта их мкс, 8 байт пришедшего,
     * 4 байта мкс загрузки, 4 байта мкс до последнего байта, текст.
     */
    fun decodeSpeed(answer: ByteArray): SpeedProbeResult {
        val bad = SpeedProbeResult(DnsProbeOutcome.CONTRACT, emptyList(), 0, 0, "ответ замера не по договору: ${answer.size} байт")
        if (answer.size < 2) return bad
        val count = answer[1].toInt() and 0xff
        val header = 2 + count * 4 + 8 + 4 + 4
        if (answer.size < header) return bad
        val buf = java.nio.ByteBuffer.wrap(answer)
        val outcome = DnsProbeOutcome.of(buf.get().toInt())
        buf.get()
        val pings = List(count) { buf.getInt().toLong() and 0xffff_ffffL }
        val received = buf.getLong()
        val transfer = buf.getInt().toLong() and 0xffff_ffffL
        val last = buf.getInt().toLong() and 0xffff_ffffL
        return SpeedProbeResult(outcome, pings, received, transfer, answer.decodeToString(header, answer.size), last)
    }

    fun decode(answer: ByteArray): XrayResult {
        if (answer.isEmpty()) return XrayResult.Failed(XrayFailureKind.CONTRACT, "пустой ответ моста")
        val status = answer[0].toInt()
        val text = answer.decodeToString(1, answer.size)
        return when (status) {
            STATUS_OK -> XrayResult.Ok
            STATUS_PARTIAL -> XrayResult.Partial
            else -> XrayResult.Failed(XrayFailureKind.of(status) ?: XrayFailureKind.CONTRACT, text)
        }
    }

    /** Unknown or truncated acknowledgement cannot prove absence of ownership. */
    fun decodeLifecycle(answer: ByteArray): XrayResult {
        val status = answer.firstOrNull()?.toInt()
        if (status == null || (status != STATUS_OK && status != STATUS_PARTIAL && XrayFailureKind.of(status) == null) ||
            (status == STATUS_OK && answer.size != 1)
        ) {
            return XrayResult.Failed(XrayFailureKind.CLEANUP, "неизвестное подтверждение запуска или остановки ядра")
        }
        return decode(answer)
    }

    private const val STATUS_OK = 0
    private const val STATUS_PARTIAL = 5
    private const val PROBE_HEADER = 9
    private const val GEO_ANSWER = 2
    private const val CONN_VERSION = "v1"
    private const val CONN_FIELDS = 17

    /** С этого поля строки снимка — числа. */
    private const val NUMBERS_FROM = 9

    /** Номер числа «до первого байта» среди чисел строки: единственное, где бывает -1. */
    private const val FIRST_BYTE = 3
}

/** Мост через JNI: библиотека `libdppassxray.so` в этом процессе. */
class JniXrayRuntime private constructor() : XrayRuntime {
    override fun version(): String = XrayJni.nativeVersion().decodeToString()

    override fun validate(config: ByteArray): XrayResult = XrayJni.decode(XrayJni.nativeValidate(config))

    override fun start(config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?): XrayResult =
        XrayJni.decodeLifecycle(XrayJni.nativeStart(config, tunFd, tunMtu, protector))

    override fun startPersonalRelay(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: PersonalVpnRelaySocketProtector,
    ): XrayResult = try {
        XrayJni.decodeLifecycle(XrayJni.nativeStartPersonalRelay(config, tunFd, tunMtu, protector, protector.relayPort))
    } catch (_: UnsatisfiedLinkError) {
        XrayResult.Failed(XrayFailureKind.CONTRACT, "personal relay unavailable")
    }

    override fun startWithServiceAdmission(
        config: ByteArray, tunFd: Int, tunMtu: Int, protector: SocketProtector?, policy: ByteArray,
    ): XrayResult = try {
        XrayJni.decodeLifecycle(XrayJni.nativeStartWithServiceAdmission(config, tunFd, tunMtu, protector, policy))
    } catch (_: UnsatisfiedLinkError) {
        XrayResult.Failed(XrayFailureKind.CONTRACT, "initial service firewall unavailable")
    }

    /**
     * Internal experimental entry point. The platform supplies an absolute
     * path and SHA-256 from the trusted artifact manifest, not from IR.
     * The native bridge independently verifies the file before exec.
     */
    internal fun startV2FlyCandidate(
        config: V2FlyCandidateConfig,
        executable: String,
        digest: ByteArray,
        tunFd: Int,
        tunMtu: Int,
        protector: SocketProtector,
        initial: ByteArray?,
    ): XrayResult {
        val bridge = config.bridgePayloadForEngine().encodeToByteArray()
        val worker = config.workerPayloadForEngine().encodeToByteArray()
        return try {
            val path = executable.encodeToByteArray()
            val answer = if (initial == null) {
                XrayJni.nativeStartVerifiedWorker(bridge, worker, path, digest, tunFd, tunMtu, protector)
            } else {
                XrayJni.nativeStartVerifiedWorkerWithServiceAdmission(bridge, worker, path, digest, tunFd, tunMtu, protector, initial)
            }
            XrayJni.decodeLifecycle(answer)
        } finally {
            bridge.fill(0)
            worker.fill(0)
        }
    }

    override fun personalRunning(): Boolean = XrayJni.nativeRunning()

    override fun stop(): XrayResult = XrayJni.decodeLifecycle(XrayJni.nativeStop())

    override fun traffic(): TrafficStats? = XrayJni.nativeTraffic()?.let { TrafficStats(uplinkBytes = it[0], downlinkBytes = it[1]) }

    override fun probeDns(target: String, timeoutMillis: Int): DnsProbeResult =
        XrayJni.decodeProbe(XrayJni.nativeProbeDns(target.encodeToByteArray(), timeoutMillis))

    override fun captureDnsProbe(): SessionDnsProbe? {
        val generation = XrayJni.nativeDnsGeneration().takeIf { it > 0 } ?: return null
        return SessionDnsProbe { target, timeout ->
            XrayJni.decodeProbe(XrayJni.nativeSessionDns(generation, target.encodeToByteArray(), timeout))
        }
    }

    override fun serviceProbeToken(): Long = try {
        XrayJni.nativeServiceProbeToken().coerceAtLeast(0)
    } catch (_: UnsatisfiedLinkError) {
        0
    }

    override fun measureServiceEndpoint(token: Long, host: String, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? = try {
        XrayJni.decodeServiceProbe(XrayJni.nativeServiceProbe(token, host.encodeToByteArray(), maxBytes, timeoutMillis), maxBytes, timeoutMillis)
    } catch (_: UnsatisfiedLinkError) {
        null
    }

    override fun setServiceRoute(token: Long, host: String, slot: Int, ttlMillis: Int): Boolean = try {
        XrayJni.decode(XrayJni.nativeSetServiceRoute(token, host.encodeToByteArray(), slot, ttlMillis)) == XrayResult.Ok
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    override fun clearServiceRoutes(token: Long): Boolean = try {
        XrayJni.decode(XrayJni.nativeClearServiceRoutes(token)) == XrayResult.Ok
    } catch (_: UnsatisfiedLinkError) {
        false
    }

    override fun measureServiceCandidate(token: Long, slot: Int, host: String, maxBytes: Int, timeoutMillis: Int): ServiceEndpointMeasurement? = try {
        XrayJni.decodeServiceProbe(XrayJni.nativeServiceCandidateProbe(token, slot, host.encodeToByteArray(), maxBytes, timeoutMillis), maxBytes, timeoutMillis)
    } catch (_: UnsatisfiedLinkError) {
        null
    }

    override fun speedTest(target: String, pings: Int, maxBytes: Long, maxTimeMillis: Int, timeoutMillis: Int): SpeedProbeResult =
        XrayJni.decodeSpeed(XrayJni.nativeSpeedTest(target.encodeToByteArray(), pings, maxBytes, maxTimeMillis, timeoutMillis))

    override fun geoMatch(kind: GeoKind, code: String, value: ByteArray): GeoMatchResult =
        XrayJni.decodeGeo(XrayJni.nativeGeoMatch(kind.code, code.encodeToByteArray(), value))

    override fun setConnectionTracking(on: Boolean): Unit = XrayJni.nativeConnTracking(on)

    override fun connections(): EngineConnections = XrayJni.decodeConnections(XrayJni.nativeConnections())

    override fun setServiceAdmission(policy: ByteArray): XrayResult = try {
        XrayJni.decodeLifecycle(XrayJni.nativeSetServiceAdmission(policy))
    } catch (_: UnsatisfiedLinkError) {
        XrayResult.Failed(XrayFailureKind.CONTRACT, "service firewall unavailable")
    }

    override fun desyncStats(): DesyncCounters = XrayJni.nativeDesyncStats()?.let { DesyncCounters(it[0], it[1]) } ?: DesyncCounters(0, 0)

    override fun zapret2Stages(): Zapret2Stages? = Zapret2Stages.fromWire(XrayJni.nativeZapret2Stages())

    companion object {
        const val LIBRARY: String = "dppassxray"

        /** Separate dashboard counters; does not change provider usage accounting. */
        fun displayTraffic(): TrafficStats? = XrayJni.nativeDisplayTraffic()?.takeIf { it.size == 2 }?.let {
            TrafficStats(uplinkBytes = it[0], downlinkBytes = it[1])
        }

        /** Passive mean TCP RTT and RTTVAR in microseconds; negative means unavailable. */
        fun passiveQuality(): LongArray? = XrayJni.nativePassiveQuality()?.takeIf { it.size == 2 && it[0] > 0 && it[1] >= 0 }

        /**
         * Select Alpine as one strategy authority after its daemon is ready.
         * Android still owns VpnService and protected sockets. No raw traffic
         * leaves the app: the socket is under the app's private data directory.
         */
        fun configureZapret2Planner(socketPath: String?): XrayResult =
            XrayJni.decode(XrayJni.nativeSetZapret2Planner(socketPath.orEmpty().encodeToByteArray()))

        /** Fixed google.com destination; never changes the active VPN profile. */
        fun probeZapret2Google(strategy: String, targetID: String, timeoutMillis: Int): Zapret2GoogleProbe =
            Zapret2GoogleProbe.fromWire(XrayJni.nativeProbeZapret2Google(strategy.encodeToByteArray(), targetID.encodeToByteArray(), timeoutMillis))

        /** Snapshot for an optional one-button report; no destination metadata. */
        fun snapshotZapret2Stages(): Zapret2Stages? =
            Zapret2Stages.fromWire(XrayJni.nativeZapret2Stages())

        /** Read-only synthetic IDs and transport observation counts. */
        fun snapshotLocalAuto(): ByteArray = XrayJni.nativeLocalAutoStatus()

        /** Update selected domain overrides without reconnecting active TCP sessions. */
        fun configureZapret2AdaptiveHosts(hostsText: String): XrayResult =
            XrayJni.decode(XrayJni.nativeSetZapret2AdaptiveHosts(hostsText.encodeToByteArray()))

        /** Optional locally generated model; weights are never bundled or downloaded. */
        fun configureZapret2NeuralModel(model: ByteArray): XrayResult =
            XrayJni.decode(XrayJni.nativeSetZapret2NeuralModel(model))

        /** Update live contextual MLP only with independently validated DPTS proof. */
        fun dptsGeneration(): Long = XrayJni.nativeDPTSGeneration()

        fun trainZapret2NeuralFromDPTS(network: String, methods: List<String>, generation: Long): XrayResult =
            XrayJni.decode(XrayJni.nativeTrainZapret2NeuralFromDPTS(network.encodeToByteArray(), methods.joinToString(",").encodeToByteArray(), generation))

        /** Only changed numeric weights, no hostnames/traffic, from the local Go model. */
        fun snapshotZapret2NeuralModel(): ByteArray? =
            XrayJni.nativeSnapshotZapret2NeuralModel().takeIf { it.isNotEmpty() }

        /** Commit the exported model version only after the file write succeeds. */
        fun acknowledgeZapret2NeuralModel(snapshot: ByteArray): XrayResult =
            XrayJni.decode(XrayJni.nativeAckZapret2NeuralModel(snapshot))

        /** Stateless batch. Empty means no eligible delivery or explicit first-reply timeout evidence. */
        fun trainRootSocketModel(model: ByteArray, network: String, batch: ByteArray): ByteArray {
            val answer = XrayJni.nativeTrainRootSocketModel(model, network.encodeToByteArray(), batch)
            check(answer.isNotEmpty() && answer[0] == 0.toByte()) { "ROOT Socket: пакет обучения отклонён" }
            return answer.copyOfRange(1, answer.size)
        }

        /** Two preference bits per network, in OTHER/MOBILE/WIFI order. */
        fun rankRootSocketModel(model: ByteArray): Int =
            XrayJni.nativeRankRootSocketModel(model).also {
                check(it in 0..63) { "ROOT Socket: снимок ранжирования отклонён" }
            }

        fun configureZapret2NeuralNetwork(network: String): XrayResult =
            XrayJni.decode(XrayJni.nativeSetZapret2NeuralNetwork(network.encodeToByteArray()))

        /**
         * Загрузка библиотеки, сверка версии ядра и каталог геоданных.
         * [loadLibrary] — на Android `System.loadLibrary(LIBRARY)`, на хосте
         * `System.load(путь)`. Любой отказ — `BACKEND_NOT_AVAILABLE`: ядро
         * другой версии не используется, компилятор пишет для одной (D-18).
         */
        fun load(loadLibrary: () -> Unit, assetDir: String): Outcome<XrayRuntime> {
            val version = try {
                loadLibrary()
                XrayJni.nativeVersion().decodeToString()
            } catch (e: UnsatisfiedLinkError) {
                return Outcome.failure(Diagnostic.fromThrowable(DiagCode.BACKEND_NOT_AVAILABLE, "библиотека ядра не загружена", e))
            } catch (e: SecurityException) {
                return Outcome.failure(Diagnostic.fromThrowable(DiagCode.BACKEND_NOT_AVAILABLE, "загрузка библиотеки ядра запрещена", e))
            }
            if (version != XrayBackend.VERSION) {
                return Outcome.failure(
                    DiagCode.BACKEND_NOT_AVAILABLE,
                    "в библиотеке ядра Xray $version, а компилятор пишет для ${XrayBackend.VERSION} (D-18)",
                )
            }
            return when (val r = XrayJni.decode(XrayJni.nativeSetAssetDir(assetDir.encodeToByteArray()))) {
                is XrayResult.Failed -> Outcome.failure(
                    Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "ядру не задан каталог геоданных").withCause(r.cause(DiagCode.BACKEND_NOT_AVAILABLE)),
                )
                else -> Outcome.Success(JniXrayRuntime())
            }
        }
    }
}

/** Предел текста ядра в диагностике: длиннее — обрезается (отчёт не раздувается чужим текстом). */
internal const val CORE_TEXT_LIMIT: Int = 2000

/**
 * Отказ моста как причина диагностики (D-22): текст ядра — в
 * [ErrorSummary] после [Redactor], а не в сообщении.
 */
internal fun XrayResult.Failed.cause(code: DiagCode, redactor: Redactor = Redactor()): Diagnostic =
    Diagnostic(
        code = code,
        message = "ядро Xray: ${kind.name.lowercase()}",
        error = ErrorSummary("xray", redactor.redact(text.take(CORE_TEXT_LIMIT))),
    )
