package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ProtocolKind
import com.dpsmpx.dppass.config.SecurityKind
import com.dpsmpx.dppass.config.ShadowsocksKeys
import com.dpsmpx.dppass.config.TransportKind
import com.dpsmpx.dppass.config.VlessFlow
import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.HostAddress
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.RouteDecision
import com.dpsmpx.dppass.routing.RouteEvaluator
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.RoutingPolicy
import com.dpsmpx.dppass.routing.SplitSites

/** Возможности, которые бывают не у каждого ядра. */
enum class EngineFeature {
    /** Ядро само знает приложение-владельца соединения (правила с apps внутри ядра). */
    APP_RULES_IN_ENGINE,

    /** IP-правила к домену после резолва (DomainResolution.IF_NO_DOMAIN_MATCH). */
    DOMAIN_RESOLUTION_IF_NO_MATCH,
    DNS_DOH,
    DNS_DOT,
    DNS_RULES,
    GEOSITE,
    GEOIP,

    /** Ядро принимает fd TUN от платформы. */
    TUN_FD,

    /** Ядро различает сеть устройства (условие network в правилах). */
    NETWORK_CONDITION,

    /** Мост может использовать библиотеку Hysteria 2 как исходящий транспорт (D-134). */
    HYSTERIA2_UPSTREAM,

    /** Клиент Hysteria 2 умеет менять ALPN и отпечаток TLS соответственно. */
    HYSTERIA2_CUSTOM_ALPN,
    HYSTERIA2_TLS_FINGERPRINT,
}

/**
 * Матрица возможностей одного ядра одной версии (D-04, D-18).
 *
 * Смена версии ядра — это смена матрицы: разница матриц
 * (`capabilityDiff`) — обязательная часть обзора обновления.
 */
data class EngineCapabilities(
    val backendId: String,
    val backendVersion: String,
    val protocols: Set<ProtocolKind>,
    val transports: Set<TransportKind>,
    val securities: Set<SecurityKind>,
    val flows: Set<VlessFlow>,
    val features: Set<EngineFeature>,
)

data class CapabilityDiff(val added: Set<String>, val removed: Set<String>) {
    val isEmpty: Boolean get() = added.isEmpty() && removed.isEmpty()
}

fun capabilityDiff(old: EngineCapabilities, new: EngineCapabilities): CapabilityDiff {
    fun flat(c: EngineCapabilities): Set<String> =
        c.protocols.map { "protocol:$it" }.toSet() + c.transports.map { "transport:$it" } +
            c.securities.map { "security:$it" } + c.flows.map { "flow:$it" } + c.features.map { "feature:$it" }
    val a = flat(old)
    val b = flat(new)
    return CapabilityDiff(added = b - a, removed = a - b)
}

/**
 * Скомпилированная конфигурация конкретного ядра. Содержимое — с
 * секретами, поэтому `toString()` его не показывает; контрольная сумма
 * — для журнала и истории активаций.
 */
class CompiledConfig(
    val backendId: String,
    val backendVersion: String,
    val profileId: ProfileId,
    private val payload: String,
    val checksum: String,
    /** Explicitly compiled probe-only alternatives; never part of ordinary routing. */
    val serviceProbeCandidates: List<CompiledServiceCandidate> = emptyList(),
) {
    /** Только для передачи ядру и для тестов компилятора. */
    fun payloadForEngine(): String = payload

    override fun toString(): String = "CompiledConfig($backendId $backendVersion, profile=$profileId, sha256=${checksum.take(12)})"
}

/** Identifies the isolated outbound, not an endpoint or credential. */
data class CompiledServiceCandidate(val profileId: ProfileId, val tag: String, val checksum: String)

/**
 * Что именно компилировать: какой профиль активен, есть ли TUN,
 * раздаётся ли туннель другим устройствам ([share], D-51), разбивать ли
 * TLS ClientHello к серверу на части ([splitClientHello], D-68: выбор
 * пользователя, по умолчанию — нет), какие сайты вести напрямую с
 * разбиением ([splitSites], D-72: список пользователя, по умолчанию пуст)
 * и есть ли локальный прокси для подключения без VPN ([local], D-95:
 * только без TUN). [systemTun] — TUN, который создаёт само ядро (Windows,
 * D-97): только с [withTun]; без него TUN даёт платформа (fd, D-25).
 * [desync] — приём эксперимента к началу соединения с сервером (D-116):
 * только попытки замера А/Б, обычное подключение его не задаёт.
 */
data class CompilePlan(
    val profileId: ProfileId,
    val withTun: Boolean,
    val share: ShareSpec? = null,
    val splitClientHello: Boolean = false,
    val splitSites: SplitSites = SplitSites.NONE,
    val local: LocalProxySpec? = null,
    val systemTun: SystemTun? = null,
    val desync: DesyncTrick? = null,
    /** Explicit opt-in; default compilation never installs alternatives. */
    val serviceProbeCandidates: List<ProfileId> = emptyList(),
)

/**
 * Приём эксперимента к первому ClientHello соединения с сервером (D-116,
 * `docs/research/FAKE_PACKETS.md`, вариант «а»): только для замера А/Б.
 */
sealed interface DesyncTrick {
    /** Для журнала замера: вид и TTL, без адресов. */
    val label: String

    /** Per-destination adaptive choice on new TCP ClientHello connections. */
    data object Auto : DesyncTrick {
        override val label: String = "auto"
    }

    /** Перестановка: начало до середины имени — с TTL 1, остальное — как обычно; начало повторит ядро ОС. */
    data object Disorder : DesyncTrick {
        override val label: String = "disorder"
    }

    /** Разделить TLS SNI или HTTP Host на два отдельных TCP отправления без поддельных пакетов. */
    data object Split : DesyncTrick {
        override val label: String = "split"
    }

    /** TLS ClientHello: отделить самый первый байт, без требования видимого SNI (ECH/частичная инспекция). */
    data object SplitFirst : DesyncTrick {
        override val label: String = "split-1"
    }

    /** Experimental: two TLS handshake records sent in separate TCP writes; no fake data. */
    data object TLSRecordSplit : DesyncTrick {
        override val label: String = "tlsrec-split"
    }

    /** Подделка: начало с подложным именем и TTL [ttl], затем те же номера — настоящие байты. */
    data class Fake(val ttl: Int) : DesyncTrick {
        init {
            require(ttl in MIN_TTL..MAX_TTL) { "TTL подделки — $MIN_TTL…$MAX_TTL" }
        }

        override val label: String = "fake-$ttl"
    }

    companion object {
        /** Пределы TTL подделки — как у моста (`tools/xray/bridge/desync.go`). */
        const val MIN_TTL: Int = 1
        const val MAX_TTL: Int = 64
    }
}

/** Сколько соединений эксперимента получили приём (D-116) и сколько ушли как есть — с запуска процесса. */
data class DesyncCounters(val applied: Long, val skipped: Long)

/**
 * TUN, который создаёт и настраивает само ядро (Windows, D-97): адаптер
 * Wintun, его адреса, маршруты и DNS ставит вход TUN Xray, у платформы
 * нет ни fd, ни защитника сокетов — сокеты ядра вход TUN привязывает к
 * физическому интерфейсу. Строит платформа из `TunnelSpec`
 * (`docs/research/WINDOWS_SHELL.md`, §2).
 */
data class SystemTun(
    /** Адреса адаптера — адрес хоста с длиной префикса, а не номер сети. */
    val addresses: List<HostAddress>,
    /** Маршруты в TUN. Исключающих маршрутов нет: исключённое выпадает дополнением. */
    val routes: List<Cidr>,
    /** DNS адаптера — внутренний адрес, запросы к которому перехватывает ядро. */
    val dns: List<IpAddress>,
    /**
     * Интерфейс (псевдоним Windows) для сокетов ядра; null — выбирает ядро по
     * маршрутам. Через устройство раздачи (D-102) — сеть, где оно ответило:
     * ядро по маршрутам взяло бы Wi-Fi, а телефон мог ответить по USB.
     */
    val outboundsInterface: String? = null,
) {
    init {
        require(addresses.isNotEmpty() && routes.isNotEmpty() && dns.isNotEmpty()) { "у TUN ядра нет адреса, маршрута или DNS" }
        require(outboundsInterface == null || (outboundsInterface.isNotBlank() && outboundsInterface.none { it.isISOControl() })) {
            "интерфейс сокетов ядра пуст или с управляющими знаками"
        }
        // Фильтр WFP «dns» пускает запросы к DNS адаптера только через TUN: адрес вне
        // его адресов и маршрутов был бы просто закрыт (WINDOWS_SHELL.md, §2.3).
        require(dns.all { ip -> routes.any { ip in it } }) { "DNS TUN ядра вне его маршрутов" }
    }
}

/**
 * Подключение без VPN (D-95): вход SOCKS5 (он же HTTP-прокси) с логином и
 * паролем — только на `127.0.0.1` и только без TUN. Приложения устройства,
 * которым пользователь указал адрес и пароль, ходят через него; остальные —
 * мимо DPpass, как без него. Вход без пароля был бы доступен любому
 * приложению устройства (T11).
 */
data class LocalProxySpec(val port: Int, val user: Secret, val password: Secret) {
    init {
        require(port in ShareSpec.MIN_PORT..ShareSpec.MAX_PORT) { "порт локального прокси вне ${ShareSpec.MIN_PORT}..${ShareSpec.MAX_PORT}" }
        require(user.reveal().isNotEmpty() && password.reveal().isNotEmpty()) { "локальный прокси — только с логином и паролем (T11)" }
    }

    companion object {
        /** Адрес входа: только loopback IPv4 — с других устройств и из сети его не видно. */
        const val ADDRESS: String = "127.0.0.1"
    }
}

/**
 * Без сервера (D-73): только прямые выходы. Сайты [splitSites] — с
 * разбиением начала TLS, UDP 443 к ним закрыт; остальное — напрямую или,
 * если [splitRest], тоже с разбиением. Имена — по [dns] (DoH напрямую или
 * системный резолвер); у сервера DNS нет маршрута через туннель.
 */
data class ServerlessPlan(
    val dns: DnsPolicy,
    val splitSites: SplitSites,
    val splitRest: Boolean,
    val withTun: Boolean = true,
    /** TUN, который создаёт ядро (Windows, D-97); как у [CompilePlan.systemTun]. */
    val systemTun: SystemTun? = null,
    /** Локальные экспериментальные TCP-приёмы, без соединения с внешним сервером. */
    val desync: DesyncTrick? = null,
    /** Только локальный Android VPN: блокировать UDP 443, чтобы клиент попробовал TCP/TLS. */
    val forceQuicTcp: Boolean = false,
    /** Локальный Android VPN: без распознанного домена направлять TCP 443 через DPI-dialer. */
    val catchAllHttps: Boolean = false,
    /** App-owned original ByeDPI SOCKS listener, always on loopback. */
    val byeDpiPort: Int? = null,
    val byeDpiToken: String? = null,
) {
    companion object {
        /** Сеанс без сервера в `CompiledConfig.profileId`: не профиль документа — в id профиля нет двоеточий. */
        val PROFILE_ID: ProfileId = ProfileId("dppass:serverless")
    }
}

/**
 * Раздача туннеля другим устройствам (D-51): вход прокси с логином и
 * паролем — только на адресах [endpoints] (частные IPv4 интерфейсов
 * раздачи: точка доступа, USB- и Bluetooth-модем), на порту [port].
 * Пускать — только клиентов из подсетей раздачи и не с адресов самого
 * телефона: так прокси не достаётся приложениям телефона.
 *
 * [guests] — свои входы сопряжённых устройств (D-56): у каждого — свой
 * логин, чтобы доверие можно было отозвать у одного. Логины не
 * повторяются: ядро держит входы по логину, и повтор молча заменил бы
 * один пароль другим (D-05).
 */
data class ShareSpec(
    val endpoints: List<Endpoint>,
    val port: Int,
    val user: Secret,
    val password: Secret,
    val guests: List<Account> = emptyList(),
) {
    init {
        require(endpoints.isNotEmpty()) { "раздача без адресов" }
        require(endpoints.map { it.address }.distinct().size == endpoints.size) { "адрес раздачи повторяется" }
        require(port in MIN_PORT..MAX_PORT) { "порт раздачи вне $MIN_PORT..$MAX_PORT" }
        require(validKeys(user, password, guests.map { it.password })) { "раздача требует разных ключей SS2022 длиной 32 байта" }
        require((listOf(user) + guests.map { it.user }).distinct().size == guests.size + 1) { "логин входа раздачи повторяется" }
    }

    /** Все входы: основной и сопряжённых устройств. */
    val accounts: List<Account> get() = listOf(Account(user, password)) + guests

    data class Account(val user: Secret, val password: Secret)

    /**
     * Адрес телефона на интерфейсе раздачи и длина префикса его подсети:
     * клиенты раздачи приходят из этой подсети. Подсеть — целиком внутри
     * частных адресов (RFC 1918), иначе «клиентом раздачи» оказался бы
     * кто угодно из интернета.
     */
    data class Endpoint(val address: IpAddress, val prefix: Int) {
        init {
            require(isPrivateV4(address)) { "раздача только на частных IPv4-адресах" }
            require(prefix <= MAX_PREFIX && PRIVATE_V4.any { subnet.isWithin(it) }) { "подсеть раздачи не внутри частных адресов" }
        }

        val subnet: Cidr get() = Cidr.of(address, prefix)

        override fun toString(): String = "$address/$prefix"

        companion object {
            /** Адрес интерфейса, годный для раздачи (те же условия, что у конструктора), — или null. */
            fun ofOrNull(address: IpAddress, prefix: Int): Endpoint? {
                if (!isPrivateV4(address) || prefix !in 0..MAX_PREFIX) return null
                return if (PRIVATE_V4.any { Cidr.of(address, prefix).isWithin(it) }) Endpoint(address, prefix) else null
            }
        }
    }

    companion object {
        /** D-217. Разные написания Base64 могут обозначать один и тот же ключ доступа. */
        fun validKeys(server: Secret, primary: Secret, guests: List<Secret>): Boolean {
            val seen = HashSet<String>()
            return (listOf(server, primary) + guests).all { key ->
                val value = key.reveal()
                ShadowsocksKeys.valid(value) && seen.add(ShadowsocksKeys.canonical(value))
            }
        }

        const val MIN_PORT: Int = 1024
        const val MAX_PORT: Int = 65535

        /** Длиннее /30 — в подсети нет места для клиентов. */
        const val MAX_PREFIX: Int = 30

        /** RFC 1918: 10/8, 172.16/12, 192.168/16 — адреса, которые не видны из интернета. */
        val PRIVATE_V4: List<Cidr> = Cidr.PRIVATE_V4

        fun isPrivateV4(ip: IpAddress): Boolean = Cidr.isPrivateV4(ip)
    }
}

/**
 * IR → конфигурация ядра. Обязан сохранить смысл IR или отказать с
 * диагностикой; приблизительная замена допустима только как явный
 * SEMANTIC_FALLBACK в находках (D-05).
 */
interface BackendCompiler {
    val capabilities: EngineCapabilities

    /**
     * Список «Напрямую с разбиением» (D-72) — против того, что знает ядро
     * (коды geosite набора геоданных, D-27): до сохранения в настройках, а
     * не отказом подключения. Без ядра — ничего не проверяется.
     */
    fun checkSplitSites(sites: SplitSites): List<Diagnostic> = emptyList()

    /**
     * Коды geosite и geoip (свои списки, D-93) — против набора геоданных
     * ядра (D-27): запись с кодом, которого нет, — до сохранения, а не
     * отказом подключения. Без ядра — ничего не проверяется.
     */
    fun checkGeoCodes(geoSites: List<String>, geoIps: List<String>, path: String): List<Diagnostic> = emptyList()

    fun compile(ir: ConfigIr, plan: CompilePlan): Outcome<CompiledConfig>

    /** Select only lazy, supported candidates from the existing eligible plan. */
    fun eligibleServiceProbeCandidates(ir: ConfigIr, eligible: List<ProfileId>): List<ProfileId> = emptyList()

    /** Конфигурация без сервера (D-73); ядро, которое так не умеет, — отказ, а не подмена (D-05). */
    fun compileServerless(plan: ServerlessPlan): Outcome<CompiledConfig> =
        Outcome.failure(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "${capabilities.backendId}: режима без сервера нет")
}

/**
 * Держит собственный сокет ядра вне TUN — на Android `VpnService.protect`
 * (D-25). Ложь — сокет не защищён; ядро тогда его не использует.
 * Вызывается из потоков ядра, параллельно.
 */
fun interface SocketProtector {
    fun protect(socketFd: Int): Boolean
}

/** Explicit experimental owner, never selected by a subscription.
 * Callbacks run on native threads: no blocking network I/O or engine reentry.
 */
interface PersonalVpnRelaySocketProtector : SocketProtector {
    val relayPort: Int
    fun relaySocketBound(sourcePort: Int): Boolean
}

/**
 * Вход TUN для ядра: fd от платформы, MTU и защитник сокетов ядра от
 * петли через этот же TUN. Домен про fd больше ничего не знает; fd
 * принадлежит платформе и закрывается ею после остановки ядра.
 */
data class TunInput(val fd: Int, val mtu: Int, val protector: SocketProtector)

enum class EngineState { STOPPED, STARTING, RUNNING, STOPPING, FAILED }

data class TrafficStats(val uplinkBytes: Long, val downlinkBytes: Long)

/** Сеть соединения ядра (D-106). */
enum class ConnNetwork { TCP, UDP }

/** Состояние соединения в учёте ядра (D-106). */
enum class ConnState {
    OPEN,

    /** Закрыто штатно. */
    CLOSED,

    /** Прервано: исходящий не открылся или оборвался. */
    FAILED,
}

/** Куда ядро ведёт соединение (D-106) — смысл тега исходящего, который знает только бэкенд. */
enum class RouteKind {
    /** Через сервер профиля. */
    PROXY,

    /** Напрямую, мимо сервера (в том числе с разбиением ClientHello). */
    DIRECT,

    /** Закрыто правилом. */
    BLOCK,

    /** Запрос DNS ядру. */
    DNS,

    /** Исходящий ещё не выбран. */
    NONE,

    /** Иной исходящий. */
    OTHER,
}

/** Откуда соединение пришло в ядро (D-106). */
enum class InboundKind {
    /** Из TUN: приложения устройства через VPN. */
    TUN,

    /** Локальный прокси подключения без VPN (D-95). */
    LOCAL,

    /** Вход раздачи — другое устройство (D-51). */
    SHARE,

    OTHER,
}

/**
 * Соединение, которое ведёт ядро (D-106), — строка снимка учёта.
 * [target] — куда ядро соединяется (`адрес:порт`; у входов прокси может
 * быть имя); [domain] — имя сайта после распознавания, пусто — имени нет;
 * [protocol] — что распознало ядро (`tls`, `http`, `quic`…), пусто — не
 * распознано; [route] — тег исходящего, пусто — ещё не выбран; его смысл —
 * [routeKind], смысл входа [inbound] — [inboundKind].
 * [firstByteMillis] — от начала до первого байта ответа, -1 — ответа не
 * было. Порции ([upChunks], [downChunks]) — буферы данных, которые ядро
 * передаёт за раз, а не IP-пакеты: пакетов ядро не видит.
 */
data class EngineConnection(
    val id: Long,
    val network: ConnNetwork,
    val inbound: String,
    val source: String,
    val target: String,
    val domain: String,
    val protocol: String,
    val route: String,
    val state: ConnState,
    val ageMillis: Long,
    val durationMillis: Long,
    val idleMillis: Long,
    val firstByteMillis: Long,
    val upBytes: Long,
    val downBytes: Long,
    val upChunks: Long,
    val downChunks: Long,
    val routeKind: RouteKind = RouteKind.OTHER,
    val inboundKind: InboundKind = InboundKind.OTHER,
)

/**
 * Снимок учёта соединений ядра (D-106): открытые и закрытые за последние
 * пять минут, новые первыми. [enabled] — учёт включён; [skipped] — сколько
 * соединений не учтено (открытых больше предела моста); [malformed] —
 * строк не по договору моста (ошибка сборки: показывается, а не теряется
 * молча, D-05).
 */
data class EngineConnections(val enabled: Boolean, val skipped: Long, val connections: List<EngineConnection>, val malformed: Int = 0)

/** Запущенное ядро. */
interface EngineSession {
    val compiled: CompiledConfig

    fun state(): EngineState

    fun stats(): TrafficStats

    suspend fun stop()
}

/** Explicit personal-client start: report exact cleanup ownership even when
 * native startup is only partially confirmed. Ordinary starts are unchanged. */
interface PersonalVpnOwnedStarter {
    suspend fun startPersonal(config: CompiledConfig, tun: TunInput, onOwned: (EngineSession) -> Unit): Outcome<EngineSession>
}

/** Evidence from the exact personal session, not a generic start error. */
interface PersonalVpnCleanupEvidence {
    val requiresProcessRestart: Boolean
}

/**
 * Граница ядра (D-04). Реализации: Xray (`xray.XrayProxyEngine`, D-25) и
 * фиктивная [mock] — второй бэкенд в тестах. Домен не знает, какая из
 * них работает.
 */
interface ProxyEngine {
    val capabilities: EngineCapabilities

    /** Проверка конфигурации самим ядром без запуска (у Xray — `-test`). */
    suspend fun validate(config: CompiledConfig): Outcome<Unit>

    suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession>

    /**
     * Объяснение решения маршрутизации (D-09): [RouteEvaluator] на
     * геоданных этого ядра (D-27), чтобы объяснение не расходилось с тем,
     * что ядро делает с трафиком. Отказ — геоданные не ответили: решение с
     * geosite или geoip тогда не объясняется, а не подменяется ответом «не
     * сработало» (D-05). Блокирует поток: ядро может читать файлы набора.
     *
     * По умолчанию геоданных у ядра нет ([com.dpsmpx.dppass.routing.GeoResolver.None]) —
     * так у фиктивного ядра.
     */
    fun explain(policy: RoutingPolicy, query: RouteQuery): Outcome<RouteDecision> =
        Outcome.Success(RouteEvaluator(policy).decide(query))

    /**
     * Учёт соединений (D-106): включить или выключить; выключение стирает
     * учтённое. Учёт — у ядра процесса, а не у сессии: недавние соединения
     * прошлой сессии остаются видны. По умолчанию ядро учёта не умеет —
     * ничего не делает (так у фиктивного ядра).
     */
    fun setConnectionTracking(on: Boolean) {}

    /** Счётчики эксперимента с началом соединения (D-116); null — ядро их не ведёт. */
    fun desyncCounters(): DesyncCounters? = null

    /** Обезличенные стадии экспериментальных TCP/QUIC соединений; без DNS/HTTPS. */
    fun zapret2Stages(): Zapret2Stages? = null

    /** Снимок учёта соединений (D-106); null — ядро учёта не умеет или не загружено. */
    fun connections(): EngineConnections? = null
}
