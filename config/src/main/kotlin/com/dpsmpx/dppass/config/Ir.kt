package com.dpsmpx.dppass.config

import com.dpsmpx.dppass.core.Endpoint
import com.dpsmpx.dppass.core.PortRange
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.RoutingPolicy

/**
 * Нормализованная модель конфигурации DPpass (Config IR, D-05).
 *
 * Не знает ни одного ядра: в ней нет полей Xray или sing-box, только
 * смысл. Из неё компиляторы ядер строят свои конфигурации; интерфейс
 * пользователя работает с ней (или с документом), но никогда — с JSON
 * ядра. Все секреты — [Secret].
 */
data class ConfigIr(
    val name: String?,
    val profiles: List<ServerProfile>,
    val routing: RoutingPolicy,
    val dns: DnsPolicy,
) {
    fun profile(id: ProfileId): ServerProfile? = profiles.firstOrNull { it.id == id }
}

data class ServerProfile(
    val id: ProfileId,
    val name: String,
    val endpoint: Endpoint,
    val protocol: ProtocolSpec,
    val transport: TransportSpec,
    val security: SecuritySpec,
    val hints: CandidateHints = CandidateHints(),
)

/**
 * Подсказки для политики подключения: приоритет и в каких сетях
 * кандидат осмыслен. [reachableUnderAllowlist] — пользователь или
 * поставщик утверждает, что точка входа доступна из сети в режиме
 * белого списка (например, узел внутри страны); DPpass этого не
 * проверяет заранее и не обещает (D-13).
 */
data class CandidateHints(
    val priority: Int = 0,
    val reachableUnderAllowlist: Boolean = false,
)

enum class ProtocolKind { VLESS, TROJAN, SHADOWSOCKS, HYSTERIA2, SOCKS, VMESS, HTTPS_PROXY, WIREGUARD, SOCKS5, HTTP_PROXY, SOCKS4, SOCKS4A }

enum class PlainProxyKind(val wire: String, val protocol: ProtocolKind) {
    SOCKS5("socks5", ProtocolKind.SOCKS5),
    HTTP_CONNECT("http-proxy", ProtocolKind.HTTP_PROXY),
    SOCKS4("socks4", ProtocolKind.SOCKS4),
    SOCKS4A("socks4a", ProtocolKind.SOCKS4A),
    ;

    val legacySocks: Boolean get() = this == SOCKS4 || this == SOCKS4A
}

/** VMess AEAD only; no legacy alterId or plaintext payload modes. */
enum class VmessCipher(val wire: String) { AUTO("auto"), AES_128_GCM("aes-128-gcm"), CHACHA20_POLY1305("chacha20-poly1305") }

sealed interface ProtocolSpec {
    val kind: ProtocolKind

    data class Vless(val id: Secret, val flow: VlessFlow = VlessFlow.NONE) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.VLESS
    }

    data class Vmess(val id: Secret, val cipher: VmessCipher = VmessCipher.AUTO) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.VMESS
    }

    /** Authenticated HTTP CONNECT over verified TLS. TCP destinations only. */
    data class HttpsProxy(val user: Secret, val password: Secret) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.HTTPS_PROXY
    }

    /** Внешний прокси поверх открытого TCP (D-137). */
    data class PlainProxy(val variant: PlainProxyKind, val user: Secret? = null, val password: Secret? = null) : ProtocolSpec {
        override val kind: ProtocolKind get() = variant.protocol
    }

    /** Single peer, full routes for the configured IP families; encryption is native. */
    data class WireGuard(
        val privateKey: Secret,
        val publicKey: Secret,
        val presharedKey: Secret? = null,
        val addresses: List<String>,
        val allowedIps: List<String>,
        val mtu: Int = 1420,
        val keepalive: Int = 0,
        val remoteDns: List<String> = emptyList(),
    ) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.WIREGUARD
    }

    data class Trojan(val password: Secret) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.TROJAN
    }

    data class Shadowsocks(val method: ShadowsocksMethod, val password: Secret) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.SHADOWSOCKS
    }

    /**
     * [congestion] — управление перегрузкой QUIC (формат 2, D-37); null — по
     * умолчанию ядра. [quic] — прочие параметры QUIC, [hop] — перескок портов
     * (формат 3, D-107); null — нет.
     */
    data class Hysteria2(
        val password: Secret,
        val obfsPassword: Secret? = null,
        val congestion: Hysteria2Congestion? = null,
        val quic: Hysteria2Quic? = null,
        val hop: Hysteria2Hop? = null,
        val backend: Hysteria2Backend = Hysteria2Backend.XRAY,
    ) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.HYSTERIA2
    }

    /**
     * SOCKS5 с логином и паролем — только к устройству раздачи в своей сети
     * (D-55): ко входу раздачи другого DPpass (D-51). Логин, пароль и трафик
     * идут открыто по каналу раздачи, поэтому адрес — только частный IPv4.
     * В документе и подписке такого протокола нет: устройство добавляет
     * только сам пользователь (D-11).
     */
    data class Socks(val user: Secret, val password: Secret) : ProtocolSpec {
        override val kind: ProtocolKind get() = ProtocolKind.SOCKS
    }
}

/**
 * Управление перегрузкой Hysteria2 (D-37, D-107). `brutal` без скоростей
 * ([Hysteria2Quic.brutalUp]) Xray заменяет на BBR — так понимает ядро;
 * `force-brutal` без скорости отдачи ядро не принимает — и IR тоже.
 */
enum class Hysteria2Congestion(val wire: String) { BBR("bbr"), RENO("reno"), BRUTAL("brutal"), FORCE_BRUTAL("force-brutal") }

enum class Hysteria2Backend(val wire: String) { XRAY("xray"), UPSTREAM("upstream") }

/** Профиль BBR у Hysteria2 (формат 3, D-107); нет — `standard`, как у ядра. */
enum class BbrProfile(val wire: String) { CONSERVATIVE("conservative"), STANDARD("standard"), AGGRESSIVE("aggressive") }

/**
 * Параметры QUIC Hysteria2 (формат 3, D-107) — те из `finalmask.quicParams`
 * Xray 26.9.30, что действуют у клиента (`transport/internet/hysteria/
 * dialer.go`). null и false — по умолчанию ядра. Скорости Brutal — байт в
 * секунду; окна приёма — байт; время — секунды. Пределы — как у ядра
 * (`infra/conf/transport_internet.go`); проверяет `ConfigValidator`.
 */
data class Hysteria2Quic(
    val bbrProfile: BbrProfile? = null,
    val brutalUp: Long? = null,
    val brutalDown: Long? = null,
    val brutalDisableLossCompensation: Boolean = false,
    val initStreamReceiveWindow: Long? = null,
    val maxStreamReceiveWindow: Long? = null,
    val initConnReceiveWindow: Long? = null,
    val maxConnReceiveWindow: Long? = null,
    val maxIdleTimeoutSecs: Int? = null,
    val keepAlivePeriodSecs: Int? = null,
    val disablePathMtuDiscovery: Boolean = false,
    val disableChromeParrot: Boolean = false,
    val disableGso: Boolean = false,
) {
    val isEmpty: Boolean get() = this == Hysteria2Quic()

    companion object {
        /** Скорость Brutal — не меньше 64 КиБ/с (так у ядра). */
        const val MIN_BRUTAL: Long = 65_536

        /** Наибольшая скорость Brutal: ядру она уходит в битах (×8) и должна уместиться в Long. */
        const val MAX_BRUTAL: Long = Long.MAX_VALUE / 8

        /** Окно приёма — не меньше 16 КиБ (так у ядра). */
        const val MIN_WINDOW: Long = 16_384
        val IDLE_TIMEOUT: IntRange = 4..120
        val KEEP_ALIVE: IntRange = 2..60
    }
}

/** Когда менять порт при перескоке (`udphop`, D-107): свой порт по таймеру, порт сервера по таймеру, порт сервера на каждое соединение. */
enum class HopMode(val wire: String, val xray: String) {
    INTERVAL_LOCAL("interval_local", "intervalLocal"),
    INTERVAL_REMOTE("interval_remote", "intervalRemote"),
    PER_CONN_REMOTE("per_conn_remote", "perConnRemote"),
}

/**
 * Перескок портов Hysteria2 (формат 3, D-107) — маска `udphop` Xray: порты
 * сервера [ports], режимы [modes], смена раз в [interval] секунд (null — 30,
 * как у ядра; не меньше 5). Других адресов сервера (`remoteIPs`) IR не
 * выражает: сервер — один адрес профиля.
 */
data class Hysteria2Hop(val modes: Set<HopMode>, val ports: List<PortRange>, val interval: CountRange? = null) {
    companion object {
        const val MIN_INTERVAL: Int = 5
    }
}

enum class VlessFlow(val wire: String) {
    NONE("none"),
    VISION("vision"),
    VISION_UDP443("vision_udp443"),
}

/** Длина ключа задаётся у SS-2022. Классические AEAD используют строковый пароль (D-131). */
enum class ShadowsocksMethod(val wire: String, val keyBytes: Int? = null) {
    BLAKE3_AES_128_GCM("2022-blake3-aes-128-gcm", 16),
    BLAKE3_AES_256_GCM("2022-blake3-aes-256-gcm", 32),
    BLAKE3_CHACHA20_POLY1305("2022-blake3-chacha20-poly1305", 32),
    AES_128_GCM("aes-128-gcm"),
    AES_256_GCM("aes-256-gcm"),
    CHACHA20_IETF_POLY1305("chacha20-ietf-poly1305"),
}

enum class TransportKind { TCP, WEBSOCKET, GRPC, XHTTP, HTTPUPGRADE, NATIVE }

/**
 * Класс транспорта — то, по чему политика подключения подбирает кандидата
 * под сеть: TCP-поток (TLS, REALITY, Shadowsocks поверх TCP), HTTP/CDN
 * (WebSocket, gRPC, XHTTP, HTTPUpgrade), UDP/QUIC (Hysteria2). Устройство
 * раздачи (D-55) — свой класс: до него — своя сеть, ограничения сети
 * оператора к нему не относятся, и опыт других классов на него не
 * переносится (и обратно).
 */
enum class TransportClass { TCP_STREAM, HTTP_CDN, UDP_QUIC, LOCAL_RELAY }

sealed interface TransportSpec {
    val kind: TransportKind

    data object Tcp : TransportSpec {
        override val kind: TransportKind get() = TransportKind.TCP
    }

    data class WebSocket(val path: String, val host: String?) : TransportSpec {
        override val kind: TransportKind get() = TransportKind.WEBSOCKET
    }

    data class Grpc(val serviceName: String) : TransportSpec {
        override val kind: TransportKind get() = TransportKind.GRPC
    }

    data class XHttp(val path: String, val host: String?, val mode: XHttpMode, val extra: XHttpExtra = XHttpExtra.NONE) : TransportSpec {
        override val kind: TransportKind get() = TransportKind.XHTTP
    }

    data class HttpUpgrade(val path: String, val host: String?) : TransportSpec {
        override val kind: TransportKind get() = TransportKind.HTTPUPGRADE
    }

    /** Протокол со своим транспортом (Hysteria2 — QUIC). */
    data object Native : TransportSpec {
        override val kind: TransportKind get() = TransportKind.NATIVE
    }
}

enum class XHttpMode(val wire: String) { AUTO("auto"), PACKET_UP("packet-up"), STREAM_UP("stream-up"), STREAM_ONE("stream-one") }

/**
 * Диапазон «N» или «N-M» с N ≤ M — как `Int32Range` Xray, но без молчаливой
 * перестановки концов: «M-N» с M > N — ошибка, а не «как-нибудь» (D-05).
 */
data class CountRange(val from: Int, val to: Int) {
    init {
        require(from in 0..to) { "диапазон вне 0..to" }
    }

    override fun toString(): String = if (from == to) "$from" else "$from-$to"

    companion object {
        private val TEXT = Regex("""(\d{1,9})(?:-(\d{1,9}))?""")

        /** «N» или «N-M», неотрицательные, N ≤ M; иначе null. */
        fun parse(text: String): CountRange? {
            val m = TEXT.matchEntire(text) ?: return null
            val from = m.groupValues[1].toInt()
            val to = m.groupValues[2].ifEmpty { null }?.toInt() ?: from
            return if (from <= to) CountRange(from, to) else null
        }
    }
}

/**
 * Настройки XHTTP сверх пути, имени и режима (формат 2, D-37) — то, что
 * поставщики передают в `extra`. null у поля — значение ядра по умолчанию.
 * Диапазон «0» в Xray значит то же, что отсутствие поля, поэтому в IR его
 * нет: разбор превращает «0» в null (нормализация без смены смысла).
 */
data class XHttpExtra(
    val xPaddingBytes: CountRange? = null,
    val scMaxEachPostBytes: CountRange? = null,
    val scMinPostsIntervalMs: CountRange? = null,
    val noGrpcHeader: Boolean = false,
    /** null — мультиплексирование ядра по умолчанию; заданный заменяет его целиком (как в Xray). */
    val xmux: Xmux? = null,
) {
    val isEmpty: Boolean get() = this == NONE

    companion object {
        val NONE: XHttpExtra = XHttpExtra()
    }
}

/** Мультиплексирование XHTTP (`xmux` Xray). [maxConcurrency] и [maxConnections] — не вместе. */
data class Xmux(
    val maxConcurrency: CountRange? = null,
    val maxConnections: CountRange? = null,
    val cMaxReuseTimes: CountRange? = null,
    val hMaxRequestTimes: CountRange? = null,
    val hMaxReusableSecs: CountRange? = null,
    /** Секунды; null — по умолчанию ядра, отрицательное — без keep-alive. */
    val hKeepAlivePeriod: Int? = null,
) {
    val isEmpty: Boolean get() = this == Xmux()
}

enum class SecurityKind { NONE, TLS, REALITY }

/**
 * Отпечаток TLS-клиента. Формат 1 — первые четыре; формат 2 (D-37) — все
 * готовые отпечатки Xray 26.9.30, кроме `unsafe` (TLS Go без подделки).
 * [RANDOM] — один из современных, его ядро выбирает при каждом запуске.
 */
enum class TlsFingerprint(val wire: String) {
    CHROME("chrome"),
    FIREFOX("firefox"),
    SAFARI("safari"),
    RANDOMIZED("randomized"),
    IOS("ios"),
    ANDROID("android"),
    EDGE("edge"),
    BROWSER_360("360"),
    QQ("qq"),
    RANDOM("random"),
    RANDOMIZED_NO_ALPN("randomizednoalpn"),
}

sealed interface SecuritySpec {
    val kind: SecurityKind

    data object None : SecuritySpec {
        override val kind: SecurityKind get() = SecurityKind.NONE
    }

    /**
     * Обычный TLS с проверкой сертификата. Отключить проверку
     * (`allowInsecure`) в IR нельзя — такая конфигурация отвергается
     * при разборе (D-11).
     */
    data class Tls(val serverName: String?, val alpn: List<String>, val fingerprint: TlsFingerprint?) : SecuritySpec {
        override val kind: SecurityKind get() = SecurityKind.TLS
    }

    data class Reality(
        val serverName: String,
        val publicKey: String,
        val shortId: Secret,
        val fingerprint: TlsFingerprint,
        val spiderX: String?,
    ) : SecuritySpec {
        override val kind: SecurityKind get() = SecurityKind.REALITY
    }
}

/** Класс транспорта профиля: от него зависит, в какой сети кандидат осмыслен. */
val ServerProfile.transportClass: TransportClass
    get() = when {
        protocol.kind == ProtocolKind.SOCKS -> TransportClass.LOCAL_RELAY
        // Historical name: UDP reachability bucket, not an assertion that WireGuard uses QUIC.
        protocol.kind in setOf(ProtocolKind.HYSTERIA2, ProtocolKind.WIREGUARD) -> TransportClass.UDP_QUIC
        transport.kind == TransportKind.TCP -> TransportClass.TCP_STREAM
        else -> TransportClass.HTTP_CDN
    }
