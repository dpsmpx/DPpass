package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.routing.SiteLists

/** Режим маршрутизации политики пользователя (D-38, D-45). */
enum class RoutingMode(val wire: String) {
    /** Всё через туннель, кроме локальных сетей (если включено). */
    ALL_TUNNEL("all_tunnel"),

    /** Российские сайты и адреса — мимо туннеля, их имена — системным резолвером. */
    RU_DIRECT("ru_direct"),

    /**
     * Автоматический раздельный маршрут (D-45, рекомендуемый): как
     * [RU_DIRECT], но с запасным правилом `automatic_domestic` — любое
     * отечественное назначение идёт напрямую само, без выбора сайтов и
     * приложений.
     */
    AUTO("auto"),
}

/** Кто идёт в туннель (D-09, D-38). */
enum class AppMode(val wire: String) { ALL("all"), EXCEPT("except"), ONLY("only") }

/**
 * DoH через туннель по IP-адресу (D-38): имя самого резолвера резолвить
 * нечем, а у этих серверов адрес IP — в сертификате.
 */
enum class DnsProvider(val wire: String, val url: String) {
    CLOUDFLARE("cloudflare", "https://1.1.1.1/dns-query"),
    GOOGLE("google", "https://8.8.8.8/dns-query"),
    QUAD9("quad9", "https://9.9.9.9/dns-query"),
}

/**
 * Политика пользователя (D-38): из неё строятся маршрутизация и DNS
 * активной конфигурации, если пользователь не задал своих документом
 * DPpass. По умолчанию — как базовая политика D-36: всё через туннель,
 * локальные сети мимо него, DoH Cloudflare через туннель.
 */
data class UserPolicy(
    val mode: RoutingMode = RoutingMode.ALL_TUNNEL,
    val blockAds: Boolean = false,
    val bypassLan: Boolean = true,
    val appMode: AppMode = AppMode.ALL,
    /** Пакеты для [AppMode.EXCEPT] и [AppMode.ONLY]; при [AppMode.ALL] хранятся, но не действуют. */
    val apps: Set<String> = emptySet(),
    val dns: DnsProvider = DnsProvider.CLOUDFLARE,
    /** Свои списки сайтов (D-93): напрямую, через туннель, блокировать — раньше правил режима. */
    val lists: SiteLists = SiteLists.NONE,
    /**
     * Свои списки действуют (D-94): выключенные хранятся, но правил не дают —
     * их можно включить снова, не набирая заново.
     */
    val listsEnabled: Boolean = true,
) {
    companion object {
        val DEFAULT: UserPolicy = UserPolicy()
        const val MAX_APPS: Int = 1000
    }
}
