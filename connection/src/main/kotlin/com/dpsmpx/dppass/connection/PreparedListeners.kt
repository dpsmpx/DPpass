package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.engine.ShareSpec

/** D-222. Входы и их владельцы передаются вместе, вне сериализуемой конфигурации сервера. */
class PreparedListeners(
    private val proxy: LocalProxySettings,
    private val sharing: ShareSettings?,
    endpoints: List<ShareSpec.Endpoint>,
) {
    internal val local = proxy.spec()
    val share = sharing?.spec(endpoints)

    internal fun problem(localProxy: LocalProxyService, host: ShareService): Diagnostic? = when {
        !localProxy.owns(proxy) ->
            Diagnostic.error(DiagCode.LOCAL_PROXY_UNAVAILABLE, "настройки локального прокси изменились, повторите подключение")
        share != null && sharing != null && !host.owns(sharing) ->
            Diagnostic.error(DiagCode.BACKEND_REJECTED_CONFIG, "настройки раздачи изменились, повторите подключение")
        else -> null
    }
}
