package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.EngineSession
import com.dpsmpx.dppass.engine.Zapret2Stages
import com.dpsmpx.dppass.engine.xray.JniXrayRuntime

// Агрегаты не подтверждают успех DNS, TLS, ответ HTTP или воспроизведение.
internal fun DPpassVpnService.logZapret2Stages(event: String, s: Zapret2Stages) {
    AppGraph.core(this).log.info(
        event,
        "scope" to Safe("experimental_outbounds"),
        "tcp_dial_ok" to s.tcpDialOk,
        "tcp_dial_timeout" to s.tcpDialTimeout,
        "tcp_dial_refused" to s.tcpDialRefused,
        "tcp_dial_unreachable" to s.tcpDialUnreachable,
        "tcp_dial_other" to s.tcpDialOther,
        "tcp_dial_ok_ipv4" to s.tcpDialOkV4,
        "tcp_dial_ok_ipv6" to s.tcpDialOkV6,
        "tcp_dial_ok_unknown" to s.tcpDialOkUnknown,
        "tcp_unreachable_ipv4" to s.tcpDialUnreachableV4,
        "tcp_unreachable_ipv6" to s.tcpDialUnreachableV6,
        "tcp_unreachable_unknown" to s.tcpDialUnreachableUnknown,
        "tcp_clienthello_sent" to s.tcpHelloSent,
        "tcp_clienthello_failed" to s.tcpHelloFailed,
        "tcp_first_reply" to s.tcpFirstReply,
        "tcp_closed_no_reply" to s.tcpClosedNoReply,
        "tcp_tls_alert" to s.tcpFirstTlsAlert,
        "tcp_read_timeout" to s.tcpReadTimeout,
        "quic_initial_sent" to s.udpInitialSent,
        "quic_initial_failed" to s.udpInitialFailed,
        "udp_first_reply" to s.udpFirstReply,
        "udp_closed_no_reply" to s.udpClosedNoReply,
        "native_tls_encoded" to s.nativeTlsEncoded,
        "native_tls_reference_fallback" to s.nativeTlsReferenceFallback,
    )
}

internal fun localPathSample(session: EngineSession): LocalPathSample? = runCatching {
    val proxy = session.stats()
    JniXrayRuntime.displayTraffic()?.let { LocalPathSample(proxy, it) }
}.getOrNull()

internal fun logLocalPath(
    event: String, backend: String, before: LocalPathSample,
    after: LocalPathSample, durationMillis: Long,
) {
    val d = after.deltaFrom(before)
    if (d == null) {
        DeviceLog.log.warning("local_path_counter_reset", "backend" to Safe(backend))
        return
    }
    DeviceLog.log.info(
        event, "backend" to Safe(backend),
        "scope" to Safe("terminal_outbounds_after_control"),
        "duration_ms" to durationMillis.coerceAtLeast(0L),
        "proxy_up" to d.proxyUp, "proxy_down" to d.proxyDown,
        "other_up" to d.otherUp, "other_down" to d.otherDown,
    )
}
