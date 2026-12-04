package com.dpsmpx.dppass.app

import android.content.Context
import com.dpsmpx.dppass.diagnostics.Safe
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Экспериментальная ROOT-сессия с отдельными очередями pass и wsize. */
internal class RootPacketRuntime(private val context: Context) : AdmittedRootDpiRuntime(RootDpiExecutor.PACKET.kind) {
    private val lifecycle = RootPacketLifecycle()
    private var ipv6 = false
    private var metrics = RootPacketMetricsCursor()

    override fun launch(admission: RootDpiPreflight.Admission) {
        metrics = RootPacketMetricsCursor()
        check(probe(ipv6 = false)) { "ROOT Packet: недоступно правило IPv4 NFQUEUE" }
        val enableIpv6 = admission.ipv6Output && probe(ipv6 = true)
        val pidfd = RootHelperDeployment.stage(context, RootPackagedHelper.PIDFD)
            ?: error("ROOT Packet: помощник pidfd отсутствует в APK")
        try {
            val packet = RootHelperDeployment.stage(context, RootPackagedHelper.PACKET)
                ?: error("ROOT Packet: пакетный помощник отсутствует в APK")
            try {
                val owner = RootOwnerIdentity(android.os.Process.myPid(), RootProcessIdentity.currentAppStartTime())
                val startup = lifecycle.start(owner, enableIpv6, pidfd, packet)
                rootLaunchWithRollback(launch = { execute(startup) }, rollback = { execute(lifecycle.stop()) })
                ipv6 = enableIpv6
            } finally {
                packet.discard()
            }
        } finally {
            pidfd.discard()
        }
    }

    override suspend fun stop(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching { execute(lifecycle.stop()) }
    }

    override suspend fun alive(): Boolean = withContext(Dispatchers.IO) {
        val healthy = runCatching { execute(lifecycle.alive(ipv6)) }.isSuccess
        if (healthy) runCatching { reportMetrics() }
        healthy
    }

    private fun reportMetrics() {
        val read = RootCommandRunner.runComplete(listOf("su", "-c", lifecycle.readMetrics()), timeoutMillis = 2_000L)
        if (read.exitCode != 0) return
        for ((direction, counts) in metrics.update(read.stdout)) {
            DeviceLog.log.info(
                "root_packet_verdicts", "direction" to Safe(direction),
                "sent_v4" to counts.accepted4, "sent_v6" to counts.accepted6,
                "changed_v4" to counts.changed4, "changed_v6" to counts.changed6,
            )
        }
    }

    private fun probe(ipv6: Boolean): Boolean {
        val result = run(lifecycle.probe(ipv6))
        return when (result.exitCode) {
            0 -> true
            RootPacketRules.UNSUPPORTED -> false
            else -> error("ROOT Packet: не удалось проверить правило mangle: " + result.outputTail)
        }
    }

    private fun execute(script: String) {
        val result = run(script)
        if (result.exitCode != 0) {
            throw RootPidfdUnavailable.fromLaunchOutput(result.outputTail) ?: IllegalStateException("ROOT Packet: " + result.outputTail)
        }
    }

    private fun run(script: String): RootCommandRunner.Result = RootCommandRunner.runScript(
        ProcessBuilder("su", "-c", "exec /system/bin/sh -s"), script, timeoutMillis = 30_000L,
    )
}
