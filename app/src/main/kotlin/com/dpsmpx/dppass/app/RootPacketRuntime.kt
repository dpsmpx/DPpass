package com.dpsmpx.dppass.app

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Экспериментальная базовая ROOT-сессия с фактическим допуском к NFQUEUE. */
internal class RootPacketRuntime(private val context: Context) : AdmittedRootDpiRuntime(RootDpiExecutor.PACKET.kind) {
    private val lifecycle = RootPacketLifecycle()
    private var ipv6 = false

    override fun launch(admission: RootDpiPreflight.Admission) {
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
        runCatching { execute(lifecycle.alive(ipv6)) }.isSuccess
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
        check(result.exitCode == 0) { "ROOT Packet: " + result.outputTail }
    }

    private fun run(script: String): RootCommandRunner.Result = RootCommandRunner.runScript(
        ProcessBuilder("su", "-c", "exec /system/bin/sh -s"), script, timeoutMillis = 30_000L,
    )
}
