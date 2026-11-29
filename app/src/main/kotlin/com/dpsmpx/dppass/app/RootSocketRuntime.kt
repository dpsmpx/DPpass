package com.dpsmpx.dppass.app

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Owns the packaged ROOT Socket processes for a single admitted session. */
internal class RootSocketRuntime(private val context: Context, private val tcpPlanning: Boolean) :
    AdmittedRootDpiRuntime(RootDpiExecutor.SOCKET.kind) {
    private val lifecycle = RootSocketLifecycle(tcpPlanning = tcpPlanning)
    private var ipv6 = false
    private var networkEpoch: RootSocketNetworkEpoch? = null

    override fun launch(admission: RootDpiPreflight.Admission) {
        val enableIpv6 = admission.ipv6Output && supportsIpv6Redirect()
        val pidfd = RootHelperDeployment.stage(context, RootPackagedHelper.PIDFD)
            ?: error("ROOT: помощник pidfd отсутствует в APK")
        try {
            val socket = RootHelperDeployment.stage(context, RootPackagedHelper.SOCKET)
                ?: error("ROOT: помощник ROOT Socket отсутствует в APK")
            try {
                val owner = RootOwnerIdentity(android.os.Process.myPid(), RootProcessIdentity.currentAppStartTime())
                val epoch = if (tcpPlanning) RootSocketNetworkEpoch(context).also { it.start() } else null
                try {
                    val startup = lifecycle.start(owner, enableIpv6, pidfd, socket, epoch?.source)
                    rootLaunchWithRollback(launch = { execute(startup) }, rollback = { execute(lifecycle.stop()) })
                    networkEpoch = epoch
                } catch (failure: Throwable) {
                    epoch?.close()
                    throw failure
                }
                ipv6 = enableIpv6
            } finally {
                socket.discard()
            }
        } finally {
            pidfd.discard()
        }
    }

    override suspend fun stop(): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            networkEpoch?.close()
            networkEpoch = null
            execute(lifecycle.stop())
        }
    }

    override suspend fun alive(): Boolean = withContext(Dispatchers.IO) {
        runCatching { execute(lifecycle.alive(ipv6)) }.isSuccess
    }

    private fun supportsIpv6Redirect(): Boolean {
        val result = run(lifecycle.probeIpv6())
        return when (result.exitCode) {
            0 -> true
            RootSocketRedirect.IPV6_RULE_UNSUPPORTED -> false
            else -> error("ROOT Socket: не удалось проверить IPv6: " + result.outputTail)
        }
    }

    private fun execute(script: String) {
        val result = run(script)
        check(result.exitCode == 0) { "ROOT Socket: " + result.outputTail }
    }

    private fun run(script: String): RootCommandRunner.Result = RootCommandRunner.runScript(
        ProcessBuilder("su", "-c", "exec /system/bin/sh -s"), script, timeoutMillis = 30_000L,
    )
}
