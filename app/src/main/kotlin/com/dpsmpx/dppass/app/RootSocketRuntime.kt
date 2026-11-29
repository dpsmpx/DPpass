package com.dpsmpx.dppass.app

import android.content.Context
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Owns the packaged ROOT Socket processes for a single admitted session. */
internal class RootSocketRuntime(private val context: Context) :
    AdmittedRootDpiRuntime(RootDpiPreflight.Kind.SOCKET) {
    private val lifecycle = RootSocketLifecycle()
    private var ipv6 = false

    override fun launch(admission: RootDpiPreflight.Admission) {
        val pidfd = RootHelperDeployment.stage(context, RootPackagedHelper.PIDFD)
            ?: error("ROOT: помощник pidfd отсутствует в APK")
        try {
            val socket = RootHelperDeployment.stage(context, RootPackagedHelper.SOCKET)
                ?: error("ROOT: помощник ROOT Socket отсутствует в APK")
            try {
                val owner = RootOwnerIdentity(android.os.Process.myPid(), RootProcessIdentity.currentAppStartTime())
                val startup = lifecycle.start(owner, admission.ipv6Output, pidfd, socket)
                rootLaunchWithRollback(launch = { execute(startup) }, rollback = { execute(lifecycle.stop()) })
                ipv6 = admission.ipv6Output
            } finally {
                socket.discard()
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

    private fun execute(script: String) {
        val result = RootCommandRunner.runScript(
            ProcessBuilder("su", "-c", "exec /system/bin/sh -s"), script, timeoutMillis = 30_000L,
        )
        check(result.exitCode == 0) { "ROOT Socket: " + result.outputTail }
    }
}
