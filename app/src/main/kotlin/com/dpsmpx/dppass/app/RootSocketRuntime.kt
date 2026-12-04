package com.dpsmpx.dppass.app

import android.content.Context
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.xray.JniXrayRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Owns the packaged ROOT Socket processes for a single admitted session. */
internal class RootSocketRuntime(private val context: Context, private val tcpPlanning: Boolean) :
    AdmittedRootDpiRuntime(RootDpiExecutor.SOCKET.kind) {
    private val lifecycle = RootSocketLifecycle(tcpPlanning = tcpPlanning)
    private var ipv6 = false
    private var networkEpoch: RootSocketNetworkEpoch? = null
    private var learning: RootSocketModelLearning? = null
    private val modelKind = Zapret2NeuralModel.Kind.ROOT_SOCKET

    @Volatile var autoSnapshot: LocalAutoSnapshot? = null
        private set

    override fun launch(admission: RootDpiPreflight.Admission) {
        val enableIpv6 = admission.ipv6Output && supportsIpv6Redirect()
        val pidfd = RootHelperDeployment.stage(context, RootPackagedHelper.PIDFD)
            ?: error("ROOT: помощник pidfd отсутствует в APK")
        try {
            val socket = RootHelperDeployment.stage(context, RootPackagedHelper.SOCKET)
                ?: error("ROOT: помощник ROOT Socket отсутствует в APK")
            try {
                val owner = RootOwnerIdentity(android.os.Process.myPid(), RootProcessIdentity.currentAppStartTime())
                val model = if (tcpPlanning) Zapret2NeuralModel.readVerified(context, modelKind) else null
                val epoch = if (tcpPlanning) RootSocketNetworkEpoch(context).also { it.start(rank(model)) } else null
                try {
                    val learner = epoch?.let { RootSocketModelLearning(model) }
                    val startup = lifecycle.start(owner, enableIpv6, pidfd, socket, epoch?.source)
                    rootLaunchWithRollback(launch = { execute(startup) }, rollback = { execute(lifecycle.stop()) })
                    networkEpoch = epoch
                    learning = learner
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
            learning = null
            autoSnapshot = null
            execute(lifecycle.stop())
        }
    }

    override suspend fun alive(): Boolean = withContext(Dispatchers.IO) {
        val healthy = runCatching { execute(lifecycle.alive(ipv6)) }.isSuccess
        if (healthy) {
            runCatching { learnFromRecentFlows() }
                .onFailure { autoSnapshot = null }
        }
        healthy
    }

    private fun learnFromRecentFlows() {
        val collector = learning ?: return
        val epoch = networkEpoch ?: return
        val model = Zapret2NeuralModel.readVerified(context, modelKind)
        if (collector.updateModel(model)) {
            epoch.updateRanking(rank(model), modelChanged = true)
            autoSnapshot = null
            return
        }
        // Восстановить файл даже без модели: это условие допуска
        // помощника, а не только вход в обучение.
        val current = epoch.trainingEpoch()
        if (autoSnapshot?.generation != current?.generation) autoSnapshot = null
        if (current == null) return
        val read = RootCommandRunner.runComplete(listOf("su", "-c", lifecycle.readEvidence(ipv6)), timeoutMillis = 2_000L)
        if (read.exitCode != 0) return
        collector.consume(current, read.stdout, JniXrayRuntime::trainRootSocketModel, report = { counts ->
            epoch.commitIfCurrent(current) {
                autoSnapshot = (autoSnapshot ?: LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, current.generation))
                    .withRootObservations(counts)
                for ((key, value) in counts) {
                    DeviceLog.log.info(
                        "root_socket_observations",
                        "network" to Safe(current.network), "generation" to current.generation,
                        "family" to key.family, "transport" to Safe(key.transport), "method" to Safe(key.method),
                        "delivered" to value.delivered, "first_reply_timeout" to value.firstReplyTimeouts,
                        "model_present" to (model != null),
                    )
                }
                true
            }
        }) { expected, updated ->
            epoch.commitIfCurrent(current) {
                if (updated.isEmpty()) return@commitIfCurrent true
                if (!Zapret2NeuralModel.storeLearnedSnapshot(context, modelKind, updated, expected)) {
                    return@commitIfCurrent false
                }
                epoch.updateRanking(rank(updated), modelChanged = false)
                true
            }
        }
    }

    private fun rank(model: ByteArray?): Int =
        if (model == null) 0 else runCatching { JniXrayRuntime.rankRootSocketModel(model) }.getOrDefault(0)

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
        if (result.exitCode != 0) {
            throw RootPidfdUnavailable.fromLaunchOutput(result.outputTail) ?: IllegalStateException("ROOT Socket: " + result.outputTail)
        }
    }

    private fun run(script: String): RootCommandRunner.Result = RootCommandRunner.runScript(
        ProcessBuilder("su", "-c", "exec /system/bin/sh -s"), script, timeoutMillis = 30_000L,
    )
}
