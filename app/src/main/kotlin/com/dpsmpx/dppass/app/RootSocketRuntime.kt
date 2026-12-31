package com.dpsmpx.dppass.app

import android.content.Context
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.xray.JniXrayRuntime
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File

/** Owns the packaged ROOT Socket processes for a single admitted session. */
internal class RootSocketRuntime(private val context: Context) :
    AdmittedRootDpiRuntime(RootDpiPreflight.Kind.SOCKET) {
    private val lifecycle = RootSocketLifecycle(tcpPlanning = true)
    private var ipv6 = false
    private var networkEpoch: RootSocketNetworkEpoch? = null
    private var learning: RootSocketModelLearning? = null
    private var supervisor: RootSocketSupervisor? = null
    private val modelKind = Zapret2NeuralModel.Kind.ROOT_SOCKET

    @Volatile var autoSnapshot: LocalAutoSnapshot? = null
        private set

    // Keep acknowledged counts separately from the visible snapshot.
    // A transient read failure must not discard deduplicated observations.
    private var accumulatedAuto: LocalAutoSnapshot? = null

    val lifecycleMode: String get() = if (supervisor == null) "pidfd" else "supervised"

    override fun launch(admission: RootDpiPreflight.Admission) {
        val enableIpv6 = admission.ipv6Output && supportsIpv6Redirect()
        val pidfd = RootHelperDeployment.stage(context, RootPackagedHelper.PIDFD)
            ?: error("ROOT: помощник pidfd отсутствует в APK")
        try {
            val socket = RootHelperDeployment.stage(context, RootPackagedHelper.SOCKET)
                ?: error("ROOT: помощник ROOT Socket отсутствует в APK")
            try {
                val owner = RootOwnerIdentity(android.os.Process.myPid(), RootProcessIdentity.currentAppStartTime())
                val model = Zapret2NeuralModel.readVerified(context, modelKind)
                val epoch = RootSocketNetworkEpoch(context).also { it.start(rank(model)) }
                try {
                    val learner = RootSocketModelLearning(model)
                    val startup = lifecycle.start(owner, enableIpv6, pidfd, socket, epoch.source)
                    try {
                        rootLaunchWithRollback(launch = { execute(startup) }, rollback = { execute(lifecycle.stop()) })
                    } catch (failure: RootPidfdUnavailable) {
                        if (failure.failure !in SUPERVISED_REASONS) throw failure
                        DeviceLog.log.info("root_socket_lifecycle", "mode" to Safe("supervised"), "reason" to Safe(failure.failure.wire))
                        startSupervised(lifecycle.startSupervised(owner, enableIpv6, socket, epoch.source))
                    }
                    if (supervisor == null) DeviceLog.log.info("root_socket_lifecycle", "mode" to Safe("pidfd"))
                    networkEpoch = epoch
                    learning = learner
                } catch (failure: Throwable) {
                    epoch.close()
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
            accumulatedAuto = null
            autoSnapshot = null
            stopOwnedSession()
        }
    }

    override suspend fun alive(): Boolean = withContext(Dispatchers.IO) {
        val supervised = supervisor
        val healthy = runCatching {
            if (supervised == null) {
                execute(lifecycle.alive(ipv6))
            } else {
                check(supervised.alive)
                execute(lifecycle.supervisedHealthy(ipv6))
            }
        }.isSuccess
        if (healthy) {
            runCatching { learnFromRecentFlows() }
                .onFailure { autoSnapshot = null }
        } else {
            autoSnapshot = null
        }
        healthy
    }

    private fun learnFromRecentFlows() {
        val collector = learning ?: return
        val epoch = networkEpoch ?: return
        val model = Zapret2NeuralModel.readVerified(context, modelKind)
        if (collector.updateModel(model)) {
            epoch.updateRanking(rank(model), modelChanged = true)
            accumulatedAuto = null
            autoSnapshot = null
            return
        }
        // Восстановить файл даже без модели: это условие допуска
        // помощника, а не только вход в обучение.
        val current = epoch.trainingEpoch()
        if (accumulatedAuto?.generation != current?.generation) accumulatedAuto = null
        if (autoSnapshot?.generation != current?.generation) autoSnapshot = null
        if (current == null) return
        val command = lifecycle.readEvidence(ipv6, supervised = supervisor != null)
        val read = RootCommandRunner.runComplete(listOf("su", "-c", command), timeoutMillis = 2_000L)
        if (read.exitCode != 0 || networkEpoch !== epoch || epoch.trainingEpoch() != current) {
            autoSnapshot = null
            return
        }
        collector.consume(current, read.stdout, JniXrayRuntime::trainRootSocketModel, report = { counts ->
            epoch.commitIfCurrent(current) {
                accumulatedAuto = (accumulatedAuto ?: LocalAutoSnapshot.empty(LocalAutoExecutor.ROOT_SOCKET, current.generation))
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
        autoSnapshot = if (networkEpoch === epoch && epoch.trainingEpoch() == current) accumulatedAuto else null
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

    private fun startSupervised(script: String) {
        val file = File.createTempFile("root-socket-supervisor-", ".sh", context.noBackupFilesDir)
        try {
            file.writeText(script)
            rootLaunchWithRollback(
                launch = { RootSocketSupervisor.launch(file).also { supervisor = it }.awaitReady() },
                rollback = ::stopOwnedSession,
            )
        } finally {
            file.delete()
        }
    }

    private fun stopOwnedSession() {
        supervisor?.stop()
        execute(lifecycle.stop())
        supervisor = null
    }

    private fun run(script: String): RootCommandRunner.Result = RootCommandRunner.runScript(
        ProcessBuilder("su", "-c", "exec /system/bin/sh -s"), script, timeoutMillis = 30_000L,
    )

    private companion object {
        val SUPERVISED_REASONS = setOf(
            RootPidfdUnavailable.Reason.UNSUPPORTED, RootPidfdUnavailable.Reason.NAMESPACE_UNVERIFIED,
            RootPidfdUnavailable.Reason.OPEN_DENIED, RootPidfdUnavailable.Reason.SIGNAL_DENIED,
        )
    }
}
