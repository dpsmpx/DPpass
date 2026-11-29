package com.dpsmpx.dppass.app

/** Один помощник обслуживает очередь обоих семейств в течение ROOT-сессии. */
internal class RootPacketLifecycle(
    private val directory: String = RootLifecycleTransaction.PACKET_DIRECTORY,
    lockDirectory: String = RootLifecycleTransaction.SHARED_LOCK_DIRECTORY,
    private val shell: String = "/system/bin/sh",
    peerDirectories: List<String> = RootLifecycleTransaction.ADAPTER_DIRECTORIES.filter { it != directory },
) {
    private val lifecycle = RootLifecycleTransaction(
        directory, lockDirectory = lockDirectory, additionalPeerDirectories = peerDirectories,
    )
    private val rules = RootPacketRules(directory)
    private val executable = "$directory/${RootPackagedHelper.PACKET.executable}"
    private val watchdog = "$directory/watch.sh"
    private val ready = "$directory/ready"
    private val receipt = RootProcessIdentity.exactReceipt(ready, "ready 3 1=pass 2=pass 3=pass\n")

    fun probe(ipv6: Boolean): String = rules.probe(ipv6)

    fun start(
        owner: RootOwnerIdentity, ipv6: Boolean,
        pidfd: RootHelperDeployment.Staged, packet: RootHelperDeployment.Staged,
    ): String {
        require(pidfd.helper == RootPackagedHelper.PIDFD && packet.helper == RootPackagedHelper.PACKET)
        val launch = listOf(
            "set -eu",
            packet.install(directory),
            RootPidfdCleanup.requireForLaunch(directory),
            lifecycle.launchWatchdog(watchdog, shell,
                RootProcessIdentity.appAlive(owner.pid, owner.startTime) + " && " + healthy(ipv6),
                cleanup(stopWatch = false)),
            "test ! -e ${quote(ready)} && test ! -L ${quote(ready)} || exit 1",
            RootProcessIdentity.detachedCommand("${quote(executable)} serve ${RootPacketRules.QUEUE}", ready),
            "printf '%s\\n' \"\$!\" > ${quote("$directory/pid")}",
            lifecycle.captureExecutable("pid", executable),
            "attempts=5; while ! ($receipt); do",
            "test \"\$attempts\" -gt 0 || { echo 'ROOT: NFQUEUE readiness unconfirmed'; exit 1; }",
            "sleep 1; attempts=\$((attempts-1)); done",
            lifecycle.executableHealthy("pid", executable),
            rules.install(ipv6),
        ).joinToString("\n")
        return lifecycle.start(cleanup(), launch, owner, preservePreviousOwner = true, prepare = pidfd.install(directory))
    }

    fun stop(): String = lifecycle.stop(cleanup())

    fun alive(ipv6: Boolean): String = lifecycle.alive(lifecycle.watchdogHealthy(watchdog) + " && " + healthy(ipv6))

    private fun healthy(ipv6: Boolean): String = listOf(
        "test -f ${quote("$directory/pidfd.required")}",
        receipt,
        lifecycle.executableHealthy("pid", executable),
        rules.healthy(ipv6),
    ).joinToString(" && ")

    private fun cleanup(stopWatch: Boolean = true): String = buildString {
        appendLine("set -e")
        appendLine(rules.remove())
        if (stopWatch) appendLine(RootPidfdCleanup.stopWatchdog(directory, watchdog, shell, requirePidfd = true))
        appendLine(RootPidfdCleanup.stopExecutable(directory, "pid", executable, requirePidfd = true))
        appendLine("rm -f ${quote(ready)}")
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
