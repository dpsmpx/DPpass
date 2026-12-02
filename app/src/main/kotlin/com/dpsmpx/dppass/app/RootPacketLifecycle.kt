package com.dpsmpx.dppass.app

/** Два помощника одной ROOT-сессии: исходящий pass и входящий wsize. */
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
    private val inputReady = "$directory/ready-input"
    private val outputMetrics = "$directory/metrics-output"
    private val inputMetrics = "$directory/metrics-input"
    private val receipt = RootProcessIdentity.exactReceipt(ready, "ready 3 1=pass 2=pass 3=pass\n")
    private val inputReceipt = RootProcessIdentity.exactReceipt(inputReady, "ready 3 input=wsize\n")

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
            lifecycle.launchWatchdog(
                watchdog, shell,
                RootProcessIdentity.appAlive(owner.pid, owner.startTime) + " && " + healthy(ipv6),
                cleanup(stopWatch = false),
            ),
            launchQueue("pid", ready, receipt, "serve ${RootPacketRules.QUEUE} ${quote(outputMetrics)}"),
            // The existing second-child identity slot also covers a second
            // queue, independent of the IP family.
            launchQueue(
                "pid6", inputReady, inputReceipt,
                "serve-wsize ${RootPacketRules.WINDOW_QUEUE} ${RootPacketRules.WINDOW} - ${quote(inputMetrics)}",
            ),
            rules.install(ipv6),
        ).joinToString("\n")
        return lifecycle.start(cleanup(), launch, owner, preservePreviousOwner = true, prepare = pidfd.install(directory))
    }

    private fun launchQueue(pid: String, file: String, proof: String, args: String): String = listOf(
        "test ! -e ${quote(file)} && test ! -L ${quote(file)} || exit 1",
        RootProcessIdentity.detachedCommand("${quote(executable)} $args", file),
        "printf '%s\\n' \"\$!\" > ${quote("$directory/$pid")}",
        lifecycle.captureExecutable(pid, executable),
        "attempts=5; while ! ($proof); do",
        "test \"\$attempts\" -gt 0 || { echo 'ROOT: NFQUEUE readiness unconfirmed'; exit 1; }",
        "sleep 1; attempts=\$((attempts-1)); done",
        lifecycle.executableHealthy(pid, executable),
    ).joinToString("\n")

    fun stop(): String = lifecycle.stop(cleanup())

    fun alive(ipv6: Boolean): String = lifecycle.alive(lifecycle.watchdogHealthy(watchdog) + " && " + healthy(ipv6))

    fun readMetrics(): String = lifecycle.alive(
        buildString {
            appendLine(readMetricsFile(outputMetrics, "output"))
            appendLine(readMetricsFile(inputMetrics, "input"))
        },
    )

    private fun readMetricsFile(file: String, label: String): String {
        val path = quote(file)
        return "if test -f $path && test ! -L $path; then\n" +
            "  printf '%s ' $label\n" +
            "  dd if=$path bs=128 count=1 2>/dev/null || exit 1\n" +
            "fi"
    }

    private fun healthy(ipv6: Boolean): String = listOf(
        "test -f ${quote("$directory/pidfd.required")}",
        receipt,
        inputReceipt,
        lifecycle.executableHealthy("pid", executable),
        lifecycle.executableHealthy("pid6", executable),
        rules.healthy(ipv6),
    ).joinToString(" && ")

    private fun cleanup(stopWatch: Boolean = true): String = buildString {
        appendLine("set -e")
        appendLine(rules.remove())
        if (stopWatch) appendLine(RootPidfdCleanup.stopWatchdog(directory, watchdog, shell, requirePidfd = true))
        appendLine(RootPidfdCleanup.stopExecutable(directory, "pid", executable, requirePidfd = true))
        appendLine(RootPidfdCleanup.stopExecutable(directory, "pid6", executable, requirePidfd = true))
        appendLine("rm -f ${quote(ready)} ${quote(inputReady)}")
        appendLine("rm -f ${quote(outputMetrics)} ${quote(inputMetrics)} ${quote(directory)}/.root-packet-metrics-*")
    }

    private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
}
