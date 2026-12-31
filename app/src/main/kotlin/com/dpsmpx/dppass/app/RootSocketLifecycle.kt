package com.dpsmpx.dppass.app

/** Владелец слушателей ROOT Socket и их правил перенаправления. */
internal class RootSocketLifecycle(
    private val directory: String = RootLifecycleTransaction.SOCKET_DIRECTORY,
    lockDirectory: String = RootLifecycleTransaction.SHARED_LOCK_DIRECTORY,
    private val shell: String = "/system/bin/sh",
    private val port: Int = 40530,
    peerDirectories: List<String> = RootLifecycleTransaction.ADAPTER_DIRECTORIES.filter { it != directory },
    private val tcpPlanning: Boolean = false,
) {
    private val lifecycle = RootLifecycleTransaction(
        directory, lockDirectory = lockDirectory, additionalPeerDirectories = peerDirectories,
    )
    private val redirect = RootSocketRedirect(directory, port)
    private val executable = "$directory/${RootPackagedHelper.SOCKET.executable}"
    private val watchdog = "$directory/watch.sh"
    private val ready4 = "$directory/ready4"
    private val ready6 = "$directory/ready6"
    private val evidence4 = "$directory/evidence4.json"
    private val evidence6 = "$directory/evidence6.json"

    init {
        require(port in 1..65535)
    }

    fun start(
        owner: RootOwnerIdentity, ipv6: Boolean,
        pidfd: RootHelperDeployment.Staged, socket: RootHelperDeployment.Staged,
        epoch: RootSocketEpochSource? = null,
    ): String {
        require(pidfd.helper == RootPackagedHelper.PIDFD && socket.helper == RootPackagedHelper.SOCKET)
        require(tcpPlanning || epoch == null)
        val launch = listOf(
            "set -eu",
            socket.install(directory),
            RootPidfdCleanup.requireForLaunch(directory),
            // Start the watchdog under the shared lock before launching
            // listeners. Its first check sees the resulting generation.
            lifecycle.launchWatchdog(
                watchdog, shell,
                RootProcessIdentity.appAlive(owner.pid, owner.startTime) + " && " + healthy(ipv6),
                cleanup(stopWatch = false),
            ),
            launchListener("127.0.0.1:$port", "pid", ready4, epoch, evidence4),
            if (ipv6) launchListener("[::1]:$port", "pid6", ready6, epoch, evidence6) else ":",
            redirect.install(ipv6),
        ).joinToString("\n")
        return lifecycle.start(cleanup(), launch, owner, preservePreviousOwner = true, prepare = pidfd.install(directory))
    }

    fun stop(): String = lifecycle.stop(cleanup())

    fun startSupervised(
        owner: RootOwnerIdentity, ipv6: Boolean, socket: RootHelperDeployment.Staged, epoch: RootSocketEpochSource?,
    ): String {
        require(socket.helper == RootPackagedHelper.SOCKET && port == 40530 && tcpPlanning == (epoch != null))
        val args = listOf(
            if (ipv6) "dual" else "ipv4", if (tcpPlanning) "auto" else "plain",
            redirect.install(ipv6), redirect.remove(), lifecycle.finishSupervised(removeReceipts()),
        ) + if (epoch != null) listOf(epoch.file.absolutePath, epoch.session, evidence4, evidence6) else emptyList()
        val launch = socket.install(directory) + "\nexec " + quote(executable) + " supervise " + args.joinToString(" ", transform = ::quote)
        return lifecycle.start(cleanup(), launch, owner, preservePreviousOwner = true)
    }

    fun supervisedHealthy(ipv6: Boolean): String = redirect.healthy(ipv6)

    fun alive(ipv6: Boolean): String = lifecycle.alive(lifecycle.watchdogHealthy(watchdog) + " && " + healthy(ipv6))

    fun readEvidence(ipv6: Boolean, supervised: Boolean = false): String {
        val read = buildString {
            appendLine(readSnapshot(evidence4, 4))
            if (ipv6) appendLine(readSnapshot(evidence6, 6))
        }
        // The supervisor holds the lifecycle lock. The evidence parser still
        // verifies the private session token and current network generation.
        return if (supervised) read else lifecycle.alive(read)
    }

    private fun readSnapshot(snapshot: String, family: Int): String {
        val path = quote(snapshot)
        val limit = RootSocketModelLearning.MAX_SNAPSHOT_BYTES + 1
        return "if test -f $path && test ! -L $path; then\n" +
            "  printf '%s ' $family\n" +
            "  dd if=$path bs=$limit count=1 2>/dev/null || exit 1\n" +
            "fi"
    }

    fun probeIpv6(): String = redirect.probeIpv6()

    private fun launchListener(
        address: String, name: String, readiness: String,
        epoch: RootSocketEpochSource?, snapshot: String,
    ): String {
        val file = quote(readiness)
        val ready = readyReceipt(readiness)
        val command = buildString {
            append("${quote(executable)} serve ${quote(address)}")
            if (tcpPlanning) append(" tcp-plan")
            if (epoch != null) append(" ${quote(epoch.file.absolutePath)} ${quote(epoch.session)} ${quote(snapshot)}")
        }
        return listOf(
            "test ! -e $file && test ! -L $file || exit 1",
            RootProcessIdentity.detachedCommand(command, readiness),
            "printf '%s\\n' \"\$!\" > ${quote("$directory/$name")}",
            lifecycle.captureExecutable(name, executable),
            "attempts=3; while ! ($ready); do",
            "test \"\$attempts\" -gt 0 || { echo 'ROOT: socket listener not ready'; exit 1; }",
            "sleep 1; attempts=\$((attempts-1)); done",
            lifecycle.executableHealthy(name, executable),
        ).joinToString("\n")
    }

    private fun healthy(ipv6: Boolean): String = listOf(
        listenerHealthy("pid", ready4),
        if (ipv6) listenerHealthy("pid6", ready6) else ":",
        redirect.healthy(ipv6),
    ).joinToString(" && ")

    private fun listenerHealthy(name: String, receipt: String): String =
        "( test -f ${quote("$directory/pidfd.required")} && ${readyReceipt(receipt)} && " +
            lifecycle.executableHealthy(name, executable) + " )"

    private fun cleanup(stopWatch: Boolean = true): String = buildString {
        appendLine("set -e")
        appendLine(redirect.remove())
        if (stopWatch) appendLine(RootPidfdCleanup.stopWatchdog(directory, watchdog, shell, requirePidfd = true))
        appendLine(RootPidfdCleanup.stopExecutable(directory, "pid", executable, requirePidfd = true))
        appendLine(RootPidfdCleanup.stopExecutable(directory, "pid6", executable, requirePidfd = true))
        appendLine(removeReceipts())
    }

    private fun removeReceipts() = "rm -f ${quote(ready4)} ${quote(ready6)}\n" +
        "rm -f ${quote(evidence4)} ${quote(evidence6)} ${quote(directory)}/.root-socket-evidence-*"

    companion object {
        /** Exact, bounded receipt. PID and generation are checked separately. */
        internal fun readyReceipt(path: String): String = RootProcessIdentity.exactReceipt(path, "ready\n")

        private fun quote(value: String): String = "'" + value.replace("'", "'\\''") + "'"
    }
}
