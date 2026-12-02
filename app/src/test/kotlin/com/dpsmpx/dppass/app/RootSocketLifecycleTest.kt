package com.dpsmpx.dppass.app

import org.junit.jupiter.api.Assumptions.assumeTrue
import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class RootSocketLifecycleTest {
    @Test fun readyReceiptRequiresAnExactRegularFile() = withDirectory { dir ->
        assumeTrue(File("/bin/sh").canExecute())
        val path = File(dir, "receipt")
        val script = RootSocketLifecycle.readyReceipt(path.path)
        assertFalse(shell(script).exitCode == 0)
        for (bad in listOf("ready", "ready\n\n", "unready\n", "ready\nextra", "ready\u0000")) {
            path.writeText(bad)
            assertFalse(shell(script).exitCode == 0)
        }
        path.writeText("ready\n")
        assertEquals(0, shell(script).exitCode)
        val actual = File(dir, "other")
        assertTrue(path.renameTo(actual))
        Files.createSymbolicLink(path.toPath(), actual.toPath())
        assertFalse(shell(script).exitCode == 0)
    }

    @Test fun ipv6ProbeDistinguishesUnsupportedRuleAndDoesNotInstallIt() = withDirectory { dir ->
        val redirect = RootSocketRedirect(File(dir, "root").path, 40530)
        val probe = redirect.probeIpv6()
        val failure = File(dir, "ip6tables-check-code")
        assertOk(probe)
        for (code in listOf(2, 3)) {
            failure.writeText("$code\n")
            assertEquals(RootSocketRedirect.IPV6_RULE_UNSUPPORTED, shell(probe).exitCode)
        }
        failure.writeText("4\n")
        assertEquals(1, shell(probe).exitCode)
        assertEquals(unrelated, rules("ip6tables"))
        assertFalse(File(dir, "installed").exists())
    }

    @Test fun startsBothFamiliesAndRejectsAnObsoleteOwner() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val root = File(dir, "root").path
        val lock = File(dir, "lock").path
        val first = RootSocketLifecycle(root, lock, "/bin/sh", tcpPlanning = true)
        val second = RootSocketLifecycle(root, lock, "/bin/sh")
        try {
            val epoch = File(dir, "network epoch").apply { writeText("fixture\n") }
            val source = RootSocketEpochSource(epoch, "0123456789abcdef0123456789abcdef")
            assertOk(first.start(owner, true, pidfd, socket, source), requireEvidence = true)
            assertOk(first.alive(true))
            assertEquals("fixture\n", File(root, "evidence4.json").readText())
            assertEquals("fixture\n", File(root, "evidence6.json").readText())
            assertEquals("4 fixture\n6 fixture\n", shell(first.readEvidence(true)).outputTail)
            assertTrue(File(root, "pid6.identity").isFile)
            assertRule("iptables", "169.254.0.0/16")
            assertRule("ip6tables", "fe80::/10")
            assertTrue(File(root, "ipv6.intent").isFile)
            assertOk(second.start(owner, false, pidfd, socket))
            assertOk(first.stop())
            assertFalse(shell(first.alive(true)).exitCode == 0)
            assertOk(second.alive(false))
            assertFalse(File(root, "evidence4.json").exists())
            assertFalse(File(root, "evidence6.json").exists())
            assertFalse(shell(first.readEvidence(true)).exitCode == 0)
            assertRule("iptables", "169.254.0.0/16")
            assertEquals(unrelated, rules("ip6tables"))
            val watcher = File(root, "watch.pid.identity")
            val held = File(root, "held")
            assertTrue(watcher.renameTo(held))
            try {
                assertFalse(shell(second.alive(false)).exitCode == 0)
            } finally {
                assertTrue(held.renameTo(watcher))
            }
            assertFalse(File(root, "pid6").exists())
            assertFalse(File(root, "ready6").exists())
        } finally {
            assertOk(second.stop())
            assertOk(first.stop())
        }
        assertTrue(listOf("pid", "pid6", "watch.pid", "ready4", "ready6", "generation").none { File(root, it).exists() })
        assertEquals(unrelated, rules("iptables"))
    }

    @Test fun malformedReadinessCanBeRolledBack() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val root = File(dir, "root").path
        val lifecycle = RootSocketLifecycle(root, File(dir, "lock").path, "/bin/sh")
        try {
            val failure = assertFailsWith<IllegalStateException> {
                rootLaunchWithRollback(launch = {
                    val result = shell(lifecycle.start(owner, false, pidfd, socket), badReady = true)
                    check(result.exitCode == 0) { result.outputTail }
                }, rollback = { assertOk(lifecycle.stop()) })
            }
            assertTrue(failure.message.orEmpty().contains("listener not ready"), failure.message)
            assertFalse(shell(lifecycle.alive(false)).exitCode == 0)
        } finally {
            assertOk(lifecycle.stop())
        }
        assertTrue(listOf("pid", "watch.pid", "ready4", "generation").none { File(root, it).exists() })
        assertFalse(File(dir, "installed").exists(), "rule applied before listener readiness")
    }

    @Test fun secondFamilyFailureRollsBackTheFirstFamily() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val root = File(dir, "root")
        val lifecycle = RootSocketLifecycle(root.path, File(dir, "lock").path, "/bin/sh")
        File(dir, "fail-ip6tables-insert").createNewFile()
        try {
            assertFailsWith<IllegalStateException> {
                rootLaunchWithRollback(launch = {
                    val result = shell(lifecycle.start(owner, true, pidfd, socket))
                    check(result.exitCode == 0) { result.outputTail }
                }, rollback = { assertOk(lifecycle.stop()) })
            }
            assertTrue(File(dir, "installed").readLines().contains("iptables"))
            assertEquals(unrelated, rules("iptables"))
            assertEquals(unrelated, rules("ip6tables"))
            assertTrue(listOf("pid", "pid6", "watch.pid", "ipv6.intent", "generation").none { File(root, it).exists() })
        } finally {
            assertOk(lifecycle.stop())
        }
    }

    @Test fun leavesListenersAndOwnershipUntilRuleRemovalCanBeVerified() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val root = File(dir, "root")
        val lifecycle = RootSocketLifecycle(root.path, File(dir, "lock").path, "/bin/sh")
        val blocked = File(dir, "fail-ip6tables-list")
        try {
            assertOk(lifecycle.start(owner, true, pidfd, socket))
            blocked.createNewFile()
            assertFalse(shell(lifecycle.stop()).exitCode == 0)
            assertTrue(listOf("pid", "pid6", "watch.pid", "ipv6.intent", "generation").all { File(root, it).isFile })
            assertRule("ip6tables", "fe80::/10")
        } finally {
            blocked.delete()
            assertOk(lifecycle.stop())
        }
        assertEquals(unrelated, rules("iptables"))
        assertEquals(unrelated, rules("ip6tables"))
    }

    @Test fun competingGenerationsCannotPublishWhileTheirPeerIsActive() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val root = File(dir, "root").path
        val lock = File(dir, "lock").path
        val legacyPath = File(dir, "legacy").path
        val socketRuntime = RootSocketLifecycle(root, lock, "/bin/sh", peerDirectories = listOf(legacyPath))
        val legacy = RootLifecycleTransaction(legacyPath, lockDirectory = lock, additionalPeerDirectories = listOf(root))
        try {
            assertOk(legacy.start(":", ":", owner))
            assertFalse(shell(socketRuntime.start(owner, true, pidfd, socket)).exitCode == 0)
            assertFalse(File(dir, "installed").exists())
            assertOk(legacy.stop(":"))
            assertOk(socketRuntime.start(owner, true, pidfd, socket))
            assertFalse(shell(legacy.start(":", ":", owner)).exitCode == 0)
            assertFalse(shell(RootHotspotInterlock.adaptersIdle(listOf(root))).exitCode == 0)
            assertOk(socketRuntime.alive(true))
        } finally {
            assertOk(socketRuntime.stop())
            assertOk(legacy.stop(":"))
        }
        assertOk(RootHotspotInterlock.adaptersIdle(listOf(root)))
    }

    @Test fun watchdogRetiresListenersWhenOwnerExits() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val ownerProcess = ProcessBuilder("/bin/sh", "-c", "echo \"\$\$\"; exec /bin/sleep 20").start()
        val root = File(dir, "root").path
        val lifecycle = RootSocketLifecycle(root, File(dir, "lock").path, "/bin/sh")
        try {
            val pid = ownerProcess.inputStream.bufferedReader().use { it.readLine().toInt() }
            val ticks = requireNotNull(RootProcessIdentity.startTime(File("/proc/$pid/stat").readText()))
            assertOk(lifecycle.start(RootOwnerIdentity(pid, ticks), false, pidfd, socket))
            assertOk(lifecycle.alive(false))
            ownerProcess.destroy()
            assertOk(
                "remaining=8; while test -e '$root/generation'; do " +
                    "test \"\$remaining\" -gt 0 || exit 1; remaining=\$((remaining-1)); sleep 1; done",
            )
            assertFalse(File(root, "pid").exists())
            assertFalse(File(root, "watch.pid").exists())
            assertEquals(unrelated, rules("iptables"))
        } finally {
            ownerProcess.destroyForcibly()
            assertOk(lifecycle.stop())
        }
    }

    @Test fun packetReadinessPrecedesHooksAndOwnedCleanupPreservesProcessOnFailure() = withDirectory(packet = true) { dir ->
        val (pidfd, helper) = fixtures(RootPackagedHelper.PACKET)
        val root = File(dir, "root")
        val packet = RootPacketLifecycle(root.path, File(dir, "lock").path, "/bin/sh")
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val failure = File(dir, "fail-ip6tables-INPUT-list")
        try {
            assertOk(packet.probe(false))
            assertFalse(File(dir, "installed").exists())
            assertOk(packet.start(owner, true, pidfd, helper))
            assertOk(packet.alive(true))
            val snapshot = RootPacketMetrics.parse(
                "output " + File(root, "metrics-output").readText() +
                    "input " + File(root, "metrics-input").readText(),
            )
            assertEquals(RootPacketMetrics(2, 3, 0, 0), snapshot?.get("output"))
            assertEquals(RootPacketMetrics(4, 5, 1, 2), snapshot?.get("input"))
            assertOk(packet.readMetrics())
            for (tool in listOf("iptables", "ip6tables")) {
                val installed = rules(tool).filter { "--comment dppass-root-packet" in it }
                assertEquals(2, installed.size)
                assertTrue(installed.all { "--queue-num 46192 --queue-bypass" in it })
                val inbound = inputRules(tool).filter { "--comment dppass-root-packet" in it }
                assertEquals(2, inbound.size)
                assertTrue(inbound.all { "--ctdir REPLY" in it && "--queue-num 46193 --queue-bypass" in it })
            }
            failure.createNewFile()
            assertFalse(shell(packet.stop()).exitCode == 0)
            assertTrue(File(root, "pid.identity").isFile)
            assertTrue(File(root, "pid6.identity").isFile)
            assertTrue(File(root, "ipv6.intent").isFile)
            assertFalse(shell(RootHotspotInterlock.adaptersIdle(listOf(root.path))).exitCode == 0)
        } finally {
            failure.delete()
            assertOk(packet.stop())
        }
        assertEquals(unrelated, rules("iptables"))
        assertEquals(unrelated, rules("ip6tables"))
        assertTrue(listOf("pid", "pid6", "watch.pid", "ready", "ready-input", "generation", "metrics-input", "metrics-output").none { File(root, it).exists() })
        for (tool in listOf("iptables", "ip6tables")) {
            assertEquals(listOf("-P INPUT ACCEPT", "-A INPUT -p udp -j ACCEPT"), inputRules(tool))
        }
    }

    @Test fun packetRejectsSocketReceiptAndLeavesNoHooks() = withDirectory(packet = true) { dir ->
        val (pidfd, helper) = fixtures(RootPackagedHelper.PACKET)
        val root = File(dir, "root")
        val packet = RootPacketLifecycle(root.path, File(dir, "lock").path, "/bin/sh")
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        try {
            val result = shell(packet.start(owner, false, pidfd, helper), badReady = true)
            assertFalse(result.exitCode == 0)
            assertTrue(result.outputTail.contains("NFQUEUE readiness unconfirmed"), result.outputTail)
            assertFalse(File(dir, "installed").exists())
        } finally {
            assertOk(packet.stop())
        }
        assertFalse(File(root, "generation").exists())
    }

    @Test fun packetRejectsMissingInputReadinessAndRollsBackBothChildren() = withDirectory(packet = true) { dir ->
        val (pidfd, helper) = fixtures(RootPackagedHelper.PACKET)
        val root = File(dir, "root")
        val packet = RootPacketLifecycle(root.path, File(dir, "lock").path, "/bin/sh")
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        File(dir, "bad-input-ready").createNewFile()
        try {
            val result = shell(packet.start(owner, false, pidfd, helper))
            assertFalse(result.exitCode == 0)
            assertTrue(result.outputTail.contains("NFQUEUE readiness unconfirmed"), result.outputTail)
            assertFalse(File(dir, "installed").exists())
        } finally {
            assertOk(packet.stop())
        }
        assertTrue(listOf("pid", "pid6", "generation", "ready-input").none { File(root, it).exists() })
    }

    private fun fixtures(kind: RootPackagedHelper = RootPackagedHelper.SOCKET): Pair<RootHelperDeployment.Staged, RootHelperDeployment.Staged> {
        val pidfd = System.getenv("DPPASS_ROOT_SOCKET_TEST_PIDFD")
        val socket = System.getenv("DPPASS_ROOT_SOCKET_TEST_HELPER")
        assumeTrue(pidfd != null && socket != null, "requires the host ROOT socket fixtures from CI")
        fun stage(path: String, kind: RootPackagedHelper): RootHelperDeployment.Staged {
            val file = File(path)
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(file.readBytes()).joinToString("") { "%02x".format(it) }
            return RootHelperDeployment.Staged(file, digest, kind)
        }
        return stage(requireNotNull(pidfd), RootPackagedHelper.PIDFD) to
            stage(requireNotNull(socket), kind)
    }

    private class FirewallFixture(private val dir: File, private val packet: Boolean) {
        val unrelated = listOf("-P OUTPUT ACCEPT", "-A OUTPUT -p udp -j ACCEPT")

        init {
            for (tool in listOf("iptables", "ip6tables")) {
                File(dir, "$tool.rules").writeText(unrelated.joinToString("\n", postfix = "\n"))
                File(dir, "$tool.input.rules").writeText("-P INPUT ACCEPT\n-A INPUT -p udp -j ACCEPT\n")
                File(dir, tool).apply {
                    writeText(firewallScript)
                    assertTrue(setExecutable(true))
                }
            }
        }

        fun rules(tool: String): List<String> = File(dir, "$tool.rules").readLines()

        fun inputRules(tool: String): List<String> = File(dir, "$tool.input.rules").readLines()

        fun assertRule(tool: String, except: String) {
            val rule = "-A OUTPUT -p tcp -m owner ! --uid-owner 0 -m addrtype --dst-type UNICAST ! -d $except " +
                "-m multiport --dports 80,443 -m comment --comment dppass-root-socket -j REDIRECT --to-ports 40530"
            assertEquals(unrelated.first(), rules(tool).first())
            assertEquals(listOf(rule, unrelated.last()), rules(tool).drop(1))
        }

        fun assertOk(script: String, requireEvidence: Boolean = false) {
            val result = shell(script, requireEvidence = requireEvidence)
            assertEquals(0, result.exitCode, result.outputTail)
        }

        fun shell(script: String, badReady: Boolean = false, requireEvidence: Boolean = false): RootCommandRunner.Result {
            val command = ProcessBuilder("/bin/sh", "-s").apply {
                environment()["PATH"] = dir.path + ":" + environment()["PATH"]
                environment()["DPPASS_SOCKET_TEST_DIR"] = dir.path
                if (packet) environment()["DPPASS_PACKET_TEST"] = "1"
                if (File(dir, "bad-input-ready").exists()) environment()["DPPASS_PACKET_TEST_BAD_INPUT"] = "1"
                if (badReady) environment()["DPPASS_SOCKET_TEST_BAD_READY"] = "1"
                if (requireEvidence) environment()["DPPASS_SOCKET_TEST_REQUIRE_EVIDENCE"] = "1"
            }
            return RootCommandRunner.runScript(command, script, timeoutMillis = 30_000L)
        }

        companion object {
            private val firewallScript = """
                #!/bin/sh
                set -eu
                tool=${'$'}{0##*/}
                directory=${'$'}DPPASS_SOCKET_TEST_DIR
                table="${'$'}directory/${'$'}tool.rules"
                kind=nat
                if test -n "${'$'}{DPPASS_PACKET_TEST:-}"; then kind=mangle; fi
                test "${'$'}1 ${'$'}2" = "-t ${'$'}kind"
                chain=${'$'}4
                case "${'$'}chain" in
                    OUTPUT) ;;
                    INPUT) test "${'$'}kind" = mangle; table="${'$'}directory/${'$'}tool.input.rules" ;;
                    *) exit 2 ;;
                esac
                action=${'$'}3
                shift 4
                record="-A ${'$'}chain ${'$'}*"
                case "${'$'}action" in
                    -S)
                        test ! -f "${'$'}directory/fail-${'$'}tool-list"
                        test ! -f "${'$'}directory/fail-${'$'}tool-${'$'}chain-list"
                        cat "${'$'}table"
                        ;;
                    -I)
                        test ! -f "${'$'}directory/fail-${'$'}tool-insert"
                        case "${'$'}tool" in
                            iptables) receipt=ready4 ;;
                            ip6tables) receipt=ready6 ;;
                        esac
                        expected=ready
                        if test "${'$'}kind" = mangle; then
                            receipt=ready
                            expected="ready 3 1=pass 2=pass 3=pass"
                            test "${'$'}(cat "${'$'}directory/root/ready-input")" = "ready 3 input=wsize"
                        fi
                        test "${'$'}(cat "${'$'}directory/root/${'$'}receipt")" = "${'$'}expected"
                        { head -n 1 "${'$'}table"; printf '%s\n' "${'$'}record"; tail -n +2 "${'$'}table"; } > "${'$'}table.tmp"
                        mv "${'$'}table.tmp" "${'$'}table"
                        printf '%s\n' "${'$'}tool" >> "${'$'}directory/installed"
                        ;;
                    -C)
                        code="${'$'}directory/${'$'}tool-check-code"
                        if test -f "${'$'}code"; then exit "${'$'}(cat "${'$'}code")"; fi
                        grep -Fxq -- "${'$'}record" "${'$'}table"
                        ;;
                    -D)
                        grep -Fvx -- "${'$'}record" "${'$'}table" > "${'$'}table.tmp"
                        mv "${'$'}table.tmp" "${'$'}table"
                        ;;
                    *) exit 2 ;;
                esac
            """.trimIndent() + "\n"
        }
    }

    private fun withDirectory(packet: Boolean = false, block: FirewallFixture.(File) -> Unit) {
        val dir = Files.createTempDirectory("dppass-root-socket-lifecycle").toFile()
        try {
            FirewallFixture(dir, packet).block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }
}
