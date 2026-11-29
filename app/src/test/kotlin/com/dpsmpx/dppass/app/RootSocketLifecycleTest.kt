package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import java.security.MessageDigest
import org.junit.jupiter.api.Assumptions.assumeTrue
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

    @Test fun startsBothFamiliesAndRejectsAnObsoleteOwner() = withDirectory { dir ->
        val (pidfd, socket) = fixtures()
        val owner = RootOwnerIdentity(ProcessHandle.current().pid().toInt(), RootProcessIdentity.currentAppStartTime())
        val root = File(dir, "root").path
        val lock = File(dir, "lock").path
        val first = RootSocketLifecycle(root, lock, "/bin/sh")
        val second = RootSocketLifecycle(root, lock, "/bin/sh")
        try {
            assertOk(first.start(owner, true, pidfd, socket))
            assertOk(first.alive(true))
            assertTrue(File(root, "pid6.identity").isFile)
            assertOk(second.start(owner, false, pidfd, socket))
            assertOk(first.stop())
            assertFalse(shell(first.alive(true)).exitCode == 0)
            assertOk(second.alive(false))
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
        } finally {
            ownerProcess.destroyForcibly()
            assertOk(lifecycle.stop())
        }
    }

    private fun fixtures(): Pair<RootHelperDeployment.Staged, RootHelperDeployment.Staged> {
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
            stage(requireNotNull(socket), RootPackagedHelper.SOCKET)
    }

    private fun assertOk(script: String) {
        val result = shell(script)
        assertEquals(0, result.exitCode, result.outputTail)
    }

    private fun shell(script: String, badReady: Boolean = false): RootCommandRunner.Result {
        val command = ProcessBuilder("/bin/sh", "-s").apply {
            if (badReady) environment()["DPPASS_SOCKET_TEST_BAD_READY"] = "1"
        }
        return RootCommandRunner.runScript(command, script, timeoutMillis = 25_000L)
    }

    private fun withDirectory(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("dppass-root-socket-lifecycle").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }
}
