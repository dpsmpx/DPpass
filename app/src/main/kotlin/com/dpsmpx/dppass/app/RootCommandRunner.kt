package com.dpsmpx.dppass.app

import java.io.ByteArrayOutputStream
import java.util.concurrent.ExecutionException
import java.util.concurrent.FutureTask
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

/**
 * Common legacy ROOT command lifecycle. The caller still owns permission,
 * rule installation and rollback. Drain stdout/stderr concurrently with
 * waitFor so a full pipe cannot prevent the shell from exiting.
 *
 * Legacy commands retain only the last 400 bytes; a daemon reader and bounded join
 * prevent an inherited stdout descriptor from blocking the caller.
 */
internal object RootCommandRunner {
    private const val TAIL_BYTES = 400
    private const val DRAIN_TIMEOUT_MS = 250L
    private const val TERMINATION_TIMEOUT_MS = 1_000L

    data class Result(val exitCode: Int, val outputTail: String)
    data class CompleteResult(val exitCode: Int, val stdout: String)

    private const val COMPLETE_LIMIT = 256 * 1024
    private const val SCRIPT_LIMIT = 512 * 1024

    /** Read-only evidence commands: no truncation, no stderr and strict UTF-8. */
    fun runComplete(command: List<String>, timeoutMillis: Long = 15_000L): CompleteResult {
        val args = command.toList()
        require(args.isNotEmpty() && args[0].isNotBlank() && timeoutMillis > 0)
        require(args.none { '\u0000' in it }) { "ROOT: invalid command argument" }
        val process = ProcessBuilder(args).start()
        val result = runCaptured(process, timeoutMillis, complete = true)
        return CompleteResult(result.exitCode, result.outputTail)
    }

    fun run(command: List<String>, timeoutMillis: Long = 15_000L): Result {
        val args = command.toList()
        require(args.isNotEmpty() && args[0].isNotBlank() && timeoutMillis > 0)
        require(args.none { '\u0000' in it }) { "ROOT: invalid command argument" }
        return runProcess(ProcessBuilder(args).redirectErrorStream(true).start(), timeoutMillis)
    }

    /** Feed an internally generated script to a shell reading stdin.
     * Linux limits the size of each exec argument, including sh -c bodies.
     */
    fun runScript(command: ProcessBuilder, script: String, timeoutMillis: Long): Result {
        require(script.isNotBlank() && '\u0000' !in script && timeoutMillis > 0)
        // Parse the whole body before executing it. An intentional early
        // exit in a valid transaction must not cut off the writer.
        val input = "(\n$script\n)\n".encodeToByteArray()
        require(input.size <= SCRIPT_LIMIT)
        val process = command.redirectErrorStream(true).start()
        return runCaptured(process, timeoutMillis, complete = false, script = input)
    }

    // Caller owns this immediate child only, not an arbitrary descendant tree.
    // Exposed internally to exercise termination and stream failures without su.
    internal fun runProcess(process: Process, timeoutMillis: Long): Result = runCaptured(process, timeoutMillis, complete = false)

    private fun runCaptured(
        process: Process, timeoutMillis: Long, complete: Boolean, script: ByteArray? = null,
    ): Result {
        val tail = OutputTail()
        val full = ByteArrayOutputStream()
        var overflow = false
        var stderrPresent = false
        val errorDrain = if (complete) {
            FutureTask<Unit> {
                process.errorStream.use { input ->
                    val buffer = ByteArray(4096)
                    while (true) {
                        val count = input.read(buffer)
                        if (count < 0) break
                        if (count > 0) stderrPresent = true
                    }
                }
            }
        } else {
            null
        }
        val drain = FutureTask<Unit> {
            process.inputStream.use { input ->
                val buffer = ByteArray(4096)
                while (true) {
                    val count = input.read(buffer)
                    if (count < 0) break
                    if (count > 0) {
                        if (!complete) {
                            tail.append(buffer, count)
                        } else if (count <= COMPLETE_LIMIT - full.size()) {
                            full.write(buffer, 0, count)
                        } else {
                            overflow = true
                        }
                    }
                }
            }
        }
        val reader = Thread(drain, "dppass-root-output").apply { isDaemon = true }
        val writer = script?.let { input -> FutureTask<Unit> { process.outputStream.use { it.write(input) } } }
        var primary: Throwable? = null
        try {
            reader.start()
            errorDrain?.let { task -> Thread(task, "dppass-root-stderr").apply { isDaemon = true }.start() }
            // su commands are noninteractive after the external root grant.
            if (writer == null) {
                process.outputStream.close()
            } else {
                Thread(writer, "dppass-root-script").apply { isDaemon = true }.start()
            }
            if (!process.waitFor(timeoutMillis, TimeUnit.MILLISECONDS)) {
                error("su: timeout")
            }
            try {
                drain.get(DRAIN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                errorDrain?.get(DRAIN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
            } catch (_: TimeoutException) {
                // A descendant may still own the pipe. Do not wait forever
                // for EOF or close a blocking stream on the caller thread.
                error("su: output drain timeout")
            } catch (failure: ExecutionException) {
                throw IllegalStateException("su: output drain failed", failure.cause ?: failure)
            }
            if (writer != null && process.exitValue() == 0) {
                // A command that rejected the script can close stdin early.
                // Keep its nonzero exit and diagnostic output authoritative.
                try {
                    writer.get(DRAIN_TIMEOUT_MS, TimeUnit.MILLISECONDS)
                } catch (_: TimeoutException) {
                    error("su: script write timeout")
                } catch (failure: ExecutionException) {
                    throw IllegalStateException("su: script write failed", failure.cause ?: failure)
                }
            }
            val output = if (complete) {
                check(!overflow) { "su: complete output limit exceeded" }
                check(!stderrPresent) { "su: unexpected stderr" }
                full.toByteArray().decodeToString(throwOnInvalidSequence = true)
            } else {
                tail.text()
            }
            return Result(process.exitValue(), output)
        } catch (failure: Throwable) {
            primary = failure
            throw failure
        } finally {
            // Interrupted waitFor clears the interrupt bit. Restore it only
            // after a bounded attempt to terminate our immediate child.
            var interrupted = Thread.interrupted() || primary is InterruptedException
            val cleanup = try {
                if (process.isAlive) {
                    process.destroyForcibly()
                    check(process.waitFor(TERMINATION_TIMEOUT_MS, TimeUnit.MILLISECONDS)) {
                        "su: immediate child termination unconfirmed"
                    }
                }
                null
            } catch (failure: Exception) {
                if (failure is InterruptedException) interrupted = true
                failure
            } finally {
                if (!drain.isDone) drain.cancel(true)
                errorDrain?.let { if (!it.isDone) it.cancel(true) }
                writer?.let { if (!it.isDone) it.cancel(true) }
                if (interrupted) Thread.currentThread().interrupt()
            }
            if (cleanup != null) {
                val original = primary
                if (original == null) throw cleanup
                if (original !== cleanup) original.addSuppressed(cleanup)
            }
        }
    }

    private class OutputTail {
        private val ring = ByteArray(TAIL_BYTES)
        private var next = 0
        private var size = 0

        fun append(bytes: ByteArray, count: Int) {
            for (i in maxOf(0, count - ring.size) until count) {
                ring[next] = bytes[i]
                next = (next + 1) % ring.size
                size = minOf(size + 1, ring.size)
            }
        }

        fun text(): String {
            val start = (next - size + ring.size) % ring.size
            return ByteArray(size) { i -> ring[(start + i) % ring.size] }.decodeToString()
        }
    }
}
