package com.dpsmpx.dppass.app

import java.io.File
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

/** Managed pipe. Only its EOF can request shutdown of the ROOT supervisor. */
internal class RootSocketSupervisor private constructor(private val process: Process) {
    private val ready = CountDownLatch(1)

    @Volatile private var readySeen = false

    val alive: Boolean get() = readySeen && process.isAlive

    init {
        Thread({
            try {
                process.inputStream.bufferedReader().useLines { lines ->
                    lines.forEach {
                        if (it == READY) {
                            readySeen = true
                            ready.countDown()
                        }
                        if (it == STOPPING) readySeen = false
                    }
                }
            } catch (_: java.io.IOException) {
                // A failed pipe cannot be treated as a readiness receipt.
            } finally {
                readySeen = false
                ready.countDown()
            }
        }, "dppass-root-supervisor").apply { isDaemon = true }.start()
    }

    fun awaitReady() {
        check(ready.await(20L, TimeUnit.SECONDS) && alive) { "ROOT Socket: не получено подтверждение запуска" }
    }

    fun stop() {
        process.outputStream.close()
        check(process.waitFor(12L, TimeUnit.SECONDS)) { "ROOT Socket: ожидается снятие правил" }
    }

    companion object {
        private const val READY = "dppass-root-socket-supervised/1 ready"
        private const val STOPPING = "dppass-root-socket-supervised/1 stopping"

        fun launch(scriptFile: File): RootSocketSupervisor {
            val path = "'" + scriptFile.absolutePath.replace("'", "'\\''") + "'"
            val process = ProcessBuilder("su", "-c", "exec /system/bin/sh $path").redirectErrorStream(true).start()
            return RootSocketSupervisor(process)
        }
    }
}
