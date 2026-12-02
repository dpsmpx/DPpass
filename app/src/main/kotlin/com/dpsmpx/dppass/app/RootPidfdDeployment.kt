package com.dpsmpx.dppass.app

import android.content.Context
import android.os.Build
import java.io.File
import java.io.FileNotFoundException
import java.io.InputStream
import java.security.MessageDigest

internal enum class RootPackagedHelper(val assetDirectory: String, val executable: String, val version: String) {
    PIDFD("root-pidfd", "root-pidfd", "dppass-root-pidfd/1"),
    SOCKET("root-socket", "dppass-root-socket", "dppass-root-socket/1"),
    PACKET("root-packet", "dppass-root-packet", "dppass-root-packet/1"),
}

/** Copies signed APK assets to a private staging file, without executing them. */
internal object RootHelperDeployment {
    private val bit64 = setOf("arm64-v8a", "x86_64")
    private val supported = bit64 + "armeabi-v7a"
    const val MAX_BYTES = 4 * 1024 * 1024

    data class Staged(val file: File, val digest: String, val helper: RootPackagedHelper) {
        fun install(directory: String): String = RootPidfdInstall.script(directory, file.absolutePath, digest, helper)
        fun discard() { file.delete() }
    }

    fun stage(context: Context, helper: RootPackagedHelper): Staged? = stage(
        context.noBackupFilesDir, helper, Build.SUPPORTED_ABIS.asList(),
        android.os.Process.is64Bit(), context.assets::open,
    )

    /** Проверка наличия для интерфейса. Содержимое проверяется при подготовке файла. */
    fun available(context: Context, helper: RootPackagedHelper): Boolean =
        available(helper, Build.SUPPORTED_ABIS.asList(), android.os.Process.is64Bit(), context.assets::open)

    internal fun available(
        helper: RootPackagedHelper, abis: List<String>, is64Bit: Boolean, open: (String) -> InputStream,
    ): Boolean =
        hasAssets(helper, abis, is64Bit, open) &&
            hasAssets(RootPackagedHelper.PIDFD, abis, is64Bit, open)

    private fun hasAssets(
        helper: RootPackagedHelper, abis: List<String>, is64Bit: Boolean, open: (String) -> InputStream,
    ): Boolean {
        fun exists(path: String): Boolean = try {
            open(path).use { true }
        } catch (_: FileNotFoundException) {
            false
        }
        for (abi in candidates(helper, abis, is64Bit)) {
            val base = "${helper.assetDirectory}/$abi"
            if (exists("$base/helper.sha256")) return exists("$base/helper.bin")
        }
        return false
    }

    private fun candidates(helper: RootPackagedHelper, abis: List<String>, is64Bit: Boolean): List<String> {
        val known = abis.filter { it in supported }
        return if (helper == RootPackagedHelper.PIDFD) {
            known.take(1)
        } else {
            known.filter { (it in bit64) == is64Bit }
        }
    }

    internal fun stage(
        directory: File,
        helper: RootPackagedHelper,
        abis: List<String>,
        is64Bit: Boolean,
        open: (String) -> InputStream,
    ): Staged? {
        for (abi in candidates(helper, abis, is64Bit)) {
            stageAbi(directory, helper, abi, open)?.let { return it }
        }
        return null
    }

    private fun stageAbi(
        directory: File, helper: RootPackagedHelper, abi: String, open: (String) -> InputStream,
    ): Staged? {
        val base = "${helper.assetDirectory}/$abi"
        val digest = try {
            open("$base/helper.sha256").use { stream ->
                val bytes = ByteArray(66)
                var size = 0
                while (size < bytes.size) {
                    val n = stream.read(bytes, size, bytes.size - size)
                    if (n < 0) break
                    check(n > 0) { "ROOT: stalled helper digest" }
                    size += n
                }
                check(size == 65 && bytes[64] == 10.toByte()) { "ROOT: invalid helper digest" }
                bytes.copyOfRange(0, 64).decodeToString()
            }
        } catch (_: FileNotFoundException) {
            return null
        }
        require(digest.matches(Regex("[0-9a-f]{64}")))
        val staged = File.createTempFile(helper.assetDirectory + "-", ".bin", directory)
        try {
            val hash = MessageDigest.getInstance("SHA-256")
            var count = 0
            open("$base/helper.bin").use { input ->
                staged.outputStream().use { output ->
                    val buffer = ByteArray(8192)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        check(n > 0) { "ROOT: stalled helper asset" }
                        count += n
                        check(count <= MAX_BYTES) { "ROOT: helper exceeds size bound" }
                        hash.update(buffer, 0, n)
                        output.write(buffer, 0, n)
                    }
                }
            }
            check(count > 0 && hash.digest().joinToString("") { "%02x".format(it) } == digest) {
                "ROOT: helper checksum mismatch"
            }
            return Staged(staged, digest, helper)
        } catch (failure: Throwable) {
            staged.delete()
            throw failure
        }
    }
}

internal object RootPidfdDeployment {
    fun stage(context: Context): RootHelperDeployment.Staged? =
        RootHelperDeployment.stage(context, RootPackagedHelper.PIDFD)
}
