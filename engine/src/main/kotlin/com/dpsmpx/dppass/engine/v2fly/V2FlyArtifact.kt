package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import java.io.File
import java.security.MessageDigest

/** Only construct from an explicitly trusted installed-package manifest. */
class V2FlyArtifact private constructor(
    val abi: String,
    internal val executable: String,
    private val digest: ByteArray,
) {
    internal fun digestForEngine(): ByteArray = digest.copyOf()

    override fun toString(): String = "V2FlyArtifact(abi=$abi, version=$VERSION)"

    companion object {
        const val VERSION = "5.53.0"
        const val REVISION = "b53bebbb859f2970e99432d53047a1bb8620e987"
        const val BINARY = "libdppassv2fly.so"
        private const val MAX_BYTES = 64L * 1024 * 1024
        private val HASH = Regex("[0-9a-f]{64}")
        private val MACHINES = mapOf("arm64-v8a" to (2 to 183), "armeabi-v7a" to (1 to 40), "x86_64" to (2 to 62))

        /**
         * Manifest trust is supplied by the platform (signed installed APK),
         * not by a self-declared hash. Only the fixed library filename can
         * be selected. Go checks the hash again on the inode used for exec.
         */
        fun verifyInstalled(manifest: String, directory: File, processAbis: List<String>, sdk: Int): Outcome<V2FlyArtifact> {
            return try {
                require(manifest.length in 1..8192)
                val root = Json.parse(manifest) as JsonObject
                require(root.fields.keys == setOf("schema", "backend", "version", "revision", "minSdk", "ndk", "artifacts"))
                require(root["schema"] == JsonNumber("1"))
                require(root["backend"] == JsonString("v2fly") && root["version"] == JsonString(VERSION))
                require(root["revision"] == JsonString(REVISION))
                val minSdk = (root["minSdk"] as JsonNumber).toIntOrNull()
                require(minSdk == 26 && sdk >= minSdk)
                require(root["ndk"] == JsonString("30.0.16248370"))
                val entries = (root["artifacts"] as JsonObject).fields
                require(entries.isNotEmpty() && entries.keys.all { it in MACHINES })
                for ((abi, value) in entries) {
                    val entry = value as JsonObject
                    require(entry.fields.keys == setOf("path", "size", "sha256"))
                    require(entry["path"] == JsonString("lib/$abi/$BINARY"))
                    require((entry["size"] as JsonNumber).toLongOrNull() in 20L..MAX_BYTES)
                    require(HASH.matches((entry["sha256"] as JsonString).value))
                }
                val dir = directory.canonicalFile
                require(dir.isDirectory)
                val file = dir.resolve(BINARY)
                require(file.isFile && file.canonicalFile == file)
                val header = ByteArray(20)
                val actual = MessageDigest.getInstance("SHA-256")
                var count = 0L
                file.inputStream().use { input ->
                    var offset = 0
                    while (offset < header.size) {
                        val n = input.read(header, offset, header.size - offset)
                        require(n > 0)
                        offset += n
                    }
                    actual.update(header)
                    count += header.size
                    val buffer = ByteArray(65536)
                    while (true) {
                        val n = input.read(buffer)
                        if (n < 0) break
                        count += n
                        require(count <= MAX_BYTES)
                        actual.update(buffer, 0, n)
                    }
                }
                require(header.copyOfRange(0, 4).contentEquals(byteArrayOf(0x7f, 69, 76, 70)))
                require(header[5] == 1.toByte() && header[6] == 1.toByte() && header[16] == 3.toByte() && header[17] == 0.toByte())
                val machine = (header[18].toInt() and 255) or ((header[19].toInt() and 255) shl 8)
                val elf = header[4].toInt() to machine
                val abi = processAbis.firstOrNull { it in entries && MACHINES[it] == elf }
                    ?: return unavailable()
                val entry = entries.getValue(abi) as JsonObject
                val digest = actual.digest()
                val expected = (entry["sha256"] as JsonString).value
                require(count == (entry["size"] as JsonNumber).toLongOrNull())
                require(expected == digest.joinToString("") { "%02x".format(it.toInt() and 255) })
                Outcome.Success(V2FlyArtifact(abi, file.path, digest))
            } catch (_: Exception) {
                unavailable()
            }
        }

        private fun unavailable(): Outcome.Failure =
            Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "V2Fly: установленный бинарник или манифест не прошёл проверку")
    }
}
