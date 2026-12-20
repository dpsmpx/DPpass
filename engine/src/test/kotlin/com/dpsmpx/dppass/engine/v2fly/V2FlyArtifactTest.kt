package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.core.Checksums
import com.dpsmpx.dppass.diagnostics.Outcome
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs

internal fun withWorkerFixture(check: (java.io.File, ByteArray, String) -> Unit) {
    val dir = Files.createTempDirectory("v2fly-artifact").toFile()
    try {
        val bytes = ByteArray(64)
        byteArrayOf(0x7f, 69, 76, 70, 2, 1, 1).copyInto(bytes)
        bytes[16] = 3
        bytes[18] = 183.toByte()
        val file = dir.resolve(V2FlyArtifact.BINARY)
        file.writeBytes(bytes)
        val hash = Checksums.sha256(bytes)
        val manifest = """{"schema":1,"backend":"v2fly","version":"5.53.0","revision":"${V2FlyArtifact.REVISION}","minSdk":26,"ndk":"30.0.16248370",""" +
            """"artifacts":{"arm64-v8a":{"path":"lib/arm64-v8a/libdppassv2fly.so","size":64,"sha256":"$hash"}}}"""
        check(dir, bytes, manifest)
    } finally {
        dir.deleteRecursively()
    }
}

class V2FlyArtifactTest {
    @Test
    fun verifiesInstalledAbiAndRejectsTampering() {
        withWorkerFixture { dir, bytes, manifest ->
            val file = dir.resolve(V2FlyArtifact.BINARY)
            val hash = Checksums.sha256(bytes)
            fun verify(text: String = manifest, abis: List<String> = listOf("arm64-v8a"), sdk: Int = 35) =
                V2FlyArtifact.verifyInstalled(text, dir, abis, sdk)
            val artifact = assertIs<Outcome.Success<V2FlyArtifact>>(verify()).value
            assertEquals("arm64-v8a", artifact.abi)
            assertFalse(artifact.toString().contains(dir.path))
            artifact.digestForEngine().fill(0)
            assertEquals(hash, artifact.digestForEngine().joinToString("") { "%02x".format(it.toInt() and 255) })
            assertIs<Outcome.Failure>(verify(abis = listOf("x86_64")))
            assertIs<Outcome.Failure>(verify(sdk = 25))
            assertIs<Outcome.Failure>(verify(manifest.replace("lib/arm64-v8a/libdppassv2fly.so", "../worker")))
            assertIs<Outcome.Failure>(verify(manifest.replace("\"schema\":1", "\"schema\":1,\"schema\":1")))
            bytes[63] = 1
            file.writeBytes(bytes)
            assertIs<Outcome.Failure>(verify())
        }
    }
}
