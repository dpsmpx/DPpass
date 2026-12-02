package com.dpsmpx.dppass.app

import java.io.ByteArrayInputStream
import java.io.File
import java.io.FileNotFoundException
import java.nio.file.Files
import java.security.MessageDigest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class RootHelperDeploymentTest {
    @Test fun selectableSocketRequiresBothCompleteAssetPairsForSupportedAbis() {
        val abis = listOf("arm64-v8a", "x86_64", "armeabi-v7a")
        val assets = setOf(
            "root-socket/x86_64/helper.sha256", "root-socket/x86_64/helper.bin",
            "root-pidfd/arm64-v8a/helper.sha256", "root-pidfd/arm64-v8a/helper.bin",
        )
        fun available(files: Set<String>, is64Bit: Boolean = true): Boolean =
            RootHelperDeployment.available(RootPackagedHelper.SOCKET, abis, is64Bit) { path ->
                if (path in files) ByteArrayInputStream(byteArrayOf()) else throw FileNotFoundException(path)
            }
        assertTrue(available(assets))
        assertFalse(available(assets, is64Bit = false))
        for (missing in assets) assertFalse(available(assets - missing))
        assertFalse(available(assets + "root-socket/arm64-v8a/helper.sha256"))
    }

    @Test fun socketStagesOnlyAnAvailableMatchingAbi() = withDirectory { dir ->
        val input = "synthetic helper".encodeToByteArray()
        val digest = checksum(input)
        val opened = mutableListOf<String>()
        val helper = RootPackagedHelper.SOCKET
        val candidates = listOf("arm64-v8a", "x86_64", "armeabi-v7a")
        fun stage(is64: Boolean) = RootHelperDeployment.stage(dir, helper, candidates, is64) { name ->
            opened += name
            when (name) {
                "root-socket/x86_64/helper.sha256" -> ByteArrayInputStream((digest + "\n").encodeToByteArray())
                "root-socket/x86_64/helper.bin" -> ByteArrayInputStream(input)
                else -> throw FileNotFoundException()
            }
        }
        val staged = assertNotNull(stage(true))
        assertEquals(input.decodeToString(), staged.file.readText())
        assertEquals(digest, staged.digest)
        assertEquals(helper, staged.helper)
        assertEquals(
            listOf(
                "root-socket/arm64-v8a/helper.sha256", "root-socket/x86_64/helper.sha256",
                "root-socket/x86_64/helper.bin",
            ),
            opened,
        )
        staged.discard()
        opened.clear()
        assertNull(stage(false))
        assertEquals(listOf("root-socket/armeabi-v7a/helper.sha256"), opened)
        assertTrue(dir.list().orEmpty().isEmpty())
    }

    @Test fun corruptSocketAssetFailsWithoutAbiFallbackOrTemporaryFile() = withDirectory { dir ->
        val opened = mutableListOf<String>()
        assertFailsWith<IllegalStateException> {
            RootHelperDeployment.stage(dir, RootPackagedHelper.SOCKET, listOf("arm64-v8a", "x86_64"), true) { name ->
                opened += name
                val value = if (name.endsWith(".sha256")) "0".repeat(64) + "\n" else "mismatch"
                ByteArrayInputStream(value.encodeToByteArray())
            }
        }
        assertEquals(listOf("root-socket/arm64-v8a/helper.sha256", "root-socket/arm64-v8a/helper.bin"), opened)
        assertTrue(dir.list().orEmpty().isEmpty())
    }

    private fun checksum(raw: ByteArray) = MessageDigest.getInstance("SHA-256")
        .digest(raw).joinToString("") { "%02x".format(it) }

    private fun withDirectory(block: (File) -> Unit) {
        val dir = Files.createTempDirectory("dppass-root-staging").toFile()
        try {
            block(dir)
        } finally {
            dir.deleteRecursively()
        }
    }
}
