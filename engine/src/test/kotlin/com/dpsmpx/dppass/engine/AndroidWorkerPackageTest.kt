package com.dpsmpx.dppass.engine

import java.io.File
import java.nio.file.Files
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class AndroidWorkerPackageTest {
    private val v2fly = AndroidWorkerPackage.V2FLY
    private val personal = AndroidWorkerPackage.PERSONAL
    private val manifest = """{"artifacts":{"arm64-v8a":{}}}"""
    private val asset = "assets/v2fly/manifest.json"
    private val notice = "assets/v2fly/NOTICES.txt"
    private val lib = "lib/arm64-v8a/"
    private val base = mapOf(asset to manifest, notice to "V2Fly", lib + v2fly.binary to "", lib + "libdppassxray.so" to "")

    private fun withApk(files: Map<String, String>, check: (File) -> Unit) {
        val apk = Files.createTempFile("worker", ".apk").toFile()
        try {
            ZipOutputStream(apk.outputStream()).use { zip ->
                for ((name, value) in files) {
                    zip.putNextEntry(ZipEntry(name))
                    zip.write(value.toByteArray())
                    zip.closeEntry()
                }
            }
            check(apk)
        } finally {
            apk.delete()
        }
    }

    @Test
    fun onlyStandaloneDebugPackageMaySupplyManifest() {
        withApk(base) { apk ->
            assertEquals(manifest, v2fly.readManifest(apk, v2fly.packageId, true, 0))
            assertFailsWith<IllegalArgumentException> { v2fly.readManifest(apk, personal.packageId, true, 0) }
            assertFailsWith<IllegalArgumentException> { v2fly.readManifest(apk, v2fly.packageId, false, 0) }
            assertFailsWith<IllegalArgumentException> { v2fly.readManifest(apk, v2fly.packageId, true, 1) }
            assertFailsWith<IllegalArgumentException> { personal.readManifest(apk, personal.packageId, true, 0) }
        }
        val files = base - asset - notice - (lib + v2fly.binary) + ("assets/personal-vpn/manifest.json" to manifest) + (lib + personal.binary to "")
        withApk(files) { apk -> assertEquals(manifest, personal.readManifest(apk, personal.packageId, true, 0)) }
        withApk(files + (notice to "V2Fly")) { apk ->
            assertFailsWith<IllegalArgumentException> { personal.readManifest(apk, personal.packageId, true, 0) }
        }
    }

    @Test
    fun rejectsLeftoverWorkerInExtractionDirectory() {
        val dir = Files.createTempDirectory("worker").toFile()
        try {
            assertFalse(v2fly.isolatedIn(dir))
            dir.resolve(v2fly.binary).createNewFile()
            assertTrue(v2fly.isolatedIn(dir))
            dir.resolve(personal.binary).createNewFile()
            assertFalse(v2fly.isolatedIn(dir))
            assertFalse(personal.isolatedIn(dir))
            dir.resolve(v2fly.binary).delete()
            assertTrue(personal.isolatedIn(dir))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun rejectsMixedOrIncompletePackages() {
        val extra = listOf(
            lib + personal.binary, "assets/personal-vpn/manifest.json", "assets/v2fly/extra",
            "assets/hidden/${personal.binary}", "lib/x86_64/${v2fly.binary}", lib + "unknown.so", "assets/../file",
        )
        val invalid = listOf(
            base - asset, base - (lib + v2fly.binary), base - (lib + "libdppassxray.so"),
            base - notice, base + (notice to ""), base + (notice to " ".repeat(524289)),
            base + (asset to " ".repeat(8193)), base + (asset to manifest.replace("arm64-v8a", "x86_64")),
        )
        for (files in invalid + extra.map { base + (it to "") }) {
            withApk(files) { apk ->
                assertFailsWith<IllegalArgumentException> { v2fly.readManifest(apk, v2fly.packageId, true, 0) }
            }
        }
    }
}
