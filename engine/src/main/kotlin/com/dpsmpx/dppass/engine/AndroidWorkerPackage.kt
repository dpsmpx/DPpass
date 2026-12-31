package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.engine.v2fly.V2FlyArtifact
import com.dpsmpx.dppass.engine.xray.PersonalVpnArtifact
import java.io.DataInputStream
import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.util.zip.ZipFile

/** Installed debug candidates are standalone APKs. The platform supplies the package identity and base APK. */
enum class AndroidWorkerPackage(val packageId: String, private val assets: String, val binary: String) {
    V2FLY("com.dpsmpx.dppass.v2fly", "assets/v2fly/", V2FlyArtifact.BINARY),
    PERSONAL("com.dpsmpx.dppass.personalvpn", "assets/personal-vpn/", PersonalVpnArtifact.BINARY),
    ;

    /** Check fixed paths only. Android may permit search but not listing in the installation directory. */
    fun isolatedIn(directory: File): Boolean =
        directory.resolve(binary).isFile && entries.all {
            it == this || Files.notExists(directory.resolve(it.binary).toPath(), LinkOption.NOFOLLOW_LINKS)
        }

    /** Read from the same ZIP whose layout was checked. The caller still verifies the extracted executable and its digest. */
    fun readManifest(apk: File, packageName: String, debuggable: Boolean, splitCount: Int): String {
        require(packageName == packageId && debuggable && splitCount == 0)
        return ZipFile(apk).use { zip ->
            val libraries = nativeLayout(zip, this)
            val manifest = "${assets}manifest.json"
            val notices = "${assets}NOTICES.txt"
            if (this == V2FLY) {
                val notice = requireNotNull(zip.getEntry(notices))
                require(notice.size in 1L..512L * 1024L)
            }
            val entry = requireNotNull(zip.getEntry(manifest))
            require(entry.size in 1L..8192L)
            val bytes = ByteArray(entry.size.toInt())
            zip.getInputStream(entry).use { input ->
                DataInputStream(input).readFully(bytes)
                require(input.read() == -1)
            }
            val text = bytes.decodeToString(throwOnInvalidSequence = true)
            val root = Json.parse(text) as JsonObject
            val abis = (root["artifacts"] as JsonObject).fields.keys
            require(abis.isNotEmpty() && supportedAbis.containsAll(abis))
            val expected = abis.flatMap { listOf("lib/$it/$XRAY", "lib/$it/$binary") }
            require(libraries == expected.toSet())
            text
        }
    }

    companion object {
        const val UNIFIED_PACKAGE = "com.dpsmpx.dppass"
        private const val XRAY = "libdppassxray.so"
        private val supportedAbis = setOf("arm64-v8a", "armeabi-v7a", "x86_64")
        private val alpine = setOf(XRAY, "libdpai-native.so", "libproot.so", "libproot-loader.so", "libciadpi.so")
            .map { "lib/arm64-v8a/$it" }.toSet()

        /** D-197. Проверка состава основного APK. Подпись и заголовки ELF проверяются отдельно при сборке. */
        fun checkUnified(apk: File, packageName: String, splitCount: Int, checkActive: () -> Unit = {}) {
            require(packageName == UNIFIED_PACKAGE && splitCount == 0)
            ZipFile(apk).use { zip ->
                val libraries = nativeLayout(zip, null, checkActive)
                val regular = supportedAbis.map { "lib/$it/$XRAY" }
                require(libraries == alpine || (libraries.isNotEmpty() && regular.containsAll(libraries)))
            }
        }

        // Общие правила D-221 для основного APK и двух отдельных debug-пакетов.
        // Учитываем имя worker и вне lib/, чтобы перенос файла не скрыл смешанную сборку.
        private fun nativeLayout(zip: ZipFile, worker: AndroidWorkerPackage?, checkActive: () -> Unit = {}): Set<String> {
            val seen = mutableSetOf<String>()
            val libraries = mutableSetOf<String>()
            for (entry in zip.entries()) {
                checkActive()
                val path = entry.name
                require(seen.add(path) && '\\' !in path)
                require(path.removeSuffix("/").split('/').none { it.isEmpty() || it == "." || it == ".." })
                if (entry.isDirectory) continue
                if (entries.any { path.startsWith(it.assets) }) {
                    require(worker != null)
                    require(path == "${worker.assets}manifest.json" || (worker == V2FLY && path == "${worker.assets}NOTICES.txt"))
                }
                if (path.startsWith("lib/") || entries.any { path.substringAfterLast('/') == it.binary }) {
                    require(entry.size > 0)
                    libraries += path
                }
            }
            return libraries
        }
    }
}
