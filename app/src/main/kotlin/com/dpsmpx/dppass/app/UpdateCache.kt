package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime

/** Bounded maintenance of the updater's private cache, never other app storage. */
internal object UpdateCache {
    const val MAX_CACHE_BYTES = 2L * ReleaseUpdatePolicy.MAX_APK_BYTES
    const val RETAIN_MILLIS = 24 * 60 * 60 * 1000L
    private const val MAX_ENTRIES = 4096
    private val complete = Regex("[0-9a-f]{64}\\.apk")
    private val partial = Regex("download-[0-9]+\\.apk")

    // A previous Activity's cancelled IO may still be returning from a blocking call.
    private val lock = Any()
    fun <T> exclusive(block: () -> T): T = synchronized(lock) { block() }

    private fun owned(name: String): Boolean = complete.matches(name) || partial.matches(name)

    private fun regular(path: Path): BasicFileAttributes? {
        val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        return attrs.takeIf { it.isRegularFile }
    }

    /** Keep a recently verified APK available for delayed reads by the system installer. */
    fun touch(file: File, now: Long) {
        require(now >= 0 && complete.matches(file.name))
        require(Files.isDirectory(file.parentFile!!.toPath(), LinkOption.NOFOLLOW_LINKS))
        require(regular(file.toPath()) != null)
        Files.setLastModifiedTime(file.toPath(), FileTime.fromMillis(now))
    }

    /**
     * Remove only recognized regular files older than the grace window, never the requested
     * digest. Unknown files, symlinks and directories are neither traversed nor removed.
     * Reserve against existing managed bytes plus the entire incoming temporary APK.
     * This is a private-cache budget, not a guarantee of filesystem free space.
     */
    fun reserve(
        directory: File, keepDigest: String, incoming: Long, now: Long,
        checkActive: () -> Unit, limit: Long = MAX_CACHE_BYTES, retainMillis: Long = RETAIN_MILLIS,
    ) {
        require(Regex("[0-9a-f]{64}").matches(keepDigest))
        require(limit in 1..MAX_CACHE_BYTES && incoming in 1..limit && retainMillis > 0 && now >= 0)
        val root = directory.toPath()
        require(Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS))
        val keep = "$keepDigest.apk"
        var total = 0L
        var entries = 0
        Files.newDirectoryStream(root).use { stream ->
            for (path in stream) {
                checkActive()
                require(++entries <= MAX_ENTRIES) { "update cache entry limit exceeded" }
                val name = path.fileName.toString()
                if (!owned(name)) continue
                val attrs = regular(path) ?: continue
                val modified = attrs.lastModifiedTime().toMillis()
                val expired = modified >= 0 && modified <= now && now - modified >= retainMillis
                if (name != keep && expired) {
                    checkActive()
                    // Recheck identity/type/age immediately before deletion; private directory assumed.
                    val current = regular(path)
                    if (current != null && current.size() == attrs.size() &&
                        current.lastModifiedTime() == attrs.lastModifiedTime() &&
                        current.fileKey() == attrs.fileKey()
                    ) {
                        Files.delete(path)
                        continue
                    }
                    // Changed since inspection: do not delete or rely on the stale size.
                    error("update cache entry changed")
                }
                total = Math.addExact(total, attrs.size())
            }
        }
        checkActive()
        require(total <= limit - incoming) { "update cache byte budget exceeded" }
    }
}
