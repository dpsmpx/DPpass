package com.dpsmpx.dppass.app

import java.io.InputStream
import java.security.MessageDigest

internal data class ReleaseUpdate(val tag: String, val code: Long, val sha256: String, val size: Long, val url: String)

internal object ReleaseUpdatePolicy {
    const val MAX_APK_BYTES = 512L * 1024 * 1024
    const val RELEASE_PAGE_SIZE = 100
    const val MAX_RELEASE_PAGES = 10
    const val MAX_LISTING_BYTES = 8 * 1024 * 1024
    const val CHECK_MILLIS = 60_000L
    const val DOWNLOAD_MILLIS = 15 * 60_000L

    /** Cooperative total deadline across redirects, reads and verification; socket timeouts still bound blocking calls. */
    class Deadline(private val clock: () -> Long, private val budgetMillis: Long) {
        private val started = clock()
        init { require(budgetMillis > 0) }
        fun check() {
            val elapsed = clock() - started
            require(elapsed in 0 until budgetMillis) { "update deadline exceeded" }
        }
    }

    /** Shared across all release pages, not reset for each HTTP response. */
    class ListingBudget(private var remaining: Int = MAX_LISTING_BYTES) {
        init { require(remaining in 1..MAX_LISTING_BYTES) }
        fun consume(bytes: Int) {
            require(bytes in 1..remaining) { "release listing byte budget exceeded" }
            remaining -= bytes
        }
    }

    data class ReleasePage(val count: Int, val candidates: List<ReleaseUpdate>)

    /** GitHub returns at most per_page entries. A full page requires another request.
     *  Never report a complete result after exhausting the bounded scan.
     */
    fun scanPages(checkActive: () -> Unit, load: (Int) -> ReleasePage): ReleaseUpdate? {
        val candidates = mutableListOf<ReleaseUpdate>()
        for (page in 1..MAX_RELEASE_PAGES) {
            checkActive()
            val result = load(page)
            checkActive()
            require(result.count in 0..RELEASE_PAGE_SIZE)
            require(result.count != 0 || result.candidates.isEmpty())
            candidates.addAll(result.candidates)
            if (result.count < RELEASE_PAGE_SIZE) {
                val best = best(candidates)
                checkActive()
                return best
            }
        }
        error("release listing page budget exceeded")
    }

    /** Verify a bounded cached APK stream; never infer validity from its filename. */
    fun verifyApkBytes(input: InputStream, expectedDigest: String, expectedSize: Long?, checkActive: () -> Unit) {
        require(Regex("[0-9a-f]{64}").matches(expectedDigest))
        require(expectedSize == null || expectedSize in 1..MAX_APK_BYTES)
        val limit = expectedSize ?: MAX_APK_BYTES
        val digest = MessageDigest.getInstance("SHA-256")
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        while (true) {
            checkActive()
            val n = input.read(buffer)
            checkActive()
            if (n < 0) break
            require(n > 0 && n.toLong() <= limit - total) { "invalid cached APK length" }
            total += n
            digest.update(buffer, 0, n)
        }
        require(total > 0 && (expectedSize == null || total == expectedSize))
        val actual = digest.digest().joinToString("") { "%02x".format(it.toInt() and 255) }
        require(actual == expectedDigest) { "cached APK digest mismatch" }
        checkActive()
    }

    private val tagPattern = Regex("v[0-9]+\\.[0-9]+\\.[0-9]+(?:-(?:rc|alpha)\\.[0-9]+)?")
    private val assetPattern = Regex("DPpass-update-([1-9][0-9]{0,9})-([0-9a-f]{64})-arm64-v8a\\.apk")
    fun candidate(tag: String, name: String, size: Long, url: String, installed: Long): ReleaseUpdate? {
        if (!tagPattern.matches(tag) || size !in 1..MAX_APK_BYTES) return null
        val match = assetPattern.matchEntire(name) ?: return null
        val code = match.groupValues[1].toLongOrNull() ?: return null
        if (code <= installed || code > Int.MAX_VALUE) return null
        if (url != "https://github.com/dpsmpx/DPpass/releases/download/$tag/$name") return null
        return ReleaseUpdate(tag, code, match.groupValues[2], size, url)
    }
    fun best(candidates: List<ReleaseUpdate>): ReleaseUpdate? {
        val highest = candidates.maxOfOrNull { it.code } ?: return null
        val matching = candidates.filter { it.code == highest }.distinct()
        require(matching.size == 1) { "ambiguous highest release asset" }
        return matching.single()
    }
}
