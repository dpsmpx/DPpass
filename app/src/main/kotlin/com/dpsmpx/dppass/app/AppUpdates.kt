package com.dpsmpx.dppass.app

import android.content.ComponentName
import android.content.Intent
import android.content.pm.PackageInfo
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.provider.Settings
import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.core.Clock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONArray
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.URI
import java.security.MessageDigest
import javax.net.ssl.HttpsURLConnection

/** UI-owned direct distribution updater. All network and archive work is off-main. */
internal class AppUpdates(private val activity: MainActivity) {
    private val prefs = activity.getSharedPreferences("app-updates", 0)
    private val pm = activity.packageManager
    private var foreground = false
    private var awaitingPermission = false
    private var readyApk: String? = null
    private var working = false
    var available: ReleaseUpdate? = null
        private set
    val busy: Boolean get() = working || readyApk != null
    private var status = R.string.app_update_idle
    val statusText: String get() = if (status == R.string.app_update_available) {
        activity.getString(R.string.app_update_available, available?.tag.orEmpty())
    } else {
        activity.getString(status)
    }
    val visibleUpdate: ReleaseUpdate? get() = available?.takeUnless { prefs.getLong("hidden", -1L) == it.code }

    private fun supported() = activity.packageName == "com.dpsmpx.dppass" &&
        Build.SUPPORTED_ABIS.contains("arm64-v8a")

    fun hide() {
        available?.let { prefs.edit().putLong("hidden", it.code).apply() }
        activity.changed()
    }

    fun check(manual: Boolean) {
        if (busy) return
        if (!supported()) {
            status = R.string.app_update_unsupported
            if (manual) activity.toast(statusText)
            return
        }
        // A new check invalidates the previous release listing, including on failure.
        available = null
        working = true
        status = R.string.app_update_checking
        activity.changed()
        activity.scope.launch {
            try {
                available = withContext(Dispatchers.IO) {
                    val job = currentCoroutineContext()
                    val deadline = ReleaseUpdatePolicy.Deadline(SystemClock::elapsedRealtime, ReleaseUpdatePolicy.CHECK_MILLIS)
                    latest(installedCode()) { job.ensureActive(); deadline.check() }
                }
                status = if (available == null) R.string.app_update_current else R.string.app_update_available
                if (manual) activity.toast(statusText)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                status = R.string.app_update_failed
                if (manual) activity.toast(statusText)
            } finally {
                working = false
                activity.changed()
            }
        }
    }

    fun restore(state: Bundle?) {
        readyApk = state?.getString("appUpdateReady")?.takeIf(UpdateApkProvider::validDigest)
        awaitingPermission = readyApk != null && state?.getBoolean("appUpdateAwaitingPermission") == true
        if (readyApk != null) status = if (awaitingPermission) R.string.app_update_permission else R.string.app_update_ready
    }

    fun save(state: Bundle) {
        state.putString("appUpdateReady", readyApk)
        state.putBoolean("appUpdateAwaitingPermission", awaitingPermission)
    }

    fun resume() {
        foreground = true
        if (awaitingPermission) {
            awaitingPermission = false
            if (!pm.canRequestPackageInstalls()) {
                readyApk = null
                status = R.string.app_update_permission_denied
                activity.toast(statusText)
                activity.changed()
                return
            }
        }
        handOff()
    }

    fun pause() {
        foreground = false
    }

    fun install() {
        val update = available ?: return
        if (busy || !supported()) return
        working = true
        status = R.string.app_update_downloading
        activity.changed()
        activity.scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val job = currentCoroutineContext()
                    val deadline = ReleaseUpdatePolicy.Deadline(SystemClock::elapsedRealtime, ReleaseUpdatePolicy.DOWNLOAD_MILLIS)
                    UpdateCache.exclusive {
                        downloadAndVerify(update) { job.ensureActive(); deadline.check() }
                    }
                }
                readyApk = update.sha256
                status = R.string.app_update_ready
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                status = R.string.app_update_failed
                activity.toast(statusText)
            } finally {
                working = false
                activity.changed()
            }
            handOff()
        }
    }

    private fun handOff() {
        if (!foreground || awaitingPermission || working) return
        val digest = readyApk ?: return
        working = true
        status = R.string.app_update_verifying
        activity.changed()
        activity.scope.launch {
            try {
                withContext(Dispatchers.IO) {
                    val job = currentCoroutineContext()
                    val deadline = ReleaseUpdatePolicy.Deadline(SystemClock::elapsedRealtime, ReleaseUpdatePolicy.CHECK_MILLIS)
                    UpdateCache.exclusive {
                        verifyCached(digest, null) { job.ensureActive(); deadline.check() }
                        UpdateCache.touch(UpdateApkProvider.file(activity, digest), Clock.SYSTEM.nowMillis())
                        job.ensureActive()
                        deadline.check()
                    }
                }
                status = R.string.app_update_ready
                if (foreground) launchInstaller(digest)
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                readyApk = null
                awaitingPermission = false
                status = R.string.app_update_failed
                activity.toast(statusText)
            } finally {
                working = false
                activity.changed()
            }
        }
    }

    private fun launchInstaller(digest: String) {
        try {
            require(supported() && UpdateApkProvider.isCachedFile(activity, digest))
            if (!pm.canRequestPackageInstalls()) {
                awaitingPermission = true
                status = R.string.app_update_permission
                activity.toast(statusText)
                activity.startActivity(Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:${activity.packageName}")))
            } else {
                val uri = UpdateApkProvider.uri(activity.packageName, digest)
                val intent = Intent(Intent.ACTION_VIEW).setDataAndType(uri, UpdateApkProvider.MIME_TYPE)
                val flags = PackageManager.MATCH_DEFAULT_ONLY or PackageManager.MATCH_SYSTEM_ONLY
                val installer = pm.queryIntentActivities(intent, flags).firstOrNull()?.activityInfo
                    ?: error("system package installer unavailable")
                intent.component = ComponentName(installer.packageName, installer.name)
                intent.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                activity.startActivity(intent)
                readyApk = null
                status = R.string.app_update_installer
            }
        } catch (_: Exception) {
            readyApk = null
            awaitingPermission = false
            status = R.string.app_update_failed
            activity.toast(statusText)
        }
        activity.changed()
    }

    @Suppress("DEPRECATION")
    private fun installed(): PackageInfo = pm.getPackageInfo(
        activity.packageName,
        if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES,
    )

    @Suppress("DEPRECATION")
    private fun code(info: PackageInfo): Long = if (Build.VERSION.SDK_INT >= 28) info.longVersionCode else info.versionCode.toLong()

    private fun installedCode() = code(installed())

    @Suppress("DEPRECATION")
    private fun signers(info: PackageInfo): Set<String> {
        val signatures = if (Build.VERSION.SDK_INT >= 28) info.signingInfo?.apkContentsSigners else info.signatures
        return signatures.orEmpty().map { sha256(it.toByteArray()) }.toSet()
    }

    private fun sha256(bytes: ByteArray): String = hex(MessageDigest.getInstance("SHA-256").digest(bytes))
    private fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it.toInt() and 255) }

    private fun latest(installed: Long, checkActive: () -> Unit): ReleaseUpdate? {
        val budget = ReleaseUpdatePolicy.ListingBudget()
        return ReleaseUpdatePolicy.scanPages(checkActive) { page ->
            releasePage(installed, page, budget, checkActive)
        }
    }

    private fun releasePage(
        installed: Long, page: Int, budget: ReleaseUpdatePolicy.ListingBudget,
        checkActive: () -> Unit,
    ): ReleaseUpdatePolicy.ReleasePage {
        val url = "https://api.github.com/repos/dpsmpx/DPpass/releases?per_page=${ReleaseUpdatePolicy.RELEASE_PAGE_SIZE}&page=$page"
        val data = request(url, api = true, checkActive = checkActive) { connection ->
            val out = ByteArrayOutputStream()
            connection.inputStream.use { input ->
                val buffer = ByteArray(8192)
                while (true) {
                    checkActive()
                    val n = input.read(buffer)
                    checkActive()
                    if (n < 0) break
                    budget.consume(n)
                    out.write(buffer, 0, n)
                }
            }
            out.toString("UTF-8")
        }
        checkActive()
        val releases = JSONArray(data)
        require(releases.length() <= ReleaseUpdatePolicy.RELEASE_PAGE_SIZE)
        val candidates = mutableListOf<ReleaseUpdate>()
        for (i in 0 until releases.length()) {
            checkActive()
            val release = releases.getJSONObject(i)
            if (release.optBoolean("draft", true)) continue
            val assets = release.optJSONArray("assets") ?: continue
            for (j in 0 until assets.length()) {
                checkActive()
                val asset = assets.getJSONObject(j)
                if (asset.optString("state") != "uploaded") continue
                ReleaseUpdatePolicy.candidate(
                    release.optString("tag_name"), asset.optString("name"),
                    asset.optLong("size", -1L), asset.optString("browser_download_url"), installed,
                )?.let(candidates::add)
            }
        }
        checkActive()
        return ReleaseUpdatePolicy.ReleasePage(releases.length(), candidates)
    }

    @Suppress("DEPRECATION")
    private fun downloadAndVerify(update: ReleaseUpdate, checkActive: () -> Unit) {
        checkActive()
        val target = UpdateApkProvider.file(activity, update.sha256)
        require(target.parentFile?.let { it.isDirectory || it.mkdirs() } == true)
        require(UpdateApkProvider.isCacheDirectory(activity))
        if (UpdateApkProvider.isCachedFile(activity, update.sha256)) {
            try {
                verifyCached(update.sha256, update, checkActive)
                return
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                // Invalid or unreadable cache is not an update. Retry the verified network path.
                checkActive()
            }
        }
        UpdateCache.reserve(
            requireNotNull(target.parentFile), update.sha256, update.size,
            Clock.SYSTEM.nowMillis(), checkActive,
        )
        val temp = File.createTempFile("download-", ".apk", target.parentFile)
        try {
            val digest = MessageDigest.getInstance("SHA-256")
            request(update.url, api = false, checkActive = checkActive) { connection ->
                var total = 0L
                connection.inputStream.use { input ->
                    temp.outputStream().use { output ->
                        val buffer = ByteArray(64 * 1024)
                        while (true) {
                            checkActive()
                            val n = input.read(buffer)
                            checkActive()
                            if (n < 0) break
                            require(n > 0)
                            total += n
                            require(total <= update.size)
                            digest.update(buffer, 0, n)
                            output.write(buffer, 0, n)
                        }
                    }
                }
                require(total == update.size && hex(digest.digest()) == update.sha256)
            }
            checkActive()
            verifyArchive(temp, update)
            checkActive()
            require(temp.renameTo(target))
        } finally {
            temp.delete()
        }
    }

    /** Re-check cached bytes and APK identity off-main, including after recreation or permission UI. */
    private fun verifyCached(digest: String, expected: ReleaseUpdate?, checkActive: () -> Unit) {
        checkActive()
        require(supported() && UpdateApkProvider.isCachedFile(activity, digest))
        val file = UpdateApkProvider.file(activity, digest)
        file.inputStream().use { input ->
            ReleaseUpdatePolicy.verifyApkBytes(input, digest, expected?.size, checkActive)
        }
        checkActive()
        verifyArchive(file, expected)
        checkActive()
    }

    @Suppress("DEPRECATION")
    private fun verifyArchive(file: File, expected: ReleaseUpdate?) {
        val candidate = pm.getPackageArchiveInfo(
            file.absolutePath,
            if (Build.VERSION.SDK_INT >= 28) PackageManager.GET_SIGNING_CERTIFICATES else PackageManager.GET_SIGNATURES,
        )
            ?: error("invalid APK")
        val current = installed()
        require(candidate.packageName == activity.packageName && code(candidate) > code(current))
        if (expected != null) {
            require(candidate.versionName == expected.tag.removePrefix("v") && code(candidate) == expected.code)
        }
        val signer = signers(candidate)
        require(signer.isNotEmpty() && signer == signers(current))
    }

    /** Explicit HTTPS-only redirect allowlist; no credentials, cookies or subscription metadata. */
    private fun <T> request(initial: String, api: Boolean, checkActive: () -> Unit, block: (HttpsURLConnection) -> T): T {
        var url = URI(initial)
        repeat(5) {
            checkActive()
            require(url.scheme == "https" && url.userInfo == null && url.port in listOf(-1, 443))
            val allowedHosts = if (api) {
                setOf("api.github.com")
            } else {
                setOf("github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com")
            }
            require(url.host in allowedHosts)
            val c = url.toURL().openConnection() as HttpsURLConnection
            try {
                c.instanceFollowRedirects = false
                c.connectTimeout = 15_000
                c.readTimeout = 30_000
                c.setRequestProperty("User-Agent", "DPpass-Update")
                c.setRequestProperty("Accept", if (api) "application/vnd.github+json" else "application/octet-stream")
                val status = c.responseCode
                checkActive()
                if (status in listOf(301, 302, 303, 307, 308)) {
                    url = url.resolve(c.getHeaderField("Location") ?: error("missing redirect"))
                } else {
                    require(status == 200)
                    return block(c)
                }
            } finally {
                c.disconnect()
            }
        }
        error("too many redirects")
    }
}
