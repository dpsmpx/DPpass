package com.dpsmpx.dppass.app

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.PersonalVpnClientPairStore
import com.dpsmpx.dppass.connection.PersonalVpnManagement
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Safe
import com.dpsmpx.dppass.engine.xray.GeodataCodes
import com.dpsmpx.dppass.engine.xray.GeodataInstaller
import com.dpsmpx.dppass.engine.xray.JniXrayRuntime
import com.dpsmpx.dppass.engine.xray.XrayBackend
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import com.dpsmpx.dppass.engine.xray.XrayProxyEngine
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.FileBlobStore
import com.dpsmpx.dppass.storage.StorageReset
import com.dpsmpx.dppass.storage.WrappedKeyProvider
import com.dpsmpx.dppass.subscriptions.HttpsSubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File

/**
 * Сборка зависимостей приложения — единственное место, где Android
 * встречается с ядром DPpass. Ядро прокси — Xray в процессе приложения
 * (D-25): библиотека `libdppassxray` из APK; не загрузилась или не той
 * версии — каждый вызов ядра отвечает `BACKEND_NOT_AVAILABLE` с причиной.
 * Набор геоданных ядра (D-27) переносится из assets APK до загрузки ядра.
 * Подписки загружаются по HTTPS с системными CA (D-36).
 */
object AppGraph {
    /**
     * Ядро DPpass и ядро прокси под ним (проверку здоровья, D-32, умеет только
     * Xray); загрузка подписок и версия приложения для её `User-Agent` (D-33).
     */
    class Graph(
        val core: DPpassCore,
        val engine: XrayProxyEngine,
        val fetcher: SubscriptionFetcher,
        val appVersion: String,
        /** Из чего собран набор геоданных (D-27) — для «О программе». */
        val geodata: String,
        /** Приложение у соединения для анализатора (D-106). */
        val owners: AppOwners,
        internal val storageReset: StorageReset,
        val personalVpn: PersonalVpnManagement,
        val personalVpnClient: PersonalVpnClientPairStore,
    )

    @Volatile
    private var instance: Graph? = null

    /**
     * Работа, которая должна пережить свой компонент: остановка ядра и TUN
     * после `onDestroy` сервиса. Живёт столько же, сколько процесс.
     */
    val scope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    internal val storageRecovery = StorageRecoveryGate()

    fun core(context: Context): DPpassCore = graph(context).core

    fun graph(context: Context): Graph = instance ?: synchronized(this) {
        instance ?: build(context.applicationContext).also { instance = it }
    }

    private fun build(context: Context): Graph {
        val buildStarted = Clock.MONOTONIC.nowMillis()
        val data = FileBlobStore(File(context.noBackupFilesDir, "state"))
        // Ключ данных — конвертом в своём каталоге (D-19); поверх существующих записей новый не создаётся.
        val keys = WrappedKeyProvider(
            FileBlobStore(File(context.noBackupFilesDir, "keys")),
            KeystoreKeyWrapper(),
            dataPresent = { StorageReset.hasData(data) },
        )
        // Набор геоданных (D-27): из assets APK в noBackupFilesDir со сверкой SHA-256.
        // Не перенёсся — ядро работает, а правила с geoip/geosite компилятор отвергает
        // с причиной (GEODATA_UNAVAILABLE), а не молча.
        val geodataRoot = File(context.noBackupFilesDir, "geodata")
        val geodataStarted = Clock.MONOTONIC.nowMillis()
        val (assetDir, geoCodes, geodataSummary) = when (val g = GeodataInstaller({ context.assets.open(it) }, geodataRoot).install()) {
            is Outcome.Success -> {
                DeviceLog.log.info("geodata_ready", "set" to Safe(g.value.manifest.summary), "installed_now" to g.value.installedNow)
                Triple(g.value.dir, GeodataCodes.Installed(g.value.manifest), g.value.manifest.summary)
            }
            is Outcome.Failure -> {
                g.errors.forEach(DeviceLog.log::diagnostic)
                Triple(geodataRoot.apply { mkdirs() }, GeodataCodes.Missing(g.errors.first().message), "none")
            }
        }
        StartupPerformance.record(StartupPerformance.Phase.GEODATA_PREPARE, geodataStarted)
        val engineStarted = Clock.MONOTONIC.nowMillis()
        val runtime = JniXrayRuntime.load({ System.loadLibrary(JniXrayRuntime.LIBRARY) }, assetDir.path)
        when (runtime) {
            is Outcome.Success -> DeviceLog.log.info("engine_loaded", "backend" to Safe(XrayBackend.ID), "version" to Safe(runtime.value.version()))
            is Outcome.Failure -> runtime.errors.forEach(DeviceLog.log::diagnostic)
        }
        StartupPerformance.record(StartupPerformance.Phase.ENGINE_LOAD, engineStarted)
        val engine = XrayProxyEngine(runtime)
        val recovery = StorageReset(data, keys, Clock.SYSTEM, retireProvider = true)
        val encrypted = EncryptingBlobStore(data, keys)
        val prefs = AppPrefs(context)
        val core = DPpassCore(
            compiler = XrayCompiler(geodata = geoCodes, blockAdult = { prefs.blockAdult }),
            engine = engine,
            store = encrypted,
            clock = Clock.SYSTEM,
            selfPackage = context.packageName,
            platform = PlatformTraits(supportsExcludeRoute = Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU),
            // Журнал устройства (D-26): кольцо для отчёта и файл в фоне.
            logSink = DeviceLog.sink,
            engineDetails = listOf("geodata" to geodataSummary),
        )
        // Учёт соединений — у ядра процесса: после запуска процесса включается по сохранённой настройке (D-106).
        core.analyzer.applyToEngine()
        core.analyzer.loadNotes.forEach(DeviceLog.log::diagnostic)
        return Graph(
            core,
            engine,
            HttpsSubscriptionFetcher(Clock.SYSTEM),
            appVersion(context),
            geodataSummary,
            AppOwners(context.applicationContext),
            recovery,
            PersonalVpnManagement(encrypted),
            PersonalVpnClientPairStore(encrypted),
        ).also {
            StartupPerformance.record(StartupPerformance.Phase.GRAPH_BUILD, buildStarted)
        }
    }

    /** `versionName` из манифеста: в журнале и в `User-Agent` подписки (D-33). */
    fun appVersion(context: Context): String = runCatching {
        val pm = context.packageManager
        val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            pm.getPackageInfo(context.packageName, PackageManager.PackageInfoFlags.of(0))
        } else {
            @Suppress("DEPRECATION") // замена — PackageInfoFlags, только с API 33
            pm.getPackageInfo(context.packageName, 0)
        }
        info.versionName
    }.getOrNull() ?: "?"
}
