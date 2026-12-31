package com.dpsmpx.dppass.app

import android.content.Context
import android.net.ConnectivityManager
import android.net.LinkProperties
import android.net.Network
import android.net.NetworkCapabilities
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.util.UUID

internal data class RootSocketEpochSource(val file: File, val session: String) {
    init {
        require(file.isAbsolute)
        require(session.length == 32 && session.all { it in '0'..'9' || it in 'a'..'f' })
    }
}

internal data class RootSocketTrainingEpoch(val session: String, val generation: Long, val network: String)

/** Один владелец обновляет файл атомарно. Помощники читают его без блокировки. */
internal class RootSocketEpochFile(val source: RootSocketEpochSource) {
    private val temporary = File(source.file.parentFile, "${source.file.name}.new")
    private var generation = 0L
    private var pending = false
    private var passMask = 0
    private var confirmedWire: String? = null
    var published: RootSocketTrainingEpoch? = null
        private set

    fun publish(category: String?, networkChanged: Boolean, passRanks: Int = 0) {
        require(passRanks in 0..63)
        require(category == null || category == "OTHER" || category == "MOBILE" || category == "WIFI")
        val mask = when (category) {
            "OTHER" -> passRanks and 3
            "MOBILE" -> (passRanks shr 2) and 3
            "WIFI" -> (passRanks shr 4) and 3
            else -> 0
        }
        if (networkChanged) {
            generation++
            pending = true
        }
        if (mask != passMask) {
            passMask = mask
            pending = true
        }
        // Изменение или удаление файла разрывает подтверждённую эпоху.
        // Старые наблюдения не должны снова получить право публикации.
        if (published != null && !matchesConfirmedWire()) {
            if (!networkChanged) generation++
            published = null
            confirmedWire = null
            pending = true
        }
        if (!pending) return
        try {
            val wire = "v2 ${source.session} $generation ${category ?: "NONE"} $passMask\n"
            temporary.writeText(wire)
            Files.move(temporary.toPath(), source.file.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            confirmedWire = wire
            if (!matchesConfirmedWire()) {
                // Не возобновлять это поколение после неподтверждённой записи.
                generation++
                clear()
                pending = true
                return
            }
            pending = false
            published = category?.let { RootSocketTrainingEpoch(source.session, generation, it) }
        } catch (_: IOException) {
            // Не переоткрывать прежнее поколение после неудачной записи
            // предпочтений. Последующие health checks повторят публикацию.
            if (published != null) generation++
            clear()
            pending = true
        }
    }

    private fun matchesConfirmedWire(): Boolean {
        val expected = confirmedWire?.encodeToByteArray() ?: return false
        val path = source.file.toPath()
        return runCatching {
            if (!Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)) return false
            // The helper contract is at most 80 bytes. Read one extra byte
            // to reject trailing data without allocating from file metadata.
            Files.newByteChannel(path, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS).use { channel ->
                val buffer = java.nio.ByteBuffer.allocate(expected.size + 1)
                while (buffer.hasRemaining()) {
                    if (channel.read(buffer) <= 0) break
                }
                buffer.position() == expected.size && buffer.array().copyOf(expected.size).contentEquals(expected)
            }
        }.getOrDefault(false)
    }

    fun clear() {
        published = null
        confirmedWire = null
        source.file.delete()
        temporary.delete()
    }
}

/** Публикует только номер и категорию сети. Адреса остаются в памяти Android. */
internal class RootSocketNetworkEpoch(context: Context) : AutoCloseable {
    private val connectivity = context.getSystemService(ConnectivityManager::class.java)
    private val epochFile = RootSocketEpochFile(
        RootSocketEpochSource(
            File(context.noBackupFilesDir, "root-socket-epoch"),
            UUID.randomUUID().toString().replace("-", ""),
        ),
    )
    val source: RootSocketEpochSource get() = epochFile.source
    private var closed = false
    private var registered = false
    private var network: Network? = null
    private var category: String? = null
    private var links: LinkProperties? = null
    private var passRanks = 0
    private data class Current(val network: Network, val category: String, val links: LinkProperties)
    private var current: Current? = null

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) = transition {
            if (this.network != network) {
                this.network = network
                category = null
                links = null
            }
        }

        override fun onLost(network: Network) = transition {
            if (this.network == network) {
                this.network = null
                category = null
                links = null
            }
        }

        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) = transition {
            if (this.network == network) category = categoryOf(capabilities)
        }

        override fun onLinkPropertiesChanged(network: Network, properties: LinkProperties) = transition {
            if (this.network == network) links = properties
        }
    }

    @Synchronized
    fun start(initialPassRanks: Int = 0) {
        val manager = connectivity ?: return
        check(!closed && !registered)
        passRanks = initialPassRanks
        epochFile.clear()
        try {
            manager.registerDefaultNetworkCallback(callback)
            registered = true
        } catch (_: RuntimeException) {
            // Перенаправление работает и без сбора статистики.
        }
    }

    @Synchronized
    fun trainingEpoch(): RootSocketTrainingEpoch? {
        if (closed || !registered) return null
        epochFile.publish(current?.category, networkChanged = false, passRanks = passRanks)
        return epochFile.published
    }

    @Synchronized
    fun updateRanking(ranks: Int, modelChanged: Boolean) {
        if (closed) return
        passRanks = ranks
        epochFile.publish(current?.category, networkChanged = modelChanged, passRanks = ranks)
    }

    @Synchronized
    fun commitIfCurrent(expected: RootSocketTrainingEpoch, commit: () -> Boolean): Boolean =
        trainingEpoch() == expected && commit()

    @Synchronized
    private fun transition(change: RootSocketNetworkEpoch.() -> Unit) {
        if (closed || !registered) return
        change()
        val active = network
        val type = category
        val properties = links
        val next = if (active != null && type != null && properties != null) Current(active, type, properties) else null
        epochFile.publish(next?.category, networkChanged = next != current, passRanks = passRanks)
        current = next
    }

    @Synchronized
    override fun close() {
        if (closed) return
        closed = true
        if (registered) runCatching { connectivity?.unregisterNetworkCallback(callback) }
        epochFile.clear()
    }

    private fun categoryOf(capabilities: NetworkCapabilities): String? = when {
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_VPN) ||
            !capabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) -> null
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "WIFI"
        capabilities.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "MOBILE"
        else -> "OTHER"
    }
}
