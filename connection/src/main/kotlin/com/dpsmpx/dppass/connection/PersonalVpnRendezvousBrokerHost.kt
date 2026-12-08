package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.FileBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import java.io.File
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.channels.FileLock
import java.nio.channels.OverlappingFileLockException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardOpenOption

/**
 * D-180: exclusive lifetime of a file-backed broker, independent of HTTP.
 * Operator supplies a private, trusted directory and key provider.
 * Never remove or replace the lock file while any process may be running.
 * Advisory locking coordinates cooperating instances on a local filesystem.
 */
class PersonalVpnRendezvousBrokerHost private constructor(
    val broker: PersonalVpnRendezvousBroker,
    private val lease: RegistryLease,
) : AutoCloseable {
    private var closed = false

    @Synchronized override fun close() {
        if (closed) return
        closed = true
        // Broker monitor drains a current mutation before the lease is released.
        broker.stop()
        lease.close()
    }

    companion object {
        const val LOCK_FILE = ".rendezvous.lock"
        const val DATA_DIRECTORY = "data"

        fun open(
            directory: File,
            keyProvider: KeyProvider,
            clock: Clock = Clock.MONOTONIC,
        ): Outcome<PersonalVpnRendezvousBrokerHost> {
            val root = try {
                val path = directory.toPath().toAbsolutePath().normalize()
                Files.createDirectories(path)
                if (!Files.isDirectory(path, LinkOption.NOFOLLOW_LINKS)) return unavailable()
                path.toRealPath()
            } catch (_: IOException) {
                return unavailable()
            } catch (_: SecurityException) {
                return unavailable()
            }
            val lease = RegistryLease.acquire(root.resolve(LOCK_FILE)) ?: return unavailable()
            var retained = false
            try {
                val data = root.resolve(DATA_DIRECTORY)
                if (Files.exists(data, LinkOption.NOFOLLOW_LINKS) &&
                    !Files.isDirectory(data, LinkOption.NOFOLLOW_LINKS)
                ) {
                    return unavailable()
                }
                val encrypted = EncryptingBlobStore(FileBlobStore(data.toFile()), keyProvider)
                return when (val opened = PersonalVpnRendezvousBroker.open(encrypted, clock)) {
                    is Outcome.Failure -> opened
                    is Outcome.Success -> {
                        val host = PersonalVpnRendezvousBrokerHost(opened.value, lease)
                        retained = true
                        Outcome.Success(host)
                    }
                }
            } finally {
                if (!retained) lease.close()
            }
        }

        private fun unavailable() =
            Outcome.failure(DiagCode.STORAGE_READ_FAILED, "хранилище брокера недоступно или уже занято")
    }
}

/** JVM gate avoids opening a second channel for the same lock inode:
 * on some platforms closing such a channel releases process-wide locks. */
private class RegistryLease private constructor(
    private val path: Path,
    private val channel: FileChannel,
    private val lock: FileLock,
) : AutoCloseable {
    override fun close() = synchronized(held) {
        try {
            lock.release()
        } finally {
            try { channel.close() } finally { held.remove(path) }
        }
        Unit
    }

    companion object {
        private val held = HashSet<Path>()

        fun acquire(path: Path): RegistryLease? = synchronized(held) {
            if (!held.add(path)) return null
            var channel: FileChannel? = null
            var retained = false
            try {
                if (Files.exists(path, LinkOption.NOFOLLOW_LINKS) &&
                    !Files.isRegularFile(path, LinkOption.NOFOLLOW_LINKS)
                ) {
                    return null
                }
                val opened = FileChannel.open(
                    path, StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS,
                )
                channel = opened
                val lock = opened.tryLock() ?: return null
                val lease = RegistryLease(path, opened, lock)
                retained = true
                lease
            } catch (_: IOException) {
                null
            } catch (_: OverlappingFileLockException) {
                null
            } catch (_: SecurityException) {
                null
            } catch (_: UnsupportedOperationException) {
                null
            } finally {
                if (!retained) {
                    try { channel?.close() } finally { held.remove(path) }
                }
            }
        }
    }
}
