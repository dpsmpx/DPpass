package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnClientBundle
import com.dpsmpx.dppass.connection.PersonalVpnRelay
import com.dpsmpx.dppass.connection.PersonalVpnRelayApi
import com.dpsmpx.dppass.connection.PersonalVpnRelayFrames
import com.dpsmpx.dppass.connection.PersonalVpnRelayProbe
import com.dpsmpx.dppass.connection.PersonalVpnServerBundle
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnClientConfig
import com.sun.net.httpserver.Headers
import java.io.File
import java.io.IOException
import java.net.URI
import java.security.GeneralSecurityException

/** Local volatile registry, never exposed via HTTP. Labels are local only. */
internal class RelayOperator(private val relay: PersonalVpnRelay) : AutoCloseable {
    private val handles = LinkedHashMap<Int, PersonalVpnRelay.PairHandle>()
    private var next = 1

    @Synchronized fun issue(
        server: String, client: String, recoverable: Boolean = false,
        lifetimeMillis: Long = PersonalVpnRelay.PAIR_TTL_MS,
    ): Pair<Int, PersonalVpnRelay.Provision>? {
        handles.entries.removeAll { !relay.contains(it.value) }
        if (next == Int.MAX_VALUE || handles.size >= PersonalVpnRelay.MAX_PAIRS) return null
        val pair = relay.provision(server, client, recoverable, lifetimeMillis) ?: return null
        val id = next++
        handles[id] = pair.pair
        return id to pair
    }

    @Synchronized fun statuses(): List<Pair<Int, PersonalVpnRelay.PairStatus>> {
        val rows = handles.mapNotNull { (id, handle) -> relay.status(handle)?.let { id to it } }
        handles.keys.retainAll(rows.map { it.first }.toSet())
        return rows
    }

    @Synchronized fun revoke(id: Int): Boolean {
        val handle = handles.remove(id) ?: return false
        return relay.revoke(handle)
    }

    @Synchronized override fun close() {
        handles.clear()
        relay.close()
    }
}

internal fun relayHttpRequest(method: String, uri: URI, headers: Headers): BrokerHttpRequest? =
    if (uri.rawPath == PersonalVpnRelayApi.BATCH) {
        boundedHttpRequest(method, uri, headers, setOf(PersonalVpnRelayApi.BATCH), PersonalVpnRelayFrames.MAX_BATCH_FRAME_BYTES)
    } else if (uri.rawPath == PersonalVpnRelayApi.PROBE) {
        boundedHttpRequest(method, uri, headers, setOf(PersonalVpnRelayApi.PROBE), PersonalVpnRelayProbe.REQUEST_BYTES)
    } else if (uri.rawPath == PersonalVpnRelayApi.RENEW) {
        boundedHttpRequest(method, uri, headers, setOf(PersonalVpnRelayApi.RENEW), 1)
    } else {
        boundedHttpRequest(
            method, uri, headers, setOf(PersonalVpnRelayApi.ATTACH, PersonalVpnRelayApi.EXCHANGE),
            PersonalVpnRelayFrames.MAX_FRAME_BYTES,
        )
    }

/** Strict local CLI duration; default 10 minutes, maximum 8 hours. */
internal fun relayLifetime(minutes: String?): Long? =
    if (minutes == null) {
        PersonalVpnRelay.PAIR_TTL_MS
    } else {
        minutes.toLongOrNull()?.takeIf { it in 10..480 && it.toString() == minutes }?.times(60_000L)
    }

/** Explicit operator-owned candidate. No remote administration or autostart. */
internal object RelayCli {
    private fun exportQr(args: List<String>): Int {
        if (args.size != 2) throw UsageError("relay qr <new-file.png>")
        val console = System.console() ?: return 1
        val text = console.readLine("Зашифрованный пакет клиента или сервера: ")?.trim() ?: return 1
        val path = try { java.nio.file.Path.of(args[1]) } catch (_: IllegalArgumentException) { return 1 }
        if (!RelayBundleQr.write(text, path)) {
            console.printf("QR не создан: неверный или слишком длинный пакет, либо файл уже существует. Используйте текстовый импорт.%n")
            return 1
        }
        console.printf("QR записан. Передайте только получателю; пароль отдельно.%n")
        return 0
    }

    private fun probe(args: List<String>): Int {
        if (args.size != 2) throw UsageError("relay probe <https-origin>")
        val console = System.console() ?: return 1
        val chars = console.readPassword("Токен подключения (не recovery): ") ?: return 1
        val result = try {
            PersonalVpnRelayProbe.create(args[1], Secret(String(chars)))?.check()
        } finally { chars.fill(' ') }
        if (result == null) {
            console.printf("RELAY не подтверждён: TLS, сеть, токен, версия или лимит запросов.%n")
            return 1
        }
        console.printf(
            "HTTPS %d мс; токен=%s; второй участник=%s. Передача VPN-данных не проверялась.%n",
            result.elapsedMillis, if (result.attached) "ATTACHED" else "WAITING",
            if (result.peerAttached) "ATTACHED" else "NOT ATTACHED",
        )
        return 0
    }

    fun run(args: List<String>): Int {
        if (args.firstOrNull() == "probe") return probe(args)
        if (args.firstOrNull() == "qr") return exportQr(args)
        if (args.size !in setOf(3, 5) || args[0] != "serve" || (args.size == 5 && args[3] != "--bind")) {
            throw UsageError("relay serve <tls.p12> <port> [--bind <owned-ipv4>]")
        }
        val port = args[2].toIntOrNull()?.takeIf { it in 1024..65535 }
            ?: throw UsageError("порт relay: 1024..65535")
        val bindAddress = if (args.size == 3) {
            RelayListenAddress.loopback
        } else {
            RelayListenAddress.external(args[4]) ?: throw UsageError("relay: требуется точный IPv4 активного локального интерфейса")
        }
        val console = System.console() ?: run {
            System.err.println("relay требуется интерактивный терминал")
            return 1
        }
        if (bindAddress != RelayListenAddress.loopback) {
            console.printf("Внешний TLS listener на %s:%d. Убедитесь в настройке firewall и доверенного сертификата.%n", bindAddress.hostAddress, port)
            if (console.readLine("Введите YES для запуска: ") != "YES") return 1
        }
        return try {
            val password = console.readPassword("Пароль TLS PKCS12: ") ?: return 1
            val tls = try { BrokerCli.tlsContext(File(args[1]), password) } finally { password.fill(' ') }
            val relay = PersonalVpnRelay()
            RelayOperator(relay).use { operator ->
                RelayTlsServer.start(port, tls, PersonalVpnRelayApi(relay), bindAddress = bindAddress).use { listener ->
                    console.printf(
                        "Relay HTTPS: %s:%d (%s)%n", bindAddress.hostAddress, listener.port,
                        if (bindAddress == RelayListenAddress.loopback) "loopback" else "явный внешний listener",
                    )
                    console.printf(
                        "Команды: issue|issue-recoverable <server-public-key> <client-public-key> [10..480 min], " +
                            "issue-bundle [10..480 min], list, revoke <id>, quit%n",
                    )
                    while (true) {
                        val line = console.readLine("relay> ") ?: break
                        val fields = line.trim().split(Regex("\\s+"))
                        when {
                            fields == listOf("quit") -> break
                            fields.size in 3..4 && fields[0] in setOf("issue", "issue-recoverable") -> {
                                val lifetime = relayLifetime(fields.getOrNull(3))
                                val issued = lifetime?.let { operator.issue(fields[1], fields[2], fields[0] == "issue-recoverable", it) }
                                if (issued == null) {
                                    console.printf("Пара не создана.%n")
                                } else {
                                    val (id, pair) = issued
                                    console.printf(
                                        "Пара %d; срок %d мин. Подключение токена в течение 10 мин. " +
                                            "Передайте токены отдельно защищённым способом.%n",
                                        id, pair.lifetimeMillis / 60_000L,
                                    )
                                    console.printf("CLIENT: %s%nSERVER: %s%n", pair.clientCapability.reveal(), pair.serverCapability.reveal())
                                    if (pair.clientRecovery != null && pair.serverRecovery != null) {
                                        console.printf(
                                            "RECOVERY CLIENT: %s%nRECOVERY SERVER: %s%n",
                                            checkNotNull(pair.clientRecovery).reveal(), checkNotNull(pair.serverRecovery).reveal(),
                                        )
                                    }
                                }
                            }
                            fields.size in 1..2 && fields[0] == "issue-bundle" -> {
                                val lifetime = relayLifetime(fields.getOrNull(1))
                                val raw = console.readLine("Подтверждённое назначение клиента (JSON, одна строка): ")
                                val assignment = raw?.let { PersonalVpnClientConfig.decode(it).valueOrNull() }
                                val origin = console.readLine("HTTPS origin relay: ")
                                if (lifetime == null || assignment == null || origin == null) {
                                    console.printf("Пакет не создан.%n")
                                    continue
                                }
                                val bundlePassword = console.readPassword("Пароль клиентского пакета (12–256 символов): ") ?: continue
                                val serverPassword = console.readPassword("Отдельный пароль серверного пакета: ")
                                if (serverPassword == null || bundlePassword.contentEquals(serverPassword)) {
                                    bundlePassword.fill(' ')
                                    serverPassword?.fill(' ')
                                    console.printf("Требуются разные пароли.%n")
                                    continue
                                }
                                val issued = operator.issue(assignment.serverPublicKey, assignment.clientPublicKey, true, lifetime)
                                try {
                                    val encrypted = issued?.let { (_, pair) ->
                                        PersonalVpnClientBundle.seal(
                                            assignment, origin, pair.clientCapability,
                                            pair.clientRecovery, bundlePassword,
                                        ).valueOrNull()
                                    }
                                    val serverEncrypted = issued?.let { (_, pair) ->
                                        PersonalVpnServerBundle.seal(
                                            assignment, origin, pair.serverCapability,
                                            pair.serverRecovery, serverPassword,
                                        ).valueOrNull()
                                    }
                                    if (issued == null || encrypted == null || serverEncrypted == null) {
                                        issued?.let { operator.revoke(it.first) }
                                        console.printf("Пакет не создан.%n")
                                    } else {
                                        val id = issued.first
                                        console.printf("Пара %d; передайте каждому устройству только его пакет и пароль отдельно.%n", id)
                                        console.printf("CLIENT BUNDLE: %s%n", encrypted)
                                        console.printf("SERVER BUNDLE: %s%n", serverEncrypted)
                                    }
                                } finally { bundlePassword.fill(' '); serverPassword.fill(' ') }
                            }
                            fields == listOf("list") -> {
                                val rows = operator.statuses()
                                if (rows.isEmpty()) console.printf("Нет активных пар.%n")
                                for ((id, status) in rows) {
                                    console.printf(
                                        "Пара %d: осталось %d сек.; CLIENT=%s (%d), SERVER=%s (%d)%n",
                                        id, (status.remainingMillis + 999) / 1000, status.client, status.clientRenewals,
                                        status.server, status.serverRenewals,
                                    )
                                }
                            }
                            fields.size == 2 && fields[0] == "revoke" -> {
                                val id = fields[1].toIntOrNull()
                                console.printf(if (id != null && operator.revoke(id)) "Пара отозвана.%n" else "Пара не найдена.%n")
                            }
                            else -> console.printf("Неизвестная команда.%n")
                        }
                    }
                }
            }
            0
        } catch (_: IllegalArgumentException) {
            System.err.println("адрес или конфигурация relay больше не подтверждены")
            1
        } catch (_: IOException) {
            System.err.println("операция relay не выполнена")
            1
        } catch (_: GeneralSecurityException) {
            System.err.println("TLS-конфигурация не подтверждена")
            1
        }
    }
}
