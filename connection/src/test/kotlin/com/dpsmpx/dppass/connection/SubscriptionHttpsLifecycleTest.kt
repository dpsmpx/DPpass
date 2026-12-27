package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.SubscriptionFlowFixtures.LINKS
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.subscriptions.HttpsSubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.TrafficSummary
import com.dpsmpx.dppass.subscriptions.UpdateResult
import com.dpsmpx.dppass.subscriptions.UpdateSchedule
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import java.net.HttpURLConnection
import java.net.Proxy
import java.util.Base64
import java.util.concurrent.ConcurrentLinkedQueue
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

/** HTTPS и хранилище настоящие. Поставщик и VPN-движок заменены локальными стендами. */
class SubscriptionHttpsLifecycleTest {
    private val clock = ManualClock(1_700_000_000_000L)
    private val store = EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { 17 }) })
    private val interval = 12 * 60 * 60_000L

    private fun core() = DPpassCore(MockBackendCompiler(), MockProxyEngine(), store, clock, "com.dpsmpx.dppass", PlatformTraits(true))

    private class Reply(val status: Int, val headers: Map<String, String>, val body: String = LINKS)

    private class Panel : AutoCloseable {
        val identifiers = ConcurrentLinkedQueue<String>()

        @Volatile var reply = Reply(200, emptyMap())
        val tls = LoopbackHttpsFixture.start("/sub") { request ->
            request.use {
                val headers = it.requestHeaders
                if (it.requestMethod != "GET" || headers.getFirst("User-Agent") != "DPpass/test") {
                    it.sendResponseHeaders(400, -1)
                    return@use
                }
                identifiers.add(headers.getFirst("x-hwid").orEmpty())
                val page = reply
                page.headers.forEach(it.responseHeaders::set)
                val bytes = Base64.getEncoder().encode(page.body.toByteArray())
                it.sendResponseHeaders(page.status, bytes.size.toLong())
                it.responseBody.write(bytes)
            }
        }

        override fun close() = tls.close()
    }

    private fun metadata(usage: String) = mapOf(
        "profile-title" to "base64:" + Base64.getEncoder().encodeToString("Тестовая панель".toByteArray()),
        "profile-update-interval" to "1",
        "subscription-auto-update-enable" to "1",
        "subscription-userinfo" to usage,
    )

    @Test
    fun remnawaveMetadataAndRefusalsSurviveRestartWithoutReplacingServers() = runBlocking {
        Panel().use { panel ->
            val fetch = HttpsSubscriptionFetcher(clock, open = panel.tls::open)
            val client = core()
            val service = client.subscriptions
            val id = service.add(panel.tls.origin + "/sub/token-test", null).valueOrNull()!!.id
            panel.reply = Reply(200, mapOf("x-hwid-not-supported" to "true"))
            val refused = service.refresh(id, fetch, "test").valueOrNull()!!
            assertIs<UpdateResult.Failed>(refused.update)
            assertEquals(DiagCode.SUBSCRIPTION_DEVICE_ID_REQUIRED, refused.subscription.lastFailed?.reason?.code)
            assertNull(client.activation.state.active)
            assertTrue(panel.identifiers.single().isEmpty())
            val device = assertNotNull(service.setDeviceId(id, true).valueOrNull()!!.find(id)!!.deviceId)
            clock.advance(1)
            panel.reply = Reply(200, metadata("upload=10; download=40; total=100; expire=1700043200"))
            val first = service.refresh(id, fetch, "test").valueOrNull()!!
            assertTrue(first.applied)
            assertTrue(first.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DIRECTIVE_IGNORED })
            assertEquals("Тестовая панель", first.subscription.displayName)
            assertEquals(1, first.subscription.metadata.updateIntervalHours)
            assertEquals(interval, service.nextDueMillis())
            val stats = TrafficSummary.of(first.subscription, clock.nowMillis())
            assertEquals(50, stats.usedPercent)
            assertFalse(stats.expired)
            assertEquals(1_700_043_200_000L, stats.expireMillis)
            val active = client.activation.state
            val connected = active.activeConfig!!.profiles.first().id
            clock.advance(interval)
            assertTrue(TrafficSummary.of(first.subscription, clock.nowMillis()).expired)
            panel.reply = Reply(403, mapOf("x-hwid-max-devices-reached" to "true"), LINKS.substringBefore('\n'))
            val limited = service.refreshDue(fetch, "test")!!.valueOrNull()!!
            assertIs<UpdateResult.Failed>(limited.update)
            assertEquals(DiagCode.SUBSCRIPTION_DEVICE_LIMIT_REACHED, limited.subscription.lastFailed?.reason?.code)
            assertEquals(first.subscription.metadata, limited.subscription.metadata)
            assertEquals(first.subscription.lastSuccessful, limited.subscription.lastSuccessful)
            assertSame(active, client.activation.state)
            assertFalse(limited.needsReconnect(connected))
            assertEquals(UpdateSchedule.RETRY_AFTER_FAILURE_MILLIS, service.nextDueMillis())

            val restarted = core()
            assertTrue(restarted.restore().none { it.isError })
            val next = restarted.subscriptions
            assertEquals(limited.subscription, next.state().valueOrNull()!!.find(id))
            val restored = restarted.activation.state
            assertEquals(active, restored)
            clock.advance(UpdateSchedule.RETRY_AFTER_FAILURE_MILLIS - 1)
            assertNull(next.refreshDue(fetch, "test"))
            assertEquals(3, panel.identifiers.size)
            clock.advance(1)
            panel.reply = Reply(200, metadata("upload=20; download=80; total=0; expire=0"))
            val recovered = next.refreshDue(fetch, "test")!!.valueOrNull()!!
            assertIs<UpdateResult.Unchanged>(recovered.update)
            assertFalse(recovered.needsReconnect(connected))
            assertSame(restored, restarted.activation.state)
            assertEquals(first.subscription.lastSuccessful, recovered.subscription.lastSuccessful)
            assertEquals(interval, next.nextDueMillis())
            val quota = TrafficSummary.of(recovered.subscription, clock.nowMillis())
            assertEquals(100L, quota.usedBytes)
            assertTrue(quota.unlimited)
            assertNull(quota.usedPercent)
            assertNull(quota.expireMillis)
            assertNull(recovered.subscription.currentFailure)
            assertEquals(4, panel.identifiers.size)
            assertTrue(panel.identifiers.drop(1).all { it == device.reveal() })

            clock.advance(interval)
            panel.reply = Reply(206, metadata("download=1; total=1"), LINKS.substringBefore('\n'))
            val partial = next.refreshDue(fetch, "test")!!.valueOrNull()!!
            assertIs<UpdateResult.Failed>(partial.update)
            assertSame(restored, restarted.activation.state)
            assertEquals(recovered.subscription.metadata, partial.subscription.metadata)
            assertEquals(recovered.subscription.lastSuccessful, partial.subscription.lastSuccessful)
            assertTrue(partial.diagnostics.none { it.message.contains("token-test") || it.message.contains(device.reveal()) })
            clock.advance(UpdateSchedule.RETRY_AFTER_FAILURE_MILLIS)
            panel.reply = Reply(200, metadata("download=120; total=100"), LINKS.substringAfter('\n'))
            val changed = next.refreshDue(fetch, "test")!!.valueOrNull()!!
            assertTrue(changed.applied)
            assertTrue(changed.needsReconnect(connected))
            assertEquals(100, TrafficSummary.of(changed.subscription, clock.nowMillis()).usedPercent)
            assertEquals(2L, changed.subscription.revisionCounter)
            // Формат книги хранит код и сообщение верхнего уровня без цепочки причин.
            val failure = assertNotNull(changed.subscription.lastFailed)
            assertTrue(failure.reason.causes.any { "206" in it.message })
            val persisted = changed.subscription.copy(lastFailed = failure.copy(reason = failure.reason.copy(causes = emptyList())))
            val final = core()
            assertTrue(final.restore().none { it.isError })
            assertEquals(persisted, final.subscriptions.state().valueOrNull()!!.find(id))
            assertEquals(restarted.activation.state, final.activation.state)
            assertTrue(final.activation.rollback(Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "проверка отката")).isSuccess)
            val calls = panel.identifiers.size
            clock.advance(interval)
            assertNull(final.subscriptions.refreshDue(fetch, "test"))
            assertEquals(calls, panel.identifiers.size)
            assertEquals(2, final.activation.state.activeConfig!!.profiles.size)
            val manual = final.subscriptions.refresh(id, fetch, "test").valueOrNull()!!
            assertTrue(manual.applied)
            assertEquals(3L, manual.subscription.revisionCounter)
            assertEquals(calls + 1, panel.identifiers.size)
            assertEquals(interval, final.subscriptions.nextDueMillis())
        }
    }

    @Test
    fun redirectsKeepIdentifierOnOriginalOriginOnly() = runBlocking {
        Panel().use { source ->
            Panel().use { target ->
                val client = core()
                val service = client.subscriptions
                val id = service.add(source.tls.origin + "/sub", null).valueOrNull()!!.id
                val device = assertNotNull(service.setDeviceId(id, true).valueOrNull()!!.find(id)!!.deviceId)
                // Без локального доверия системный клиент обязан отвергнуть сертификат до передачи HTTP.
                val untrusted = HttpsSubscriptionFetcher(clock) { it.openConnection(Proxy.NO_PROXY) as HttpURLConnection }
                assertIs<UpdateResult.Failed>(service.refresh(id, untrusted, "test").valueOrNull()!!.update)
                assertTrue(source.identifiers.isEmpty())
                assertNull(client.activation.state.active)
                clock.advance(1)
                val fetch = HttpsSubscriptionFetcher(clock) { url ->
                    if (url.toExternalForm() == target.tls.origin + "/sub") target.tls.open(url) else source.tls.open(url)
                }
                source.reply = Reply(302, mapOf("Location" to target.tls.origin + "/sub"))
                assertTrue(service.refresh(id, fetch, "test").valueOrNull()!!.applied)
                assertTrue(source.identifiers.single() == device.reveal())
                assertTrue(target.identifiers.single().isEmpty())
                val active = client.activation.state
                source.reply = Reply(302, mapOf("Location" to "http://127.0.0.1/sub"))
                val rejected = service.refresh(id, fetch, "test").valueOrNull()!!
                assertIs<UpdateResult.Failed>(rejected.update)
                assertSame(active, client.activation.state)
                assertEquals(2, source.identifiers.size)
                assertEquals(1, target.identifiers.size)
            }
        }
    }
}
