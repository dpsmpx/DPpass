package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Ids
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.storage.Quarantine
import com.dpsmpx.dppass.subscriptions.DeviceId
import com.dpsmpx.dppass.subscriptions.FetchedPayload
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionRequest
import com.dpsmpx.dppass.subscriptions.SubscriptionSource
import com.dpsmpx.dppass.subscriptions.SubscriptionsState
import com.dpsmpx.dppass.subscriptions.TrafficInfo
import com.dpsmpx.dppass.subscriptions.UpdateResult
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.runBlocking
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

private const val URL = "https://sub.example.com/api/sub/token-0123456789"
private const val LINKS = "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A\n" +
    "trojan://test-password-1@198.51.100.32:443?sni=b.example.com#B\n"

class SubscriptionBookTest {
    private val clock = ManualClock(1_000)

    @Test
    fun roundTripKeepsEverything() {
        val blobs = InMemoryBlobStore()
        val book = SubscriptionBook(blobs, Quarantine(blobs, clock))
        val sub = Subscription(SubscriptionId("s1"), "Поставщик", SubscriptionSource.Url(Secret(URL)), deviceId = DeviceId.generate())
            .copy(metadata = com.dpsmpx.dppass.subscriptions.SubscriptionMetadata(title = "T", traffic = TrafficInfo(1, 2, null, 3)))
        val state = SubscriptionsState(listOf(sub), SubscriptionId("s1"))
        assertTrue(book.save(state).isSuccess)
        assertEquals(state, book.load().valueOrNull())
    }

    @Test
    fun corruptedStateGoesToQuarantineNotOverwritten() {
        val blobs = InMemoryBlobStore()
        blobs.write(SubscriptionBook.KEY, "{\"format\": \"dppass.subscriptions\", \"format_version\": 1, \"items\": [{\"id\": \"BAD ID\"}]}".toByteArray())
        val r = SubscriptionBook(blobs, Quarantine(blobs, clock)).load()
        assertEquals(SubscriptionsState.EMPTY, r.valueOrNull())
        assertTrue(r.diagnostics.any { it.code == DiagCode.STORAGE_CORRUPTED })
        assertTrue(Quarantine(blobs, clock).list().valueOrNull()!!.isNotEmpty(), "исходник не сохранён в карантин")
    }

    @Test
    fun secretsAreNotInPlainTextOnEncryptedStore() {
        val raw = InMemoryBlobStore()
        val store = EncryptingBlobStore(raw, KeyProvider { Outcome.Success(ByteArray(32) { 9 }) })
        val id = DeviceId.generate()
        val sub = Subscription(SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret(URL)), deviceId = id)
        SubscriptionBook(store, Quarantine(store, clock)).save(SubscriptionsState(listOf(sub), null))
        val bytes = String(raw.read(SubscriptionBook.KEY).valueOrNull()!!, Charsets.ISO_8859_1)
        assertFalse("token-0123456789" in bytes || id.reveal() in bytes, "секрет подписки на диске открытым текстом")
    }
}

class SubscriptionFlowTest {
    @Test
    fun refreshCannotOverwriteChangesMadeDuringFetch() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = SubscriptionFetcher { _, _ ->
            core.subscriptions.rename(id, "выбрано пользователем")
            core.subscriptions.setDeviceId(id, true)
            core.subscriptions.add("https://second.example.test/sub", "другая")
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), emptyMap(), 0))
        }
        assertTrue(core.subscriptions.refresh(id, fetcher, "test") is Outcome.Failure)
        val state = core.subscriptions.state().valueOrNull()!!
        assertEquals(2, state.items.size)
        assertEquals("выбрано пользователем", state.find(id)!!.name)
        assertTrue(state.find(id)!!.deviceId != null)
        assertNull(core.activation.state.activeConfig, "устаревший ответ не активируется")
    }

    @Test
    fun refreshCannotResurrectDeletedSubscription() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = SubscriptionFetcher { _, _ ->
            core.subscriptions.remove(id)
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), emptyMap(), 0))
        }
        assertTrue(core.subscriptions.refresh(id, fetcher, "test") is Outcome.Failure)
        assertTrue(core.subscriptions.state().valueOrNull()!!.items.isEmpty())
        assertNull(core.activation.state.activeConfig)
    }

    @Test
    fun refreshRejectsEqualSnapshotAfterUserEditsAndReverts() = runBlocking {
        val core = core()
        val id = core.subscriptions.add(URL, "original").valueOrNull()!!.id
        val before = core.subscriptions.state().valueOrNull()!!
        val fetcher = SubscriptionFetcher { _, _ ->
            assertTrue(core.subscriptions.rename(id, "changed").isSuccess)
            assertTrue(core.subscriptions.rename(id, "original").isSuccess)
            assertEquals(before, core.subscriptions.state().valueOrNull())
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), emptyMap(), clock.nowMillis()))
        }
        assertIs<Outcome.Failure>(core.subscriptions.refresh(id, fetcher, "test"))
        assertNull(core.activation.state.activeConfig)
        assertEquals(before, core.subscriptions.state().valueOrNull())
    }

    @Test
    fun removedAndRecreatedSubscriptionCannotReceiveOldResponse() = runBlocking {
        val core = core()
        val id = added(core)
        var replacement: SubscriptionId? = null
        val fetcher = SubscriptionFetcher { _, _ ->
            assertTrue(core.subscriptions.remove(id).isSuccess)
            replacement = added(core)
            assertNotEquals(id, replacement)
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), emptyMap(), clock.nowMillis()))
        }
        assertIs<Outcome.Failure>(core.subscriptions.refresh(id, fetcher, "test"))
        assertNull(core.activation.state.activeConfig)
        val state = core.subscriptions.state().valueOrNull()!!
        assertNull(state.find(id))
        assertEquals(replacement, state.items.single().id)
        assertNull(state.items.single().lastSuccessful)
    }

    private val clock = ManualClock(1_000_000)
    private val blobs = InMemoryBlobStore()

    private fun core() = DPpassCore(MockBackendCompiler(), MockProxyEngine(), blobs, clock, "com.dpsmpx.dppass", PlatformTraits(true))

    private class Fetcher(var body: String, var headers: Map<String, String> = emptyMap()) : SubscriptionFetcher {
        val requests = mutableListOf<SubscriptionRequest>()
        override suspend fun fetch(request: SubscriptionRequest, policy: com.dpsmpx.dppass.subscriptions.FetchPolicy) =
            Outcome.Success(FetchedPayload(body.toByteArray(), headers, 0)).also { requests += request }
    }

    private fun added(core: DPpassCore): SubscriptionId = core.subscriptions.add(URL, null).valueOrNull()!!.id

    @Test
    fun deletionAndRecreationAcrossProcessDoNotRecycleIdentity() = runBlocking {
        val firstCore = core()
        val old = added(firstCore)
        val before = firstCore.subscriptions.refresh(old, Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(before.applied)
        val oldProfiles = firstCore.activation.state.activeConfig!!.profiles.map { it.id }.toSet()
        assertTrue(firstCore.subscriptions.remove(old).isSuccess)
        val nextCore = core()
        val fresh = added(nextCore)
        assertNotEquals(old, fresh)
        assertTrue(Ids.isValid(fresh.value))
        assertEquals(fresh, core().subscriptions.state().valueOrNull()!!.items.single().id)
        val after = nextCore.subscriptions.refresh(fresh, Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(after.applied)
        val profiles = nextCore.activation.state.activeConfig!!.profiles.map { it.id }
        assertTrue(profiles.all { Ids.isValid(it.value) && it.value.startsWith(fresh.value + ".") })
        assertTrue(profiles.none { it in oldProfiles })
    }

    @Test
    fun existingNumericIdentitySurvivesNewInsertionAndReload() {
        val legacy = Subscription(SubscriptionId("s2147483647"), "Legacy", SubscriptionSource.Url(Secret(URL)))
        val book = SubscriptionBook(blobs, Quarantine(blobs, clock))
        assertTrue(book.save(SubscriptionsState(listOf(legacy), legacy.id)).isSuccess)
        val first = core()
        val fresh = added(first)
        assertTrue(Ids.isValid(fresh.value))
        assertNotEquals(legacy.id, fresh)
        val state = core().subscriptions.state().valueOrNull()!!
        assertEquals(legacy, state.find(legacy.id))
        assertEquals(legacy.id, state.activeId)
        assertEquals(fresh, state.items.last().id)
    }

    @Test
    fun inlineAndUrlIdentitiesAreIndependentEvenForSameSource() {
        val subs = core().subscriptions
        val first = subs.addInline(LINKS, "A").valueOrNull()!!.id
        val second = subs.addInline(LINKS, "A").valueOrNull()!!.id
        val third = subs.add(URL, null).valueOrNull()!!.id
        assertEquals(3, setOf(first, second, third).size)
        assertTrue(subs.remove(second).isSuccess)
        val replacement = subs.addInline(LINKS, "A").valueOrNull()!!.id
        assertTrue(replacement !in setOf(first, second, third))
    }

    @Test
    fun refreshAppliesServersWithDefaultPolicyWhenNoUserConfig() = runBlocking {
        val core = core()
        val id = added(core)
        val run = core.subscriptions.refresh(id, Fetcher(Base64.getEncoder().encodeToString(LINKS.toByteArray())), "test").valueOrNull()!!
        assertTrue(run.applied, run.diagnostics.joinToString { it.render() })
        val active = core.activation.state.activeConfig!!
        assertEquals(2, active.profiles.size)
        assertEquals(PolicyBuilder.dns(UserPolicy.DEFAULT), active.dns)
        assertEquals(DnsTransport.Https(DnsProvider.CLOUDFLARE.url), active.dns.servers.single().transport)
        val st = core.subscriptions.state().valueOrNull()!!
        assertEquals(id, st.activeId)
        assertTrue(st.find(id)!!.lastSuccessful != null, "нет удачной ревизии")
    }

    /** Сквозной случай с телефона (6 октября 2026): подписка с повтором ссылки переживает перезапуск. */
    @Test
    fun subscriptionWithRepeatedLinkSurvivesRestart() = runBlocking {
        val core = core()
        val id = added(core)
        val repeated = LINKS + LINKS.lines().first { it.isNotBlank() }.substringBefore('#') + "#Повтор\n"
        val run = core.subscriptions.refresh(id, Fetcher(repeated), "test").valueOrNull()!!
        assertTrue(run.applied, run.diagnostics.joinToString { it.render() })
        assertEquals(2, core.activation.state.activeConfig!!.profiles.size)
        val restarted = core()
        assertTrue(restarted.restore().none { it.code == DiagCode.STORAGE_CORRUPTED }, "состояние читается после перезапуска")
        assertEquals(core.activation.state.activeConfig, restarted.activation.state.activeConfig)
    }

    @Test
    fun userRoutingStaysWhenUserConfigIsActive() = runBlocking {
        val core = core()
        val minimal = java.io.File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText()
        assertIs<ActivationResult.Activated>(core.importAndActivate(minimal).valueOrNull())
        val userRouting = core.activation.state.activeConfig!!.routing
        val run = core.subscriptions.refresh(added(core), Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(run.applied)
        assertEquals(userRouting, core.activation.state.activeConfig!!.routing)
    }

    @Test
    fun providerRefusalKeepsLastSuccessfulAndActiveConfig() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        core.subscriptions.refresh(id, fetcher, "test")
        val good = core.subscriptions.state().valueOrNull()!!.find(id)!!.lastSuccessful
        val activeBefore = core.activation.state.active
        fetcher.body = Base64.getEncoder()
            .encodeToString("vless://00000000-0000-0000-0000-000000000000@0.0.0.0:1?security=none#App%20not%20supported".toByteArray())
        fetcher.headers = mapOf("x-hwid-active" to "true", "x-hwid-not-supported" to "true")
        val run = core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertFalse(run.applied)
        assertEquals(DiagCode.SUBSCRIPTION_DEVICE_ID_REQUIRED, run.subscription.lastFailed!!.reason.code)
        assertEquals(good, core.subscriptions.state().valueOrNull()!!.find(id)!!.lastSuccessful)
        assertEquals(activeBefore, core.activation.state.active)
    }

    @Test
    fun deviceIdIsSentOnlyWhenEnabledAndSurvivesRestart() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        core.subscriptions.refresh(id, fetcher, "1.0")
        assertNull(fetcher.requests.last().deviceId)
        assertEquals("DPpass/1.0", fetcher.requests.last().userAgent)

        core.subscriptions.setDeviceId(id, true)
        val first = core.subscriptions.state().valueOrNull()!!.find(id)!!.deviceId!!
        core.subscriptions.refresh(id, fetcher, "1.0")
        assertEquals(first, fetcher.requests.last().deviceId)

        // Новый процесс — тот же идентификатор из хранилища.
        assertEquals(first, core().subscriptions.state().valueOrNull()!!.find(id)!!.deviceId)

        core.subscriptions.resetDeviceId(id)
        assertNotEquals(first, core.subscriptions.state().valueOrNull()!!.find(id)!!.deviceId)
        core.subscriptions.setDeviceId(id, false)
        core.subscriptions.refresh(id, fetcher, "1.0")
        assertNull(fetcher.requests.last().deviceId)
    }

    /** D-38: без своего документа — маршрутизация и DNS политики пользователя. */
    @Test
    fun refreshUsesUserPolicyWhenNoOwnDocument() = runBlocking {
        val core = core()
        core.userPolicy.change(UserPolicy(mode = RoutingMode.RU_DIRECT, blockAds = true))
        val run = core.subscriptions.refresh(added(core), Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(run.applied)
        assertEquals(PolicyBuilder.routing(UserPolicy(mode = RoutingMode.RU_DIRECT, blockAds = true)), core.activation.state.activeConfig!!.routing)
    }

    /** D-42: свои серверы — подписка без сети, тот же конвейер и ревизии. */
    @Test
    fun inlineLinksBecomeOwnServers() = runBlocking {
        val core = core()
        val sub = core.subscriptions.addInline(LINKS, "Мои").valueOrNull()!!
        assertIs<SubscriptionSource.Inline>(sub.source)
        assertNull(sub.updatePolicy.intervalMinutes, "своим серверам автообновление не нужно")
        val network = Fetcher("не должно понадобиться")
        val run = core.subscriptions.refresh(sub.id, network, "test").valueOrNull()!!
        assertTrue(run.applied, run.diagnostics.joinToString { it.render() })
        assertTrue(network.requests.isEmpty(), "свои серверы не загружаются по сети")
        assertEquals(2, core.activation.state.activeConfig!!.profiles.size)
        // Переживает перезапуск, тело — секрет и на диске не открытым текстом (хранилище зашифровано на устройстве).
        val again = core().subscriptions.state().valueOrNull()!!.find(sub.id)!!
        assertEquals(sub.source, again.source)
        assertTrue(core.subscriptions.addInline("   ", "x") is Outcome.Failure)
    }

    /** D-39: фоновое обновление — только применённая подписка, по сроку; неизменный сервер не переподключается. */
    @Test
    fun backgroundRefreshKeepsUnchangedConnection() = runBlocking {
        val clock = ManualClock(1_000_000)
        val core = DPpassCore(MockBackendCompiler(), MockProxyEngine(), blobs, clock, "com.dpsmpx.dppass", PlatformTraits(true))
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertNull(core.subscriptions.refreshDue(fetcher, "test"), "неприменённая подписка в фоне не обновляется")
        core.subscriptions.refresh(id, fetcher, "test")
        val connected = core.activation.state.activeConfig!!.profiles.first().id
        assertNull(core.subscriptions.refreshDue(fetcher, "test"), "срок не вышел")
        assertEquals(12 * 60 * 60_000L, core.subscriptions.nextDueMillis())

        clock.advance(12 * 60 * 60_000L)
        // Поставщик добавил сервер, подключённый не изменился.
        fetcher.body = LINKS + "vless://00000000-0000-4000-8000-000000000033@203.0.113.33:443?security=tls&sni=c.example.com#C\n"
        val run = core.subscriptions.refreshDue(fetcher, "test")!!.valueOrNull()!!
        assertTrue(run.applied)
        assertEquals(3, core.activation.state.activeConfig!!.profiles.size)
        assertFalse(run.needsReconnect(connected), "подключённый сервер тот же — соединения не рвутся")

        clock.advance(12 * 60 * 60_000L)
        // Подключённого сервера больше нет — переподключение.
        fetcher.body = "trojan://test-password-1@198.51.100.32:443?sni=b.example.com#B\n"
        val gone = core.subscriptions.refreshDue(fetcher, "test")!!.valueOrNull()!!
        assertTrue(gone.needsReconnect(connected))

        // Неизменённое тело — проверка засчитана, срок отодвинут.
        clock.advance(12 * 60 * 60_000L)
        val same = core.subscriptions.refreshDue(fetcher, "test")!!.valueOrNull()!!
        assertIs<UpdateResult.Unchanged>(same.update)
        assertEquals(12 * 60 * 60_000L, core.subscriptions.nextDueMillis())
        // Выключенное автообновление — фона нет.
        core.subscriptions.setUpdateInterval(id, null)
        clock.advance(48 * 60 * 60_000L)
        assertNull(core.subscriptions.refreshDue(fetcher, "test"))
    }

    @Test
    fun parallelBackgroundRefreshDoesNotFetchTwice() = runBlocking {
        val core = core()
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        clock.advance(12 * 60 * 60_000L)
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        var requests = 0
        val fetcher = SubscriptionFetcher { _, _ ->
            requests++
            entered.complete(Unit)
            release.await()
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), emptyMap(), clock.nowMillis()))
        }
        val first = async { core.subscriptions.refreshDue(fetcher, "test") }
        entered.await()
        try {
            assertNull(core.subscriptions.refreshDue(fetcher, "test"))
            assertEquals(1, requests)
        } finally {
            release.complete(Unit)
        }
        assertIs<UpdateResult.Unchanged>(first.await()!!.valueOrNull()!!.update)
        assertEquals(12 * 60 * 60_000L, core.subscriptions.nextDueMillis())
    }

    @Test
    fun cancellationReleasesBackgroundOwnershipWithoutChangingAcceptedState() = runBlocking {
        val core = core()
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val before = core.subscriptions.state().valueOrNull()!!
        val active = core.activation.state
        clock.advance(12 * 60 * 60_000L)
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val blocked = SubscriptionFetcher { _, _ ->
            entered.complete(Unit)
            release.await()
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), emptyMap(), clock.nowMillis()))
        }
        val first = async { core.subscriptions.refreshDue(blocked, "test") }
        entered.await()
        first.cancelAndJoin()
        assertEquals(before, core.subscriptions.state().valueOrNull())
        assertTrue(active === core.activation.state)
        assertEquals(0L, core.subscriptions.nextDueMillis())
        val retry = core.subscriptions.refreshDue(Fetcher(LINKS), "test")!!.valueOrNull()!!
        assertIs<UpdateResult.Unchanged>(retry.update)
        assertTrue(active === core.activation.state)
    }

    @Test
    fun backgroundFailureReleasesOwnershipForNextDueAttempt() = runBlocking {
        val core = core()
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val active = core.activation.state
        clock.advance(12 * 60 * 60_000L)
        val failed = core.subscriptions.refreshDue(
            SubscriptionFetcher { _, _ ->
                Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "test")
            },
            "test",
        )!!.valueOrNull()!!
        assertIs<UpdateResult.Failed>(failed.update)
        assertNull(core.subscriptions.refreshDue(Fetcher(LINKS), "test"))
        clock.advance(30 * 60_000L)
        assertIs<UpdateResult.Unchanged>(core.subscriptions.refreshDue(Fetcher(LINKS), "test")!!.valueOrNull()!!.update)
        assertTrue(active === core.activation.state)
    }

    @Test
    fun metadataOnlyBackgroundRefreshPersistsWithoutActivationOrReconnect() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = Fetcher(LINKS, mapOf("subscription-userinfo" to "download=2; total=100; expire=300"))
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val before = core.activation.state.active
        val connected = core.activation.state.activeConfig!!.profiles.first().id
        val accepted = core.subscriptions.state().valueOrNull()!!.find(id)!!
        clock.advance(12 * 60 * 60_000L)
        fetcher.headers = mapOf(
            "subscription-userinfo" to "download=7; total=100; expire=500",
            "profile-title" to "Updated",
        )
        val run = core.subscriptions.refreshDue(fetcher, "test")!!.valueOrNull()!!
        assertIs<UpdateResult.Unchanged>(run.update)
        assertFalse(run.applied)
        assertFalse(run.needsReconnect(connected))
        assertEquals(before, core.activation.state.active)
        assertEquals(accepted.lastSuccessful, run.subscription.lastSuccessful)
        assertEquals(accepted.revisionCounter, run.subscription.revisionCounter)
        assertEquals(TrafficInfo(null, 7, 100, 500), run.subscription.metadata.traffic)
        assertEquals("Updated", run.subscription.metadata.title)
        assertEquals(12 * 60 * 60_000L, core.subscriptions.nextDueMillis())
        val persisted = core().subscriptions.state().valueOrNull()!!.find(id)!!
        assertEquals(run.subscription, persisted)
    }

    @Test
    fun backgroundRefreshDoesNotReplaceAnOwnDocument() = runBlocking {
        val clock = ManualClock(1_000_000)
        val core = DPpassCore(MockBackendCompiler(), MockProxyEngine(), blobs, clock, "com.dpsmpx.dppass", PlatformTraits(true))
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val ir = core.activation.state.activeConfig!!
        assertIs<ActivationResult.Activated>(core.activation.activate(ir, PolicyService.OWN_DOCUMENT, "own"))
        val chosen = core.activation.state
        clock.advance(12 * 60 * 60_000L)
        assertNull(core.subscriptions.nextDueMillis())
        val calls = fetcher.requests.size
        assertNull(core.subscriptions.refreshDue(fetcher, "test"))
        assertEquals(calls, fetcher.requests.size)
        assertTrue(core.activation.state === chosen)
    }

    private class FailingBookStore(private val delegate: InMemoryBlobStore = InMemoryBlobStore()) : BlobStore by delegate {
        var failBook = false
        var failCompensation = false
        var bookFailed = false
        var bookWrites = 0
        var crashBeforeBook = false
        var crashAfterBook = false
        var failJournalDelete = false

        override fun delete(key: String): Outcome<Unit> =
            if (key == SubscriptionCommitJournal.KEY && failJournalDelete) {
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test journal cleanup")
            } else {
                delegate.delete(key)
            }

        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key == SubscriptionBook.KEY) {
                bookWrites++
                if (crashBeforeBook) throw AssertionError("simulated process death")
                if (crashAfterBook) {
                    delegate.write(key, bytes)
                    throw AssertionError("simulated process death")
                }
                if (failBook) {
                    bookFailed = true
                    return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test book failure")
                }
            }
            if (key == ActivationStore.KEY && bookFailed && failCompensation) {
                return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test compensation failure")
            }
            return delegate.write(key, bytes)
        }
    }

    private fun coreWith(store: BlobStore) =
        DPpassCore(MockBackendCompiler(), MockProxyEngine(), store, clock, "com.dpsmpx.dppass", PlatformTraits(true))

    @Test
    fun failedBookWriteRestoresExactPriorActivationIncludingRollbackTarget() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        fetcher.body = LINKS.substringBefore('\n')
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val prior = core.activation.state
        assertTrue(prior.previous != null && prior.previousConfig != null)
        val book = core.subscriptions.state().valueOrNull()!!
        fetcher.body = LINKS
        store.failBook = true
        assertIs<Outcome.Failure>(core.subscriptions.refresh(id, fetcher, "test"))
        assertTrue(core.activation.state === prior)
        assertEquals(book, core.subscriptions.state().valueOrNull())
        val restarted = coreWith(store)
        restarted.restore()
        assertEquals(prior, restarted.activation.state)
        assertEquals(book, restarted.subscriptions.state().valueOrNull())
    }

    @Test
    fun failedFirstBookWriteRestoresEmptyActivation() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        store.failBook = true
        assertIs<Outcome.Failure>(core.subscriptions.refresh(id, Fetcher(LINKS), "test"))
        assertEquals(ActivationState.EMPTY, core.activation.state)
        val restarted = coreWith(store)
        restarted.restore()
        assertEquals(ActivationState.EMPTY, restarted.activation.state)
        assertNull(restarted.subscriptions.state().valueOrNull()!!.activeId)
    }

    @Test
    fun doubleWriteFailureReportsActualActivationWithoutInventingSavedBook() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val connected = core.activation.state.activeConfig!!.profiles.last().id
        val prior = core.subscriptions.state().valueOrNull()!!
        store.failBook = true
        store.failCompensation = true
        fetcher.body = LINKS.substringBefore('\n')
        val run = core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertTrue(run.applied)
        assertTrue(run.needsReconnect(connected))
        assertEquals(prior.find(id), run.subscription)
        assertEquals(prior, core.subscriptions.state().valueOrNull())
        assertTrue(run.diagnostics.any { it.code == DiagCode.STORAGE_WRITE_FAILED })
        assertTrue(core.subscriptions.rename(id, "blocked").isSuccess.not())
        store.failCompensation = false
        store.failBook = false
        val restarted = coreWith(store)
        restarted.restore()
        assertEquals(2, restarted.activation.state.activeConfig!!.profiles.size)
        assertEquals(prior, restarted.subscriptions.state().valueOrNull())
    }

    @Test
    fun interruptedBeforeBookRestoresPreviousActivationOnRestart() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val prior = core.activation.state
        val book = core.subscriptions.state().valueOrNull()
        store.crashBeforeBook = true
        fetcher.body = LINKS.substringBefore('\n')
        kotlin.test.assertFailsWith<AssertionError> { core.subscriptions.refresh(id, fetcher, "test") }
        store.crashBeforeBook = false
        val restarted = coreWith(store)
        restarted.restore()
        assertEquals(prior, restarted.activation.state)
        assertEquals(book, restarted.subscriptions.state().valueOrNull())
        assertNull(store.read(SubscriptionCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun interruptedAfterBookKeepsBothNewRecords() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        store.crashAfterBook = true
        kotlin.test.assertFailsWith<AssertionError> { core.subscriptions.refresh(id, Fetcher(LINKS), "test") }
        store.crashAfterBook = false
        val restarted = coreWith(store)
        restarted.restore()
        assertEquals(id, restarted.appliedSubscription()?.id)
        assertEquals(2, restarted.activation.state.activeConfig!!.profiles.size)
        assertNull(store.read(SubscriptionCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun coldBookReaderCannotCacheInterruptedCommitBeforeRestore() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        store.crashAfterBook = true
        kotlin.test.assertFailsWith<AssertionError> { core.subscriptions.refresh(id, Fetcher(LINKS), "test") }
        store.crashAfterBook = false
        val restarted = coreWith(store)
        assertIs<Outcome.Failure>(restarted.subscriptions.state())
        restarted.restore()
        assertEquals(id, restarted.subscriptions.state().valueOrNull()!!.activeId)
    }

    @Test
    fun cleanupFailureDuringRestoreIsReportedAndColdBookReadBlocked() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        store.failJournalDelete = true
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val restarted = coreWith(store)
        assertTrue(restarted.restore().any { it.code == DiagCode.STORAGE_WRITE_FAILED })
        assertIs<Outcome.Failure>(restarted.subscriptions.state())
        store.failJournalDelete = false
        val recovered = coreWith(store)
        recovered.restore()
        assertEquals(id, recovered.subscriptions.state().valueOrNull()!!.activeId)
    }

    @Test
    fun unclearedJournalBlocksLaterMutationsUntilRestart() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        store.failJournalDelete = true
        val run = core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(run.applied)
        assertIs<Outcome.Failure>(core.subscriptions.rename(id, "blocked"))
        store.failJournalDelete = false
        val restarted = coreWith(store)
        restarted.restore()
        assertEquals(id, restarted.appliedSubscription()?.id)
        assertTrue(restarted.subscriptions.rename(id, "allowed").isSuccess)
    }

    @Test
    fun successfulActivationWritesBookOnlyOnce() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        val before = store.bookWrites
        val run = core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(run.applied)
        assertEquals(before + 1, store.bookWrites)
        assertEquals(run.subscription, core.subscriptions.state().valueOrNull()!!.find(id))
    }

    @Test
    fun manuallyReapplyingSameBodyAfterOwnDocumentActuallyActivates() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val ir = core.activation.state.activeConfig!!
        assertIs<ActivationResult.Activated>(core.activation.activate(ir, PolicyService.OWN_DOCUMENT, "own"))
        val run = core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertIs<UpdateResult.Ready>(run.update)
        assertTrue(run.applied)
        assertEquals("subscription:$id", core.activation.state.active!!.source.substringBefore('#'))
        assertEquals(run.subscription.lastSuccessful!!.checksum, core.activation.state.active!!.sourceChecksum)
    }

    @Test
    fun sameBodyAfterRollbackReappliesAcceptedServerSet() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        fetcher.body = LINKS.substringBefore('\n')
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        assertEquals(1, core.activation.state.activeConfig!!.profiles.size)
        assertTrue(core.activation.rollback(Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "test rollback")).isSuccess)
        assertEquals(2, core.activation.state.activeConfig!!.profiles.size)
        val run = core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertIs<UpdateResult.Ready>(run.update)
        assertTrue(run.applied)
        assertEquals(1, core.activation.state.activeConfig!!.profiles.size)
    }

    @Test
    fun unchangedResponseCannotAdvanceBookAfterActivationChangesDuringFetch() = runBlocking {
        val core = core()
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val previous = core.subscriptions.state().valueOrNull()!!
        val ir = core.activation.state.activeConfig!!
        val fetcher = SubscriptionFetcher { _, _ ->
            assertIs<ActivationResult.Activated>(core.activation.activate(ir, PolicyService.OWN_DOCUMENT, "own"))
            Outcome.Success(FetchedPayload(LINKS.toByteArray(), mapOf("profile-title" to "Not accepted"), clock.nowMillis()))
        }
        assertIs<Outcome.Failure>(core.subscriptions.refresh(id, fetcher, "test"))
        assertEquals(previous, core.subscriptions.state().valueOrNull())
        assertEquals(PolicyService.OWN_DOCUMENT, core.activation.state.active!!.source)
    }

    @Test
    fun backgroundRefreshDiscardsResponseAfterNewActivation() = runBlocking {
        val clock = ManualClock(1_000_000)
        val core = DPpassCore(MockBackendCompiler(), MockProxyEngine(), blobs, clock, "com.dpsmpx.dppass", PlatformTraits(true))
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val old = core.activation.state.activeConfig!!
        val previous = core.subscriptions.state().valueOrNull()!!
        clock.advance(12 * 60 * 60_000L)
        val fetcher = SubscriptionFetcher { _, _ ->
            assertIs<ActivationResult.Activated>(core.activation.activate(old, PolicyService.OWN_DOCUMENT, "own"))
            Outcome.Success(FetchedPayload((LINKS + "\n").toByteArray(), emptyMap(), clock.nowMillis()))
        }
        assertIs<Outcome.Failure>(core.subscriptions.refreshDue(fetcher, "test"))
        assertEquals(PolicyService.OWN_DOCUMENT, core.activation.state.active!!.source)
        assertEquals(previous, core.subscriptions.state().valueOrNull())
    }

    @Test
    fun guardedActivationRefusesStaleStateWithoutWritingHistory() = runBlocking {
        val core = core()
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val expected = core.activation.state
        val ir = expected.activeConfig!!
        assertIs<ActivationResult.Activated>(core.activation.activate(ir, PolicyService.OWN_DOCUMENT, "own"))
        val chosen = core.activation.state
        assertIs<ActivationResult.Rejected>(core.activation.activate(ir, "background", "other", expectedState = expected))
        assertTrue(core.activation.state === chosen)
    }

    @Test
    fun namesWithControlCharactersAreRefusedEverywhere() {
        val core = core()
        val subs = core.subscriptions
        for (bad in listOf("две\nстроки", "звонок\u0007", "del\u007f")) {
            assertEquals(DiagCode.NAME_INVALID, subs.add(URL, bad).errors.single().code, bad)
            assertEquals(DiagCode.NAME_INVALID, subs.addInline("свои серверы", bad).errors.single().code, bad)
        }
        assertTrue(subs.state().valueOrNull()!!.items.isEmpty(), "ни одна не сохранена")
        val id = added(core)
        assertEquals(DiagCode.NAME_INVALID, subs.rename(id, "a\tb").errors.single().code)
        assertEquals(DiagCode.NAME_INVALID, subs.rename(id, "   ").errors.single().code)
        assertEquals("sub.example.com", subs.state().valueOrNull()!!.find(id)!!.name, "имя не изменилось")
        // Краевые пробелы — не управляющие символы внутри имени: они убираются.
        assertEquals("Дом", subs.add(URL, "  Дом\t").valueOrNull()!!.name)
    }

    @Test
    fun nameChosenByUserIsRememberedOnAddAndRename() {
        // D-53: имя от пользователя — признак хранения; имя по умолчанию — нет.
        val subs = core().subscriptions
        assertTrue(subs.add(URL, "Дом").valueOrNull()!!.nameByUser)
        assertFalse(subs.add(URL, null).valueOrNull()!!.nameByUser, "имя по хосту — не выбор пользователя")
        assertFalse(subs.add(URL, "   ").valueOrNull()!!.nameByUser, "пустое имя — тоже по хосту")
        assertTrue(subs.addInline("свои серверы", "Мои").valueOrNull()!!.nameByUser)
        val inline = subs.addInline("свои серверы", "").valueOrNull()!!
        assertEquals("DPpass" to false, inline.name to inline.nameByUser)
        val id = subs.add(URL, null).valueOrNull()!!.id
        subs.rename(id, "Работа")
        val renamed = subs.state().valueOrNull()!!.find(id)!!
        assertEquals("Работа" to true, renamed.name to renamed.nameByUser)
        assertEquals("Работа", renamed.displayName)
    }

    @Test
    fun onlyHttpsAddressesAreAccepted() {
        val core = core()
        for (bad in listOf("http://sub.example.com/x", "ftp://sub.example.com", "https://sub.example.com/ x", "https://sub\u0001.example.com/s", "")) {
            assertIs<Outcome.Failure>(core.subscriptions.add(bad, null), bad)
        }
        assertEquals("sub.example.com", core.subscriptions.add(URL, null).valueOrNull()!!.name)
    }
}

/** Записи, не ставшие серверами (этап 4, «Объяснимость»): сколько и почему — в памяти процесса. */
class SkippedEntriesTest {
    private val clock = ManualClock(5_000)
    private val blobs = InMemoryBlobStore()

    private fun core() = DPpassCore(MockBackendCompiler(), MockProxyEngine(), blobs, clock, "com.dpsmpx.dppass", PlatformTraits(true))

    @Test
    fun lastParsedBodyKeepsItsSkippedEntriesWithReasons() = runBlocking {
        val core = core()
        // Синтетика: две годные ссылки, схема, которой DPpass нет, и ссылка без «секрет@хост:порт».
        val body = LINKS + "vmess://synthetic-vmess-body\n" + "trojan://203.0.113.40:443\n"
        val sub = core.subscriptions.addInline(body, "Мои").valueOrNull()!!
        assertNull(core.subscriptions.skipped(sub.id), "до разбора — ничего не известно")
        val offline = SubscriptionFetcher { _, _ -> Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "свои серверы сеть не зовут") }
        val run = core.subscriptions.refresh(sub.id, offline, "test").valueOrNull()!!
        assertTrue(run.applied, run.diagnostics.joinToString { it.render() })
        val skipped = core.subscriptions.skipped(sub.id)!!
        assertEquals(5_000, skipped.atMillis)
        assertEquals(listOf("entry[2]", "entry[3]"), skipped.entries.map { it.path })
        assertTrue(skipped.entries.all { it.code == DiagCode.SUBSCRIPTION_ENTRY_SKIPPED }, skipped.entries.joinToString { it.render() })
        // Причина — в causes, без текста ссылки (в нём бывают секреты).
        val vmess = skipped.entries.first().causes.flatMap { listOf(it) + it.causes }
        assertTrue(vmess.any { "vmess://" in it.message }, vmess.toString())
        assertTrue(
            skipped.entries.none { e -> (listOf(e) + e.causes).any { "synthetic-vmess-body" in it.message } },
            skipped.entries.joinToString { it.render() },
        )

        // Подписку удалили — и её список.
        assertTrue(core.subscriptions.remove(sub.id).isSuccess)
        assertNull(core.subscriptions.skipped(sub.id))
    }

    @Test
    fun onlyAParsedBodyReplacesTheList() {
        val s = Subscription(SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret(URL)))
        val skippedNote = Diagnostic.warning(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, "запись пропущена", "entry[0]")
        val excluded = Diagnostic.warning(DiagCode.PROFILE_EXCLUDED_UNSUPPORTED, "сервер «X» исключён: ядро его не поддерживает", "entry[1]")
        val ignored = Diagnostic.info(DiagCode.SHARE_LINK_PARAM_IGNORED, "параметр отброшен")
        // Тело разобрано, но годных серверов нет — отказ с пропусками: они и есть причина.
        val allSkipped = UpdateResult.Failed(s, listOf(skippedNote, excluded, ignored))
        assertEquals(
            listOf(DiagCode.SUBSCRIPTION_ENTRY_SKIPPED, DiagCode.PROFILE_EXCLUDED_UNSUPPORTED),
            SkippedEntries.of(allSkipped, 1)!!.entries.map { it.code },
        )
        // Не загрузилось или не изменилось — тело не разбиралось: прежний список в силе.
        assertNull(SkippedEntries.of(UpdateResult.Failed(s, listOf(Diagnostic.error(DiagCode.SUBSCRIPTION_FETCH_FAILED, "нет сети"))), 1))
        assertNull(SkippedEntries.of(UpdateResult.Unchanged(s, emptyList()), 1))
    }
}
