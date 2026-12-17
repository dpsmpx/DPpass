package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.connection.DPpassCore
import com.dpsmpx.dppass.connection.Degradation
import com.dpsmpx.dppass.connection.StabilityBook
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.LogHistory
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.subscriptions.FetchPolicy
import com.dpsmpx.dppass.subscriptions.FetchedPayload
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionRequest
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Наблюдатель сеанса на ПК (D-78): череда сбоев — решение ядра (D-44, D-58), одиночные — нет (T14). */
class SessionWatchTest {
    private val clock = ManualClock(1_000_000)
    private val storage = InMemoryBlobStore()
    private var onPersist: () -> Unit = {}
    private val store = object : BlobStore by storage {
        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key == StabilityBook.KEY) onPersist()
            return storage.write(key, bytes)
        }
    }
    private val core = DPpassCore(MockBackendCompiler(), MockProxyEngine(), store, clock, "com.dpsmpx.dppass", PlatformTraits(true))
    private var preferred: ProfileId? = null
    private var autoSwitch = false
    private val declined = mutableSetOf<ProfileId>()
    private var monotonic = 0L
    private var quiet = false
    private var network = true
    private var generation = 1L
    private var ownsSession = true

    private val first: ProfileId by lazy {
        runBlocking {
            val id = core.subscriptions.add("https://sub.example.com/api/sub/token-0123456789", null).valueOrNull()!!.id
            core.subscriptions.refresh(id, Fetcher, "test")
        }
        core.activation.state.activeConfig!!.profiles.first().id
    }

    private object Fetcher : SubscriptionFetcher {
        override suspend fun fetch(request: SubscriptionRequest, policy: FetchPolicy) = Outcome.Success(
            FetchedPayload(
                (
                    "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A\n" +
                        "trojan://test-password-1@198.51.100.32:443?sni=b.example.com#B\n"
                    ).toByteArray(),
                emptyMap(),
                0,
            ),
        )
    }

    /** [dropNetwork] — на каждую пробу пропадает сеть ПК (D-115). */
    private fun watch(dropNetwork: Boolean = false, fails: (Int) -> Boolean): Pair<SessionWatch, () -> Int> {
        var n = 0
        val w = SessionWatch(
            core,
            first,
            core.activation.state.activeConfig!!.profiles.first(),
            {
                val i = n++
                if (dropNetwork) network = false
                // Проба шла 200 мс; отказ — как у Android: «ни байта» за срок.
                monotonic += 200
                if (fails(i)) Outcome.failure(DiagCode.ENDPOINT_UNREACHABLE, "через сервер профиля за 8000 мс не пришло ни байта") else Outcome.Success(Unit)
            },
            { preferred },
            { autoSwitch },
            { declined.toSet() },
            quiet = { quiet },
            monotonic = { monotonic },
            networkUp = { network },
            networkGeneration = { generation },
            ownsSession = { ownsSession },
        )
        return w to { n }
    }

    /** Пробы раз в 15 с, пока не будет решения или не кончится [limit]. */
    private fun until(w: SessionWatch, limit: Int): Degradation? {
        repeat(limit) {
            clock.advance(SessionWatch.INTERVAL_MILLIS)
            w.step()?.let { return it }
        }
        return null
    }

    @Test
    fun isolatedFailuresLikeTheAuthorsLogDoNotReconnect() {
        // Журнал автора 24.10.2026: каждая двенадцатая проба не уложилась в срок, подряд — ни разу.
        val (w, _) = watch { it % 12 == 11 }
        assertNull(until(w, 120))
    }

    @Test
    fun healthyServerIsKept() {
        val (w, _) = watch { false }
        assertNull(until(w, 60))
    }

    @Test
    fun failuresSeparatedByHandoffsNeverConfirmDegradation() {
        val fixture = File(System.getProperty("dppass.repoRoot"), "tests/data/network/session-probe-streak.tsv")
        val scenarios = fixture.readLines().drop(1)
        assertEquals(4, scenarios.size)
        for (row in scenarios) {
            val (name, generations) = row.split('\t')
            val (w, _) = watch { true }
            for (g in generations.split(',')) {
                generation = g.toLong()
                assertNull(until(w, 1), name)
            }
            assertNull(core.health.of(first).lastFailure, name)
        }
        assertIs<Degradation.Reconnect>(until(watch { true }.first, 6))
    }

    @Test
    fun networkSwapDuringModelSavePreventsServerSwitch() {
        preferred = first
        autoSwitch = true
        var persisted = 0
        onPersist = {
            persisted++
            generation++
        }
        val (w, _) = watch { true }
        while (persisted == 0 && monotonic < 2_000) assertNull(until(w, 1))
        assertEquals(1, persisted)
        assertNull(core.health.of(first).lastFailure)
        assertTrue((core.logSink as LogHistory).snapshot().none { it.event == "adaptive_reconnect" })
        onPersist = {}
        assertNull(until(w, 1))
        assertIs<Degradation.Switch>(until(w, 6))
    }

    @Test
    fun failingAutomaticServerReconnectsByPlan() {
        val (w, probes) = watch { true }
        val d = until(w, 20)
        assertIs<Degradation.Reconnect>(d, "выбран «Автоматически» — просто план заново")
        assertTrue(probes() >= 2, "один сбой — не деградация (T14)")
        val events = (core.logSink as LogHistory).snapshot()
        assertTrue(
            events.any {
                it.event == "adaptive_probe_failed" && it.fields["code"] == DiagCode.ENDPOINT_UNREACHABLE.name && "ни байта" in it.fields["reason"].orEmpty()
            },
        )
        assertTrue(events.any { it.event == "adaptive_reconnect" })
    }

    @Test
    fun failingChosenServerAsksOrSwitchesWithConsent() {
        preferred = first
        val ask = assertIs<Degradation.Ask>(until(watch { true }.first, 20))
        assertEquals(first, ask.from.id)
        assertNotEquals(first, ask.to.id)

        autoSwitch = true
        val switch = assertIs<Degradation.Switch>(until(watch { true }.first, 20))
        assertEquals(first, switch.from.id)
    }

    @Test
    fun probesDuringNetworkCheckDoNotCount() {
        // Проверка сети (D-79) идёт — пробы наблюдателя не начинаются: её нагрузка — не сбой сервера (T14).
        quiet = true
        val (w, probes) = watch { true }
        assertNull(until(w, 20))
        assertEquals(0, probes())
        assertTrue((core.logSink as LogHistory).snapshot().any { it.event == "adaptive_probe_skipped" })
    }

    @Test
    fun answeredStayIsNotAskedAgain() {
        preferred = first
        declined += first
        assertIs<Degradation.Reconnect>(assertNotNull(until(watch { true }.first, 20)))
    }

    @Test
    fun networkLossEndsTheWatchWithoutBlamingTheServer() {
        // D-115: сеть ПК пропала — не сбой сервера; наблюдатель замечает это за опрос сети, без пробы.
        preferred = first
        val (w, probes) = watch { true }
        network = false
        var slept = 0L
        val end = runBlocking {
            w.run {
                slept += it
                clock.advance(it)
            }
        }
        assertEquals(SessionWatch.End.NetworkLost, end)
        assertEquals(SessionWatch.NETWORK_POLL_MILLIS, slept, "пропажа видна за опрос сети, а не за интервал пробы")
        assertEquals(0, probes())
        assertNull(core.health.of(first).lastFailure, "пропажа сети в журнал здоровья не идёт")
    }

    @Test
    fun probeDuringWhichNetworkVanishedIsDiscarded() {
        // Сеть пропадает на каждой пробе: их исход — про сеть, а не про сервер (D-115), и вопроса о замене нет.
        preferred = first
        val (w, probes) = watch(dropNetwork = true) { true }
        repeat(20) {
            network = true
            clock.advance(SessionWatch.INTERVAL_MILLIS)
            assertNull(w.step())
        }
        assertEquals(20, probes())
        val events = (core.logSink as LogHistory).snapshot()
        assertTrue(events.none { it.event == "adaptive_probe_failed" })
        assertTrue(events.any { it.event == "adaptive_probe_discarded" && it.fields["reason"] == "network_down" })
        assertNull(core.health.of(first).lastFailure)
    }

    @Test
    fun failedProbeAcrossLiveNetworkChangeIsNotLearned() {
        val (w, probes) = watch {
            generation++
            true
        }
        assertNull(until(w, 20))
        assertEquals(20, probes())
        val events = (core.logSink as LogHistory).snapshot()
        assertTrue(events.none { it.event == "adaptive_probe_failed" })
        assertTrue(events.any { it.event == "adaptive_probe_discarded" && it.fields["reason"] == "network_changed" })
        assertNull(core.health.of(first).lastFailure)
    }

    @Test
    fun stableGenerationAfterDiscardCanStillDetectDegradation() {
        val (w, probes) = watch {
            if (it == 0) generation++
            true
        }
        assertNull(w.step())
        assertIs<Degradation.Reconnect>(until(w, 20))
        assertTrue(probes() >= 3)
    }

    @Test
    fun successfulProbeAcrossLiveNetworkChangeIsDiscardedToo() {
        val (w, probes) = watch {
            generation++
            false
        }
        assertNull(until(w, 4))
        assertEquals(4, probes())
        val events = (core.logSink as LogHistory).snapshot()
        assertEquals(
            4,
            events.count {
                it.event == "adaptive_probe_discarded" &&
                    it.fields["reason"] == "network_changed" && it.fields["ok"] == "true"
            },
        )
    }

    @Test
    fun retiredOwnerCannotStartProbe() {
        val (w, probes) = watch { true }
        ownsSession = false
        assertNull(until(w, 10))
        assertEquals(0, probes())
    }

    @Test
    fun retiredOwnerFailureDoesNotTrainOrTriggerRecovery() {
        val (w, probes) = watch {
            ownsSession = false
            true
        }
        assertNull(until(w, 20))
        assertEquals(1, probes())
        val events = (core.logSink as LogHistory).snapshot()
        assertTrue(events.none { it.event == "adaptive_probe_failed" || it.event == "adaptive_reconnect" })
        assertTrue(events.any { it.event == "adaptive_probe_discarded" && it.fields["reason"] == "session_retired" })
        assertNull(core.health.of(first).lastFailure)
    }

    @Test
    fun retiredOwnerSuccessIsDiscardedToo() {
        val (w, probes) = watch {
            ownsSession = false
            false
        }
        assertNull(until(w, 4))
        assertEquals(1, probes())
        assertTrue(
            (core.logSink as LogHistory).snapshot().any {
                it.event == "adaptive_probe_discarded" && it.fields["reason"] == "session_retired" && it.fields["ok"] == "true"
            },
        )
    }

    @Test
    fun retirementDuringSleepDoesNotReportNetworkLoss() = runBlocking {
        val (w, probes) = watch { true }
        assertFailsWith<CancellationException> {
            w.run {
                ownsSession = false
                network = false
            }
        }
        assertEquals(0, probes())
        assertTrue((core.logSink as LogHistory).snapshot().none { it.event == "adaptive_network_lost" })
    }

    @Test
    fun cancellationDuringNativeProbeDiscardsFailureEvenWithSameOwner() = runBlocking {
        var cancelProbe = {}
        val (w, probes) = watch {
            cancelProbe()
            true
        }
        val job = launch { w.run {} }
        cancelProbe = { job.cancel() }
        job.join()
        assertEquals(1, probes())
        assertTrue(job.isCancelled)
        assertTrue(
            (core.logSink as LogHistory).snapshot().none {
                it.event == "adaptive_probe_failed" || it.event == "adaptive_reconnect"
            },
        )
        assertNull(core.health.of(first).lastFailure)
    }

    @Test
    fun noProbeWhileTheNetworkIsDown() {
        val (w, probes) = watch { true }
        network = false
        repeat(10) { assertNull(w.step()) }
        assertEquals(0, probes())
    }
}
