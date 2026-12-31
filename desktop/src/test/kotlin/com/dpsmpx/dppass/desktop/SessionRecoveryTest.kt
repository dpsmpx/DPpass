package com.dpsmpx.dppass.desktop

import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Logger
import com.dpsmpx.dppass.diagnostics.MemoryLogSink
import com.dpsmpx.dppass.diagnostics.Outcome
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Восстановление сеанса на ПК (D-115): без сети — ни попыток, ни отказов;
 * сеть вернулась — проба, затем ядро заново тем же сервером; не вышло три
 * раза — сообщение, а не другой сервер.
 */
class SessionRecoveryTest {
    private val sink = MemoryLogSink()
    private val log = Logger("test", sink, { 0L })

    /** Мир восстановления: время, сеть, проба и перезапуск — подделки с журналом вызовов. */
    private inner class World(
        /** Есть ли сеть в момент [now]. */
        val network: (Long) -> Boolean = { true },
        /** Исход пробы через работающее ядро; null — ядро стоит. */
        val probe: (Long) -> Outcome<Unit>? = { fail("ни байта") },
        /** Исход перезапуска; null — платформа не перезапускает ядро (Windows). */
        val restart: ((Long) -> Outcome<Unit>)? = { fail("сервер не отвечает") },
        /** Сколько идёт перезапуск: подключение с пробой — не мгновенно. */
        val restartMillis: Long = 0,
        /** Длительность пробы: в этом окне сеть тоже может пропасть. */
        val probeMillis: Long = 0,
        val generation: (Long) -> Long = { 0L },
        val confirm: (Long, Long) -> Boolean = { _, _ -> true },
    ) {
        var now = 0L
        val calls = mutableListOf<String>()
        var waiting = 0
        val failures = mutableListOf<Int>()
        val failureReasons = mutableListOf<Diagnostic>()
        val notified = mutableListOf<Int>()
        val confirmations = mutableListOf<Pair<Long, Long>>()
        val resets = mutableListOf<Long>()

        private val events = object : SessionRecovery.Events {
            override fun waitingNetwork() {
                waiting++
                calls += "waiting@$now"
            }

            override fun evidenceReset() {
                resets += now
            }

            override fun attempting(attempt: Int) {
                calls += "attempt$attempt@$now"
            }

            override fun failed(reason: Diagnostic, attempts: Int) {
                failures += attempts
                failureReasons += reason
            }

            override fun unreachable(reason: Diagnostic, attempts: Int) {
                notified += attempts
                calls += "unreachable@$now"
            }
        }

        val recovery = SessionRecovery(
            log,
            { network(now) },
            {
                calls += "probe@$now"
                probe(now).also { now += probeMillis }
            },
            restart?.let { r ->
                {
                    calls += "restart@$now"
                    r(now).also { now += restartMillis }
                }
            },
            events,
            networkGeneration = { generation(now) },
            confirm = { observed ->
                confirmations += now to observed
                confirm(now, observed)
            },
        )

        /** До восстановления или до [limit] мс. true — восстановлено. */
        fun run(degraded: Diagnostic? = null, failedBefore: Int = 0, limit: Long = 600_000): Boolean = runBlocking {
            try {
                recovery.run({ ms ->
                    now += ms
                    if (now > limit) throw Stop()
                }, degraded, failedBefore)
                true
            } catch (_: Stop) {
                false
            }
        }
    }

    /** Время теста вышло — восстановление не закончилось. */
    private class Stop : RuntimeException("предел теста")

    private fun fail(why: String): Outcome<Unit> = Outcome.failure(DiagCode.ENDPOINT_UNREACHABLE, why)

    @Test
    fun noNetworkMeansNoAttemptsAndNoFailures() {
        val w = World(network = { false })
        assertTrue(!w.run(limit = 300_000), "сети нет пять минут — восстановления нет, но и отказа нет")
        assertEquals(1, w.waiting, "о пропаже сети — один раз, а не на каждом опросе")
        assertTrue(w.calls.none { it.startsWith("probe") || it.startsWith("restart") }, "без сети ничего не пробуется: ${w.calls}")
        assertTrue(w.failures.isEmpty(), "пропажа сети — не отказ сервера")
        assertTrue(sink.snapshot().none { it.event == "recovery_failed" })
    }

    @Test
    fun networkBackThenProbeThroughTheRunningCoreRecovers() {
        // Сеть пропала на минуту и вернулась; ядро не останавливалось — проба проходит.
        val w = World(network = { it >= 60_000 }, probe = { Outcome.Success(Unit) })
        assertTrue(w.run())
        val probe = w.calls.first { it.startsWith("probe") }
        assertTrue(probe.substringAfter('@').toLong() >= 60_000 + SessionRecovery.SETTLE_MILLIS, "после возвращения — пауза, сеть устояться: ${w.calls}")
        assertTrue(w.calls.none { it.startsWith("restart") }, "ядро работало — перезапуск не нужен")
        assertTrue(sink.snapshot().any { it.event == "network_restored" })
        assertTrue(sink.snapshot().any { it.event == "recovery_done" && it.fields["by"] == "probe" })
    }

    @Test
    fun failedProbeRestartsTheCoreWithTheSameServer() {
        val w = World(restart = { Outcome.Success(Unit) })
        assertTrue(w.run())
        assertEquals(listOf("attempt1", "probe", "restart"), w.calls.map { it.substringBefore('@') })
    }

    @Test
    fun confirmedDegradationRestartsAtOnceWithoutProbe() {
        // Наблюдатель уже подтвердил сбой при живой сети (D-58): сразу перезапуск, без паузы и пробы.
        val w = World(restart = { Outcome.Success(Unit) })
        assertTrue(w.run(degraded = Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "череда сбоев")))
        assertEquals(listOf("attempt1@0", "restart@0"), w.calls)
    }

    @Test
    fun unreachableServerIsReportedAfterThreeAttemptsAndAttemptsGoOn() {
        val w = World()
        assertTrue(!w.run(limit = 400_000))
        assertEquals(listOf(SessionRecovery.NOTIFY_AFTER), w.notified, "сообщение — один раз, после трёх неудач")
        val attempts = w.calls.filter { it.startsWith("restart") }.map { it.substringAfter('@').toLong() }
        assertTrue(attempts.size > SessionRecovery.NOTIFY_AFTER + 2, "после сообщения попытки идут дальше: $attempts")
        // Паузы между попытками растут: 5, 10, 20, 40 с, дальше — раз в минуту.
        val gaps = attempts.zipWithNext { a, b -> b - a }
        assertEquals(listOf(5_000L, 10_000L, 20_000L, 40_000L, 60_000L), gaps.take(5))
        assertTrue(gaps.drop(4).all { it == 60_000L })
    }

    @Test
    fun networkLostMidAttemptIsNotCountedAgainstTheServer() {
        // Перезапуск идёт 2 с, и на первый пришлась пропажа сети (4–30 с): он не засчитан серверу.
        val w = World(network = { it !in 4_000 until 30_000 }, probe = { null }, restartMillis = 2_000)
        assertTrue(!w.run(limit = 40_000))
        assertEquals(2, w.calls.count { it.startsWith("restart") })
        assertEquals(listOf(1), w.failures, "засчитана только попытка при живой сети")
        assertEquals(1, w.waiting)
        assertEquals(1, sink.snapshot().count { it.event == "recovery_failed" })
    }

    @Test
    fun successfulProbeDuringNetworkLossDoesNotCompleteRecovery() {
        // Проба закончилась успехом уже без сети: до её возвращения статус не должен стать Connected.
        val w = World(
            network = { it !in 4_000 until 30_000 },
            probe = { Outcome.Success(Unit) },
            restart = null,
            probeMillis = 2_000,
        )
        assertTrue(w.run())
        assertEquals(1, w.waiting)
        val probes = w.calls.filter { it.startsWith("probe@") }
        assertEquals(2, probes.size, "первый успех пришёлся на потерю сети, нужна повторная проба")
        assertTrue(probes[1].substringAfter('@').toLong() >= 33_000L)
        assertTrue(w.failures.isEmpty(), "потеря сети не засчитывается серверу")
        assertEquals(1, sink.snapshot().count { it.event == "recovery_done" })
    }

    @Test
    fun successfulRestartDuringNetworkLossDoesNotCompleteRecovery() {
        // Linux: ядро вернуло успех, но сеть исчезла во время запуска; TUN остаётся, ждём сеть.
        val w = World(
            network = { it !in 4_000 until 30_000 },
            probe = { null },
            restart = { Outcome.Success(Unit) },
            restartMillis = 2_000,
        )
        assertTrue(w.run())
        assertEquals(1, w.waiting)
        val restarts = w.calls.filter { it.startsWith("restart@") }
        assertEquals(2, restarts.size, "первый успех не должен завершать восстановление без сети")
        assertTrue(restarts[1].substringAfter('@').toLong() >= 33_000L)
        assertTrue(w.failures.isEmpty())
        assertEquals(1, sink.snapshot().count { it.event == "recovery_done" })
    }

    @Test
    fun liveRouteChangeDuringProbeDiscardsSuccessAndWaitsAgain() {
        val w = World(
            probe = { Outcome.Success(Unit) }, restart = null, probeMillis = 2_000,
            generation = { if (it < 4_000) 1L else 2L },
        )
        assertTrue(w.run())
        assertEquals(listOf("probe@3000", "probe@8000"), w.calls.filter { it.startsWith("probe@") })
        assertTrue(w.failures.isEmpty())
        assertEquals(1, sink.snapshot().count { it.event == "recovery_done" })
    }

    @Test
    fun mixedProbeFailureDoesNotTriggerRestartOnNewRoute() {
        val w = World(
            probe = { if (it < 4_000) fail("old route") else Outcome.Success(Unit) },
            probeMillis = 2_000, generation = { if (it < 4_000) 1L else 2L },
        )
        assertTrue(w.run())
        assertTrue(w.calls.none { it.startsWith("restart") })
        assertTrue(w.failures.isEmpty())
        assertEquals(2, w.calls.count { it.startsWith("probe") })
    }

    @Test
    fun liveRouteChangeDuringRestartDoesNotCompleteRecoveryLoop() {
        val w = World(
            probe = { null }, restart = { Outcome.Success(Unit) }, restartMillis = 2_000,
            generation = { if (it < 4_000) 1L else 2L },
        )
        assertTrue(w.run())
        assertEquals(listOf("restart@3000", "restart@8000"), w.calls.filter { it.startsWith("restart@") })
        assertTrue(w.failures.isEmpty())
        assertEquals(1, sink.snapshot().count { it.event == "recovery_done" })
    }

    @Test
    fun changeDuringBackoffStartsNewGenerationWithFreshBudget() {
        val w = World(
            probe = { if (it >= 11_000) Outcome.Success(Unit) else fail("old route") },
            restart = null, generation = { if (it < 5_000) 1L else 2L },
        )
        assertTrue(w.run())
        assertEquals(listOf("attempt1@3000", "attempt1@11000"), w.calls.filter { it.startsWith("attempt") })
        assertEquals(listOf(1), w.failures)
        assertTrue(w.notified.isEmpty())
    }

    @Test
    fun routeChangeAfterUnreachableNoticeResetsEvidenceBeforeNextAttempt() {
        val w = World(
            probe = { if (it >= 41_000) Outcome.Success(Unit) else fail("old route") },
            restart = null, generation = { if (it < 20_000) 1L else 2L },
        )
        assertTrue(w.run())
        assertEquals(listOf(3), w.notified)
        assertEquals(listOf(38_000L), w.resets)
        assertEquals(
            listOf("attempt1@3000", "attempt2@8000", "attempt3@18000", "attempt1@41000"),
            w.calls.filter { it.startsWith("attempt") },
        )
        assertEquals(listOf(1, 2, 3), w.failures)
    }

    @Test
    fun oneMissingSampleResetsFailuresEvenWhenNextReadAlreadySeesSameRoute() {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/network/recovery-outage.tsv")
        for (row in cases.readLines().drop(1)) {
            val (phase, probe, restart, loss, next) = row.split('\t')
            var missed = false
            val w = World(
                network = { time ->
                    if (time == loss.toLong() && !missed) {
                        missed = true
                        false
                    } else {
                        true
                    }
                },
                probeMillis = probe.toLong(), restartMillis = restart.toLong(),
                restart = { if (missed) Outcome.Success(Unit) else fail("old") },
            )
            assertTrue(w.run(), phase)
            assertTrue(missed, phase)
            assertEquals(1, w.waiting, phase)
            assertEquals("attempt1@$next", w.calls.last { it.startsWith("attempt") }, phase)
            assertTrue(w.notified.isEmpty(), phase)
        }
    }

    @Test
    fun cancellationDuringProbeDoesNotRestartOrPublish() = runBlocking {
        var restarted = false
        val events = object : SessionRecovery.Events {
            override fun waitingNetwork() = error("отменено")
            override fun attempting(attempt: Int) = Unit
            override fun failed(reason: Diagnostic, attempts: Int) = error("отменено")
            override fun unreachable(reason: Diagnostic, attempts: Int) = error("отменено")
        }
        val recovery = SessionRecovery(
            log, { true },
            {
                currentCoroutineContext().cancel()
                fail("late")
            },
            {
                restarted = true
                Outcome.Success(Unit)
            },
            events,
        )
        launch { recovery.run({}) }.join()
        assertTrue(!restarted)
        assertTrue(sink.snapshot().none { it.event == "recovery_done" })
    }

    @Test
    fun outageWithSameGenerationResetsConsecutiveFailureBudget() {
        val w = World(
            network = { it !in 17_000 until 24_000 }, restart = null,
            generation = { 1L }, probe = { if (it >= 27_000) Outcome.Success(Unit) else fail("old route") },
        )
        assertTrue(w.run())
        assertEquals(
            listOf("attempt1@3000", "attempt2@8000", "attempt1@27000"),
            w.calls.filter { it.startsWith("attempt") },
        )
        assertEquals(listOf(1, 2), w.failures)
        assertEquals(1, w.waiting)
        assertTrue(w.notified.isEmpty())
    }

    @Test
    fun outageAfterNoticeAllowsNewNoticeOnlyAfterFreshFailures() {
        val w = World(
            network = { it !in 30_000 until 50_000 }, restart = null,
            generation = { 1L },
        )
        assertTrue(!w.run(limit = 70_000))
        assertEquals(listOf(1, 2, 3, 1, 2, 3), w.failures)
        assertEquals(
            listOf("unreachable@18000", "unreachable@68000"),
            w.calls.filter { it.startsWith("unreachable@") },
        )
        assertEquals(1, w.waiting)
    }

    @Test
    fun initialOutageDiscardsPriorManualFailureAndDegradation() {
        val old = Diagnostic.error(DiagCode.ENDPOINT_UNREACHABLE, "old failure")
        val w = World(network = { it >= 4_000 }, probe = { null }, restart = null)
        assertTrue(!w.run(degraded = old, failedBefore = 2, limit = 8_000))
        assertEquals(listOf("attempt1@7000"), w.calls.filter { it.startsWith("attempt") })
        assertEquals(listOf(1), w.failures)
        assertEquals(DiagCode.HEALTH_CHECK_FAILED, w.failureReasons.single().code)
        assertTrue(w.notified.isEmpty())
    }

    @Test
    fun initialOutageSamplesNetworkGenerationAndReprobesBeforeRestart() {
        val samples = mutableListOf<Long>()
        val w = World(
            network = { it >= 4_000 }, probe = { Outcome.Success(Unit) },
            generation = { samples += it; if (it < 4_000) 1L else 2L },
        )
        assertTrue(w.run(degraded = Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "old route")))
        assertTrue(samples.contains(2_000))
        assertEquals(listOf("probe@7000"), w.calls.filter { it.startsWith("probe@") })
        assertEquals(listOf(7_000L to 2L), w.confirmations)
        assertTrue(w.calls.none { it.startsWith("restart") })
    }

    @Test
    fun stableRouteDoesNotResetEvidenceOnEachRetry() {
        val w = World(restart = null)
        assertTrue(!w.run(limit = 60_000))
        assertTrue(w.resets.isEmpty())
        assertEquals(listOf(3), w.notified)
    }

    @Test
    fun finalPublicationRejectionRequiresFreshProbe() {
        val w = World(
            probe = { Outcome.Success(Unit) }, restart = null,
            generation = { 1L }, confirm = { now, generation -> now >= 6000 && generation == 1L },
        )
        assertTrue(w.run())
        assertEquals(listOf(3000L to 1L, 6000L to 1L), w.confirmations)
        assertEquals(listOf("probe@3000", "probe@6000"), w.calls.filter { it.startsWith("probe@") })
        assertTrue(w.failures.isEmpty())
        assertEquals(1, sink.snapshot().count { it.event == "recovery_done" })
    }

    @Test
    fun changedRouteBeforePublicationNeverConfirmsOldRestart() {
        val w = World(
            probe = { null }, restart = { Outcome.Success(Unit) }, restartMillis = 2000,
            generation = { if (it < 4000) 1L else 2L },
        )
        assertTrue(w.run())
        assertEquals(listOf(10000L to 2L), w.confirmations)
        assertEquals(2, w.calls.count { it.startsWith("restart@") })
    }

    @Test
    fun windowsDoesNotRestartTheCoreOnlyProbes() {
        // Windows (D-97): адаптер живёт с ядром — ради восстановления ядро не останавливается.
        val w = World(restart = null)
        assertTrue(!w.run(limit = 120_000))
        assertTrue(w.calls.none { it.startsWith("restart") })
        assertTrue(w.calls.count { it.startsWith("probe") } >= SessionRecovery.NOTIFY_AFTER)
        assertEquals(listOf(SessionRecovery.NOTIFY_AFTER), w.notified)
    }

    @Test
    fun confirmedDegradationOnWindowsProbesAtOnce() {
        // Без перезапуска ядра попытка — проба; пропустить её значило бы засчитать пустую неудачу.
        val w = World(restart = null, probe = { Outcome.Success(Unit) })
        assertTrue(w.run(degraded = Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "череда сбоев")))
        assertEquals(listOf("attempt1@0", "probe@0"), w.calls)
        assertTrue(w.failures.isEmpty())
    }

    @Test
    fun restartByButtonThatJustFailedWaitsForTheSchedule() {
        val w = World(restart = { Outcome.Success(Unit) })
        assertTrue(w.run(degraded = Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "не вышло по кнопке"), failedBefore = 1))
        assertEquals(listOf("attempt2@5000", "restart@5000"), w.calls, "после неудачи по кнопке — пауза расписания, а не вторая попытка сразу")
    }

    @Test
    fun pinHoldsTheServerWhileAutoSwitchIsOff() {
        val a = ProfileId("server-a")
        val b = ProfileId("server-b")
        val present = listOf(a, b)
        assertEquals(a, ServerPin.target(autoSwitch = false, selected = a, pin = null, present = present), "выбранный пользователем")
        assertNull(ServerPin.target(autoSwitch = true, selected = a, pin = null, present = present), "автопереключение включено — согласие на замену")
        // «Автоматически»: держится тот, к которому подключились.
        val auto = ServerPin.Pin(b, selectedAt = null)
        assertEquals(b, ServerPin.target(autoSwitch = false, selected = null, pin = auto, present = present))
        // Пользователь выбрал сервер — закрепление «Автоматически» уступает выбору.
        assertEquals(a, ServerPin.target(autoSwitch = false, selected = a, pin = auto, present = present))
        // Выбор сменился с сервера на «Автоматически» — прежнее закрепление не действует.
        assertNull(ServerPin.target(autoSwitch = false, selected = null, pin = ServerPin.Pin(a, selectedAt = a), present = present))
        // Сервера больше нет в подписке — держать нечего, а не чужой.
        assertNull(ServerPin.target(autoSwitch = false, selected = null, pin = auto, present = listOf(a)))
    }
}
