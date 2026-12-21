package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.ManualClock
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnClientRecoveryWindowTest {
    @Test fun unstableNetworkDoesNotConsumeAttemptAndStableOneDoes() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        val choices = listOf(null, "wifi", "mobile", null, "wifi", "wifi", "wifi")
        var index = 0
        assertEquals("wifi", window.await({ choices[index++] }, { true }, { true }))
        assertEquals(6_000L, clock.nowMillis())
        repeat(2) {
            assertEquals("mobile", window.await({ "mobile" }, { true }, { true }))
        }
        assertNull(window.await({ error("exhausted") }, { true }, { true }))
    }

    @Test fun noValidatedNetworkTimesOutWithoutSpendingAttempt() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        assertNull(window.await({ "wifi" }, { false }, { true }))
        assertEquals(60_000L, clock.nowMillis())
        assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
    }

    @Test fun stopCancellationAndFrozenClockAreBounded(): Unit = runBlocking {
        val clock = ManualClock()
        var samples = 0
        val frozen = PersonalVpnClientRecoveryWindow(clock) {}
        assertNull(frozen.await({ samples++; "wifi" }, { true }, { true }))
        assertEquals(60, samples)
        assertNull(frozen.await({ error("stopped") }, { true }, { false }))
        val cancelled = PersonalVpnClientRecoveryWindow(clock) { throw CancellationException("fixture") }
        assertFailsWith<CancellationException> { cancelled.await({ "wifi" }, { true }, { true }) }
    }

    @Test
    fun slowSelectionCannotReturnExpiredNetwork() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        var calls = 0
        assertNull(
            window.await({
                if (++calls == 3) clock.advance(PersonalVpnClientRecoveryWindow.WAIT_MS)
                "wifi"
            }, { true }, { true }),
        )
        assertEquals(3, calls)
        assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
    }

    @Test
    fun firstObservationIsTimedAfterSelection() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        var calls = 0
        assertEquals(
            "wifi",
            window.await({
                if (++calls == 1) clock.advance(5_000)
                "wifi"
            }, { true }, { true }),
        )
        assertEquals(3, calls)
        assertEquals(7_000L, clock.nowMillis())
    }

    @Test
    fun slowFinalValidationCannotConsumeAnExpiredAttempt() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        var validations = 0
        assertNull(
            window.await({ "wifi" }, {
                if (++validations == 4) clock.advance(PersonalVpnClientRecoveryWindow.WAIT_MS)
                true
            }, { true }),
        )
        repeat(PersonalVpnClientRecoveryWindow.MAX_REATTACHES) {
            assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
        }
        assertNull(window.await({ error("exhausted") }, { true }, { true }))
    }

    @Test
    fun failedFinalValidationRestartsStabilityWindow() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        var validations = 0
        assertEquals("wifi", window.await({ "wifi" }, { ++validations != 4 }, { true }))
        assertEquals(5_000L, clock.nowMillis())
    }

    @Test
    fun stopDuringSelectionReturnsWithoutPolling() = runBlocking {
        val clock = ManualClock()
        var active = true
        val window = PersonalVpnClientRecoveryWindow(clock) { error("must not poll") }
        assertNull(window.await({ active = false; "wifi" }, { error("must not validate after Stop") }, { active }))
    }

    @Test
    fun stopDuringFinalValidationDoesNotAdmitNetwork() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        var active = true
        var validations = 0
        assertNull(
            window.await({ "wifi" }, {
                if (++validations == 4) active = false
                true
            }, { active }),
        )
        assertEquals(2_000L, clock.nowMillis())
    }

    @Test
    fun clockRollbackAbortsRatherThanExtendingDeadline() = runBlocking {
        var time = 10_000L
        var polls = 0
        val window = PersonalVpnClientRecoveryWindow(Clock { time }) {
            time += if (++polls == 2) -500L else it
        }
        assertNull(window.await({ "wifi" }, { true }, { true }))
        assertEquals(2, polls)
    }

    @Test
    fun exactDeadlineIsExclusive() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        val select = { clock.advance(PersonalVpnClientRecoveryWindow.WAIT_MS); "wifi" }
        assertNull(window.await(select, { error("must not validate after deadline") }, { true }))
    }

    @Test
    fun coroutineCancellationInsideSelectionPreventsAdmission(): Unit = runBlocking {
        val parent = currentCoroutineContext()[Job]
        val job = Job(parent)
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        try {
            assertFailsWith<CancellationException> {
                kotlinx.coroutines.withContext(job) {
                    window.await({ job.cancel(); "wifi" }, { error("must not validate after cancellation") }, { true })
                }
            }
        } finally {
            job.cancel()
        }
    }

    @Test
    fun competingAwaitDoesNotInvokeCallbacksOrConsumeBudget(): Unit = runBlocking {
        val clock = ManualClock()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val window = PersonalVpnClientRecoveryWindow(clock) {
            entered.complete(Unit)
            release.await()
            clock.advance(it)
        }
        val first = async { window.await({ "wifi" }, { true }, { true }) }
        entered.await()
        try {
            assertNull(window.await({ error("competing selector") }, { error("competing validation") }, { error("competing active") }))
        } finally {
            release.complete(Unit)
        }
        assertEquals("wifi", first.await())
        repeat(PersonalVpnClientRecoveryWindow.MAX_REATTACHES - 1) {
            assertEquals("mobile", window.await({ "mobile" }, { true }, { true }))
        }
        assertNull(window.await({ error("exhausted") }, { true }, { true }))
    }

    @Test
    fun cancelledOwnerReleasesReservationWithoutConsumingAttempt(): Unit = runBlocking {
        val clock = ManualClock()
        val entered = CompletableDeferred<Unit>()
        val release = CompletableDeferred<Unit>()
        val window = PersonalVpnClientRecoveryWindow(clock) {
            entered.complete(Unit)
            release.await()
            clock.advance(it)
        }
        val first = launch { window.await({ "wifi" }, { true }, { true }) }
        entered.await()
        first.cancelAndJoin()
        release.complete(Unit)
        repeat(PersonalVpnClientRecoveryWindow.MAX_REATTACHES) {
            assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
        }
        assertNull(window.await({ error("exhausted") }, { true }, { true }))
    }

    @Test
    fun cancellationInsideActiveCallbackPreventsFurtherWork(): Unit = runBlocking {
        for (cancelAt in listOf(1, 2, 3, 10)) {
            val clock = ManualClock()
            var checks = 0
            var selections = 0
            var validations = 0
            val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
            val job = Job(currentCoroutineContext()[Job])
            try {
                assertFailsWith<CancellationException> {
                    kotlinx.coroutines.withContext(job) {
                        window.await(
                            { selections++; "wifi" },
                            { validations++; true },
                            {
                                if (++checks == cancelAt) job.cancel()
                                true
                            },
                        )
                    }
                }
                assertEquals(cancelAt, checks)
                assertEquals(listOf(0, 1, 1, 3)[listOf(1, 2, 3, 10).indexOf(cancelAt)], selections)
                assertEquals(listOf(0, 0, 1, 4)[listOf(1, 2, 3, 10).indexOf(cancelAt)], validations)
                repeat(PersonalVpnClientRecoveryWindow.MAX_REATTACHES) {
                    assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
                }
            } finally {
                job.cancel()
            }
        }
    }

    @Test
    fun clientEpochPinsExactNetwork() {
        val seen = mutableListOf<String>()
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) {
            seen.add(it)
            true
        }
        assertTrue(epoch.current())
        assertTrue(epoch.current())
        assertEquals(listOf("wifi", "wifi"), seen)
    }

    @Test
    fun clientEpochCannotReviveAfterObservedLoss() {
        var online = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        online = false
        assertFalse(epoch.current())
        online = true
        assertFalse(epoch.current())
        assertTrue(epoch.networkLost)
    }

    @Test
    fun clientEpochReplacementCanUseSameNetwork() {
        var online = false
        val old = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        assertFalse(old.current())
        online = true
        val next = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        assertTrue(next.current())
        assertFalse(old.current())
    }

    @Test
    fun clientEpochRetirementDoesNotInventNetworkLoss() {
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { error("retired") }
        epoch.retire()
        assertFalse(epoch.current())
        assertFalse(epoch.networkLost)
    }

    @Test
    fun clientEpochOwnerStopDoesNotInventNetworkLoss() {
        var active = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { active }) { error("stopped") }
        active = false
        assertFalse(epoch.current())
        active = true
        assertFalse(epoch.current())
        assertFalse(epoch.networkLost)
    }

    @Test
    fun clientEpochRejectsNegativeDescriptor() {
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { error("invalid fd") }
        assertFalse(epoch.protect(-1) { error("invalid bind") })
    }

    @Test
    fun clientEpochFailedBindStillRecordsNetworkLoss() {
        var online = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        assertFalse(epoch.protect(3) { online = false; false })
        online = true
        assertTrue(epoch.networkLost)
        assertFalse(epoch.current())
    }

    @Test
    fun clientEpochRejectsLateSuccessfulBind() {
        var online = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        assertFalse(epoch.protect(3) { online = false; true })
        assertTrue(epoch.networkLost)
    }

    @Test
    fun clientEpochIndependentBindFailureDoesNotRetireNetwork() {
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { true }
        assertFalse(epoch.protect(3) { false })
        assertTrue(epoch.current())
        assertFalse(epoch.networkLost)
    }

    @Test
    fun clientEpochRejectsLateBindAfterStop() {
        var active = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { active }) { true }
        assertFalse(epoch.protect(3) { active = false; true })
        assertFalse(epoch.networkLost)
        assertFalse(epoch.current())
    }

    @Test
    fun clientEpochThrowingNetworkCheckCannotReviveOrBind() {
        var fail = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) {
            if (fail) error("network check failed")
            true
        }
        assertFailsWith<IllegalStateException> { epoch.current() }
        fail = false
        assertFalse(epoch.current())
        assertFalse(epoch.networkLost)
        assertFalse(epoch.protect(3) { error("retired bind") })
        assertTrue(PersonalVpnClientNetworkEpoch("wifi", { true }) { true }.current())
    }

    @Test
    fun clientEpochThrowingBindRetainsObservedNetworkLoss() {
        var online = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        val failure = IllegalStateException("bind failed")
        val actual = assertFailsWith<IllegalStateException> {
            epoch.protect(3) {
                online = false
                throw failure
            }
        }
        assertTrue(actual === failure)
        online = true
        assertTrue(epoch.networkLost)
        assertFalse(epoch.current())
        assertFalse(epoch.protect(4) { error("stale bind") })
    }

    @Test
    fun clientEpochThrowingOwnerCheckCannotSamplePhysicalNetwork() {
        var fail = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", {
            if (fail) error("owner check failed")
            true
        }) { error("unowned physical network") }
        assertFailsWith<IllegalStateException> { epoch.current() }
        fail = false
        assertFalse(epoch.current())
        assertFalse(epoch.networkLost)
    }

    @Test
    fun renewalAdmissionUsesReplacementNetworkBeforeIssuance() = runBlocking {
        var physical = true
        var epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { physical }
        val checked = mutableListOf<String>()
        var pauses = 0
        var recoveries = 0
        assertTrue(
            awaitPersonalVpnRenewalAdmission(
                { true }, { checked.add(epoch.network); epoch.current() }, { epoch.networkLost },
                {
                    recoveries++
                    epoch.retire()
                    physical = true
                    epoch = PersonalVpnClientNetworkEpoch("mobile", { true }) { physical }
                    true
                },
                { if (++pauses == 1) physical = false },
            ),
        )
        assertEquals(listOf("wifi", "mobile"), checked)
        assertEquals(2, pauses)
        assertEquals(1, recoveries)
    }

    @Test
    fun renewalAdmissionNeverRecoversAnIndependentOwnerFailure() = runBlocking {
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { true }, { false }, { false }, { error("not network loss") }, {},
            ),
        )
    }

    @Test
    fun renewalAdmissionStopDuringCooldownPreventsNetworkCheck() = runBlocking {
        var owned = true
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { owned }, { error("stale network check") }, { error("stale loss check") },
                { error("stale recovery") }, { owned = false },
            ),
        )
    }

    @Test
    fun renewalAdmissionStopDuringNetworkCheckPreventsRecovery() = runBlocking {
        var owned = true
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { owned }, { owned = false; false }, { error("stale loss check") },
                { error("stale recovery") }, {},
            ),
        )
    }

    @Test
    fun renewalAdmissionRefusesLateSuccessAfterPairReplacement() = runBlocking {
        var owned = true
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { owned }, { owned = false; true }, { error("stale loss check") },
                { error("stale recovery") }, {},
            ),
        )
    }

    @Test
    fun renewalAdmissionFailedRecoveryDoesNotRepeat() = runBlocking {
        var recoveries = 0
        var pauses = 0
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { true }, { false }, { true },
                { recoveries++; false }, { pauses++ },
            ),
        )
        assertEquals(1, recoveries)
        assertEquals(1, pauses)
    }

    @Test
    fun renewalAdmissionRepeatedNetworkLossIsBounded() = runBlocking {
        var recoveries = 0
        var pauses = 0
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { true }, { false }, { true },
                { recoveries++; true }, { pauses++ },
            ),
        )
        assertEquals(PersonalVpnClientRecoveryWindow.MAX_REATTACHES, recoveries)
        assertEquals(PersonalVpnClientRecoveryWindow.MAX_REATTACHES + 1, pauses)
    }

    @Test
    fun renewalAdmissionCancellationDuringCooldownOrRecoveryCannotProceed(): Unit = runBlocking {
        for (cancelDuringRecovery in listOf(false, true)) {
            val job = Job(currentCoroutineContext()[Job])
            var checks = 0
            var recoveries = 0
            try {
                assertFailsWith<CancellationException> {
                    kotlinx.coroutines.withContext(job) {
                        awaitPersonalVpnRenewalAdmission(
                            { true }, { checks++; false }, { true },
                            { recoveries++; job.cancel(); true },
                            { if (!cancelDuringRecovery) job.cancel() },
                        )
                    }
                }
                assertEquals(if (cancelDuringRecovery) 1 else 0, checks)
                assertEquals(if (cancelDuringRecovery) 1 else 0, recoveries)
            } finally {
                job.cancel()
            }
        }
    }

    @Test
    fun renewalAdmissionStopDuringRecoveryRejectsReplacement() = runBlocking {
        var owned = true
        var pauses = 0
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { owned }, { false }, { true },
                { owned = false; true }, { pauses++ },
            ),
        )
        assertEquals(1, pauses)
    }

    @Test
    fun postStopRouteUsesCurrentNetworkForTimedRecheck() {
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { true }
        assertEquals(PersonalVpnPostStopRoute.RECHECK, personalVpnPostStopRoute(epoch) { true })
    }

    @Test
    fun postStopRouteDetectsLossDuringNativeStop() {
        var online = true
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { online }
        assertTrue(epoch.current())
        online = false
        assertEquals(PersonalVpnPostStopRoute.NETWORK_LOST, personalVpnPostStopRoute(epoch) { true })
        online = true
        assertEquals(PersonalVpnPostStopRoute.NETWORK_LOST, personalVpnPostStopRoute(epoch) { true })
    }

    @Test
    fun postStopRouteCannotRecheckIndependentlyRetiredEpoch() {
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { error("retired") }
        epoch.retire()
        assertEquals(PersonalVpnPostStopRoute.TERMINAL, personalVpnPostStopRoute(epoch) { true })
    }

    @Test
    fun postStopRouteDoesNotSampleNetworkAfterOwnershipLoss() {
        val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) { error("stale network check") }
        assertEquals(PersonalVpnPostStopRoute.TERMINAL, personalVpnPostStopRoute(epoch) { false })
    }

    @Test
    fun postStopRouteRejectsOwnershipChangeDuringPhysicalSample() {
        for (physical in listOf(false, true)) {
            var owned = true
            val epoch = PersonalVpnClientNetworkEpoch("wifi", { true }) {
                owned = false
                physical
            }
            assertEquals(PersonalVpnPostStopRoute.TERMINAL, personalVpnPostStopRoute(epoch) { owned })
        }
    }

    @Test
    fun renewalAdmissionSharesPreviouslyConsumedRecoveryBudget() = runBlocking {
        val clock = ManualClock()
        val window = PersonalVpnClientRecoveryWindow(clock) { clock.advance(it) }
        repeat(PersonalVpnClientRecoveryWindow.MAX_REATTACHES - 1) {
            assertEquals("wifi", window.await({ "wifi" }, { true }, { true }))
        }
        var recoveries = 0
        var admitted = 0
        assertFalse(
            awaitPersonalVpnRenewalAdmission(
                { true }, { false }, { true },
                {
                    recoveries++
                    val replacement = window.await({ "mobile" }, { true }, { true })
                    if (replacement != null) admitted++
                    replacement != null
                },
                {},
            ),
        )
        assertEquals(2, recoveries)
        assertEquals(1, admitted)
        assertNull(window.await({ error("exhausted") }, { true }, { true }))
    }

    @Test
    fun renewalAdmissionCancellationInsideLossCheckPreventsRecovery(): Unit = runBlocking {
        val job = Job(currentCoroutineContext()[Job])
        try {
            assertFailsWith<CancellationException> {
                kotlinx.coroutines.withContext(job) {
                    awaitPersonalVpnRenewalAdmission(
                        { true }, { false }, { job.cancel(); true }, { error("cancelled recovery") }, {},
                    )
                }
            }
        } finally {
            job.cancel()
        }
    }
}
