package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.diagnostics.Secret
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler.Target
import com.dpsmpx.dppass.engine.xray.PersonalVpnProtectedEgressCompiler.Transport
import com.dpsmpx.dppass.engine.xray.PersonalVpnTraffic
import java.io.IOException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnRunOwnerTest {
    @Test fun brokerOptionsRequireLanAndDisappearOnStop() {
        val owner = PersonalVpnRunOwner { 0 }
        val options = PersonalVpnRunOwner.BrokerOptions("https://broker.example.test", Secret("A".repeat(42) + "E"))
        assertNull(owner.offer(51820, "1.1.1.1", broker = options))
        val run = assertNotNull(owner.offer(51820, "1.1.1.1", "192.168.1.12", broker = options))
        assertNull(owner.brokerOptions(run))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        assertEquals(options, owner.brokerOptions(run))
        assertEquals(PersonalVpnRunOwner.BrokerStatus.WAITING, owner.state.value.brokerStatus)
        assertTrue(owner.brokerStatus(run, PersonalVpnRunOwner.BrokerStatus.ANSWERED))
        owner.stop(run.id)
        assertNull(owner.brokerOptions(run))
        assertFalse(owner.brokerStatus(run, PersonalVpnRunOwner.BrokerStatus.ANSWERED))
        owner.finish(run, cleaned = true, failed = false)
        val replacement = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(replacement.id)
        assertTrue(owner.ready(replacement))
        assertEquals(PersonalVpnRunOwner.BrokerStatus.DISABLED, owner.state.value.brokerStatus)
    }

    @Test fun serverRelayIsExclusiveLoopbackAndCapabilityIsConsumedOnce() {
        val owner = PersonalVpnRunOwner { 0 }
        val token = Secret("A".repeat(42) + "E")
        val relay = PersonalVpnRunOwner.RelayOptions("https://relay.example.test", token)
        assertNull(owner.offer(51820, "1.1.1.1", "192.168.1.12", relay = relay))
        assertNull(owner.offer(51820, "1.1.1.1", relay = PersonalVpnRunOwner.RelayOptions("http://relay.example.test", token)))
        val request = assertNotNull(owner.offer(51820, "1.1.1.1", relay = relay))
        assertNull(owner.takeRelay(request))
        owner.take(request.id)
        assertEquals(relay, owner.takeRelay(request))
        assertNull(owner.takeRelay(request))
        assertTrue(owner.ready(request))
        owner.stop(request.id)
        assertNull(owner.takeRelay(request))
        owner.finish(request, cleaned = true, failed = false)
    }

    @Test fun relayRecoveryRetainsOwnerResetsCountersAndRequiresConfirmedStop() {
        val owner = PersonalVpnRunOwner { 0 }
        val token = Secret("A".repeat(42) + "E")
        val recovery = Secret("B".repeat(42) + "E")
        val origin = "https://relay.example.test"
        assertNull(owner.offer(51820, "1.1.1.1", relay = PersonalVpnRunOwner.RelayOptions(origin, token, recovery = token)))
        assertNull(owner.offer(51820, "1.1.1.1", relay = PersonalVpnRunOwner.RelayOptions(origin, token, recovery = Secret("invalid"))))
        val r = assertNotNull(owner.offer(51820, "1.1.1.1", relay = PersonalVpnRunOwner.RelayOptions(origin, token, true, recovery)))
        owner.take(r.id)
        assertTrue(r.relayRequested)
        assertEquals(recovery, owner.takeRelay(r)?.recovery)
        assertNull(owner.takeRelay(r))
        assertTrue(owner.ready(r))
        val traffic = com.dpsmpx.dppass.engine.xray.PersonalVpnTraffic(2, 100, 200)
        assertTrue(owner.traffic(r, listOf(traffic)))
        repeat(3) {
            val recoveryAttempt = assertNotNull(owner.beginRecovery(r))
            assertFalse(owner.confirmRecovery(recoveryAttempt, stopped = false))
            assertFalse(owner.ready(r))
            assertTrue(owner.confirmRecovery(recoveryAttempt, stopped = true))
            assertFalse(owner.confirmRecovery(recoveryAttempt, stopped = true))
            assertEquals(r.id, owner.state.value.id)
            assertEquals(PersonalVpnRunOwner.Phase.STARTING, owner.state.value.phase)
            assertEquals(emptyList(), owner.state.value.traffic)
            assertNull(owner.offer(51820, "1.1.1.1"))
            assertNull(owner.takeRelay(r))
            assertTrue(owner.ready(r))
            assertTrue(owner.traffic(r, listOf(traffic.copy(uplink = 1, downlink = 1))))
        }
        assertNull(owner.beginRecovery(r))
        owner.stop(r.id)
        assertNull(owner.beginRecovery(r))
        assertFalse(owner.ready(r))
        owner.finish(r, cleaned = false, failed = true)
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, owner.state.value.phase)
    }

    @Test fun nonRecoverableRelayAndLanCannotRestartThroughRecovery() {
        val owner = PersonalVpnRunOwner { 0 }
        val token = Secret("A".repeat(42) + "E")
        val r = assertNotNull(owner.offer(51820, "1.1.1.1", relay = PersonalVpnRunOwner.RelayOptions("https://relay.example.test", token)))
        owner.take(r.id)
        owner.takeRelay(r)
        assertTrue(owner.ready(r))
        assertNull(owner.beginRecovery(r))
        owner.finish(r, cleaned = true, failed = false)
        val lan = assertNotNull(owner.offer(51820, "1.1.1.1", "192.168.1.12"))
        owner.take(lan.id)
        assertTrue(owner.ready(lan))
        assertNull(owner.beginRecovery(lan))
    }

    @Test fun dualIngressRequiresExplicitConsentAndExactLan() {
        val owner = PersonalVpnRunOwner { 0 }
        val token = Secret("A".repeat(42) + "E")
        val recovery = Secret("B".repeat(42) + "E")
        val origin = "https://relay.example.test"
        val dual = PersonalVpnRunOwner.RelayOptions(origin, token, true, recovery, dualIngress = true)
        val ordinary = PersonalVpnRunOwner.RelayOptions(origin, token)
        assertNull(owner.offer(51820, "1.1.1.1", relay = dual))
        assertNull(owner.offer(51820, "1.1.1.1", "0.0.0.0", relay = dual))
        assertNull(owner.offer(51820, "1.1.1.1", "8.8.8.8", relay = dual))
        assertNull(owner.offer(51820, "1.1.1.1", "192.168.1.12", relay = ordinary))
        val broker = PersonalVpnRunOwner.BrokerOptions("https://broker.example.test", token)
        assertNull(owner.offer(51820, "1.1.1.1", "192.168.1.12", broker = broker, relay = dual))
        val r = assertNotNull(owner.offer(51820, "1.1.1.1", "192.168.1.12", relay = dual))
        owner.take(r.id)
        assertTrue(r.dualIngress)
        assertTrue(r.relayRequested)
        assertEquals(dual, owner.takeRelay(r))
        assertTrue(owner.ready(r))
        assertEquals("192.168.1.12:51820", owner.state.value.listener)
        assertTrue(owner.state.value.dualIngress)
        assertTrue(owner.state.value.relayEnabled)
        val recoveryAttempt = assertNotNull(owner.beginRecovery(r))
        assertTrue(owner.confirmRecovery(recoveryAttempt, stopped = true))
        assertTrue(r.dualIngress)
        assertTrue(owner.ready(r))
        assertTrue(owner.state.value.dualIngress)
        owner.stop(r.id)
        assertFalse(owner.ready(r))
        owner.finish(r, cleaned = true, failed = false)
        assertFalse(owner.state.value.dualIngress)
        assertFalse(owner.state.value.relayEnabled)
    }

    @Test fun exactGenerationActivityAndRevocation() {
        val o = PersonalVpnRunOwner { 0 }
        val r = assertNotNull(o.offer(51820, "1.1.1.1", "192.168.1.12"))
        o.take(r.id)
        assertTrue(o.ready(r))
        val peer = com.dpsmpx.dppass.engine.xray.PersonalVpnTraffic(2, 10, 20)
        assertTrue(o.traffic(r, listOf(peer)))
        assertEquals(setOf(2), o.state.value.activeSlots)
        assertTrue(o.traffic(r, listOf(peer)))
        assertEquals(emptySet(), o.state.value.activeSlots)
        assertFalse(o.traffic(r, listOf(peer.copy(uplink = 1))))
        assertFalse(o.requestRevocation("wrong", 2))
        assertFalse(o.requestRevocation(r.id, 3))
        assertTrue(o.requestRevocation(r.id, 2))
        assertEquals(2, r.revokeSlot.get())
        assertFalse(o.traffic(r, listOf(peer)))
        assertFalse(o.requestRevocation(r.id, 2))
        o.finish(r, cleaned = false, failed = false)
        assertEquals(r, assertNotNull(o.retry(r.id)).request)
        assertEquals(2, r.revokeSlot.get())
    }

    @Test fun ticketIsSingleUseAndExpires() {
        var now = 0L
        val o = PersonalVpnRunOwner { now }
        val first = assertNotNull(o.offer(51820, "1.1.1.1"))
        assertNull(o.offer(51820, "1.1.1.1"))
        assertNull(o.take("wrong"))
        now = 30_000
        assertNull(o.take(first.id))
        val next = assertNotNull(o.offer(51820, "1.1.1.1"))
        assertEquals(next, o.take(next.id))
        assertNull(o.take(next.id))
    }

    @Test fun cancelledStartCannotBecomeReadyAndCleanupRetainsSlot() {
        val o = PersonalVpnRunOwner { 0 }
        val r = assertNotNull(o.offer(51820, "1.1.1.1"))
        assertEquals(r, o.take(r.id))
        o.stop(r.id)
        assertFalse(o.ready(r))
        o.finish(r, cleaned = false, failed = true)
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, o.state.value.phase)
        assertNull(o.offer(51820, "1.1.1.1"))
        val retry = assertNotNull(o.retry(r.id))
        assertEquals(r, retry.request)
        assertNull(o.retry(r.id))
        o.finishRetry(retry, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, o.state.value.phase)
    }

    @Test fun staleStopAndFinishCannotRetireNextGeneration() {
        val o = PersonalVpnRunOwner { 0 }
        val r = assertNotNull(o.offer(51820, "1.1.1.1"))
        o.take(r.id)
        assertTrue(o.ready(r))
        o.finish(r, cleaned = true, failed = false)
        val n = assertNotNull(o.offer(51820, "1.1.1.1"))
        o.take(n.id)
        o.stop(r.id)
        o.finish(r, cleaned = true, failed = false)
        assertTrue(o.ready(n))
        assertEquals(n.id, o.state.value.id)
    }

    @Test
    fun malformedInitialTrafficCannotBecomeRevocationEvidence() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        val peer = PersonalVpnTraffic(2, 1, 1)
        val invalid = listOf(emptyList(), listOf(peer, peer), listOf(peer.copy(slot = 1)), listOf(peer.copy(slot = 18)))
        for (sample in invalid) {
            assertFalse(owner.traffic(run, sample))
            assertTrue(owner.state.value.traffic.isEmpty())
            assertFalse(owner.requestRevocation(run.id, 2))
        }
    }

    @Test
    fun negativeCountersCannotReplaceValidEvidence() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        val peer = PersonalVpnTraffic(2, 10, 20)
        assertTrue(owner.traffic(run, listOf(peer)))
        val before = owner.state.value
        assertFalse(owner.traffic(run, listOf(peer.copy(uplink = -1))))
        assertFalse(owner.traffic(run, listOf(peer.copy(downlink = -1))))
        assertEquals(before, owner.state.value)
    }

    @Test
    fun reorderedPeersRetainExactCounterIdentity() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        val first = PersonalVpnTraffic(2, 10, 20)
        val last = PersonalVpnTraffic(17, 30, 40)
        assertTrue(owner.traffic(run, listOf(last, first)))
        assertEquals(listOf(first, last), owner.state.value.traffic)
        assertTrue(owner.traffic(run, listOf(last.copy(downlink = 41), first)))
        assertEquals(setOf(17), owner.state.value.activeSlots)
        assertFalse(owner.traffic(run, listOf(last, first)))
    }

    @Test
    fun maximumPeerCountAndImmutableSnapshot() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        val peers = (2..17).map { PersonalVpnTraffic(it, 0, 0) }.toMutableList()
        assertTrue(owner.traffic(run, peers))
        peers.clear()
        assertEquals(16, owner.state.value.traffic.size)
        assertFalse(owner.traffic(run, emptyList()))
        assertFalse(owner.traffic(run, owner.state.value.traffic + PersonalVpnTraffic(18, 0, 0)))
        assertEquals(16, owner.state.value.traffic.size)
    }

    @Test
    fun rejectsInvalidPortDnsAndListenerBeforeAllocatingOwner() {
        val owner = PersonalVpnRunOwner { 0 }
        for (port in listOf(0, 1023, 65536)) {
            assertNull(owner.offer(port, "1.1.1.1"))
        }
        for (dns in listOf("127.0.0.1", "192.168.1.1", "::1", "example.test")) {
            assertNull(owner.offer(51820, dns))
        }
        for (listener in listOf("0.0.0.0", "127.0.0.1", "10.214.128.1")) {
            assertNull(owner.offer(51820, "1.1.1.1", listener))
        }
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
        assertNotNull(owner.offer(1024, "1.1.1.1"))
    }

    @Test
    fun rejectsMalformedAdditionalTargetsBeforeAllocatingOwner() {
        val owner = PersonalVpnRunOwner { 0 }
        val target = Target("1.1.1.1", 443, Transport.TCP)
        for (invalid in listOf(
            target.copy(ip = "192.168.1.1"),
            target.copy(port = 0),
            target.copy(port = 65536),
            target.copy(port = 53),
            target.copy(dns = true),
        )) {
            assertNull(owner.offer(51820, "1.1.1.1", additionalTargets = listOf(invalid)))
        }
        assertNull(owner.offer(51820, "1.1.1.1", additionalTargets = listOf(target, target)))
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
        assertNotNull(owner.offer(51820, "1.1.1.1", additionalTargets = listOf(target)))
    }

    @Test
    fun reservesTwoDnsSlotsAndCopiesCallerTargets() {
        val owner = PersonalVpnRunOwner { 0 }
        val targets = (1024..1053).map { Target("1.1.1.1", it, Transport.TCP) }.toMutableList()
        val extra = Target("1.1.1.1", 1054, Transport.TCP)
        assertNull(owner.offer(51820, "1.1.1.1", additionalTargets = targets + extra))
        val expected = targets.toList()
        val run = assertNotNull(owner.offer(65535, "1.1.1.1", additionalTargets = targets))
        targets.clear()
        assertEquals(expected, run.additionalTargets)
        assertEquals(run, owner.take(run.id))
    }

    @Test
    fun pendingTicketCannotBeFinishedOrMovedToStopping() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.stopping(run)
        owner.finish(run, cleaned = false, failed = true)
        owner.finish(run, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.PENDING, owner.state.value.phase)
        assertFalse(run.cancelled.get())
        assertEquals(run, owner.take(run.id))
    }

    @Test
    fun cleanupPendingCannotBeReleasedByDuplicateFinish() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.stopping(run)
        owner.finish(run, cleaned = false, failed = true)
        owner.stopping(run)
        owner.finish(run, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, owner.state.value.phase)
        assertNull(owner.offer(51820, "1.1.1.1"))
        val retry = assertNotNull(owner.retry(run.id))
        assertEquals(run, retry.request)
        owner.finishRetry(retry, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
    }

    @Test
    fun repeatedStopKeepsCleanupRetryExclusive() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.finish(run, cleaned = false, failed = true)
        owner.stop(run.id)
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, owner.state.value.phase)
        val first = assertNotNull(owner.retry(run.id))
        assertEquals(run, first.request)
        owner.stop(run.id)
        assertNull(owner.retry(run.id))
        owner.finishRetry(first, cleaned = false, failed = true)
        val second = assertNotNull(owner.retry(run.id))
        assertEquals(run, second.request)
        owner.finishRetry(second, cleaned = true, failed = true)
        assertEquals(PersonalVpnRunOwner.Phase.FAILED, owner.state.value.phase)
    }

    @Test
    fun readyRequiresRelayCapabilityToBeConsumed() {
        val owner = PersonalVpnRunOwner { 0 }
        val relay = PersonalVpnRunOwner.RelayOptions("https://relay.example.test", Secret("A".repeat(42) + "E"))
        val run = assertNotNull(owner.offer(51820, "1.1.1.1", relay = relay))
        assertEquals(run, owner.take(run.id))
        assertFalse(owner.ready(run))
        assertEquals(PersonalVpnRunOwner.Phase.STARTING, owner.state.value.phase)
        assertEquals(relay, owner.takeRelay(run))
        assertTrue(owner.ready(run))
    }

    @Test
    fun finishedRequestIsRetiredEvenWithoutExplicitStop() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        owner.finish(run, cleaned = true, failed = false)
        assertTrue(run.cancelled.get())
        assertFalse(owner.ready(run))
        assertFalse(owner.traffic(run, listOf(PersonalVpnTraffic(2, 1, 1))))
        assertNotNull(owner.offer(51820, "1.1.1.1"))
    }

    @Test
    fun uncertainCleanupRetiresRequestAndRejectsLatePublications() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        owner.finish(run, cleaned = false, failed = true)
        assertTrue(run.cancelled.get())
        assertFalse(owner.ready(run))
        assertFalse(owner.traffic(run, listOf(PersonalVpnTraffic(2, 1, 1))))
        assertFalse(owner.requestRevocation(run.id, 2))
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, owner.state.value.phase)
    }

    @Test
    fun admittedTargetsCannotBeMutatedThroughRequest() {
        val owner = PersonalVpnRunOwner { 0 }
        val target = Target("1.1.1.1", 443, Transport.TCP)
        val run = assertNotNull(owner.offer(51820, "1.1.1.1", additionalTargets = listOf(target)))
        assertFailsWith<UnsupportedOperationException> {
            (run.additionalTargets as MutableList<Target>).clear()
        }
        assertEquals(listOf(target), run.additionalTargets)
    }

    @Test
    fun publishedTrafficCannotBeMutatedThroughSnapshot() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.ready(run))
        val peer = PersonalVpnTraffic(2, 1, 1)
        assertTrue(owner.traffic(run, listOf(peer)))
        val snapshot = owner.state.value
        assertFailsWith<UnsupportedOperationException> {
            (snapshot.traffic as MutableList<PersonalVpnTraffic>).clear()
        }
        assertFailsWith<UnsupportedOperationException> {
            (snapshot.activeSlots as MutableSet<Int>).clear()
        }
        assertEquals(listOf(peer), owner.state.value.traffic)
        assertEquals(setOf(2), owner.state.value.activeSlots)
        assertFalse(owner.traffic(run, listOf(peer.copy(uplink = 0))))
    }

    @Test
    fun originalWorkerCannotFinishActiveCleanupRetry() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.finish(run, cleaned = false, failed = true)
        val retry = assertNotNull(owner.retry(run.id))
        owner.stopping(run)
        owner.finish(run, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.STOPPING, owner.state.value.phase)
        assertNull(owner.offer(51820, "1.1.1.1"))
        owner.finishRetry(retry, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
    }

    @Test
    fun oldRetryCannotReleaseNewRetry() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.finish(run, cleaned = false, failed = true)
        val first = assertNotNull(owner.retry(run.id))
        owner.finishRetry(first, cleaned = false, failed = true)
        val second = assertNotNull(owner.retry(run.id))
        assertTrue(first !== second)
        owner.finishRetry(first, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.STOPPING, owner.state.value.phase)
        assertNull(owner.offer(51820, "1.1.1.1"))
        owner.finishRetry(second, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
    }

    @Test
    fun forgedCleanupAttemptCannotReleaseOwner() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.finish(run, cleaned = false, failed = true)
        val actual = assertNotNull(owner.retry(run.id))
        owner.finishRetry(PersonalVpnRunOwner.CleanupAttempt(run), cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.STOPPING, owner.state.value.phase)
        owner.finishRetry(actual, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
    }

    @Test
    fun completedRetryCannotRetireReplacementRequest() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.finish(run, cleaned = false, failed = true)
        val retry = assertNotNull(owner.retry(run.id))
        owner.finishRetry(retry, cleaned = true, failed = false)
        val next = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(next.id)
        owner.finishRetry(retry, cleaned = false, failed = true)
        assertEquals(PersonalVpnRunOwner.Phase.STARTING, owner.state.value.phase)
        assertEquals(next.id, owner.state.value.id)
        assertFalse(next.cancelled.get())
    }

    @Test
    fun retryCannotStartForWrongIdOrBeforeCleanupPending() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        assertNull(owner.retry(run.id))
        owner.take(run.id)
        assertNull(owner.retry(run.id))
        owner.finish(run, cleaned = false, failed = true)
        assertNull(owner.retry("wrong"))
        assertNull(owner.retry(null))
        assertEquals(PersonalVpnRunOwner.Phase.CLEANUP_PENDING, owner.state.value.phase)
        assertNotNull(owner.retry(run.id))
    }

    @Test
    fun cleanupTokenFromAnotherOwnerCannotFinishThisOwner() {
        val first = PersonalVpnRunOwner { 0 }
        val second = PersonalVpnRunOwner { 0 }
        val a = assertNotNull(first.offer(51820, "1.1.1.1"))
        val b = assertNotNull(second.offer(51820, "1.1.1.1"))
        first.take(a.id)
        second.take(b.id)
        first.finish(a, cleaned = false, failed = true)
        second.finish(b, cleaned = false, failed = true)
        val tokenA = assertNotNull(first.retry(a.id))
        val tokenB = assertNotNull(second.retry(b.id))
        first.finishRetry(tokenB, cleaned = true, failed = false)
        second.finishRetry(tokenA, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.STOPPING, first.state.value.phase)
        assertEquals(PersonalVpnRunOwner.Phase.STOPPING, second.state.value.phase)
        first.finishRetry(tokenA, cleaned = true, failed = false)
        second.finishRetry(tokenB, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, first.state.value.phase)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, second.state.value.phase)
    }

    @Test
    fun pendingTicketRejectsOverflowingElapsedTime() {
        var time = Long.MIN_VALUE
        val owner = PersonalVpnRunOwner { time }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        time = Long.MAX_VALUE
        assertNull(owner.take(run.id))
        assertTrue(run.cancelled.get())
        assertEquals(PersonalVpnRunOwner.Phase.FAILED, owner.state.value.phase)
        assertNotNull(owner.offer(51820, "1.1.1.1"))
    }

    @Test
    fun pendingTicketAcceptsLastMillisecondAcrossNegativeClockOrigin() {
        var time = -30_000L
        val owner = PersonalVpnRunOwner { time }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        time = -1
        assertEquals(run, owner.take(run.id))
        assertFalse(run.cancelled.get())
    }

    @Test
    fun observedRollbackWithinServerTicketLifetimeRetiresCredentials() {
        val token = Secret("A".repeat(42) + "E")
        val broker = PersonalVpnRunOwner.BrokerOptions("https://broker.example.test", token)
        val relay = PersonalVpnRunOwner.RelayOptions("https://relay.example.test", token)
        for (relayMode in listOf(false, true)) {
            var time = 100L
            val owner = PersonalVpnRunOwner { time }
            val run = assertNotNull(
                if (relayMode) {
                    owner.offer(51820, "1.1.1.1", relay = relay)
                } else {
                    owner.offer(51820, "1.1.1.1", "192.168.1.12", broker = broker)
                },
            )
            time = 200
            owner.expirePending()
            assertEquals(PersonalVpnRunOwner.Phase.PENDING, owner.state.value.phase)
            time = 199
            assertNull(owner.take(run.id))
            assertTrue(run.cancelled.get())
            assertNull(run.broker)
            assertNull(run.relay)
            assertEquals(PersonalVpnRunOwner.Phase.FAILED, owner.state.value.phase)
            time = 201
            assertNull(owner.take(run.id))
            val fresh = assertNotNull(owner.offer(51820, "1.1.1.1"))
            assertEquals(fresh, owner.take(fresh.id))
        }
    }

    @Test
    fun rejectedServerTicketIdStillRecordsLatestClockObservation() {
        var time = 100L
        val owner = PersonalVpnRunOwner { time }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        time = 200
        assertNull(owner.take("wrong"))
        assertNull(owner.take(null))
        time--
        assertNull(owner.take(run.id))
        assertTrue(run.cancelled.get())
    }

    @Test
    fun blockedOfferCannotExtendPendingServerDeadline() {
        var time = 100L
        val owner = PersonalVpnRunOwner { time }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        time += PersonalVpnRunOwner.PENDING_TTL_MS - 1
        assertNull(owner.offer(51821, "1.1.1.1"))
        time++
        assertNull(owner.take(run.id))
        time--
        assertNull(owner.take(run.id))
        assertTrue(run.cancelled.get())
    }

    @Test
    fun validServerTicketAcceptsLastMillisecondAtSignedClockOrigins() {
        for (origin in listOf(Long.MIN_VALUE, -30_000L, 0L, Long.MAX_VALUE - PersonalVpnRunOwner.PENDING_TTL_MS)) {
            var time = origin
            val owner = PersonalVpnRunOwner { time }
            val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
            time += PersonalVpnRunOwner.PENDING_TTL_MS - 1
            owner.expirePending()
            owner.expirePending()
            assertEquals(run, owner.take(run.id))
            assertFalse(run.cancelled.get())
        }
    }

    @Test
    fun runningServerIsNotRetiredByPendingExpiryCheck() {
        var time = 100L
        val owner = PersonalVpnRunOwner { time }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        assertEquals(run, owner.take(run.id))
        time = Long.MIN_VALUE
        owner.expirePending()
        assertTrue(owner.ready(run))
        time = Long.MAX_VALUE
        owner.expirePending()
        assertEquals(PersonalVpnRunOwner.Phase.READY, owner.state.value.phase)
        assertFalse(run.cancelled.get())
    }

    @Test
    fun expiredPendingServerTicketCannotAffectReplacement() {
        var time = 0L
        val owner = PersonalVpnRunOwner { time }
        val first = assertNotNull(owner.offer(51820, "1.1.1.1"))
        time = PersonalVpnRunOwner.PENDING_TTL_MS
        val second = assertNotNull(owner.offer(51821, "1.1.1.1"))
        assertTrue(first.cancelled.get())
        owner.stop(first.id)
        assertNull(owner.take(first.id))
        assertEquals(second, owner.take(second.id))
        assertTrue(owner.ready(second))
    }

    @Test
    fun dispatchRequiresTakenRequestAndIsOneShot() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        assertFalse(owner.claimWorker(run))
        assertEquals(run, owner.take(run.id))
        assertTrue(owner.claimWorker(run))
        assertFalse(owner.claimWorker(run))
        assertTrue(owner.ready(run))
        assertFalse(owner.claimWorker(run))
        owner.finish(run, cleaned = true, failed = false)
        val next = assertNotNull(owner.offer(51821, "1.1.1.1"))
        owner.take(next.id)
        assertFalse(owner.claimWorker(run))
        assertTrue(owner.claimWorker(next))
    }

    @Test
    fun stopBeforeDispatchPermitsExactlyOneCleanupWorker() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        owner.stop(run.id)
        assertTrue(run.cancelled.get())
        assertTrue(owner.claimWorker(run))
        assertFalse(owner.claimWorker(run))
        assertFalse(owner.ready(run))
        owner.finish(run, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
    }

    @Test
    fun stoppedPendingAndCleanupRetryRejectDispatch() {
        val owner = PersonalVpnRunOwner { 0 }
        val pending = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.stop(pending.id)
        assertFalse(owner.claimWorker(pending))
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        assertTrue(owner.claimWorker(run))
        owner.finish(run, cleaned = false, failed = true)
        assertFalse(owner.claimWorker(run))
        val retry = assertNotNull(owner.retry(run.id))
        assertFalse(owner.claimWorker(run))
        owner.finishRetry(retry, cleaned = true, failed = false)
        assertFalse(owner.claimWorker(run))
    }

    @Test
    fun dispatchCannotClaimRequestFromAnotherOwner() {
        val owner = PersonalVpnRunOwner { 0 }
        val other = PersonalVpnRunOwner { 0 }
        val run = assertNotNull(owner.offer(51820, "1.1.1.1"))
        val foreign = assertNotNull(other.offer(51820, "1.1.1.1"))
        owner.take(run.id)
        other.take(foreign.id)
        assertFalse(owner.claimWorker(foreign))
        assertFalse(other.claimWorker(run))
        assertTrue(owner.claimWorker(run))
        assertTrue(other.claimWorker(foreign))
    }

    @Test
    fun observedPhysicalLossNeverRevivesOldServerGeneration() {
        var physical = true
        var checks = 0
        val attempt = PersonalVpnServerGeneration({ true }, { checks++; physical })
        assertTrue(attempt.current())
        physical = false
        assertFalse(attempt.current())
        assertTrue(attempt.networkLost)
        physical = true
        assertFalse(attempt.current())
        assertEquals(2, checks)
        assertTrue(PersonalVpnServerGeneration({ true }, { physical }).current())
    }

    @Test
    fun ownerStopDuringNetworkCheckPreventsAdmission() {
        var owned = true
        val attempt = PersonalVpnServerGeneration({ owned }, { owned = false; true })
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
    }

    @Test
    fun retiredGenerationCannotCallPhysicalPredicate() {
        var checks = 0
        val attempt = PersonalVpnServerGeneration({ true }, { checks++; true })
        assertTrue(attempt.current())
        attempt.retire()
        assertFalse(attempt.current())
        attempt.retire()
        assertFalse(attempt.current())
        assertEquals(1, checks)
        assertFalse(attempt.networkLost)
    }

    @Test
    fun retirementDuringPhysicalCallbackRejectsLateSuccess() {
        lateinit var attempt: PersonalVpnServerGeneration
        attempt = PersonalVpnServerGeneration({ true }, { attempt.retire(); true })
        assertFalse(attempt.current())
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
    }

    @Test
    fun unownedGenerationNeverSamplesPhysicalNetwork() {
        val attempt = PersonalVpnServerGeneration({ false }, { error("stale physical check") })
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
    }

    @Test
    fun observedOwnerLossNeverRevivesGeneration() {
        var owned = true
        var checks = 0
        val attempt = PersonalVpnServerGeneration({ owned }, { checks++; true })
        assertTrue(attempt.current())
        owned = false
        assertFalse(attempt.current())
        owned = true
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
        assertEquals(1, checks)
    }

    @Test
    fun ownerLossDuringPhysicalCheckRemainsRetired() {
        var owned = true
        var checks = 0
        val attempt = PersonalVpnServerGeneration(
            { owned },
            {
                checks++
                owned = false
                true
            },
        )
        assertFalse(attempt.current())
        owned = true
        assertFalse(attempt.current())
        assertEquals(1, checks)
    }

    @Test
    fun retiredGenerationNeverBindsNativeSocket() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        attempt.retire()
        assertFalse(attempt.protect(1) { error("retired bind") })
    }

    @Test
    fun invalidNativeDescriptorNeverSamplesNetworkOrBinds() {
        val attempt = PersonalVpnServerGeneration({ error("invalid owner check") }, { error("invalid network check") })
        assertFalse(attempt.protect(-1) { error("invalid bind") })
    }

    @Test
    fun admittedNativeProtectionPreservesDescriptorAndBindResult() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        val descriptors = mutableListOf<Int>()
        assertTrue(
            attempt.protect(17) {
                descriptors.add(it)
                true
            },
        )
        assertFalse(
            attempt.protect(18) {
                descriptors.add(it)
                false
            },
        )
        assertEquals(listOf(17, 18), descriptors)
        assertTrue(attempt.current())
    }

    @Test
    fun physicalLossDuringNativeBindSuppressesSuccessAndFurtherBinds() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        assertFalse(
            attempt.protect(1) {
                physical = false
                true
            },
        )
        assertTrue(attempt.networkLost)
        physical = true
        assertFalse(attempt.protect(2) { error("stale bind") })
    }

    @Test
    fun explicitRetirementDuringNativeBindSuppressesLateSuccess() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        assertFalse(
            attempt.protect(1) {
                attempt.retire()
                true
            },
        )
        assertFalse(attempt.protect(2) { error("retired bind") })
        assertFalse(attempt.networkLost)
    }

    @Test
    fun ownerLossDuringNativeBindSuppressesLateSuccess() {
        var owned = true
        val attempt = PersonalVpnServerGeneration({ owned }, { true })
        assertFalse(
            attempt.protect(1) {
                owned = false
                true
            },
        )
        owned = true
        assertFalse(attempt.protect(2) { error("stale owner bind") })
        assertFalse(attempt.networkLost)
    }

    @Test
    fun lostRecoveryGenerationCannotBeReusedForNativeStartup() {
        var physical = true
        val recovery = PersonalVpnServerGeneration({ true }, { physical })
        assertTrue(recovery.current())
        physical = false
        assertFalse(recovery.current())
        physical = true
        assertFalse(recovery.protect(1) { error("stale recovery bind") })
        val replacement = PersonalVpnServerGeneration({ true }, { physical })
        assertTrue(replacement.protect(1) { true })
        assertFalse(recovery.current())
    }

    @Test
    fun relayExitDuringObservedNetworkLossIsRecoverable() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        val health = attempt.health {
            physical = false
            // A relay worker observes loss and exits before the monitor samples it.
            assertFalse(attempt.current())
            physical = true
            false
        }
        assertEquals(PersonalVpnServerGeneration.Health.NETWORK_LOST, health)
        assertFalse(attempt.current())
    }

    @Test
    fun networkLossDuringNativeHealthSampleTakesPrecedence() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        val health = attempt.health {
            physical = false
            false
        }
        assertEquals(PersonalVpnServerGeneration.Health.NETWORK_LOST, health)
    }

    @Test
    fun workerFailureOnHealthyNetworkIsNotRecoverable() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        assertEquals(PersonalVpnServerGeneration.Health.ACTIVE, attempt.health { true })
        assertEquals(PersonalVpnServerGeneration.Health.UNAVAILABLE, attempt.health { false })
        assertFalse(attempt.networkLost)
    }

    @Test
    fun healthSampleRejectsLateSuccessAfterRetirement() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        val health = attempt.health {
            attempt.retire()
            true
        }
        assertEquals(PersonalVpnServerGeneration.Health.UNAVAILABLE, health)
        assertEquals(PersonalVpnServerGeneration.Health.UNAVAILABLE, attempt.health { error("retired") })
    }

    @Test
    fun healthSampleCannotReviveAfterOwnerStops() {
        var owned = true
        val attempt = PersonalVpnServerGeneration({ owned }, { true })
        val health = attempt.health {
            owned = false
            true
        }
        assertEquals(PersonalVpnServerGeneration.Health.UNAVAILABLE, health)
        owned = true
        assertEquals(PersonalVpnServerGeneration.Health.UNAVAILABLE, attempt.health { error("retired") })
    }

    private fun recoverableRun(owner: PersonalVpnRunOwner): PersonalVpnRunOwner.Request {
        val relay = PersonalVpnRunOwner.RelayOptions(
            "https://relay.example.test", Secret("A".repeat(42) + "E"), recovery = Secret("B".repeat(42) + "E"),
        )
        val run = assertNotNull(owner.offer(51820, "1.1.1.1", relay = relay))
        assertEquals(run, owner.take(run.id))
        assertTrue(owner.claimWorker(run))
        assertEquals(relay, owner.takeRelay(run))
        assertTrue(owner.ready(run))
        return run
    }

    @Test
    fun recoveryWithdrawsReadyEvidenceBeforeWorkerRetirement() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = recoverableRun(owner)
        val peer = PersonalVpnTraffic(2, 1, 2)
        assertTrue(owner.traffic(run, listOf(peer)))
        val attempt = assertNotNull(owner.beginRecovery(run))
        val snapshot = owner.state.value
        assertEquals(PersonalVpnRunOwner.Phase.STARTING, snapshot.phase)
        assertEquals(run.id, snapshot.id)
        assertNull(snapshot.listener)
        assertTrue(snapshot.traffic.isEmpty())
        assertTrue(snapshot.activeSlots.isEmpty())
        assertFalse(snapshot.relayEnabled)
        assertFalse(owner.traffic(run, listOf(peer)))
        assertFalse(owner.requestRevocation(run.id, 2))
        assertFalse(owner.ready(run))
        assertTrue(owner.confirmRecovery(attempt, stopped = true))
        assertTrue(owner.ready(run))
    }

    @Test
    fun duplicateRecoveryCannotConsumeAdditionalBudget() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = recoverableRun(owner)
        val attempt = assertNotNull(owner.beginRecovery(run))
        repeat(5) {
            assertNull(owner.beginRecovery(run))
            assertFalse(owner.claimWorker(run))
            assertNull(owner.offer(51821, "1.1.1.1"))
        }
        assertEquals(1, run.recoveries)
        assertTrue(owner.confirmRecovery(attempt, stopped = true))
        assertTrue(owner.ready(run))
    }

    @Test
    fun staleRecoveryConfirmationCannotAdmitNextGeneration() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = recoverableRun(owner)
        val first = assertNotNull(owner.beginRecovery(run))
        assertTrue(owner.confirmRecovery(first, stopped = true))
        assertTrue(owner.ready(run))
        val second = assertNotNull(owner.beginRecovery(run))
        assertFalse(owner.confirmRecovery(first, stopped = true))
        assertFalse(owner.ready(run))
        assertTrue(owner.confirmRecovery(second, stopped = true))
        assertTrue(owner.ready(run))
    }

    @Test
    fun foreignRecoveryTokenCannotConfirmNativeStop() {
        val owner = PersonalVpnRunOwner { 0 }
        val other = PersonalVpnRunOwner { 0 }
        val run = recoverableRun(owner)
        val foreign = recoverableRun(other)
        val attempt = assertNotNull(owner.beginRecovery(run))
        val foreignAttempt = assertNotNull(other.beginRecovery(foreign))
        assertFalse(owner.confirmRecovery(foreignAttempt, stopped = true))
        assertFalse(other.confirmRecovery(attempt, stopped = true))
        assertFalse(owner.ready(run))
        assertTrue(owner.confirmRecovery(attempt, stopped = true))
    }

    @Test
    fun stopDuringRecoveryRetirementRejectsLateNativeConfirmation() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = recoverableRun(owner)
        val attempt = assertNotNull(owner.beginRecovery(run))
        owner.stop(run.id)
        assertFalse(owner.confirmRecovery(attempt, stopped = true))
        assertFalse(owner.ready(run))
        assertEquals(PersonalVpnRunOwner.Phase.STOPPING, owner.state.value.phase)
        owner.finish(run, cleaned = true, failed = false)
        assertEquals(PersonalVpnRunOwner.Phase.IDLE, owner.state.value.phase)
    }

    @Test
    fun failedNativeStopKeepsRecoveryClosedUntilCleanup() {
        val owner = PersonalVpnRunOwner { 0 }
        val run = recoverableRun(owner)
        val attempt = assertNotNull(owner.beginRecovery(run))
        assertFalse(owner.confirmRecovery(attempt, stopped = false))
        assertFalse(owner.ready(run))
        owner.stopping(run)
        owner.finish(run, cleaned = false, failed = true)
        assertFalse(owner.confirmRecovery(attempt, stopped = true))
        assertNull(owner.offer(51821, "1.1.1.1"))
        val retry = assertNotNull(owner.retry(run.id))
        owner.finishRetry(retry, cleaned = true, failed = false)
        val next = recoverableRun(owner)
        assertFalse(owner.confirmRecovery(attempt, stopped = true))
        assertEquals(next.id, owner.state.value.id)
    }

    @Test
    fun recoveryCannotStartBeforeInitialReadyOrAfterStop() {
        val owner = PersonalVpnRunOwner { 0 }
        val relay = PersonalVpnRunOwner.RelayOptions(
            "https://relay.example.test", Secret("A".repeat(42) + "E"), recovery = Secret("B".repeat(42) + "E"),
        )
        val run = assertNotNull(owner.offer(51820, "1.1.1.1", relay = relay))
        assertNull(owner.beginRecovery(run))
        owner.take(run.id)
        assertNull(owner.beginRecovery(run))
        owner.takeRelay(run)
        assertTrue(owner.ready(run))
        owner.stop(run.id)
        assertNull(owner.beginRecovery(run))
        assertEquals(0, run.recoveries)
    }

    @Test
    fun physicalCallRejectsRetiredGenerationBeforeOpeningResource() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        attempt.retire()
        assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall<Unit>(attempt::current) { error("retired acquisition") }
        }
    }

    @Test
    fun physicalCallDiscardsResourceWhenNetworkChangesDuringOpen() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        val discarded = mutableListOf<Int>()
        assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall(attempt::current, { discarded.add(it) }) {
                physical = false
                17
            }
        }
        assertEquals(listOf(17), discarded)
        assertTrue(attempt.networkLost)
        physical = true
        assertFalse(attempt.current())
    }

    @Test
    fun physicalCallCannotReturnResourceAfterObservedTransientLoss() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        var discarded = false
        assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall(attempt::current, { _: Int -> discarded = true }) {
                physical = false
                assertFalse(attempt.current())
                physical = true
                1
            }
        }
        assertTrue(discarded)
        assertEquals(PersonalVpnServerGeneration.Health.NETWORK_LOST, attempt.health { true })
    }

    @Test
    fun physicalCallDiscardsResourceAfterOwnerStops() {
        var owned = true
        val attempt = PersonalVpnServerGeneration({ owned }, { true })
        var discarded = false
        assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall(attempt::current, { _: Int -> discarded = true }) {
                owned = false
                1
            }
        }
        assertTrue(discarded)
        assertFalse(attempt.networkLost)
        owned = true
        assertFalse(attempt.current())
    }

    @Test
    fun admittedPhysicalCallTransfersResourceWithoutDiscardingIt() {
        var observations = 0
        val attempt = PersonalVpnServerGeneration({ true }, { observations++; true })
        val resource = Any()
        val actual = guardedPersonalVpnPhysicalCall(attempt::current, { error("unexpected discard") }) { resource }
        assertTrue(actual === resource)
        assertEquals(2, observations)
    }

    @Test
    fun failedPhysicalCallRecordsNetworkLossAndPreservesFailure() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        val failure = IOException("DNS failed")
        val actual = assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall<Unit>(attempt::current) {
                physical = false
                throw failure
            }
        }
        assertTrue(actual === failure)
        assertTrue(attempt.networkLost)
        physical = true
        assertFalse(attempt.current())
    }

    @Test
    fun independentPhysicalCallFailureDoesNotRetireHealthyNetwork() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        val failure = IOException("transport failed")
        val actual = assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall<Unit>(attempt::current) { throw failure }
        }
        assertTrue(actual === failure)
        assertTrue(attempt.current())
        assertFalse(attempt.networkLost)
    }

    @Test
    fun physicalCallDiscardsResourceWhenPostCheckThrows() {
        var observations = 0
        var discarded = false
        val failure = IllegalStateException("check failed")
        val actual = assertFailsWith<IllegalStateException> {
            guardedPersonalVpnPhysicalCall(
                { if (++observations == 1) true else throw failure },
                { _: Int -> discarded = true },
            ) { 1 }
        }
        assertTrue(actual === failure)
        assertTrue(discarded)
    }

    @Test
    fun failedPhysicalCallPreservesOriginalErrorWhenCheckAlsoThrows() {
        var observations = 0
        val failure = IOException("transport failed")
        val check = IllegalStateException("check failed")
        val actual = assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall<Unit>({ if (++observations == 1) true else throw check }) {
                throw failure
            }
        }
        assertTrue(actual === failure)
        assertEquals(listOf(check), actual.suppressed.toList())
    }

    @Test
    fun failedNativeBindStillRecordsObservedNetworkLoss() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        assertFalse(
            attempt.protect(17) {
                physical = false
                false
            },
        )
        assertTrue(attempt.networkLost)
        physical = true
        assertFalse(attempt.current())
    }

    @Test
    fun throwingOwnerCheckRetiresWithoutReportingNetworkLoss() {
        var fail = true
        var physicalChecks = 0
        val attempt = PersonalVpnServerGeneration(
            { if (fail) error("owner check failed") else true },
            { physicalChecks++; true },
        )
        assertFailsWith<IllegalStateException> { attempt.current() }
        fail = false
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
        assertFalse(attempt.protect(1) { error("retired bind") })
        assertEquals(0, physicalChecks)
    }

    @Test
    fun throwingPhysicalCheckRetiresWithoutInventingNetworkLoss() {
        var fail = true
        val attempt = PersonalVpnServerGeneration({ true }, { if (fail) error("network check failed") else true })
        assertFailsWith<IllegalStateException> { attempt.current() }
        fail = false
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
        assertEquals(PersonalVpnServerGeneration.Health.UNAVAILABLE, attempt.health { error("retired sample") })
    }

    @Test
    fun throwingHealthSampleRetiresAndPreservesObservedLoss() {
        for (loseNetwork in listOf(false, true)) {
            var physical = true
            val attempt = PersonalVpnServerGeneration({ true }, { physical })
            val failure = IllegalStateException("health sample failed")
            val actual = assertFailsWith<IllegalStateException> {
                attempt.health {
                    physical = !loseNetwork
                    throw failure
                }
            }
            assertTrue(actual === failure)
            physical = true
            assertFalse(attempt.current())
            assertEquals(loseNetwork, attempt.networkLost)
            assertEquals(
                if (loseNetwork) PersonalVpnServerGeneration.Health.NETWORK_LOST else PersonalVpnServerGeneration.Health.UNAVAILABLE,
                attempt.health { error("retired sample") },
            )
        }
    }

    @Test
    fun throwingBindRecordsNetworkLossWithoutRetrying() {
        var physical = true
        val attempt = PersonalVpnServerGeneration({ true }, { physical })
        val failure = IllegalStateException("bind failed")
        val actual = assertFailsWith<IllegalStateException> {
            attempt.protect(17) {
                physical = false
                throw failure
            }
        }
        assertTrue(actual === failure)
        assertTrue(attempt.networkLost)
        physical = true
        assertFalse(attempt.protect(18) { error("stale bind") })
    }

    @Test
    fun independentBindExceptionPreservesHealthyGeneration() {
        val attempt = PersonalVpnServerGeneration({ true }, { true })
        val failure = IllegalStateException("bind failed")
        val actual = assertFailsWith<IllegalStateException> { attempt.protect(17) { throw failure } }
        assertTrue(actual === failure)
        assertFalse(attempt.networkLost)
        assertTrue(attempt.protect(18) { true })
    }

    @Test
    fun failedBindPreservesOriginalErrorWhenPostCheckThrows() {
        var failCheck = false
        val check = IllegalStateException("network check failed")
        val failure = IllegalArgumentException("bind failed")
        val attempt = PersonalVpnServerGeneration({ true }, { if (failCheck) throw check else true })
        val actual = assertFailsWith<IllegalArgumentException> {
            attempt.protect(17) {
                failCheck = true
                throw failure
            }
        }
        assertTrue(actual === failure)
        assertEquals(listOf(check), actual.suppressed.toList())
        failCheck = false
        assertFalse(attempt.current())
        assertFalse(attempt.networkLost)
    }

    @Test
    fun discardFailureDoesNotMaskAdmissionFailure() {
        val failure = IllegalStateException("post check failed")
        val cleanup = IOException("discard failed")
        var checks = 0
        var discards = 0
        val actual = assertFailsWith<IllegalStateException> {
            guardedPersonalVpnPhysicalCall(
                { if (++checks == 1) true else throw failure },
                { _: Int -> discards++; throw cleanup },
            ) { 1 }
        }
        assertTrue(actual === failure)
        assertEquals(listOf(cleanup), actual.suppressed.toList())
        assertEquals(1, discards)
    }

    @Test
    fun rejectedResourceWithThrowingDiscardStillReportsNetworkChange() {
        var checks = 0
        val cleanup = IOException("discard failed")
        val actual = assertFailsWith<IOException> {
            guardedPersonalVpnPhysicalCall({ ++checks == 1 }, { _: Int -> throw cleanup }) { 1 }
        }
        assertEquals("physical network changed", actual.message)
        assertEquals(listOf(cleanup), actual.suppressed.toList())
    }
}
