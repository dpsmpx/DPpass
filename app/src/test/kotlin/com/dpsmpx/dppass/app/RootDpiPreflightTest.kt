package com.dpsmpx.dppass.app

import com.dpsmpx.dppass.app.ui.LocalBackendChoice
import com.dpsmpx.dppass.connection.Zapret2Backend
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class RootDpiPreflightTest {
    private val socket = RootDpiPreflight.Kind.SOCKET
    private val packet = RootDpiPreflight.Kind.PACKET
    private val all = RootCapabilitySurvey.Report(true, true, true, true, true, true)

    @Test fun experimentalPackageCannotUseSharedLegacyRootState() {
        assertFalse(RootDpiPreflight.permitsRoot("com.dpsmpx.dppass.alpine.localdpi"))
        assertTrue(RootDpiPreflight.permitsRoot("com.dpsmpx.dppass"))
        assertTrue(RootDpiPreflight.permitsRoot("com.dpsmpx.dppass.alpine"))
    }

    @Test fun signedCandidateGatePreservesOrdinaryReleaseAndPackageIsolation() {
        val official = "com.dpsmpx.dppass"
        val separate = "com.dpsmpx.dppass.alpine.localdpi"
        assertFalse(RootDpiPreflight.experimentalRootAvailable(official, false, false))
        assertTrue(RootDpiPreflight.experimentalRootAvailable(official, false, true))
        assertTrue(RootDpiPreflight.experimentalRootAvailable(official, true, false))
        assertFalse(RootDpiPreflight.experimentalRootAvailable(separate, true, true))
        assertFalse(RootDpiPreflight.experimentalRootAvailable("other.package", false, true))
    }

    @Test fun onlyExplicitRootSelectionsResolveToRootExecutors() {
        assertEquals(RootDpiExecutor.SOCKET, RootDpiExecutor.of(Zapret2Backend.ROOT_SOCKET))
        assertEquals(RootDpiExecutor.SOCKET_AUTO, RootDpiExecutor.of(Zapret2Backend.ROOT_SOCKET_AUTO))
        assertEquals(socket, RootDpiExecutor.SOCKET_AUTO.kind)
        assertFalse(RootDpiPreflight.matchesStartRequest(Zapret2Backend.ROOT_SOCKET_AUTO, "root-socket"))
        assertEquals(RootDpiExecutor.PACKET, RootDpiExecutor.of(Zapret2Backend.ROOT_PACKET))
        assertEquals(RootDpiExecutor.BYEDPI, RootDpiExecutor.of(Zapret2Backend.BYEDPI_ROOT))
        assertEquals(RootDpiExecutor.ZAPRET2, RootDpiExecutor.of(Zapret2Backend.ROOT))
        assertEquals(socket, RootDpiExecutor.SOCKET.kind)
        assertEquals(socket, RootDpiExecutor.BYEDPI.kind)
        assertEquals(packet, RootDpiExecutor.ZAPRET2.kind)
        assertEquals(RootDpiPreflight.Kind.NFQUEUE, RootDpiExecutor.PACKET.kind)
        assertEquals("root-socket", RootDpiExecutor.SOCKET.profileId)
        assertEquals("zapret2-root", RootDpiExecutor.ZAPRET2.profileId)
        assertEquals("byedpi-root", RootDpiExecutor.BYEDPI.profileId)
        for (backend in Zapret2Backend.entries.filterNot { it.rooted }) {
            assertNull(RootDpiExecutor.of(backend))
        }
    }

    @Test fun rootStartNeedsExactExplicitSelectionAndRejectsStaleRequests() {
        for (current in Zapret2Backend.entries) {
            assertEquals(!current.rooted, RootDpiPreflight.matchesStartRequest(current, null))
            assertFalse(RootDpiPreflight.matchesStartRequest(current, "unknown"))
            for (requested in Zapret2Backend.entries) {
                assertEquals(
                    current.rooted && requested == current,
                    RootDpiPreflight.matchesStartRequest(current, requested.wire),
                )
            }
        }
    }

    @Test fun socketChoiceRequiresNoActiveOrStoppingSession() {
        val failure = TunnelStatus.Failed(Diagnostic.error(DiagCode.BACKEND_NOT_AVAILABLE, "fixture"))
        assertTrue(LocalBackendChoice.maySelectNativeRoot(TunnelStatus.Idle))
        assertTrue(LocalBackendChoice.maySelectNativeRoot(failure))
        for (status in listOf(
            TunnelStatus.Connecting(null),
            TunnelStatus.Connected(ProfileId("fixture"), "fixture", 1), TunnelStatus.Stopping,
            failure.copy(trafficBlocked = true), failure.copy(rootCleanupPending = true),
        )) {
            assertFalse(LocalBackendChoice.maySelectNativeRoot(status))
        }
    }

    @Test fun independentPrerequisitesDoNotInventExecutorSupport() {
        for (kind in RootDpiPreflight.Kind.entries) {
            assertNull(RootDpiPreflight.refusal(kind, all))
            assertTrue(RootDpiPreflight.refusal(kind, null) != null)
            assertEquals(
                "ROOT: требуется CAP_NET_ADMIN",
                RootDpiPreflight.refusal(kind, all.copy(netAdmin = false)),
            )
            assertNull(RootDpiPreflight.refusal(kind, all.copy(ipv6Nat = false, ipv6Mangle = false)))
        }
        assertNull(RootDpiPreflight.refusal(socket, all.copy(netRaw = false, ipv4Mangle = false)))
        assertEquals(
            "ROOT: требуется CAP_NET_RAW",
            RootDpiPreflight.refusal(packet, all.copy(netRaw = false)),
        )
        assertNull(RootDpiPreflight.refusal(RootDpiPreflight.Kind.NFQUEUE, all.copy(netRaw = false)))
        assertEquals(
            "ROOT: недоступна IPv4 NAT OUTPUT",
            RootDpiPreflight.refusal(socket, all.copy(ipv4Nat = false)),
        )
        assertNull(RootDpiPreflight.refusal(packet, all.copy(ipv4Nat = false)))
        assertEquals(
            "ROOT: недоступна IPv4 mangle OUTPUT",
            RootDpiPreflight.refusal(packet, all.copy(ipv4Mangle = false)),
        )
    }

    @Test fun everyStartReadsFreshCapabilitiesAndRefusesBeforeLaunch() {
        var reads = 0
        var launches = 0
        fun start(report: RootCapabilitySurvey.Report?) {
            RootDpiPreflight.requireReady(packet) { reads++; report }
            launches++
        }
        start(all)
        assertThrows(IllegalStateException::class.java) { start(all.copy(netRaw = false)) }
        assertThrows(IllegalStateException::class.java) { start(null) }
        assertEquals(3, reads)
        assertEquals(1, launches)
    }

    @Test fun ipv6AdmissionRequiresTheSelectedExecutorsOwnTable() {
        val natOnly = all.copy(ipv6Mangle = false)
        val mangleOnly = all.copy(ipv6Nat = false)
        assertEquals(RootDpiPreflight.Admission(socket, true), RootDpiPreflight.requireReady(socket) { natOnly })
        assertEquals(RootDpiPreflight.Admission(packet, false), RootDpiPreflight.requireReady(packet) { natOnly })
        assertEquals(RootDpiPreflight.Admission(socket, false), RootDpiPreflight.requireReady(socket) { mangleOnly })
        assertEquals(RootDpiPreflight.Admission(packet, true), RootDpiPreflight.requireReady(packet) { mangleOnly })
    }
}
