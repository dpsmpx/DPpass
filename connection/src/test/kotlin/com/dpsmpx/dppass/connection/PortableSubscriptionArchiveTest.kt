package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockBehavior
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.subscriptions.SubscriptionRequest
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.FetchedPayload
import kotlinx.coroutines.runBlocking
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableSubscriptionArchiveTest {
    @Test
    fun newInstallCanRestoreExistingRegistrationOnlyWithExplicitMode() {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val sub = assertNotNull(original.subscriptions.add("https://sub.example.test/token-test-secret", "test").valueOrNull())
            assertTrue(original.subscriptions.setDeviceId(sub.id, true).isSuccess)
            val id = assertNotNull(original.subscriptions.state().valueOrNull()?.find(sub.id)?.deviceId)
            val archive = assertNotNull(original.subscriptions.exportPortable(password, true, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertEquals(1, preview.subscriptionCount)
            assertEquals(1, preview.registrationCount)
            assertFalse(preview.toString().contains("token-test-secret"))
            val same = core(2)
            val restored = assertNotNull(same.subscriptions.restorePortableSources(preview, PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS).valueOrNull())
            assertEquals(id, SubscriptionRequest.of(restored.items.single(), "test").deviceId)
            assertNull(restored.activeId)
            assertNull(restored.items.single().updatePolicy.intervalMinutes)
            assertNull(same.activation.state.activeConfig)
            assertNull(same.subscriptions.nextDueMillis())
            val other = core(3)
            val fresh = assertNotNull(other.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
            assertNull(SubscriptionRequest.of(fresh.items.single(), "test").deviceId)
            assertIs<Outcome.Failure>(same.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION))
            assertEquals(restored, same.subscriptions.state().valueOrNull())
            val without = assertNotNull(original.subscriptions.exportPortable(password, false, null).valueOrNull())
            assertEquals(0, PortableSubscriptionArchive.inspect(without, password).valueOrNull()?.registrationCount)
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun duplicateSourcesAndNonemptyDestinationAreRejected() {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            original.subscriptions.add("https://sub.example.test/same", "first")
            val archive = assertNotNull(original.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val target = core(2)
            target.subscriptions.add("https://sub.example.test/other", "existing")
            val before = target.subscriptions.state().valueOrNull()
            assertIs<Outcome.Failure>(target.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION))
            assertEquals(before, target.subscriptions.state().valueOrNull())
            original.subscriptions.add("https://sub.example.test/same", "second")
            assertIs<Outcome.Failure>(original.subscriptions.exportPortable(password, false, null))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun fullRestoreUsesOfflineActivationAndSurvivesProcessRestart() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val sub = assertNotNull(original.subscriptions.add("https://sub.example.test/test", "test").valueOrNull())
            val fetcher = SubscriptionFetcher { _, _ ->
                Outcome.Success(FetchedPayload(
                    "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                    emptyMap(), 1_000,
                ))
            }
            assertTrue(original.subscriptions.refresh(sub.id, fetcher, "test").isSuccess)
            val ir = assertNotNull(original.activation.state.activeConfig)
            val selected = ir.profiles.single().id
            val archive = assertNotNull(original.subscriptions.exportPortable(password, false, selected).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertEquals(1, preview.acceptedProfileCount)
            val raw = InMemoryBlobStore()
            val engine = MockProxyEngine()
            val destination = core(2, raw, engine)
            val result = assertNotNull(destination.subscriptions.restorePortableWithConfig(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
            assertEquals(selected, result.selectedProfile)
            assertEquals(ir, destination.activation.state.activeConfig)
            assertTrue(engine.startedProfiles.isEmpty())
            assertNull(destination.subscriptions.nextDueMillis())
            val restarted = core(2, raw)
            restarted.restore()
            assertEquals(ir, restarted.activation.state.activeConfig)
            assertEquals(sub.id, restarted.subscriptions.state().valueOrNull()?.activeId)
            val reexport = assertNotNull(restarted.subscriptions.exportPortable(password, false, selected).valueOrNull())
            assertEquals(1, PortableSubscriptionArchive.inspect(reexport, password).valueOrNull()?.acceptedProfileCount)
            assertIs<Outcome.Failure>(restarted.subscriptions.restorePortableWithConfig(preview, PortableRegistrationMode.NEW_REGISTRATION))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun rejectedActivationDoesNotWriteBookOrHistory() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            val sub = assertNotNull(source.subscriptions.addInline(
                "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A", "test",
            ).valueOrNull())
            assertTrue(source.subscriptions.refresh(sub.id, SubscriptionFetcher { _, _ -> error("no network") }, "test").isSuccess)
            assertNotNull(source.activation.state.activeConfig)
            val archive = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val raw = InMemoryBlobStore()
            val dest = core(2, raw, MockProxyEngine(behavior = MockBehavior(rejectConfig = true)))
            val before = raw.rawSnapshot()
            assertIs<Outcome.Failure>(dest.subscriptions.restorePortableWithConfig(preview, PortableRegistrationMode.NEW_REGISTRATION))
            assertEquals(ActivationState.EMPTY, dest.activation.state)
            assertTrue(dest.subscriptions.state().valueOrNull()!!.items.isEmpty())
            assertEquals(before.keys, raw.rawSnapshot().keys)
            for ((key, bytes) in before) assertTrue(bytes.contentEquals(raw.rawSnapshot()[key]))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun mergeSkipsExistingSourceAndPreservesRegistration() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            source.subscriptions.add("https://sub.example.test/shared", "incoming")
            source.subscriptions.add("https://sub.example.test/new", "new")
            val archive = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val dest = core(2)
            val existing = assertNotNull(dest.subscriptions.add("https://sub.example.test/shared", "existing").valueOrNull())
            assertTrue(dest.subscriptions.setDeviceId(existing.id, true).isSuccess)
            val before = assertNotNull(dest.subscriptions.state().valueOrNull()?.find(existing.id))
            assertEquals(PortableMergeResult(1, 1), dest.subscriptions.mergePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
            assertEquals(before, dest.subscriptions.state().valueOrNull()?.find(existing.id))
            assertEquals(PortableMergeResult(0, 2), dest.subscriptions.mergePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
        } finally {
            password.fill('\u0000')
        }
    }

    private fun core(key: Int, raw: BlobStore = InMemoryBlobStore(), engine: MockProxyEngine = MockProxyEngine()): DPpassCore = DPpassCore(
        MockBackendCompiler(), engine,
        EncryptingBlobStore(raw, KeyProvider { Outcome.Success(ByteArray(32) { key.toByte() }) }),
        ManualClock(1_000), "com.dpsmpx.dppass", PlatformTraits(true),
    )
}
