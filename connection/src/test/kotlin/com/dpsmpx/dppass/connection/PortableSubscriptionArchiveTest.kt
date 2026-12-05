package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.subscriptions.SubscriptionRequest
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

    private fun core(key: Int): DPpassCore = DPpassCore(
        MockBackendCompiler(), MockProxyEngine(),
        EncryptingBlobStore(InMemoryBlobStore(), KeyProvider { Outcome.Success(ByteArray(32) { key.toByte() }) }),
        ManualClock(1_000), "com.dpsmpx.dppass", PlatformTraits(true),
    )
}
