package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.SubscriptionFlowFixtures.Fetcher
import com.dpsmpx.dppass.connection.SubscriptionFlowFixtures.added
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** D-213. Правила, DNS и согласие должны пережить отказ записи вместе. */
class ProviderConsentTest {
    private val store = SubscriptionCommitFaults()
    private val clock = ManualClock(1_000_000)
    private val doc = File(System.getProperty("dppass.repoRoot"), "tests/data/storage/provider-consent.json").readText()
    private val fetcher = Fetcher(doc, mapOf("routing" to """{"Name":"Test","BlockSites":["ads.example.org"]}"""))

    private fun open() = DPpassCore(MockBackendCompiler(), MockProxyEngine(), store, clock, "com.dpsmpx.dppass", PlatformTraits(true))
    private val core = open()

    private suspend fun apply(): SubscriptionId {
        val id = added(core)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        return id
    }

    private fun restart() = open().also {
        store.fault = ""
        assertTrue(it.restore().none { note -> note.isError })
        assertNull(store.read(SubscriptionCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun lostConsentWriteDoesNotEnableProviderLists() = runBlocking {
        val id = apply()
        val before = core.activation.state
        val book = core.subscriptions.state().valueOrNull()
        store.fault = "drop_book"
        assertIs<Outcome.Failure>(core.subscriptions.setUseProviderLists(id, true))
        assertEquals(before, core.activation.state)
        assertEquals(book, core.subscriptions.state().valueOrNull())
        val reopened = restart()
        assertEquals(before, reopened.activation.state)
        assertEquals(book, reopened.subscriptions.state().valueOrNull())
    }

    @Test
    fun interruptedUnbindRestoresProviderDnsAndBindingTogether() = runBlocking {
        val id = apply()
        assertIs<ActivationResult.Activated>(core.subscriptions.setProviderPolicy(id, true, fetcher, "test").valueOrNull())
        val before = core.activation.state
        store.fault = "interrupt_book"
        assertFailsWith<AssertionError> { core.subscriptions.setProviderPolicy(id, false, fetcher, "test") }
        assertNotNull(store.read(SubscriptionCommitJournal.KEY).valueOrNull())
        val reopened = restart()
        assertEquals(before, reopened.activation.state)
        assertEquals("p-doh", reopened.activation.state.activeConfig!!.dns.defaultServerId)
        assertEquals(id, reopened.providerPolicyInEffect()?.subscription?.id)
        assertIs<ActivationResult.Activated>(reopened.subscriptions.setProviderPolicy(id, false, fetcher, "test").valueOrNull())
        val after = restart()
        assertNull(after.providerPolicyInEffect())
        assertEquals(PolicyBuilder.DNS_REMOTE, after.activation.state.activeConfig!!.dns.defaultServerId)
    }

    @Test
    fun failedCompensationCannotPublishPolicyWithoutBinding() = runBlocking {
        val id = apply()
        val before = core.activation.state
        store.fault = "block_compensation"
        assertIs<Outcome.Failure>(core.subscriptions.setProviderPolicy(id, true, fetcher, "test"))
        assertEquals(before, core.activation.state)
        assertNotNull(store.read(SubscriptionCommitJournal.KEY).valueOrNull())
        assertIs<Outcome.Failure>(core.subscriptions.state())
        val after = restart()
        assertEquals(before, after.activation.state)
        assertNull(after.providerPolicyInEffect())
    }

    @Test
    fun bindingFetchCannotReplaceLaterActivation() = runBlocking {
        val id = apply()
        var chosen: ActivationState? = null
        val delayed = SubscriptionFetcher { request, policy ->
            assertIs<ActivationResult.Activated>(core.activation.activate(core.activation.state.activeConfig!!, "other", "other"))
            chosen = core.activation.state
            fetcher.fetch(request, policy)
        }
        assertIs<Outcome.Failure>(core.subscriptions.setProviderPolicy(id, true, delayed, "test"))
        assertNotNull(chosen)
        assertEquals(chosen, core.activation.state)
        assertEquals(chosen, restart().activation.state)
    }

    @Test
    fun togglingListsKeepsBoundPolicyAndNeverRewritesUserSettings() = runBlocking {
        val id = apply()
        assertIs<ActivationResult.Activated>(core.subscriptions.setProviderPolicy(id, true, fetcher, "test").valueOrNull())
        assertIs<ActivationResult.Activated>(core.subscriptions.setUseProviderLists(id, true).valueOrNull())
        val reopened = restart()
        val config = reopened.activation.state.activeConfig!!
        assertEquals(listOf("provider-block-sites", "providerads"), config.routing.rules.map { it.id.value })
        assertEquals("p-doh", config.dns.defaultServerId)
        assertTrue(reopened.appliedSubscription()!!.useProviderLists)
        assertEquals(0, store.policyWrites)
    }

    @Test
    fun coldActivationRechecksSnapshotAfterReadingPersistedState() = runBlocking {
        apply()
        val before = core.activation.state
        val cold = open()
        val empty = cold.activation.state
        val result = cold.activation.activate(before.activeConfig!!, "stale", "test", expectedState = empty)
        assertIs<ActivationResult.Rejected>(result)
        assertEquals(before, cold.activation.state)
        assertEquals(before, restart().activation.state)
    }

    @Test
    fun coldStartMustReapplyConsentToThePersistedSubscription() = runBlocking {
        val id = apply()
        val cold = open()
        assertIs<ActivationResult.Activated>(cold.subscriptions.setUseProviderLists(id, true).valueOrNull())
        val after = restart()
        assertTrue(after.appliedSubscription()!!.useProviderLists)
        assertTrue(after.activation.state.activeConfig!!.routing.rules.any { it.id.value == "provider-block-sites" })
    }

    @Test
    fun unavailableUserPolicyDoesNotFallBackToDefaultsWhenChangingConsent() = runBlocking {
        val id = apply()
        val before = core.activation.state
        store.fault = "policy_read"
        val cold = open()
        assertIs<Outcome.Failure>(cold.subscriptions.setUseProviderLists(id, true))
        assertIs<Outcome.Failure>(cold.subscriptions.setProviderPolicy(id, true, fetcher, "test"))
        assertEquals(before, restart().activation.state)
        assertEquals(0, store.policyWrites)
    }

    @Test
    fun failedStatusWithConfirmedBookIsReportedAsWarning() {
        val id = added(core)
        store.fault = "fail_after_book"
        val result = core.subscriptions.rename(id, "confirmed")
        assertTrue(result.isSuccess)
        assertTrue(result.diagnostics.any { !it.isError && it.code == DiagCode.STORAGE_WRITE_FAILED })
        assertEquals("confirmed", restart().subscriptions.state().valueOrNull()!!.find(id)!!.name)
    }

    @Test
    fun unreadableWriteInvalidatesBookBeforeFurtherEdits() {
        val id = added(core)
        store.fault = "readback"
        assertIs<Outcome.Failure>(core.subscriptions.rename(id, "confirmed"))
        assertIs<Outcome.Failure>(core.subscriptions.state())
        store.fault = ""
        assertTrue(core.subscriptions.setDeviceId(id, true).isSuccess)
        assertEquals("confirmed", restart().subscriptions.state().valueOrNull()!!.find(id)!!.name)
    }

    @Test
    fun inactiveConsentNeedsConfirmedBookAndNoNetwork() = runBlocking {
        val id = added(core)
        store.fault = "drop_book"
        assertIs<Outcome.Failure>(core.subscriptions.setProviderPolicy(id, true, fetcher, "test"))
        assertTrue(fetcher.requests.isEmpty())
        assertEquals(ActivationState.EMPTY, core.activation.state)
        assertEquals(restart().subscriptions.state().valueOrNull(), core.subscriptions.state().valueOrNull())
    }
}
