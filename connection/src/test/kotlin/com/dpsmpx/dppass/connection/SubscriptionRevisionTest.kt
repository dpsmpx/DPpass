package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.connection.SubscriptionFlowFixtures.Fetcher
import com.dpsmpx.dppass.connection.SubscriptionFlowFixtures.LINKS
import com.dpsmpx.dppass.connection.SubscriptionFlowFixtures.added
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.UpdateResult
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertSame
import kotlin.test.assertTrue

class SubscriptionRevisionTest {
    private val clock = ManualClock(1_000_000)
    private val interval = 12 * 60 * 60_000L
    private val rollback = Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "откат при проверке")
    private val blobs = InMemoryBlobStore()

    private fun core(store: InMemoryBlobStore = blobs) =
        DPpassCore(MockBackendCompiler(), MockProxyEngine(), store, clock, "com.dpsmpx.dppass", PlatformTraits(true))

    @Test
    fun onlyExactSourceRevisionCanFetchInBackground() = runBlocking {
        val cases = File(System.getProperty("dppass.repoRoot"), "tests/data/network/subscription-revision.tsv").readLines().drop(1)
        assertEquals(5, cases.size)
        for (row in cases) {
            val (kind, number, checksum, auto) = row.split('\t')
            val core = core(InMemoryBlobStore())
            val id = added(core)
            val sub = core.subscriptions
            val fetcher = Fetcher(LINKS)
            assertTrue(sub.refresh(id, fetcher, "test").valueOrNull()!!.applied)
            val previousSource = assertNotNull(core.activation.state.active).source
            assertTrue(sub.refresh(id, fetcher, "test", force = true).valueOrNull()!!.applied)
            val original = core.activation.state
            val record = assertNotNull(original.active)
            val source = when {
                kind == "own" -> PolicyService.OWN_DOCUMENT
                number == "missing" -> "subscription:$id"
                number == "previous" -> previousSource
                else -> record.source
            }
            val hash = if (checksum == "accepted") record.sourceChecksum else "a".repeat(64)
            assertIs<ActivationResult.Activated>(core.activation.activate(original.activeConfig!!, source, hash))
            val chosen = core.activation.state
            val previous = sub.state().valueOrNull()
            clock.advance(interval)
            val due = sub.nextDueMillis()
            val result = sub.refreshDue(fetcher, "test")
            if (auto == "yes") {
                assertEquals(0L, due)
                assertIs<UpdateResult.Unchanged>(result!!.valueOrNull()!!.update)
                assertEquals(3, fetcher.requests.size)
            } else {
                assertEquals(2, fetcher.requests.size, row)
                assertNull(due, row)
                assertNull(result, row)
                assertEquals(previous, sub.state().valueOrNull(), row)
            }
            assertSame(chosen, core.activation.state, row)
        }
    }

    @Test
    fun coldManualCheckUsesThePersistedRevisionWithoutReactivation() = runBlocking {
        val first = core()
        val id = added(first)
        val fetcher = Fetcher(LINKS)
        assertTrue(first.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val original = first.activation.state
        val cold = core()
        clock.advance(interval)
        fetcher.headers = mapOf("profile-title" to "После перезапуска")
        val run = cold.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertIs<UpdateResult.Unchanged>(run.update)
        assertEquals("После перезапуска", run.subscription.displayName)
        assertEquals(original, cold.activation.state)
        assertEquals(interval, cold.subscriptions.nextDueMillis())
    }

    @Test
    fun lateManualResultCannotReverseRollback() = runBlocking {
        val core = core()
        val id = added(core)
        val sub = core.subscriptions
        val one = LINKS.substringBefore('\n')
        assertTrue(sub.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        assertTrue(sub.refresh(id, Fetcher(one), "test").valueOrNull()!!.applied)
        val book = sub.state().valueOrNull()
        val late = SubscriptionFetcher { request, policy ->
            assertTrue(core.activation.rollback(rollback).isSuccess)
            Fetcher(LINKS.substringAfter('\n')).fetch(request, policy)
        }
        val run = sub.refresh(id, late, "test")
        assertEquals(2, core.activation.state.activeConfig!!.profiles.size)
        assertIs<Outcome.Failure>(run)
        assertEquals(book, sub.state().valueOrNull())
        val restarted = core()
        restarted.restore()
        assertEquals(core.activation.state, restarted.activation.state)
        assertEquals(book, restarted.subscriptions.state().valueOrNull())
    }

    @Test
    fun rollbackPersistsUntilExplicitRefreshIncludingAfterProcessRestart() = runBlocking {
        val core = core()
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        fetcher.body = LINKS.substringBefore('\n')
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        assertTrue(core.activation.rollback(rollback).isSuccess)
        clock.advance(interval)
        val restarted = core()
        assertTrue(restarted.restore().none { it.isError })
        val before = restarted.activation.state
        val sub = restarted.subscriptions
        val book = assertNotNull(sub.state().valueOrNull())
        assertNull(book.appliedRevision(before))
        assertEquals(id, book.pausedUpdateId(null))
        assertNull(sub.refreshDue(fetcher, "test"))
        assertNull(sub.nextDueMillis())
        assertEquals(2, fetcher.requests.size)
        assertSame(before, restarted.activation.state)
        assertTrue(sub.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        assertEquals(1, restarted.activation.state.activeConfig!!.profiles.size)
        val updated = assertNotNull(sub.state().valueOrNull())
        val applied = updated.appliedRevision(restarted.activation.state)
        assertEquals(id, applied?.id)
        assertNull(updated.pausedUpdateId(applied?.id))
        assertEquals(interval, sub.nextDueMillis())
    }
}
