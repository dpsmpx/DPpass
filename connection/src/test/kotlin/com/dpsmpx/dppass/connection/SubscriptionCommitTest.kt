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
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class SubscriptionCommitTest {
    private val clock = ManualClock(1_000_000)

    private class FailingBookStore(private val delegate: InMemoryBlobStore = InMemoryBlobStore()) : BlobStore by delegate {
        var failBook = false
        var failCompensation = false
        var bookFailed = false
        var bookWrites = 0
        var crashBeforeBook = false
        var crashAfterBook = false
        var failJournalDelete = false
        var beforeBook: (() -> Unit)? = null

        override fun delete(key: String): Outcome<Unit> =
            if (key == ActivationCommitJournal.KEY && failJournalDelete) {
                Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test journal cleanup")
            } else {
                delegate.delete(key)
            }

        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key == SubscriptionBook.KEY) {
                beforeBook?.invoke()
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
    fun metadataAndFailureSaveCannotOverlapRollback() = runBlocking {
        val store = FailingBookStore()
        val core = coreWith(store)
        val id = added(core)
        val fetcher = Fetcher(LINKS)
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        fetcher.body = LINKS.substringBefore('\n')
        assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
        val active = core.activation.state
        val reason = Diagnostic.error(DiagCode.HEALTH_CHECK_FAILED, "проверка отката")
        var saves = 0
        store.beforeBook = {
            val refusal = assertIs<Outcome.Failure>(core.activation.rollback(reason))
            assertEquals(DiagCode.ACTIVATION_REJECTED, refusal.errors.single().code)
            saves++
        }
        fetcher.headers = mapOf("profile-title" to "Название")
        val metadata = core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertEquals("Название", metadata.subscription.metadata.title)
        fetcher.headers = mapOf("x-hwid-max-devices-reached" to "true")
        val refusal = core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!
        assertEquals(DiagCode.SUBSCRIPTION_DEVICE_LIMIT_REACHED, refusal.subscription.lastFailed?.reason?.code)
        assertEquals(2, saves)
        assertEquals(active, core.activation.state)
        assertTrue(core.activation.rollback(reason).isSuccess)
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
        clock.advance(12 * 60 * 60_000L)
        val calls = fetcher.requests.size
        assertNull(core.subscriptions.nextDueMillis())
        assertNull(core.subscriptions.refreshDue(fetcher, "test"))
        assertEquals(calls, fetcher.requests.size)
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
        assertNull(store.read(ActivationCommitJournal.KEY).valueOrNull())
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
        assertNull(store.read(ActivationCommitJournal.KEY).valueOrNull())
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
    fun commitIsDecidedByStoredPairAndAgreesWithRestart() = runBlocking {
        val cases = java.io.File(System.getProperty("dppass.repoRoot"), "tests/data/storage/subscription-commit.tsv").readLines().drop(1)
        assertEquals(4, cases.size)
        for ((fault, writes, applied) in cases.map { it.split('\t') }) {
            val store = SubscriptionCommitFaults()
            val core = coreWith(store)
            val id = added(core)
            val fetcher = Fetcher(LINKS)
            assertTrue(core.subscriptions.refresh(id, fetcher, "test").valueOrNull()!!.applied)
            val before = core.activation.state
            val book = core.subscriptions.state().valueOrNull()
            fetcher.body = LINKS.substringBefore('\n')
            store.fault = fault
            val result = core.subscriptions.refresh(id, fetcher, "test")
            assertEquals(writes.toInt(), store.bookWrites, fault)
            if (applied.toBooleanStrict()) {
                val run = assertIs<Outcome.Success<SubscriptionRun>>(result, fault).value
                assertTrue(run.applied, fault)
                assertTrue(run.diagnostics.any { it.code == DiagCode.STORAGE_WRITE_FAILED })
                assertEquals(1, core.activation.state.activeConfig!!.profiles.size)
                assertNotEquals(book, core.subscriptions.state().valueOrNull())
            } else {
                assertIs<Outcome.Failure>(result, fault)
                assertEquals(before, core.activation.state, fault)
                assertEquals(book, core.subscriptions.state().valueOrNull(), fault)
            }
            store.fault = ""
            val restart = coreWith(store)
            assertTrue(restart.restore().none { it.isError }, fault)
            assertEquals(core.activation.state, restart.activation.state, fault)
            assertEquals(core.subscriptions.state().valueOrNull(), restart.subscriptions.state().valueOrNull(), fault)
            assertNull(store.read(ActivationCommitJournal.KEY).valueOrNull())
            assertTrue(restart.subscriptions.rename(id, "after").isSuccess)
        }
    }

    @Test
    fun replacementJournalBlocksPublicationAndIsNeverDeleted() = runBlocking {
        for (stage in listOf("replace_before_book", "replace_after_book")) {
            val store = SubscriptionCommitFaults()
            val core = coreWith(store)
            val id = added(core)
            store.fault = stage
            assertIs<Outcome.Failure>(core.subscriptions.refresh(id, Fetcher(LINKS), "test"), stage)
            assertEquals(if (stage == "replace_before_book") 0 else 1, store.bookWrites)
            assertContentEquals(store.replacement, store.read(ActivationCommitJournal.KEY).valueOrNull())
            assertEquals(ActivationState.EMPTY, core.activation.state)
            assertFalse(core.subscriptions.rename(id, "blocked").isSuccess)
            assertTrue(coreWith(store).restore().any { it.isError })
            assertContentEquals(store.replacement, store.read(ActivationCommitJournal.KEY).valueOrNull())
        }
    }

    @Test
    fun unconfirmedBookCannotBecomeVisibleBeforeRecovery() = runBlocking {
        val store = SubscriptionCommitFaults()
        val core = coreWith(store)
        val id = added(core)
        store.fault = "readback"
        assertIs<Outcome.Failure>(core.subscriptions.refresh(id, Fetcher(LINKS), "test"))
        assertEquals(ActivationState.EMPTY, core.activation.state)
        assertTrue(store.read(ActivationCommitJournal.KEY).valueOrNull() != null)
        assertIs<Outcome.Failure>(core.subscriptions.state())
        store.fault = ""
        assertTrue(core.restore().none { it.isError })
        assertEquals(id, core.subscriptions.state().valueOrNull()!!.activeId)
        assertEquals(2, core.activation.state.activeConfig!!.profiles.size)
        assertNull(store.read(ActivationCommitJournal.KEY).valueOrNull())
    }

    @Test
    fun fullImportNeverPublishesJustActivationOnFailedRollback() = runBlocking {
        val source = coreWith(InMemoryBlobStore())
        val id = added(source)
        assertTrue(source.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!.applied)
        val password = "synthetic archive password".toCharArray()
        val preview = try {
            val selected = source.activation.state.activeConfig!!.profiles.first().id
            val archive = source.subscriptions.exportPortable(password, false, selected).valueOrNull()!!
            PortableSubscriptionArchive.inspect(archive, password).valueOrNull()!!
        } finally {
            password.fill('\u0000')
        }
        val store = SubscriptionCommitFaults().apply { fault = "blocked_rollback" }
        val fresh = coreWith(store)
        val mode = PortableRegistrationMode.NEW_REGISTRATION
        assertIs<Outcome.Failure>(fresh.subscriptions.restorePortableWithConfig(preview, mode))
        assertEquals(ActivationState.EMPTY, fresh.activation.state)
        assertTrue(store.read(ActivationCommitJournal.KEY).valueOrNull() != null)
        assertTrue(store.read(ActivationStore.KEY).valueOrNull() != null)
        assertNull(store.read(SubscriptionBook.KEY).valueOrNull())
        store.fault = ""
        val restart = coreWith(store)
        assertTrue(restart.restore().none { it.isError })
        assertEquals(ActivationState.EMPTY, restart.activation.state)
        assertNull(store.read(ActivationCommitJournal.KEY).valueOrNull())
        assertTrue(restart.subscriptions.restorePortableWithConfig(preview, mode).isSuccess)
        assertEquals(id, restart.subscriptions.state().valueOrNull()!!.activeId)
    }

    @Test
    fun acknowledgedButSkippedCleanupGivesWarningAndBlocksMutation() = runBlocking {
        val store = SubscriptionCommitFaults()
        val core = coreWith(store)
        val id = added(core)
        store.fault = "drop_cleanup"
        val run = core.subscriptions.refresh(id, Fetcher(LINKS), "test").valueOrNull()!!
        assertTrue(run.applied)
        assertTrue(run.diagnostics.any { it.code == DiagCode.STORAGE_WRITE_FAILED })
        assertFalse(core.subscriptions.rename(id, "blocked").isSuccess)
        assertTrue(coreWith(store).restore().any { it.code == DiagCode.STORAGE_WRITE_FAILED })
        store.fault = ""
        val reopened = coreWith(store)
        assertTrue(reopened.restore().none { it.isError })
        assertTrue(reopened.subscriptions.rename(id, "allowed").isSuccess)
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
}
