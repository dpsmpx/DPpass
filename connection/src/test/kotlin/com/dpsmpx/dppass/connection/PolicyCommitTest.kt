package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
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

/** D-214. Перезапуск должен видеть ту же маршрутизацию и DNS, что сохранены в настройках. */
class PolicyCommitTest {
    private val data = File(System.getProperty("dppass.repoRoot"), "tests/data")
    private val first = UserPolicy(dns = DnsProvider.GOOGLE)
    private val next = UserPolicy(mode = RoutingMode.RU_DIRECT, dns = DnsProvider.QUAD9)
    private val journal = "activation/subscription-undo"

    private class Faults(private val raw: InMemoryBlobStore = InMemoryBlobStore()) : BlobStore by raw {
        var fault = ""
        var attempted = false

        override fun write(key: String, bytes: ByteArray): Outcome<Unit> {
            if (key == ActivationStore.KEY) {
                if (fault == "drop_activation") return Outcome.Success(Unit)
                if (fault == "block_undo" && attempted) return failed()
            }
            if (key == PolicyStore.KEY && fault.isNotEmpty()) {
                attempted = true
                when (fault) {
                    "drop_policy" -> return Outcome.Success(Unit)
                    "fail_policy", "block_undo" -> return failed()
                    "crash_before" -> throw AssertionError("до записи")
                    "crash_after", "fail_after_policy" -> {
                        raw.write(key, bytes)
                        if (fault == "crash_after") throw AssertionError("после записи")
                        return failed()
                    }
                }
            }
            return raw.write(key, bytes)
        }

        override fun read(key: String): Outcome<ByteArray?> =
            if (key == PolicyStore.KEY && (fault == "unreadable" || (fault == "readback" && attempted))) {
                Outcome.failure(DiagCode.STORAGE_READ_FAILED, "test")
            } else {
                raw.read(key)
            }

        private fun failed() = Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "test")
    }

    private fun open(store: BlobStore) =
        DPpassCore(MockBackendCompiler(), MockProxyEngine(), store, ManualClock(1_000), "com.dpsmpx.dppass", PlatformTraits(true))

    private suspend fun active(store: BlobStore): DPpassCore = open(store).also {
        assertIs<ActivationResult.Activated>(it.importAndActivate(data.resolve("configs/valid-minimal.json").readText()).valueOrNull())
        assertIs<ActivationResult.Activated>(it.userPolicy.change(first).valueOrNull())
    }

    private fun restart(store: Faults, expected: UserPolicy): DPpassCore {
        store.fault = ""
        val after = open(store)
        assertTrue(after.restore().none { it.isError })
        assertNull(store.read(journal).valueOrNull())
        assertEquals(expected, after.userPolicy.current().valueOrNull())
        assertEquals(PolicyBuilder.dns(expected), after.activation.state.activeConfig!!.dns)
        assertEquals(PolicyBuilder.routing(expected), after.activation.state.activeConfig!!.routing)
        return after
    }

    @Test
    fun confirmedPairDeterminesResultAndRollbackTarget() = runBlocking {
        val cases = data.resolve("storage/policy-commit.tsv").readLines().drop(1)
        assertEquals(4, cases.size)
        for ((fault, expected) in cases.map { it.split('\t') }) {
            val store = Faults()
            val core = active(store)
            val before = core.activation.state
            store.fault = fault
            val result = core.userPolicy.change(next)
            if (expected == "old") {
                assertIs<Outcome.Failure>(result, fault)
                assertEquals(before, core.activation.state, fault)
            } else {
                val applied = assertIs<ActivationResult.Activated>(result.valueOrNull(), fault)
                assertTrue(applied.diagnostics.any { it.code == DiagCode.STORAGE_WRITE_FAILED }, fault)
                assertEquals(before.activeConfig, core.activation.state.previousConfig)
            }
            val policy = if (expected == "old") first else next
            assertEquals(policy, core.userPolicy.current().valueOrNull(), fault)
            assertEquals(core.activation.state, restart(store, policy).activation.state, fault)
        }
    }

    @Test
    fun restartReconcilesBothSidesOfPolicyWrite() = runBlocking {
        for (fault in listOf("crash_before", "crash_after")) {
            val store = Faults()
            val core = active(store)
            val before = core.activation.state
            store.fault = fault
            assertFailsWith<AssertionError> { core.userPolicy.change(next) }
            assertNotNull(store.read(journal).valueOrNull())
            assertIs<Outcome.Failure>(open(store).userPolicy.current())
            val after = restart(store, if (fault == "crash_before") first else next)
            if (fault == "crash_before") assertEquals(before, after.activation.state)
            assertIs<ActivationResult.Activated>(after.userPolicy.change(first).valueOrNull())
        }
    }

    @Test
    fun failedUndoNeverPublishesJustActivation() = runBlocking {
        val store = Faults()
        val core = active(store)
        val before = core.activation.state
        store.fault = "block_undo"
        assertIs<Outcome.Failure>(core.userPolicy.change(next))
        assertEquals(before, core.activation.state)
        assertNotNull(store.read(journal).valueOrNull())
        assertIs<Outcome.Failure>(core.userPolicy.current())
        assertEquals(before, restart(store, first).activation.state)
    }

    @Test
    fun readbackFailureInvalidatesCachedPolicyUntilRecovery() = runBlocking {
        val store = Faults()
        val core = active(store)
        store.fault = "readback"
        assertIs<Outcome.Failure>(core.userPolicy.change(next))
        assertIs<Outcome.Failure>(core.userPolicy.current())
        store.fault = ""
        assertTrue(core.restore().none { it.isError })
        assertEquals(next, core.userPolicy.current().valueOrNull())
        assertEquals(core.activation.state, restart(store, next).activation.state)
    }

    @Test
    fun coldChangeRestoresServersBeforeDecidingHowToSave() = runBlocking {
        val store = Faults()
        active(store)
        val cold = open(store)
        assertIs<ActivationResult.Activated>(cold.userPolicy.change(next).valueOrNull())
        assertEquals(cold.activation.state, restart(store, next).activation.state)
    }

    @Test
    fun listEditNeverReplacesUnreadableSettingsWithDefaults() = runBlocking {
        val store = Faults()
        val before = active(store).activation.state
        val cold = open(store)
        store.fault = "unreadable"
        assertIs<Outcome.Failure>(cold.userPolicy.setListsEnabled(false))
        assertEquals(before, restart(store, first).activation.state)
        assertIs<ActivationResult.Activated>(cold.userPolicy.setListsEnabled(false).valueOrNull())
        assertEquals(first.copy(listsEnabled = false), cold.userPolicy.current().valueOrNull())
    }

    @Test
    fun withoutServersStillVerifiesStandaloneSettings() = runBlocking {
        val store = Faults()
        val core = open(store)
        store.fault = "drop_policy"
        assertIs<Outcome.Failure>(core.userPolicy.change(next))
        assertEquals(UserPolicy.DEFAULT, core.userPolicy.current().valueOrNull())
        assertNull(store.read(ActivationStore.KEY).valueOrNull())
        assertNull(store.read(journal).valueOrNull())
    }
}
