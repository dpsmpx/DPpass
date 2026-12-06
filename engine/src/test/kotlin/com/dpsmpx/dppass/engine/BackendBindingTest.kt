package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.engine.mock.MockBackend
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class BackendBindingTest {
    private val ir = ConfigLoader().load(
        File(System.getProperty("dppass.repoRoot"), "tests/data/configs/valid-minimal.json").readText(),
    ).valueOrNull()!!.ir
    private val plan = CompilePlan(ir.profiles.first().id, false)

    @Test
    fun exactPairCompilesValidatesAndStarts() = runBlocking {
        val engine = MockProxyEngine()
        val binding = BackendBinding(MockBackendCompiler(), engine)
        val registry = BackendRegistry(listOf(binding))
        val selected = registry.select(MockBackend.FULL.backendId).valueOrNull()!!
        assertTrue(selected.check(ir, plan).none { it.isError })
        val compiled = selected.compile(ir, plan).valueOrNull()!!
        assertTrue(selected.validate(compiled).isSuccess)
        val session = selected.start(compiled, null).valueOrNull()!!
        assertEquals(EngineState.RUNNING, session.state())
        session.stop()
        assertEquals(EngineState.STOPPED, session.state())
    }

    @Test
    fun mismatchAndForeignVersionNeverReachEngine() = runBlocking {
        val engine = MockProxyEngine()
        val compiler = MockBackendCompiler()
        val compiled = compiler.compile(ir, plan).valueOrNull()!!
        val foreign = CompiledConfig(compiled.backendId, "other", compiled.profileId, compiled.payloadForEngine(), compiled.checksum)
        val binding = BackendBinding(compiler, engine)
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, binding.validate(foreign).errors.single().code)
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, binding.start(foreign, null).errors.single().code)
        val differentCaps = MockBackend.FULL.copy(features = emptySet())
        val mismatched = BackendBinding(compiler, MockProxyEngine(differentCaps))
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, mismatched.check(ir, plan).single().code)
        assertEquals(DiagCode.BACKEND_REJECTED_CONFIG, mismatched.compile(ir, plan).errors.single().code)
        assertTrue(engine.startedProfiles.isEmpty())
    }

    @Test
    fun missingBackendDoesNotFallbackAndDuplicatesAreRejected() {
        val pair = BackendBinding(MockBackendCompiler(), MockProxyEngine())
        assertEquals(DiagCode.BACKEND_NOT_AVAILABLE, BackendRegistry(listOf(pair)).select("v2fly").errors.single().code)
        assertFailsWith<IllegalArgumentException> { BackendRegistry(listOf(pair, pair)) }
    }
}
