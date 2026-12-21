package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Diagnostic
import com.dpsmpx.dppass.diagnostics.Outcome

/**
 * D-130: компилятор и движок — одна пара, включая версию и всю матрицу.
 * Никакого выбора запасного ядра при отказе. Конфигурация чужого ядра
 * не передаётся даже на validate. Платформа по-прежнему владеет TUN.
 */
class BackendBinding(private val compiler: BackendCompiler, private val engine: ProxyEngine) {
    val capabilities: EngineCapabilities get() = compiler.capabilities

    fun check(ir: ConfigIr, plan: CompilePlan): List<Diagnostic> {
        val mismatch = mismatch()
        return if (mismatch == null) CapabilityChecker.check(ir, capabilities, plan) else listOf(mismatch)
    }

    fun compile(ir: ConfigIr, plan: CompilePlan): Outcome<CompiledConfig> {
        mismatch()?.let { return Outcome.failure(it) }
        return when (val result = compiler.compile(ir, plan)) {
            is Outcome.Failure -> result
            is Outcome.Success -> {
                val error = foreign(result.value)
                when {
                    error != null -> Outcome.failure(error)
                    result.value.profileId != plan.profileId -> Outcome.failure(
                        DiagCode.BACKEND_REJECTED_CONFIG, "компилятор вернул другой профиль",
                    )
                    else -> result
                }
            }
        }
    }

    suspend fun validate(config: CompiledConfig): Outcome<Unit> {
        (mismatch() ?: foreign(config))?.let { return Outcome.failure(it) }
        return engine.validate(config)
    }

    suspend fun start(config: CompiledConfig, tun: TunInput?): Outcome<EngineSession> {
        (mismatch() ?: foreign(config))?.let { return Outcome.failure(it) }
        if (tun != null && EngineFeature.TUN_FD !in capabilities.features) {
            return Outcome.failure(DiagCode.CAPABILITY_FEATURE_UNSUPPORTED, "выбранное ядро не принимает fd TUN")
        }
        return engine.start(config, tun)
    }

    private fun mismatch(): Diagnostic? =
        if (compiler.capabilities == engine.capabilities) {
            null
        } else {
            Diagnostic.error(
                DiagCode.BACKEND_REJECTED_CONFIG, "матрица компилятора не совпадает с матрицей выбранного ядра",
            )
        }

    private fun foreign(config: CompiledConfig): Diagnostic? =
        if (config.backendId == capabilities.backendId && config.backendVersion == capabilities.backendVersion) {
            null
        } else {
            Diagnostic.error(DiagCode.BACKEND_REJECTED_CONFIG, "конфигурация предназначена для другого ядра или версии")
        }
}

/** Только явно зарегистрированные пары, без неявного fallback (D-130). */
class BackendRegistry(bindings: List<BackendBinding>) {
    private val byId = bindings.associateBy { it.capabilities.backendId }

    init {
        require(byId.size == bindings.size) { "повтор идентификатора ядра" }
    }

    fun select(id: String): Outcome<BackendBinding> =
        byId[id]?.let { Outcome.Success(it) }
            ?: Outcome.failure(DiagCode.BACKEND_NOT_AVAILABLE, "выбранное ядро не зарегистрировано")
}
