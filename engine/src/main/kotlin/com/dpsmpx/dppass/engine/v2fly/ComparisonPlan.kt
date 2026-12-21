package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.routing.DnsPolicy

/** Explicit user choice in the isolated comparison APK. Never derived from a subscription. */
enum class ComparisonEngine(val label: String) { XRAY("Xray"), V2FLY("V2Fly") }

/** Validate the common comparison profile before taking over the device TUN. */
class ComparisonPlan private constructor(internal val config: V2FlyCandidateConfig, internal val dns: DnsPolicy) {
    companion object {
        fun prepare(ir: ConfigIr, plan: CompilePlan): Outcome<ComparisonPlan> {
            if (!plan.withTun) return Outcome.failure(DiagCode.BACKEND_REJECTED_CONFIG, "для сравнения движков требуется TUN")
            return when (val compiled = V2FlyCandidateCompiler().compile(ir, plan)) {
                is Outcome.Failure -> compiled
                is Outcome.Success -> Outcome.Success(ComparisonPlan(compiled.value, ir.dns), compiled.diagnostics)
            }
        }
    }
}
