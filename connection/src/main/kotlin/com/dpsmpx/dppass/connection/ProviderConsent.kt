package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.subscriptions.RoutingBinding
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionsState

/** D-213. Снимки берутся под замком подписок. Только загрузка для привязки выходит из него. */
internal class ProviderConsent(
    val book: SubscriptionsState,
    val active: ActivationState,
    val previous: Subscription,
    val next: Subscription,
) {
    val applied: Boolean = book.activeId == next.id &&
        active.active?.source?.substringBefore('#') == "subscription:${next.id}"

    fun updatedBook(): SubscriptionsState = book.copy(items = book.items.map { if (it.id == next.id) next else it })

    /**
     * Списки или отвязка меняют только применённую конфигурацию и книгу.
     * Записывать settings/policy повторно нельзя: пользователь не менял свою политику.
     */
    suspend fun reapply(core: DPpassCore, storage: SubscriptionBook, updated: SubscriptionsState): Outcome<ActivationResult> {
        val record = active.active
        val config = active.activeConfig
        if (record == null || config == null || config.profiles.isEmpty()) {
            return Outcome.failure(DiagCode.ACTIVATION_REJECTED, "нет активной конфигурации подписки")
        }
        val policy = when (val current = core.userPolicy.current()) {
            is Outcome.Failure -> return current
            is Outcome.Success -> current.value
        }
        val problems = PolicyBuilder.validate(policy)
        if (problems.any { it.isError }) return Outcome.Failure(problems)
        val lists = core.providerListsOf(next)
        val ir = if (next.binding == RoutingBinding.PROVIDER_ROUTING && next.providerPolicyOffered) {
            ProviderPolicy.relayer(config, policy, lists)
        } else {
            PolicyBuilder.apply(config, policy, lists)
        }
        val bytes = storage.encode(updated)
        val result = try {
            core.activation.activate(
                ir, record.source, record.sourceChecksum, expectedState = active,
                relatedBookBytes = bytes, relatedCommit = { storage.saveRelated(bytes) },
            )
        } finally {
            bytes.fill(0)
        }
        core.logActivation(result)
        if (result is ActivationResult.Rejected && result.record.failedStep == ActivationStep.COMMIT) {
            return Outcome.Failure(result.diagnostics)
        }
        return Outcome.Success(result)
    }
}
