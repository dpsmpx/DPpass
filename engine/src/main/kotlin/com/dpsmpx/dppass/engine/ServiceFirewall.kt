package com.dpsmpx.dppass.engine

import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServicePolicy

/** Narrow, explicit coverage. Not a system firewall or a domain
 * identity guarantee for encrypted/multiplexed traffic. */
enum class ServiceFirewallScope(internal val wire: String) {
    TUN_IP("tun"),
    LOCAL_DESTINATION("local"),
}

/** A session-local revision, not the persisted profile revision. */
class ServiceFirewallUpdate internal constructor(
    val scope: ServiceFirewallScope,
    val expectedRevision: Long,
    val revision: Long,
    val ruleCount: Int,
    private val payload: ByteArray,
) {
    internal fun bytes(): ByteArray = payload.copyOf()
    override fun toString(): String = "ServiceFirewallUpdate($scope, revision=$revision, rules=$ruleCount)"
}

/** Implemented by ordinary Xray sessions and explicit TUN comparison leases.
 * Native gate rejects new covered dispatches and requests cancellation
 * and interruption of registered matching flows. Success is not proof
 * that all underlying OS sockets are closed; root/relay/exclusions
 * and traffic outside the declared scope are not covered. */
interface NewFlowFirewallSession {
    fun applyNewFlowFirewall(update: ServiceFirewallUpdate): Outcome<Unit>

    /** Last acknowledged revision for this exact active session, not a
     * persisted profile revision or an independent OS firewall audit. */
    fun lastConfirmedServiceFirewall(): ServiceFirewallApplied? = null
}

/** Optional start boundary, distinct from an update of an already running session. */
interface ServiceFirewallStarter {
    suspend fun startWithServiceFirewall(
        config: CompiledConfig, tun: TunInput?, initial: ServiceFirewallUpdate,
    ): Outcome<EngineSession>
}

/** No destinations or rule payload in the session status. */
data class ServiceFirewallApplied(
    val scope: ServiceFirewallScope,
    val revision: Long,
    val ruleCount: Int,
)

object ServiceFirewallCompiler {
    const val MAX_BYTES = 2 * 1024 * 1024

    fun compile(
        profile: AdaptiveConnectionProfile,
        scope: ServiceFirewallScope,
        expectedRevision: Long,
        revision: Long,
    ): Outcome<ServiceFirewallUpdate> {
        if (expectedRevision < 0 || revision <= expectedRevision) return invalid()
        return try {
            ServicePolicy.compile(profile)
            val rules = profile.groups.filter { it.access == ServiceAccess.BLOCK }.flatMap { it.selectors }
            val lines = rules.map { rule ->
                val c = rule.conditions
                // Dispatcher admission has no reliable UID or sniffed name.
                // A local explicit domain and a literal IP cannot be
                // simultaneous evidence for this destination.
                require(c.apps.isEmpty() && c.geoSites.isEmpty() && c.geoIps.isEmpty() && c.networks.isEmpty())
                require(c.domains.isEmpty() || scope == ServiceFirewallScope.LOCAL_DESTINATION)
                require(c.domains.isEmpty() || c.ipCidrs.isEmpty())
                require(c.domains.isNotEmpty() || c.ipCidrs.isNotEmpty())
                fun field(values: List<String>): String {
                    require(values.size <= ServicePolicy.MAX_VALUES && values.toSet().size == values.size)
                    require(values.none { it.isEmpty() || it.any { ch -> ch == ',' || ch == '\t' || ch == '\r' || ch == '\n' } })
                    return if (values.isEmpty()) "-" else values.joinToString(",")
                }
                listOf(
                    field(
                        c.domains.map {
                            when (it) {
                                is DomainMatcher.Full -> "f:" + it.name
                                is DomainMatcher.Suffix -> "s:" + it.suffix
                                is DomainMatcher.Keyword -> error("unsupported")
                            }
                        },
                    ),
                    field(c.ipCidrs.map { it.toString() }),
                    field(c.protocols.map { it.name.lowercase() }.sorted()),
                    field(c.ports.map { it.toString() }),
                ).joinToString("\t")
            }
            val header = "v1\t$expectedRevision\t$revision\t${scope.wire}"
            val bytes = (listOf(header) + lines).joinToString("\n").encodeToByteArray()
            require(bytes.size <= MAX_BYTES)
            Outcome.Success(ServiceFirewallUpdate(scope, expectedRevision, revision, rules.size, bytes))
        } catch (_: Exception) {
            invalid()
        }
    }

    private fun invalid(): Outcome.Failure = Outcome.failure(
        DiagCode.BACKEND_REJECTED_CONFIG,
        "правила фаервола не поддерживаются выбранной областью исполнения",
    )
}
