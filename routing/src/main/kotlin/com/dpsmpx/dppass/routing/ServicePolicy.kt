package com.dpsmpx.dppass.routing

import com.dpsmpx.dppass.core.DisplayName
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.Ids
import com.dpsmpx.dppass.core.IpAddress

/** B3 domain model. No implicit routing or kernel policy changes. */
enum class ServiceKind {
    GAMES,
    STREAMING,
    CHAT_CALLS,
    SERVERS,
    DOWNLOADS,
    BROWSING,
    UPDATES,
    CUSTOM,
    UNKNOWN,
}

enum class ServiceAccess { KEEP_BASE_POLICY, BLOCK }
enum class ServiceStrategy { OFF, BALANCED, LOW_LATENCY, STABLE_TRANSFER, AVAILABILITY }
enum class ClassificationConfidence { UNKNOWN, WEAK, EXPLICIT_ENDPOINT, CONFIRMED_SELECTOR, AMBIGUOUS }

/**
 * Explicit rules only. Conditions use the existing routing AND/OR semantics.
 * IP rules are user-authored address rules, never inferred from domain-to-IP
 * observations. No geo or keyword selectors in this first policy contract.
 */
data class ServiceSelector(val id: String, val conditions: Conditions)

data class ServiceGroup(
    val id: String,
    val name: String,
    val kind: ServiceKind,
    val access: ServiceAccess = ServiceAccess.KEEP_BASE_POLICY,
    val strategy: ServiceStrategy = ServiceStrategy.OFF,
    val priority: Int = 0,
    val selectors: List<ServiceSelector> = emptyList(),
)

data class AdaptiveConnectionProfile(
    val id: String,
    val name: String,
    val groups: List<ServiceGroup>,
    val observationWindowMillis: Long = 7L * 24 * 60 * 60 * 1000,
) {
    companion object {
        /** Empty selectors are intentional: no guessed service catalogue. */
        fun defaults(id: String = "default", name: String = "Default"): AdaptiveConnectionProfile =
            AdaptiveConnectionProfile(
                id, name,
                ServiceKind.entries.map {
                    ServiceGroup(it.name.lowercase().replace('_', '-'), it.name, it)
                },
            )
    }
}

/**
 * Distinguish reliable evidence from hints. A domain tied to this flow
 * (explicit destination or actually observed name) is not inferred from
 * a shared IP/DNS cache. UID attribution must belong to this flow, not
 * to a guessed process. Unverified values are not consulted.
 */
enum class DomainEvidence { NONE, FLOW_NAME, DNS_HINT }
enum class AppEvidence { NONE, FLOW_OWNER, HEURISTIC }

data class ServiceObservation(
    val query: RouteQuery,
    val domainEvidence: DomainEvidence = DomainEvidence.NONE,
    val appEvidence: AppEvidence = AppEvidence.NONE,
) {
    internal fun trustedQuery(): RouteQuery = query.copy(
        domain = query.domain?.takeIf { domainEvidence == DomainEvidence.FLOW_NAME }?.let(Host::normalizeDomain),
        packageName = query.packageName?.takeIf {
            appEvidence == AppEvidence.FLOW_OWNER && RoutingValidator.isValidPackage(it)
        },
        resolvedIp = null,
    )

    // No names, IPs or application IDs in default diagnostic string.
    override fun toString(): String = "ServiceObservation(domainEvidence=$domainEvidence, appEvidence=$appEvidence)"
}

enum class ServiceDecisionReason { EXPLICIT_BLOCK, BASE_POLICY, CLASSIFIED, AMBIGUOUS, NO_RELIABLE_MATCH }

data class ServiceDecision(
    val profileId: String,
    val matchedGroups: List<String>,
    val matchedSelectors: List<String>,
    val selectedGroup: String?,
    val access: ServiceAccess,
    val strategy: ServiceStrategy,
    val priority: Int,
    val confidence: ClassificationConfidence,
    val reason: ServiceDecisionReason,
)

/**
 * Immutable compiled snapshot. A block never depends on guessed names,
 * learned proposals, adaptation toggle or priority. KEEP_BASE_POLICY
 * never grants access that the existing routing policy denies.
 * A port/protocol-only match is weak evidence: useful for classification
 * display, not a basis for a group block. Unknown traffic keeps base policy.
 */
class ServicePolicy private constructor(
    private val profile: AdaptiveConnectionProfile,
    private val compiled: List<Compiled>,
) {
    private data class Compiled(val group: ServiceGroup, val selector: ServiceSelector, val evaluator: RouteEvaluator)

    fun decide(observation: ServiceObservation): ServiceDecision {
        val q = observation.trustedQuery()
        val matches = compiled.filter { it.evaluator.decide(q).ruleId != null }
        val groups = matches.map { it.group }.distinctBy { it.id }
            .sortedWith(compareByDescending<ServiceGroup> { it.priority }.thenBy { it.id })
        val strong = matches.filter { identity(it.selector.conditions) }
        val blockers = strong.filter { it.group.access == ServiceAccess.BLOCK }
        val groupIds = groups.map { it.id }
        val selectorIds = matches.map { it.selector.id }.sorted()
        if (blockers.isNotEmpty()) {
            return ServiceDecision(
                profile.id, groupIds, selectorIds, null, ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, ClassificationConfidence.CONFIRMED_SELECTOR, ServiceDecisionReason.EXPLICIT_BLOCK,
            )
        }
        val confidentGroups = strong.map { it.group }.distinctBy { it.id }
            .sortedWith(compareByDescending<ServiceGroup> { it.priority }.thenBy { it.id })
        val best = confidentGroups.firstOrNull()
        if (best == null) {
            return ServiceDecision(
                profile.id, groupIds, selectorIds, null, ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.OFF, 0,
                if (matches.isEmpty()) ClassificationConfidence.UNKNOWN else ClassificationConfidence.WEAK,
                ServiceDecisionReason.NO_RELIABLE_MATCH,
            )
        }
        if (confidentGroups.count { it.priority == best.priority } > 1) {
            return ServiceDecision(
                profile.id, groupIds, selectorIds, null, ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.OFF, 0, ClassificationConfidence.AMBIGUOUS, ServiceDecisionReason.AMBIGUOUS,
            )
        }
        val confidence = if (strong.any {
                it.group.id == best.id && (it.selector.conditions.domains.isNotEmpty() || it.selector.conditions.apps.isNotEmpty())
            }
        ) {
            ClassificationConfidence.CONFIRMED_SELECTOR
        } else {
            ClassificationConfidence.EXPLICIT_ENDPOINT
        }
        return ServiceDecision(
            profile.id, groupIds, selectorIds, best.id, ServiceAccess.KEEP_BASE_POLICY,
            best.strategy, best.priority, confidence, ServiceDecisionReason.CLASSIFIED,
        )
    }

    companion object {
        const val MAX_GROUPS = 32
        const val MAX_SELECTORS = 256
        const val MAX_VALUES = 32
        const val MAX_WINDOW_MILLIS = 30L * 24 * 60 * 60 * 1000

        /** Reject invalid policies as a whole; no silent dropping of selectors. */
        fun compile(input: AdaptiveConnectionProfile): ServicePolicy {
            require(Ids.isValid(input.id) && validName(input.name))
            require(input.groups.size in 1..MAX_GROUPS && input.observationWindowMillis in 60_000..MAX_WINDOW_MILLIS)
            require(input.groups.map { it.id }.toSet().size == input.groups.size)
            require(input.groups.sumOf { it.selectors.size.toLong() } <= MAX_SELECTORS)
            require(input.groups.flatMap { it.selectors }.map { it.id }.toSet().size == input.groups.sumOf { it.selectors.size })
            val snapshot = input.copy(
                groups = input.groups.map { group ->
                    require(Ids.isValid(group.id) && validName(group.name) && group.priority in 0..100)
                    require(
                        group.kind != ServiceKind.UNKNOWN ||
                            (group.selectors.isEmpty() && group.access == ServiceAccess.KEEP_BASE_POLICY && group.strategy == ServiceStrategy.OFF),
                    )
                    group.copy(
                        selectors = group.selectors.map { selector ->
                            require(Ids.isValid(selector.id))
                            val c = selector.conditions
                            require(!c.isEmpty && c.geoSites.isEmpty() && c.geoIps.isEmpty() && c.networks.isEmpty())
                            require(listOf(c.domains.size, c.ipCidrs.size, c.apps.size, c.ports.size).all { it <= MAX_VALUES })
                            require(
                                c.domains.all {
                                    when (it) {
                                        is DomainMatcher.Full -> validDomain(it.name)
                                        is DomainMatcher.Suffix -> validDomain(it.suffix) && '.' in it.suffix
                                        is DomainMatcher.Keyword -> false
                                    }
                                },
                            )
                            require(c.apps.all(RoutingValidator::isValidPackage))
                            require(c.ipCidrs.none { it.prefix == 0 })
                            // A broad port-only blocking rule would affect unrelated
                            // services. Require an explicit destination or owner.
                            require(group.access != ServiceAccess.BLOCK || identity(c))
                            selector.copy(
                                conditions = c.copy(
                                    domains = c.domains.toList(), ipCidrs = c.ipCidrs.toList(),
                                    apps = c.apps.toList(), ports = c.ports.toList(), protocols = c.protocols.toSet(),
                                    geoSites = emptyList(), geoIps = emptyList(), networks = emptySet(),
                                ),
                            )
                        },
                    )
                },
            )
            val compiled = snapshot.groups.flatMap { group ->
                group.selectors.map { selector ->
                    val rule = Rule(com.dpsmpx.dppass.core.RuleId(selector.id), selector.conditions, RouteAction.BLOCK)
                    Compiled(group, selector, RouteEvaluator(RoutingPolicy(listOf(rule), RouteAction.DIRECT)))
                }
            }
            return ServicePolicy(snapshot, compiled)
        }

        private fun validName(name: String): Boolean = name.length in 1..80 && name.isNotBlank() && DisplayName.safe(name)
        private fun validDomain(name: String): Boolean = Host.normalizeDomain(name) == name && IpAddress.parse(name) == null
        private fun identity(c: Conditions): Boolean = c.domains.isNotEmpty() || c.apps.isNotEmpty() || c.ipCidrs.isNotEmpty()
    }
}
