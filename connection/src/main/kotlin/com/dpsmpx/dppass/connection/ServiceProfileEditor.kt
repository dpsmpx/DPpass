package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Host
import com.dpsmpx.dppass.core.IpAddress
import com.dpsmpx.dppass.core.PortRange
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.AppEvidence
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.RoutingValidator
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceDecision
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServicePolicy
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.routing.TransportProtocol
import java.util.UUID

/** Shared Android/Desktop editor. Every edit uses the reviewed revision;
 * saved BLOCK is only intent until an enforcement backend is attached. */
class ServiceProfileEditor(private val service: ServiceProfiles) {
    fun select(s: ServiceProfileState, id: String) = service.replace(s.revision, id, s.profiles, s.learningEnabled)

    fun learning(s: ServiceProfileState, on: Boolean) = service.replace(s.revision, s.activeId, s.profiles, on)

    /** Separate opt-in for ordinary subscription connections. */
    fun firewall(s: ServiceProfileState, on: Boolean) =
        service.replace(s.revision, s.activeId, s.profiles, s.learningEnabled, firewallEnabled = on)

    /** Separate opt-in: prepare eligible alternatives on next local connect. */
    fun alternatives(s: ServiceProfileState, on: Boolean) =
        service.replace(s.revision, s.activeId, s.profiles, s.learningEnabled, alternativeProbesEnabled = on)

    /** Separate opt-in to bounded network probes and automatic temporary routes. */
    fun automatic(s: ServiceProfileState, on: Boolean) =
        service.replace(s.revision, s.activeId, s.profiles, s.learningEnabled, automaticAdaptationEnabled = on)

    fun create(s: ServiceProfileState, name: String): Outcome<ServiceProfileState> = create(s, name, select = true)

    /** Prepare a new profile without switching the currently selected policy. */
    fun create(s: ServiceProfileState, name: String, select: Boolean): Outcome<ServiceProfileState> {
        if (s.profiles.size >= ServiceProfileCodec.MAX_PROFILES) {
            return Outcome.failure(DiagCode.LIMIT_EXCEEDED, "превышен предел профилей")
        }
        val p = AdaptiveConnectionProfile.defaults(id("p"), name.trim())
        return service.replace(s.revision, if (select) p.id else s.activeId, s.profiles + p, s.learningEnabled)
    }

    /** Copy authored policy only. Group and rule IDs are scoped to a profile.
     * Keep the original selected; the ordinary revision gate resets observations
     * and automatic adaptation consent rather than transferring learned state. */
    fun duplicate(s: ServiceProfileState, name: String): Outcome<ServiceProfileState> = duplicate(s, s.activeId, name)

    fun duplicate(s: ServiceProfileState, sourceId: String, name: String): Outcome<ServiceProfileState> {
        val source = s.profiles.singleOrNull { it.id == sourceId } ?: return bad()
        if (s.profiles.size >= ServiceProfileCodec.MAX_PROFILES) {
            return Outcome.failure(DiagCode.LIMIT_EXCEEDED, "превышен предел профилей")
        }
        val copy = source.copy(id = id("p"), name = name.trim())
        return service.replace(s.revision, s.activeId, s.profiles + copy, s.learningEnabled)
    }

    fun rename(s: ServiceProfileState, name: String): Outcome<ServiceProfileState> = rename(s, s.activeId, name)

    fun rename(s: ServiceProfileState, profileId: String, name: String): Outcome<ServiceProfileState> {
        if (s.profiles.none { it.id == profileId }) return bad()
        val profiles = s.profiles.map { if (it.id == profileId) it.copy(name = name.trim()) else it }
        return service.replace(s.revision, s.activeId, profiles, s.learningEnabled)
    }

    fun remove(s: ServiceProfileState): Outcome<ServiceProfileState> {
        val remaining = s.profiles.filterNot { it.id == s.activeId }
        val next = remaining.firstOrNull() ?: return bad()
        return service.replace(s.revision, next.id, remaining, s.learningEnabled)
    }

    /** Delete only an explicitly chosen inactive profile; never select another. */
    fun removeInactive(s: ServiceProfileState, profileId: String): Outcome<ServiceProfileState> {
        if (profileId == s.activeId || s.profiles.none { it.id == profileId }) return bad()
        return service.replace(s.revision, s.activeId, s.profiles.filterNot { it.id == profileId }, s.learningEnabled)
    }

    /** The observation retention window is authored policy, not a probe interval. */
    fun observationWindow(s: ServiceProfileState, millis: Long): Outcome<ServiceProfileState> =
        observationWindow(s, s.activeId, millis)

    fun observationWindow(s: ServiceProfileState, profileId: String, millis: Long): Outcome<ServiceProfileState> {
        if (millis !in 60_000L..ServicePolicy.MAX_WINDOW_MILLIS) return bad()
        return update(s, profileId) { it.copy(observationWindowMillis = millis) }
    }

    fun addGroup(s: ServiceProfileState, name: String): Outcome<ServiceProfileState> = addGroup(s, s.activeId, name)

    fun addGroup(s: ServiceProfileState, profileId: String, name: String): Outcome<ServiceProfileState> = update(s, profileId) {
        it.copy(groups = it.groups + ServiceGroup(id("g"), name.trim(), ServiceKind.CUSTOM))
    }

    /** Copy an authored group only to another profile with room for its rules. */
    fun copyGroupTargets(s: ServiceProfileState, groupId: String): List<AdaptiveConnectionProfile> =
        copyGroupTargets(s, s.activeId, groupId)

    fun copyGroupTargets(s: ServiceProfileState, sourceId: String, groupId: String): List<AdaptiveConnectionProfile> {
        val source = s.profiles.singleOrNull { it.id == sourceId } ?: return emptyList()
        val group = source.groups.singleOrNull { it.id == groupId && it.kind != ServiceKind.UNKNOWN } ?: return emptyList()
        return s.profiles.filter { target ->
            target.id != sourceId && target.id != s.activeId && target.groups.size < ServicePolicy.MAX_GROUPS &&
                target.groups.sumOf { it.selectors.size } + group.selectors.size <= ServicePolicy.MAX_SELECTORS
        }
    }

    /** Preserve access, strategy and priority; allocate independent group/rule identities. */
    fun copyGroup(s: ServiceProfileState, groupId: String, targetId: String, name: String): Outcome<ServiceProfileState> =
        copyGroup(s, s.activeId, groupId, targetId, name)

    fun copyGroupSources(s: ServiceProfileState): List<AdaptiveConnectionProfile> =
        s.profiles.filter { p -> p.groups.any { copyGroupTargets(s, p.id, it.id).isNotEmpty() } }

    fun copyGroup(
        s: ServiceProfileState, sourceId: String, groupId: String, targetId: String, name: String,
    ): Outcome<ServiceProfileState> {
        val group = s.profiles.singleOrNull { it.id == sourceId }?.groups?.singleOrNull { it.id == groupId } ?: return bad()
        val target = copyGroupTargets(s, sourceId, groupId).singleOrNull { it.id == targetId } ?: return bad()
        val copy = group.copy(
            id = id("g"), name = name.trim(), kind = ServiceKind.CUSTOM,
            selectors = group.selectors.map { it.copy(id = id("s")) },
        )
        val profiles = s.profiles.map { if (it.id == target.id) target.copy(groups = target.groups + copy) else it }
        return service.replace(s.revision, s.activeId, profiles, s.learningEnabled)
    }

    fun removeGroup(s: ServiceProfileState, groupId: String): Outcome<ServiceProfileState> = removeGroup(s, s.activeId, groupId)

    fun removeGroup(s: ServiceProfileState, profileId: String, groupId: String): Outcome<ServiceProfileState> {
        val group = s.profiles.singleOrNull { it.id == profileId }?.groups?.singleOrNull { it.id == groupId } ?: return bad()
        if (group.kind != ServiceKind.CUSTOM) return bad()
        return update(s, profileId) { p -> p.copy(groups = p.groups.filterNot { it.id == groupId }) }
    }

    fun editGroup(
        s: ServiceProfileState, groupId: String, name: String, access: ServiceAccess,
        strategy: ServiceStrategy, priority: Int, rules: String,
    ): Outcome<ServiceProfileState> = editGroup(s, s.activeId, groupId, name, access, strategy, priority, rules)

    fun editGroup(
        s: ServiceProfileState, profileId: String, groupId: String, name: String, access: ServiceAccess,
        strategy: ServiceStrategy, priority: Int, rules: String,
    ): Outcome<ServiceProfileState> {
        val group = s.profiles.singleOrNull { it.id == profileId }?.groups?.singleOrNull { it.id == groupId } ?: return bad()
        if (group.kind == ServiceKind.UNKNOWN) return bad()
        val selectors = ServiceSelectorText.parse(rules, group.selectors) ?: return bad()
        val changed = group.copy(name = name.trim(), access = access, strategy = strategy, priority = priority, selectors = selectors)
        return update(s, profileId) { p -> p.copy(groups = p.groups.map { if (it.id == groupId) changed else it }) }
    }

    /** One atomic edit; selected rules retain IDs, access, strategy and priority. */
    fun splitGroup(s: ServiceProfileState, groupId: String, selectorIds: Set<String>, name: String): Outcome<ServiceProfileState> =
        splitGroup(s, s.activeId, groupId, selectorIds, name)

    fun splitGroup(
        s: ServiceProfileState, profileId: String, groupId: String, selectorIds: Set<String>, name: String,
    ): Outcome<ServiceProfileState> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return bad()
        val group = p.groups.singleOrNull { it.id == groupId } ?: return bad()
        if (group.kind == ServiceKind.UNKNOWN || p.groups.size >= ServicePolicy.MAX_GROUPS ||
            selectorIds.isEmpty() || selectorIds.size >= group.selectors.size ||
            !group.selectors.map { it.id }.containsAll(selectorIds)
        ) {
            return bad()
        }
        val moved = group.selectors.filter { it.id in selectorIds }
        val remaining = group.copy(selectors = group.selectors.filterNot { it.id in selectorIds })
        val child = group.copy(id = id("g"), name = name.trim(), kind = ServiceKind.CUSTOM, selectors = moved)
        return update(s, profileId) { it.copy(groups = it.groups.map { g -> if (g.id == groupId) remaining else g } + child) }
    }

    /** Only custom groups may disappear; never implicitly change a selector's policy. */
    fun mergeTargets(s: ServiceProfileState, sourceId: String): List<ServiceGroup> =
        mergeTargets(s, s.activeId, sourceId)

    fun mergeTargets(
        s: ServiceProfileState, profileId: String, sourceId: String,
    ): List<ServiceGroup> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return emptyList()
        val source = p.groups.singleOrNull { it.id == sourceId && it.kind == ServiceKind.CUSTOM } ?: return emptyList()
        return p.groups.filter { target ->
            target.id != source.id && target.kind != ServiceKind.UNKNOWN &&
                target.access == source.access && target.strategy == source.strategy && target.priority == source.priority &&
                target.selectors.none { t -> source.selectors.any { it.conditions == t.conditions } }
        }
    }

    fun mergeGroups(s: ServiceProfileState, sourceId: String, targetId: String): Outcome<ServiceProfileState> =
        mergeGroups(s, s.activeId, sourceId, targetId)

    fun mergeGroups(
        s: ServiceProfileState, profileId: String, sourceId: String, targetId: String,
    ): Outcome<ServiceProfileState> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return bad()
        val source = p.groups.singleOrNull { it.id == sourceId } ?: return bad()
        val target = mergeTargets(s, profileId, sourceId).singleOrNull { it.id == targetId } ?: return bad()
        return update(s, profileId) {
            it.copy(
                groups = it.groups.filterNot { g -> g.id == sourceId }.map { g ->
                    if (g.id == targetId) target.copy(selectors = target.selectors + source.selectors) else g
                },
            )
        }
    }

    /** Destination may change strategy/priority, never the explicit access setting. */
    fun moveTargets(s: ServiceProfileState, sourceId: String, selectorIds: Set<String>): List<ServiceGroup> =
        moveTargets(s, s.activeId, sourceId, selectorIds)

    fun moveTargets(
        s: ServiceProfileState, profileId: String, sourceId: String, selectorIds: Set<String>,
    ): List<ServiceGroup> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return emptyList()
        val source = p.groups.singleOrNull { it.id == sourceId && it.kind != ServiceKind.UNKNOWN } ?: return emptyList()
        if (selectorIds.isEmpty() || !source.selectors.map { it.id }.containsAll(selectorIds)) return emptyList()
        val moving = source.selectors.filter { it.id in selectorIds }
        return p.groups.filter { target ->
            target.id != source.id && target.kind != ServiceKind.UNKNOWN && target.access == source.access &&
                target.selectors.none { t -> moving.any { it.conditions == t.conditions } }
        }
    }

    /** Source group remains even if empty; selected rule IDs are retained. */
    fun moveSelectors(s: ServiceProfileState, sourceId: String, targetId: String, selectorIds: Set<String>): Outcome<ServiceProfileState> =
        moveSelectors(s, s.activeId, sourceId, targetId, selectorIds)

    fun moveSelectors(
        s: ServiceProfileState, profileId: String, sourceId: String, targetId: String, selectorIds: Set<String>,
    ): Outcome<ServiceProfileState> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return bad()
        val source = p.groups.singleOrNull { it.id == sourceId } ?: return bad()
        val target = moveTargets(s, profileId, sourceId, selectorIds).singleOrNull { it.id == targetId } ?: return bad()
        return update(s, profileId) {
            it.copy(
                groups = it.groups.map { g ->
                    when (g.id) {
                        source.id -> source.copy(selectors = source.selectors.filterNot { it.id in selectorIds })
                        target.id -> target.copy(selectors = target.selectors + source.selectors.filter { it.id in selectorIds })
                        else -> g
                    }
                },
            )
        }
    }

    /** Explicit removal of a selector, not an exemption from other matching rules. */
    fun removeSelector(s: ServiceProfileState, groupId: String, selectorId: String): Outcome<ServiceProfileState> =
        removeSelector(s, s.activeId, groupId, selectorId)

    fun removeSelector(
        s: ServiceProfileState, profileId: String, groupId: String, selectorId: String,
    ): Outcome<ServiceProfileState> {
        val group = s.profiles.singleOrNull { it.id == profileId }?.groups?.singleOrNull { it.id == groupId && it.kind != ServiceKind.UNKNOWN } ?: return bad()
        if (group.selectors.none { it.id == selectorId }) return bad()
        return update(s, profileId) {
            it.copy(
                groups = it.groups.map { g ->
                    if (g.id == groupId) g.copy(selectors = g.selectors.filterNot { rule -> rule.id == selectorId }) else g
                },
            )
        }
    }

    /** Explicit single-service override using ordinary group priority, never an access grant. */
    fun individualRules(s: ServiceProfileState, groupId: String): List<ServiceSelector> =
        individualRules(s, s.activeId, groupId)

    fun individualRules(s: ServiceProfileState, profileId: String, groupId: String): List<ServiceSelector> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return emptyList()
        if (p.groups.size >= ServicePolicy.MAX_GROUPS) return emptyList()
        val g = p.groups.singleOrNull {
            it.id == groupId && it.kind != ServiceKind.UNKNOWN &&
                it.access == ServiceAccess.KEEP_BASE_POLICY
        } ?: return emptyList()
        return g.selectors.filter { rule ->
            val c = rule.conditions
            // A single exact domain or app, not an entire suffix, address range or shared port.
            c.ipCidrs.isEmpty() && (
                (c.domains.size == 1 && c.domains.single() is DomainMatcher.Full && c.apps.isEmpty()) ||
                    (c.domains.isEmpty() && c.apps.size == 1)
                )
        }
    }

    /** Move to a dedicated top-priority group; equal-priority overlap remains ambiguous. */
    fun individualStrategy(
        s: ServiceProfileState, groupId: String, selectorId: String, name: String,
        strategy: ServiceStrategy,
    ): Outcome<ServiceProfileState> = individualStrategy(s, s.activeId, groupId, selectorId, name, strategy)

    fun individualStrategy(
        s: ServiceProfileState, profileId: String, groupId: String, selectorId: String, name: String,
        strategy: ServiceStrategy,
    ): Outcome<ServiceProfileState> {
        val rule = individualRules(s, profileId, groupId).singleOrNull { it.id == selectorId } ?: return bad()
        val child = ServiceGroup(
            id("g"), name.trim(), ServiceKind.CUSTOM, ServiceAccess.KEEP_BASE_POLICY,
            strategy, 100, listOf(rule),
        )
        return update(s, profileId) { p ->
            p.copy(
                groups = p.groups.map { g ->
                    if (g.id == groupId) g.copy(selectors = g.selectors.filterNot { it.id == selectorId }) else g
                } + child,
            )
        }
    }

    /** Pure simulation of the reviewed saved snapshot, not an actual flow or probe. */
    fun preview(s: ServiceProfileState, text: String): ServiceClassificationPreview? = preview(s, s.activeId, text)

    /** Inspect any authored profile without selecting it or changing the saved revision. */
    fun preview(s: ServiceProfileState, profileId: String, text: String): ServiceClassificationPreview? {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return null
        val observation = ServicePreviewQuery.parse(text) ?: return null
        return previewProfile(s.revision, p, observation)
    }

    /** Compare one hypothetical flow in every saved profile, in saved order. */
    fun previewAll(s: ServiceProfileState, text: String): List<ServiceClassificationPreview>? {
        if (s.profiles.size !in 1..ServiceProfileCodec.MAX_PROFILES) return null
        val observation = ServicePreviewQuery.parse(text) ?: return null
        return s.profiles.map { previewProfile(s.revision, it, observation) }
    }

    private fun previewProfile(revision: Long, p: AdaptiveConnectionProfile, observation: ServiceObservation): ServiceClassificationPreview {
        val decision = ServicePolicy.compile(p).decide(observation)
        val groups = decision.matchedGroups.mapNotNull { id ->
            p.groups.singleOrNull { it.id == id }?.let { g ->
                g.copy(selectors = g.selectors.filter { it.id in decision.matchedSelectors })
            }
        }
        return ServiceClassificationPreview(revision, decision, groups)
    }

    fun active(s: ServiceProfileState): AdaptiveConnectionProfile? = s.profiles.singleOrNull { it.id == s.activeId }

    private fun update(s: ServiceProfileState, change: (AdaptiveConnectionProfile) -> AdaptiveConnectionProfile): Outcome<ServiceProfileState> =
        update(s, s.activeId, change)

    private fun update(
        s: ServiceProfileState, profileId: String, change: (AdaptiveConnectionProfile) -> AdaptiveConnectionProfile,
    ): Outcome<ServiceProfileState> {
        val p = s.profiles.singleOrNull { it.id == profileId } ?: return bad()
        return service.replace(s.revision, s.activeId, s.profiles.map { if (it.id == p.id) change(p) else it }, s.learningEnabled)
    }

    private fun bad(): Outcome.Failure = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "недопустимая правка профиля или селекторов")
    private fun id(prefix: String) = "$prefix-${UUID.randomUUID()}"
}

/** No host, app or address from a real connection is read or retained. */
data class ServiceClassificationPreview(val revision: Long, val decision: ServiceDecision, val groups: List<ServiceGroup>)

object ServicePreviewQuery {
    /** Each supplied field is one hypothetical known value; omitted fields stay unknown. */
    fun parse(text: String): ServiceObservation? = try {
        require(text.length in 1..1024)
        val fields = LinkedHashMap<String, String>()
        for (part in text.split(';')) {
            val pair = part.split('=', limit = 2)
            require(pair.size == 2)
            val key = pair[0].trim()
            val value = pair[1].trim()
            require(key in setOf("domain", "ip", "app", "port", "protocol") && key !in fields && value.isNotEmpty())
            fields[key] = value
        }
        val domain = fields["domain"]?.let { checkNotNull(Host.normalizeDomain(it)).also { d -> require(d == it && IpAddress.parse(d) == null) } }
        val ip = fields["ip"]?.let { checkNotNull(IpAddress.parse(it)) }
        val app = fields["app"]?.also { require(RoutingValidator.isValidPackage(it)) }
        val port = fields["port"]?.let { checkNotNull(it.toIntOrNull()).also { n -> require(n in 1..65535 && n.toString() == it) } }
        val protocol = fields["protocol"]?.let {
            when (it) {
                "tcp" -> TransportProtocol.TCP
                "udp" -> TransportProtocol.UDP
                else -> error("protocol")
            }
        }
        ServiceObservation(
            RouteQuery(domain = domain, ip = ip, port = port, protocol = protocol, packageName = app),
            if (domain == null) DomainEvidence.NONE else DomainEvidence.FLOW_NAME,
            if (app == null) AppEvidence.NONE else AppEvidence.FLOW_OWNER,
        )
    } catch (_: Exception) { null }
}

/** One rule per line; semicolon is AND, comma is OR within a field.
 * Full/suffix share the domain field. No inferred domain-to-IP rules.
 * Unchanged selectors retain IDs; invalid input is rejected as a whole. */
object ServiceSelectorText {
    const val MAX_CHARS = 256 * 1024

    fun format(selectors: List<ServiceSelector>): String = selectors.joinToString("\n") { s ->
        val c = s.conditions
        val domains = c.domains.filterIsInstance<DomainMatcher.Full>().map { it.name }
        val suffix = c.domains.filterIsInstance<DomainMatcher.Suffix>().map { it.suffix }
        listOf(
            "domain" to domains, "suffix" to suffix, "ip" to c.ipCidrs.map { it.toString() },
            "app" to c.apps, "protocol" to c.protocols.map { it.name.lowercase() }.sorted(),
            "port" to c.ports.map { it.toString() },
        ).filter { it.second.isNotEmpty() }.joinToString("; ") { (key, values) -> "$key=${values.joinToString(",")}" }
    }

    fun parse(text: String, previous: List<ServiceSelector>): List<ServiceSelector>? = try {
        require(text.length <= MAX_CHARS)
        // Preserve unchanged mixed-domain ordering and exact selector identity.
        val existing = previous.groupBy { format(listOf(it)) }.mapValues { it.value.toMutableList() }
        val conditions = HashSet<Conditions>()
        val out = ArrayList<ServiceSelector>()
        for (raw in text.lineSequence()) {
            val line = raw.trim()
            if (line.isEmpty()) continue
            require(out.size < ServicePolicy.MAX_SELECTORS)
            val fields = LinkedHashMap<String, List<String>>()
            for (part in line.split(';')) {
                val pair = part.split('=', limit = 2)
                require(pair.size == 2)
                val key = pair[0].trim()
                require(key in setOf("domain", "suffix", "ip", "app", "protocol", "port") && key !in fields)
                val values = pair[1].split(',').map(String::trim)
                require(values.size in 1..ServicePolicy.MAX_VALUES && values.none { it.isEmpty() } && values.toSet().size == values.size)
                fields[key] = values
            }
            fun values(key: String) = fields[key].orEmpty()
            fun domain(value: String) = checkNotNull(Host.normalizeDomain(value)).also { require(it == value) }
            val c = Conditions(
                domains = values("domain").map { DomainMatcher.Full(domain(it)) } + values("suffix").map { DomainMatcher.Suffix(domain(it)) },
                ipCidrs = values("ip").map { value -> checkNotNull(Cidr.parse(value)).let { require(!it.hadHostBits); it.cidr } },
                apps = values("app"),
                protocols = values("protocol").map {
                    when (it) { "tcp" -> TransportProtocol.TCP; "udp" -> TransportProtocol.UDP; else -> error("protocol") }
                }.toSet(),
                ports = values("port").map { checkNotNull(PortRange.parse(it)) },
            )
            val canonical = format(listOf(ServiceSelector("temporary", c)))
            val old = existing[canonical]?.removeFirstOrNull()
            val selector = old ?: ServiceSelector("s-${UUID.randomUUID()}", c)
            require(conditions.add(selector.conditions))
            out += selector
        }
        // Validate domain/port/selector limits using the same evaluator.
        ServicePolicy.compile(AdaptiveConnectionProfile("validate", "Validate", listOf(ServiceGroup("group", "Group", ServiceKind.CUSTOM, selectors = out))))
        out
    } catch (_: Exception) { null }
}
