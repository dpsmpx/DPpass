package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.Cidr
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonNumber
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.JsonValue
import com.dpsmpx.dppass.core.PortRange
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.routing.Conditions
import com.dpsmpx.dppass.routing.DomainMatcher
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceGroup
import com.dpsmpx.dppass.routing.ServiceKind
import com.dpsmpx.dppass.routing.ServicePolicy
import com.dpsmpx.dppass.routing.ServiceSelector
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.routing.TransportProtocol

/** Saved user intent, not an assertion that the backend enforces it. */
data class ServiceProfileState(
    val revision: Long = 0,
    val activeId: String = "default",
    val profiles: List<AdaptiveConnectionProfile> = listOf(AdaptiveConnectionProfile.defaults()),
    val learningEnabled: Boolean = false,
    val firewallEnabled: Boolean = false,
    val alternativeProbesEnabled: Boolean = false,
    val automaticAdaptationEnabled: Boolean = false,
) {
    override fun toString(): String =
        "ServiceProfileState(revision=$revision, profiles=${profiles.size}, learningEnabled=$learningEnabled, firewallEnabled=$firewallEnabled, alternativeProbesEnabled=$alternativeProbesEnabled, automaticAdaptationEnabled=$automaticAdaptationEnabled)"
}

object ServiceProfileCodec {
    const val FORMAT = "dppass.service-profiles"
    const val VERSION = 4
    const val MAX_BYTES = 2 * 1024 * 1024
    const val MAX_PROFILES = 8

    fun encode(state: ServiceProfileState): Outcome<ByteArray> = encodeVersion(state, VERSION)

    /** Keep the existing portable projection and content-derived IDs stable. */
    internal fun encodePortable(state: ServiceProfileState): Outcome<ByteArray> = encodeVersion(state, 3)

    private fun encodeVersion(state: ServiceProfileState, version: Int): Outcome<ByteArray> = try {
        validate(state)
        require(version == VERSION || !state.automaticAdaptationEnabled)
        val root = Json.obj(
            "format" to Json.str(FORMAT),
            "version" to Json.num(version),
            "revision" to Json.num(state.revision),
            "active" to Json.str(state.activeId),
            "learning" to Json.bool(state.learningEnabled),
            "firewall" to Json.bool(state.firewallEnabled),
            "alternative_probes" to Json.bool(state.alternativeProbesEnabled),
            "automatic_adaptation" to if (version >= 4) Json.bool(state.automaticAdaptationEnabled) else null,
            "profiles" to Json.arr(state.profiles.map(::profile)),
        )
        val bytes = Json.write(root, pretty = false).encodeToByteArray()
        if (bytes.size > MAX_BYTES) {
            Outcome.failure(DiagCode.LIMIT_EXCEEDED, "слишком большой набор профилей")
        } else {
            Outcome.Success(bytes)
        }
    } catch (_: Exception) {
        invalid()
    }

    fun decode(bytes: ByteArray): Outcome<ServiceProfileState> = try {
        require(bytes.size in 1..MAX_BYTES)
        val root = Json.parse(bytes.decodeToString(throwOnInvalidSequence = true), maxDepth = 16) as JsonObject
        require(root.string("format") == FORMAT)
        val version = root.long("version")
        when (version) {
            1L -> root.exact("format", "version", "revision", "active", "learning", "profiles")
            2L -> root.exact("format", "version", "revision", "active", "learning", "firewall", "profiles")
            3L -> root.exact("format", "version", "revision", "active", "learning", "firewall", "alternative_probes", "profiles")
            VERSION.toLong() -> root.exact(
                "format", "version", "revision", "active", "learning", "firewall", "alternative_probes", "automatic_adaptation", "profiles",
            )
            else -> error("unsupported")
        }
        val state = ServiceProfileState(
            root.long("revision"), root.string("active"),
            root.array("profiles", MAX_PROFILES).map { parseProfile(it as JsonObject) },
            (root["learning"] as JsonBool).value,
            if (version == 1L) false else (root["firewall"] as JsonBool).value,
            if (version < 3L) false else (root["alternative_probes"] as JsonBool).value,
            if (version < 4L) false else (root["automatic_adaptation"] as JsonBool).value,
        )
        validate(state)
        Outcome.Success(state)
    } catch (_: Exception) {
        invalid()
    }

    private fun validate(s: ServiceProfileState) {
        require(s.revision in 0 until Long.MAX_VALUE)
        require(s.profiles.size in 1..MAX_PROFILES)
        require(s.profiles.map { it.id }.toSet().size == s.profiles.size)
        require(s.profiles.any { it.id == s.activeId })
        require(!s.alternativeProbesEnabled || s.learningEnabled)
        require(!s.automaticAdaptationEnabled || s.alternativeProbesEnabled)
        s.profiles.forEach { ServicePolicy.compile(it) }
    }

    private fun profile(p: AdaptiveConnectionProfile) = Json.obj(
        "id" to Json.str(p.id), "name" to Json.str(p.name),
        "window" to Json.num(p.observationWindowMillis),
        "groups" to Json.arr(
            p.groups.map { g ->
                Json.obj(
                    "id" to Json.str(g.id), "name" to Json.str(g.name),
                    "kind" to Json.str(g.kind.name), "access" to Json.str(g.access.name),
                    "strategy" to Json.str(g.strategy.name), "priority" to Json.num(g.priority),
                    "selectors" to Json.arr(g.selectors.map(::selector)),
                )
            },
        ),
    )

    private fun selector(s: ServiceSelector): JsonObject {
        val c = s.conditions
        return Json.obj(
            "id" to Json.str(s.id),
            "domains" to Json.strings(
                c.domains.map {
                    when (it) {
                        is DomainMatcher.Full -> "full:" + it.name
                        is DomainMatcher.Suffix -> "suffix:" + it.suffix
                        is DomainMatcher.Keyword -> error("unsupported")
                    }
                },
            ),
            "cidrs" to Json.strings(c.ipCidrs.map { it.toString() }),
            "apps" to Json.strings(c.apps),
            "protocols" to Json.strings(c.protocols.map { it.name }.sorted()),
            "ports" to Json.strings(c.ports.map { it.toString() }),
        )
    }

    private fun parseProfile(p: JsonObject): AdaptiveConnectionProfile {
        p.exact("id", "name", "window", "groups")
        return AdaptiveConnectionProfile(
            p.string("id"), p.string("name"),
            p.array("groups", ServicePolicy.MAX_GROUPS).map { item ->
                val g = item as JsonObject
                g.exact("id", "name", "kind", "access", "strategy", "priority", "selectors")
                ServiceGroup(
                    g.string("id"), g.string("name"), ServiceKind.valueOf(g.string("kind")),
                    ServiceAccess.valueOf(g.string("access")), ServiceStrategy.valueOf(g.string("strategy")),
                    g.long("priority").also { require(it in 0..100) }.toInt(),
                    g.array("selectors", ServicePolicy.MAX_SELECTORS).map { parseSelector(it as JsonObject) },
                )
            },
            p.long("window"),
        )
    }

    private fun parseSelector(s: JsonObject): ServiceSelector {
        s.exact("id", "domains", "cidrs", "apps", "protocols", "ports")
        fun values(key: String) = s.array(key, ServicePolicy.MAX_VALUES).map { (it as JsonString).value }.also {
            require(it.toSet().size == it.size)
        }
        return ServiceSelector(
            s.string("id"),
            Conditions(
                domains = values("domains").map {
                    when {
                        it.startsWith("full:") -> DomainMatcher.Full(it.removePrefix("full:"))
                        it.startsWith("suffix:") -> DomainMatcher.Suffix(it.removePrefix("suffix:"))
                        else -> error("unsupported")
                    }
                },
                ipCidrs = values("cidrs").map { value -> checkNotNull(Cidr.parse(value)).cidr.also { require(it.toString() == value) } },
                apps = values("apps"),
                protocols = values("protocols").map(TransportProtocol::valueOf).toSet(),
                ports = values("ports").map { value -> checkNotNull(PortRange.parse(value)).also { require(it.toString() == value) } },
            ),
        )
    }

    private fun JsonObject.exact(vararg keys: String) { require(fields.keys == keys.toSet()) }
    private fun JsonObject.string(key: String): String = (this[key] as JsonString).value
    private fun JsonObject.long(key: String): Long = checkNotNull((this[key] as JsonNumber).toLongOrNull())
    private fun JsonObject.array(key: String, limit: Int): List<JsonValue> =
        (this[key] as JsonArray).items.also { require(it.size <= limit) }

    private fun invalid(): Outcome.Failure = Outcome.failure(DiagCode.STORAGE_CORRUPTED, "недопустимый формат профилей сервисов")
}
