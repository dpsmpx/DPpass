package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.core.Clock
import com.dpsmpx.dppass.core.DisplayName
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonBool
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.storage.PortableArchiveCipher
import com.dpsmpx.dppass.subscriptions.FetchPolicy
import com.dpsmpx.dppass.subscriptions.Subscription
import com.dpsmpx.dppass.subscriptions.SubscriptionCodec
import com.dpsmpx.dppass.subscriptions.SubscriptionSource
import com.dpsmpx.dppass.subscriptions.SubscriptionsState
import java.net.URI

/**
 * A successfully authenticated, validated preview, not a live subscription.
 * No raw secrets or untrusted names in toString. Accepted configuration
 * is available internally for a future explicit activation transaction.
 */
class PortableSubscriptionPreview internal constructor(
    internal val sources: SubscriptionsState,
    internal val accepted: ConfigIr?,
    internal val acceptedSubscription: SubscriptionId?,
    val selectedProfile: ProfileId?,
    internal val serviceProfileState: ServiceProfileState? = null,
    val preferences: PortablePreferences? = null,
    internal val advisor: PortableAdvisor? = null,
    private val serverPrior: JsonObject? = null,
    private val contextPriors: Map<PortableContextPrior.Executor, JsonObject> = emptyMap(),
) {
    val advisorTrainedMillis: Long? get() = advisor?.trainedMillis
    fun advisorIsFresh(nowMillis: Long): Boolean =
        advisorTrainedMillis?.let { PortableAdvisor.fresh(it, nowMillis) } == true
    val serverPriorTrainedMillis: Long? get() = serverPrior?.let(PortableServerPrior::trainedMillis)
    fun serverPriorIsFresh(nowMillis: Long): Boolean =
        serverPrior?.let { PortableServerPrior.isFresh(it, nowMillis) } == true

    /** Candidate only: caller must hold the disconnected-session gate to install. */
    fun serverPriorCandidate(newSeed: String, nowMillis: Long): ByteArray? =
        serverPrior?.let { PortableServerPrior.coldStart(it, newSeed, nowMillis) }
    val contextPriorExecutors: Set<PortableContextPrior.Executor> get() = contextPriors.keys.toSet()
    fun contextPriorHeadCount(executor: PortableContextPrior.Executor): Int =
        contextPriors[executor]?.let { PortableContextPrior.headCount(it, executor) } ?: 0
    fun contextPriorFreshHeadCount(executor: PortableContextPrior.Executor, nowMillis: Long): Int =
        contextPriors[executor]?.let { PortableContextPrior.freshHeadCount(it, executor, nowMillis) } ?: 0
    fun contextPriorCandidate(executor: PortableContextPrior.Executor, baseline: ByteArray, nowMillis: Long): ByteArray? =
        contextPriors[executor]?.let { PortableContextPrior.candidate(it, executor, baseline, nowMillis) }
    val serviceProfileCount: Int get() = serviceProfileState?.profiles?.size ?: 0
    val serviceProfileChoices: List<PortableServiceProfileChoice>
        get() = serviceProfileState?.profiles.orEmpty().map { PortableServiceProfileChoice(it.id, it.name) }
    val subscriptionCount: Int get() = sources.items.size
    val registrationCount: Int get() = sources.items.count { it.deviceId != null }
    val acceptedProfileCount: Int get() = accepted?.profiles?.size ?: 0
    val sourceChoices: List<PortableSourceChoice>
        get() = sources.items.mapIndexed { index, subscription ->
            PortableSourceChoice(subscription.id, index + 1, subscription.name, subscription.id == acceptedSubscription)
        }

    /** Compare against the reviewed local revision; commit repeats the check. */
    fun conflictingServiceProfileIds(current: ServiceProfileState): Set<String> {
        val existing = current.profiles.associateBy { it.id }
        return serviceProfileState?.profiles.orEmpty().filter { profile ->
            existing[profile.id]?.let { it != profile } == true
        }.map { it.id }.toSet()
    }

    /** Restrict an authenticated preview without changing storage or contacting a provider. */
    fun selectSources(ids: Set<SubscriptionId>): Outcome<PortableSubscriptionPreview> {
        val selected = ids.toSet()
        val items = sources.items.filter { it.id in selected }
        if (items.isEmpty() || items.size != selected.size) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "недопустимый выбор подписок; ничего не изменено")
        }
        val keepAccepted = acceptedSubscription in selected
        return Outcome.Success(
            PortableSubscriptionPreview(
                SubscriptionsState(items, null),
                accepted.takeIf { keepAccepted },
                acceptedSubscription.takeIf { keepAccepted },
                selectedProfile.takeIf { keepAccepted },
                serviceProfileState,
                preferences,
                advisor,
                serverPrior,
                contextPriors,
            ),
        )
    }

    val registrationChoices: List<PortableRegistrationChoice>
        get() = sources.items.mapIndexedNotNull { index, subscription ->
            if (subscription.deviceId == null) {
                null
            } else {
                PortableRegistrationChoice(subscription.id, index + 1, subscription.name)
            }
        }

    override fun toString(): String =
        "PortableSubscriptionPreview(subscriptions=$subscriptionCount, registrations=$registrationCount, profiles=$acceptedProfileCount)"
}

/** Cross-platform allowlist. No credentials, device IDs or runtime consent. */
data class PortablePreferences(
    val checkOnNetworkChange: Boolean,
    val splitClientHello: Boolean,
    val desyncExperiment: Boolean,
) {
    internal fun toJson(): JsonObject = Json.obj(
        "check_on_network_change" to Json.bool(checkOnNetworkChange),
        "split_client_hello" to Json.bool(splitClientHello),
        "desync_experiment" to Json.bool(desyncExperiment),
    )

    internal companion object {
        fun parse(value: JsonObject): PortablePreferences {
            require(value.fields.keys == setOf("check_on_network_change", "split_client_hello", "desync_experiment"))
            return PortablePreferences(
                (value["check_on_network_change"] as JsonBool).value,
                (value["split_client_hello"] as JsonBool).value,
                (value["desync_experiment"] as JsonBool).value,
            )
        }
    }
}

/** Explicit user-authored profile labels, not learned observations. */
class PortableServiceProfileChoice internal constructor(val id: String, val displayName: String) {
    override fun toString(): String = "PortableServiceProfileChoice"
}

/** Display labels and snapshot ownership only, never source URLs or credentials. */
class PortableSourceChoice internal constructor(
    val subscriptionId: SubscriptionId,
    val position: Int,
    val displayName: String,
    val ownsAcceptedConfig: Boolean,
) {
    override fun toString(): String = "PortableSourceChoice(position=$position)"
}

/** Display labels only; never includes the registration value or source URL. */
class PortableRegistrationChoice internal constructor(
    val subscriptionId: SubscriptionId,
    val position: Int,
    val displayName: String,
) {
    override fun toString(): String = "PortableRegistrationChoice(position=$position)"
}

data class PortableMergeResult(val added: Int, val skippedExisting: Int)

data class PortableRestoreResult(val subscriptions: Int, val profiles: Int, val selectedProfile: ProfileId?)

/** Same-device is an explicit user attestation of provider permission, not a hardware check. */
enum class PortableRegistrationMode {
    NEW_REGISTRATION,
    SAME_DEVICE_PROVIDER_PERMITS,
}

/**
 * Versioned encrypted export. Only subscription sources, names, requested
 * update preferences, optional per-subscription random registration IDs
 * and the current accepted configuration are included. Version 2 can
 * additionally contain explicitly exported user-authored service profiles.
 * No history, diagnostics, provider metadata, platform keys, hardware IDs
 * or raw learned observations. Version 4 may contain bounded advisor weights;
 * version 5 may additionally contain a dense server-model prior.
 * Runtime consents are never transferred.
 * Restoring sources is deliberately separate from activation and fetching.
 */
object PortableSubscriptionArchive {
    private const val FORMAT = "dppass.portable-subscriptions"
    private const val VERSION = 1
    private const val VERSION_WITH_SERVICE_PROFILES = 2
    private const val VERSION_WITH_PREFERENCES = 3
    private const val VERSION_WITH_ADVISOR = 4
    private const val VERSION_WITH_SERVER_PRIOR = 5
    private const val VERSION_WITH_CONTEXT_PRIORS = 6

    internal fun restoredSource(id: SubscriptionId): String = "portable-subscription:${id.value}"

    fun export(
        state: SubscriptionsState,
        activation: ActivationState,
        selected: ProfileId?,
        includeRegistration: Boolean,
        password: CharArray,
        sourceIds: Set<SubscriptionId>? = null,
        includeAcceptedConfig: Boolean = true,
        serviceProfiles: List<AdaptiveConnectionProfile>? = null,
        preferences: PortablePreferences? = null,
        advisor: PortableAdvisor? = null,
        serverPrior: JsonObject? = null,
        nowMillis: Long = Clock.SYSTEM.nowMillis(),
        contextPriors: Map<PortableContextPrior.Executor, JsonObject> = emptyMap(),
    ): Outcome<ByteArray> {
        return try {
            val ids = sourceIds?.toSet() ?: state.items.map { it.id }.toSet()
            val items = state.items.filter { it.id in ids }
            if (items.isEmpty() || items.size != ids.size) {
                return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "недопустимый выбор подписок для экспорта")
            }
            val clean = projected(SubscriptionsState(items, null), includeRegistration)
            val source = state.activeId?.takeIf { includeAcceptedConfig && it in ids }?.let(state::find)
            val record = activation.active
            val revision = source?.lastSuccessful
            val accepted = activation.activeConfig?.takeIf {
                source != null && record != null && (
                    (
                        revision != null && record.source == "subscription:${source.id}#${revision.number}" &&
                            record.sourceChecksum == revision.checksum
                        ) ||
                        (record.source == restoredSource(source.id) && record.sourceChecksum == ActivationStore.checksumOf(it))
                    )
            }
            val chosen = selected?.takeIf { id -> accepted?.profiles?.any { it.id == id } == true }
            val portableProfiles = serviceProfiles?.let { profiles ->
                val projection = ServiceProfileState(activeId = profiles.first().id, profiles = profiles)
                val encoded = checkNotNull(ServiceProfileCodec.encodePortable(projection).valueOrNull())
                try {
                    Json.parse(encoded.decodeToString(throwOnInvalidSequence = true))
                } finally {
                    encoded.fill(0)
                }
            }
            require(advisor == null || PortableAdvisor.fresh(advisor.trainedMillis, nowMillis))
            val portableServer = serverPrior?.let { PortableServerPrior.inspect(it) }
            require(portableServer == null || PortableServerPrior.isFresh(portableServer, nowMillis))
            val portableContexts = contextPriors.toMap().mapValues { (executor, prior) ->
                // No silently omitted requested executor. Expired individual heads are removed.
                PortableContextPrior.freshOnly(prior, executor, nowMillis)
            }
            val document = Json.obj(
                "format" to Json.str(FORMAT),
                "version" to Json.num(
                    when {
                        portableContexts.isNotEmpty() -> VERSION_WITH_CONTEXT_PRIORS
                        portableServer != null -> VERSION_WITH_SERVER_PRIOR
                        advisor != null -> VERSION_WITH_ADVISOR
                        preferences != null -> VERSION_WITH_PREFERENCES
                        portableProfiles != null -> VERSION_WITH_SERVICE_PROFILES
                        else -> VERSION
                    },
                ),
                "subscriptions" to Json.parse(SubscriptionCodec.write(clean)),
                "accepted_subscription" to accepted?.let { Json.str(source?.id?.value) },
                "accepted_config" to accepted?.let { ConfigWriter.toJson(it, ConfigWriter.Mode.FULL) },
                "selected_profile" to chosen?.let { Json.str(it.value) },
                "service_profiles" to portableProfiles,
                "preferences" to preferences?.toJson(),
                "transport_advisor" to advisor?.toJson(),
                "server_prior" to portableServer,
                "vpn_context_prior" to portableContexts[PortableContextPrior.Executor.VPN],
                "root_socket_context_prior" to portableContexts[PortableContextPrior.Executor.ROOT_SOCKET],
            )
            val bytes = Json.write(document, pretty = false).encodeToByteArray()
            try {
                if (bytes.size > PortableArchiveCipher.MAX_PLAINTEXT_BYTES) {
                    return Outcome.failure(DiagCode.LIMIT_EXCEEDED, "переносимый архив слишком велик")
                }
                decode(bytes) // Reject unportable sources before writing.
                PortableArchiveCipher.seal(bytes, password)
            } finally {
                bytes.fill(0)
            }
        } catch (_: Exception) {
            invalid()
        }
    }

    fun inspect(archive: ByteArray, password: CharArray): Outcome<PortableSubscriptionPreview> {
        val opened = PortableArchiveCipher.open(archive, password)
        if (opened is Outcome.Failure) return opened
        val bytes = checkNotNull(opened.valueOrNull())
        return try {
            Outcome.Success(decode(bytes))
        } catch (_: Exception) {
            invalid()
        } finally {
            bytes.fill(0)
        }
    }

    /** Source-only restore: no activation or scheduled fetch until explicit confirmation. */
    internal fun restoredSources(
        preview: PortableSubscriptionPreview,
        mode: PortableRegistrationMode,
        registrationIds: Set<SubscriptionId>? = null,
    ): Outcome<SubscriptionsState> {
        val eligible = preview.registrationChoices.map { it.subscriptionId }.toSet()
        val chosen = registrationIds?.toSet() ?: if (mode == PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS) eligible else emptySet()
        if (!eligible.containsAll(chosen) || (mode == PortableRegistrationMode.NEW_REGISTRATION && chosen.isNotEmpty())) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "недопустимый выбор прежних регистраций; ничего не изменено")
        }
        return Outcome.Success(
            SubscriptionsState(
                preview.sources.items.map {
                    it.copy(
                        deviceId = it.deviceId.takeIf { _ -> it.id in chosen },
                        updatePolicy = it.updatePolicy.copy(intervalMinutes = null),
                    )
                },
                null,
            ),
        )
    }

    private fun projected(state: SubscriptionsState, registration: Boolean): SubscriptionsState = SubscriptionsState(
        state.items.map {
            Subscription(
                id = it.id,
                name = it.name,
                source = it.source,
                nameByUser = it.nameByUser,
                updatePolicy = it.updatePolicy.copy(intervalMinutes = it.updatePolicy.intervalMinutes.takeIf { _ -> it.source is SubscriptionSource.Url }),
                deviceId = it.deviceId.takeIf { _ -> registration && it.source is SubscriptionSource.Url },
            )
        },
        null,
    )

    private fun decode(bytes: ByteArray): PortableSubscriptionPreview {
        require(bytes.size in 1..PortableArchiveCipher.MAX_PLAINTEXT_BYTES)
        val root = Json.parse(bytes.decodeToString(throwOnInvalidSequence = true)) as JsonObject
        require(root["format"] == JsonString(FORMAT))
        val version = root["version"]
        val withPreferences = version == Json.num(VERSION_WITH_PREFERENCES)
        val withProfiles = version == Json.num(VERSION_WITH_SERVICE_PROFILES)
        val withAdvisor = version == Json.num(VERSION_WITH_ADVISOR)
        val withServer = version == Json.num(VERSION_WITH_SERVER_PRIOR)
        val withContexts = version == Json.num(VERSION_WITH_CONTEXT_PRIORS)
        require(version == Json.num(VERSION) || withProfiles || withPreferences || withAdvisor || withServer || withContexts)
        require(
            root.fields.keys.all {
                it in setOf("format", "version", "subscriptions", "accepted_subscription", "accepted_config", "selected_profile") ||
                    ((withProfiles || withPreferences || withAdvisor || withServer || withContexts) && it == "service_profiles") ||
                    ((withPreferences || withAdvisor || withServer || withContexts) && it == "preferences") ||
                    ((withAdvisor || withServer || withContexts) && it == "transport_advisor") ||
                    ((withServer || withContexts) && it == "server_prior") ||
                    (withContexts && it in setOf("vpn_context_prior", "root_socket_context_prior"))
            },
        )
        require(!withPreferences || root["preferences"] != null)
        require(!withProfiles || root["service_profiles"] != null)
        require(!withAdvisor || root["transport_advisor"] != null)
        require(withContexts || withServer == (root["server_prior"] != null))
        val contextPriors = buildMap {
            root["vpn_context_prior"]?.let {
                put(
                    PortableContextPrior.Executor.VPN,
                    PortableContextPrior.inspect(it as JsonObject, PortableContextPrior.Executor.VPN),
                )
            }
            root["root_socket_context_prior"]?.let {
                put(
                    PortableContextPrior.Executor.ROOT_SOCKET,
                    PortableContextPrior.inspect(it as JsonObject, PortableContextPrior.Executor.ROOT_SOCKET),
                )
            }
        }
        require(withContexts == contextPriors.isNotEmpty())
        val serverPrior = root["server_prior"]?.let { PortableServerPrior.inspect(it as JsonObject) }
        val advisor = root["transport_advisor"]?.let { PortableAdvisor.parse(it as JsonObject) }
        val preferences = root["preferences"]?.let { PortablePreferences.parse(it as JsonObject) }
        val serviceProfiles = root["service_profiles"]?.let { value ->
            val encoded = Json.write(value, pretty = false).encodeToByteArray()
            try {
                val state = checkNotNull(ServiceProfileCodec.decode(encoded).valueOrNull())
                require(
                    state.revision == 0L && state.activeId == state.profiles.first().id &&
                        !state.learningEnabled && !state.firewallEnabled && !state.alternativeProbesEnabled &&
                        !state.automaticAdaptationEnabled,
                )
                val canonical = checkNotNull(ServiceProfileCodec.encodePortable(state).valueOrNull())
                try {
                    require(value == Json.parse(canonical.decodeToString(throwOnInvalidSequence = true)))
                } finally {
                    canonical.fill(0)
                }
                state
            } finally {
                encoded.fill(0)
            }
        }
        val raw = root["subscriptions"] as JsonObject
        val items = (raw["items"] as JsonArray).items
        require(items.size in 1..SubscriptionService.MAX_SUBSCRIPTIONS)
        val parsed = checkNotNull(SubscriptionCodec.read(Json.write(raw, pretty = false)).valueOrNull())
        // Require the exact portable subset, not a permissive old storage
        // document with hidden history, routing consent or unknown fields.
        require(raw == Json.parse(SubscriptionCodec.write(projected(parsed, true))))
        require(parsed.items.map { it.source }.toSet().size == parsed.items.size)
        val registrations = parsed.items.mapNotNull { it.deviceId }
        require(registrations.toSet().size == registrations.size)
        for ((i, sub) in parsed.items.withIndex()) {
            require(sub.name.length in 1..SubscriptionService.MAX_NAME && DisplayName.safe(sub.name))
            val item = items[i] as JsonObject
            val url = (item["url"] as? JsonString)?.value
            if (url != null) {
                require(SubscriptionService.isSubscriptionUrl(url))
                val uri = URI(url)
                require(uri.host != null && uri.userInfo == null && uri.fragment == null && uri.port in -1..65535)
            } else {
                val body = (item["inline"] as JsonString).value
                require(body.isNotBlank() && body.encodeToByteArray().size <= FetchPolicy().maxBytes)
            }
        }
        val acceptedId = root["accepted_subscription"]?.let { SubscriptionId((it as JsonString).value) }
        val config = root["accepted_config"]?.let {
            checkNotNull(ConfigLoader().load(Json.write(it, pretty = false)).valueOrNull()).ir
        }
        require((acceptedId == null) == (config == null))
        require(config == null || config.profiles.isNotEmpty())
        require(acceptedId == null || parsed.find(acceptedId) != null)
        val selected = root["selected_profile"]?.let { ProfileId((it as JsonString).value) }
        require(selected == null || config?.profiles?.any { it.id == selected } == true)
        return PortableSubscriptionPreview(parsed, config, acceptedId, selected, serviceProfiles, preferences, advisor, serverPrior, contextPriors)
    }

    private fun invalid(): Outcome.Failure =
        Outcome.failure(DiagCode.STORAGE_CORRUPTED, "содержимое переносимого архива не прошло проверку")
}
