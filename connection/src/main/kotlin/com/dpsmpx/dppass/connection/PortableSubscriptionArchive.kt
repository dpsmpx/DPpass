package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.ConfigIr
import com.dpsmpx.dppass.config.ConfigLoader
import com.dpsmpx.dppass.config.ConfigWriter
import com.dpsmpx.dppass.core.DisplayName
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.JsonArray
import com.dpsmpx.dppass.core.JsonObject
import com.dpsmpx.dppass.core.JsonString
import com.dpsmpx.dppass.core.ProfileId
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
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
) {
    val subscriptionCount: Int get() = sources.items.size
    val registrationCount: Int get() = sources.items.count { it.deviceId != null }
    val acceptedProfileCount: Int get() = accepted?.profiles?.size ?: 0
    val sourceChoices: List<PortableSourceChoice>
        get() = sources.items.mapIndexed { index, subscription ->
            PortableSourceChoice(subscription.id, index + 1, subscription.name, subscription.id == acceptedSubscription)
        }

    /** Restrict an authenticated preview without changing storage or contacting a provider. */
    fun selectSources(ids: Set<SubscriptionId>): Outcome<PortableSubscriptionPreview> {
        val selected = ids.toSet()
        val items = sources.items.filter { it.id in selected }
        if (items.isEmpty() || items.size != selected.size) {
            return Outcome.failure(DiagCode.STORAGE_WRITE_FAILED, "недопустимый выбор подписок; ничего не изменено")
        }
        val keepAccepted = acceptedSubscription in selected
        return Outcome.Success(PortableSubscriptionPreview(
            SubscriptionsState(items, null),
            accepted.takeIf { keepAccepted },
            acceptedSubscription.takeIf { keepAccepted },
            selectedProfile.takeIf { keepAccepted },
        ))
    }

    val registrationChoices: List<PortableRegistrationChoice>
        get() = sources.items.mapIndexedNotNull { index, subscription ->
            if (subscription.deviceId == null) null
            else PortableRegistrationChoice(subscription.id, index + 1, subscription.name)
        }

    override fun toString(): String =
        "PortableSubscriptionPreview(subscriptions=$subscriptionCount, registrations=$registrationCount, profiles=$acceptedProfileCount)"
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
 * and the current accepted configuration are included. No history,
 * diagnostics, provider metadata, platform keys, hardware IDs or models.
 * Restoring sources is deliberately separate from activation and fetching.
 */
object PortableSubscriptionArchive {
    private const val FORMAT = "dppass.portable-subscriptions"
    private const val VERSION = 1

    internal fun restoredSource(id: SubscriptionId): String = "portable-subscription:${id.value}"

    fun export(
        state: SubscriptionsState,
        activation: ActivationState,
        selected: ProfileId?,
        includeRegistration: Boolean,
        password: CharArray,
        sourceIds: Set<SubscriptionId>? = null,
        includeAcceptedConfig: Boolean = true,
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
                    (revision != null && record.source == "subscription:${source.id}#${revision.number}" &&
                        record.sourceChecksum == revision.checksum) ||
                        (record.source == restoredSource(source.id) && record.sourceChecksum == ActivationStore.checksumOf(it))
                    )
            }
            val chosen = selected?.takeIf { id -> accepted?.profiles?.any { it.id == id } == true }
            val document = Json.obj(
                "format" to Json.str(FORMAT),
                "version" to Json.num(VERSION),
                "subscriptions" to Json.parse(SubscriptionCodec.write(clean)),
                "accepted_subscription" to accepted?.let { Json.str(source?.id?.value) },
                "accepted_config" to accepted?.let { ConfigWriter.toJson(it, ConfigWriter.Mode.FULL) },
                "selected_profile" to chosen?.let { Json.str(it.value) },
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
        return Outcome.Success(SubscriptionsState(
            preview.sources.items.map {
                it.copy(
                    deviceId = it.deviceId.takeIf { _ -> it.id in chosen },
                    updatePolicy = it.updatePolicy.copy(intervalMinutes = null),
                )
            },
            null,
        ))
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
        require(root["format"] == JsonString(FORMAT) && root["version"] == Json.num(VERSION))
        require(root.fields.keys.all { it in setOf("format", "version", "subscriptions", "accepted_subscription", "accepted_config", "selected_profile") })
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
        return PortableSubscriptionPreview(parsed, config, acceptedId, selected)
    }

    private fun invalid(): Outcome.Failure =
        Outcome.failure(DiagCode.STORAGE_CORRUPTED, "содержимое переносимого архива не прошло проверку")
}
