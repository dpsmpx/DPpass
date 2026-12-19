package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.config.transportClass
import com.dpsmpx.dppass.core.Json
import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.mock.MockBackendCompiler
import com.dpsmpx.dppass.engine.mock.MockBehavior
import com.dpsmpx.dppass.engine.mock.MockProxyEngine
import com.dpsmpx.dppass.routing.AdaptiveConnectionProfile
import com.dpsmpx.dppass.storage.BlobStore
import com.dpsmpx.dppass.storage.EncryptingBlobStore
import com.dpsmpx.dppass.storage.FileBlobStore
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import com.dpsmpx.dppass.storage.KeyProvider
import com.dpsmpx.dppass.storage.PortableArchiveCipher
import com.dpsmpx.dppass.subscriptions.FetchedPayload
import com.dpsmpx.dppass.subscriptions.HttpsSubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionFetcher
import com.dpsmpx.dppass.subscriptions.SubscriptionRequest
import com.dpsmpx.dppass.tunnel.PlatformTraits
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayInputStream
import java.net.HttpURLConnection
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PortableSubscriptionArchiveTest {
    @Test
    fun portableAdvisorArchiveRejectsInvalidSchemaAndDoesNotRestoreAutomatically() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            val sub = assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            assertFalse(source.portableAdvisorExportAvailable())
            assertIs<Outcome.Failure>(source.subscriptions.exportPortable(password, false, null, includeAdvisor = true))
            val profile = ir("valid-multi.json").profiles.first {
                it.transportClass != com.dpsmpx.dppass.config.TransportClass.LOCAL_RELAY
            }
            source.stability.observe(
                profile.id, NetworkContext.of(null),
                StabilityObservation(true, 100, timestampMillis = 1_000), profile,
            )
            assertTrue(source.portableAdvisorExportAvailable())
            val archive = assertNotNull(
                source.subscriptions.exportPortable(
                    password, false, null,
                    includeAdvisor = true,
                ).valueOrNull(),
            )
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertEquals(1_000L, preview.advisorTrainedMillis)
            assertTrue(source.portableAdvisorIsFresh(preview))
            val oldArchive = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            val oldPreview = assertNotNull(PortableSubscriptionArchive.inspect(oldArchive, password).valueOrNull())
            assertFalse(source.portableAdvisorIsFresh(oldPreview))
            assertEquals(1_000L, preview.selectSources(setOf(sub.id)).valueOrNull()?.advisorTrainedMillis)
            val dest = core(2)
            assertTrue(dest.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            assertTrue(dest.stability.snapshot().second.all { it == 0.0 })
            assertTrue(dest.importPortableAdvisor(preview).isSuccess)
            assertFalse(dest.portableAdvisorExportAvailable())
            assertEquals(0, dest.stability.size())
            assertIs<Outcome.Failure>(dest.importPortableAdvisor(preview))
            val plain = assertNotNull(PortableArchiveCipher.open(archive, password).valueOrNull())
            try {
                val model = assertNotNull(preview.advisor)
                val original = Json.write(model.toJson(), pretty = false)
                val text = plain.decodeToString()
                assertTrue(original in text)
                for (bad in listOf(
                    original.replace("\"schema\":1", "\"schema\":99"),
                    original.replace(Regex("\\[[^]]*]"), "[1e999]"),
                    original.replace(Regex("\\[[^]]*]"), "[8.1,0,0,0,0,0,0,0,0]"),
                    original.dropLast(1) + ",\"server_id\":\"secret\"}",
                )) {
                    val modified = text.replace(original, bad).encodeToByteArray()
                    val sealed = assertNotNull(PortableArchiveCipher.seal(modified, password).valueOrNull())
                    assertIs<Outcome.Failure>(PortableSubscriptionArchive.inspect(sealed, password))
                }
            } finally {
                plain.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun advisorExportChecksFreshnessAtArchiveBoundaryWithoutBlockingOldArchiveSources() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val before = assertNotNull(source.subscriptions.state().valueOrNull())
            val advisor = PortableAdvisor.create(1_000L, List(TransportAdvisor.FEATURES) { 0.5 })
            fun export(nowMillis: Long, model: PortableAdvisor?) = PortableSubscriptionArchive.export(
                before, source.activation.state, null, false, password,
                advisor = model, nowMillis = nowMillis,
            )

            val boundary = advisor.trainedMillis + PortableAdvisor.MAX_AGE_MILLIS
            assertIs<Outcome.Failure>(export(999L, advisor))
            assertIs<Outcome.Failure>(export(boundary + 1, advisor))
            val fresh = assertNotNull(export(1_000L, advisor).valueOrNull())
            val lastFresh = assertNotNull(export(boundary, advisor).valueOrNull())
            for (bytes in listOf(fresh, lastFresh)) {
                val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
                assertEquals(1_000L, preview.advisorTrainedMillis)
                assertFalse(preview.advisorIsFresh(999L))
                assertTrue(preview.advisorIsFresh(1_000L))
                assertTrue(preview.advisorIsFresh(boundary))
                assertFalse(preview.advisorIsFresh(boundary + 1))
                val destination = core(2)
                assertTrue(destination.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
                assertEquals(1, destination.subscriptions.state().valueOrNull()?.items?.size)
            }
            val sourcesOnly = assertNotNull(export(boundary + 1, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(sourcesOnly, password).valueOrNull())
            assertFalse(preview.advisorIsFresh(boundary + 1))
            assertNull(preview.advisorTrainedMillis)
            assertEquals(before, source.subscriptions.state().valueOrNull())
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun portableContextV6SectionsAreIndependentAndStrict() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            val sub = assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val vpn = PortableContextPrior.Executor.VPN
            val rootSocket = PortableContextPrior.Executor.ROOT_SOCKET
            fun prior(executor: PortableContextPrior.Executor, stamp: Long) = Json.obj(
                "schema" to Json.num(1), "format" to Json.str(executor.format),
                "heads" to Json.arr(
                    listOf(
                        Json.obj(
                            "context" to Json.num(0),
                            "trained_millis" to Json.num(stamp),
                            "weights" to Json.arr(List(81) { Json.num(if (it == 9) 1 else 0) }),
                        ),
                    ),
                ),
            )
            val v = prior(vpn, 1000)
            val r = prior(rootSocket, 999)
            val before = source.subscriptions.state().valueOrNull()
            val both = assertNotNull(
                source.subscriptions.exportPortable(
                    password, false, null,
                    contextPriors = mapOf(vpn to v, rootSocket to r), preferences = PortablePreferences(false, true, false),
                ).valueOrNull(),
            )
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(both, password).valueOrNull())
            assertEquals(setOf(vpn, rootSocket), preview.contextPriorExecutors)
            assertEquals(1, preview.contextPriorHeadCount(vpn))
            assertEquals(1, preview.contextPriorFreshHeadCount(vpn, 1000))
            assertEquals(0, preview.contextPriorFreshHeadCount(vpn, 999))
            val boundary = 1000L + PortableContextPrior.MAX_AGE_MILLIS
            assertEquals(1, preview.contextPriorFreshHeadCount(vpn, boundary))
            assertEquals(0, preview.contextPriorFreshHeadCount(rootSocket, boundary))
            assertEquals(setOf(vpn, rootSocket), preview.selectSources(setOf(sub.id)).valueOrNull()?.contextPriorExecutors)
            assertEquals(before, source.subscriptions.state().valueOrNull())
            assertTrue(core(2).subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            for (executor in listOf(vpn, rootSocket)) {
                val one = assertNotNull(
                    source.subscriptions.exportPortable(
                        password, false, null,
                        contextPriors = mapOf(executor to prior(executor, 1000)),
                    ).valueOrNull(),
                )
                assertEquals(setOf(executor), PortableSubscriptionArchive.inspect(one, password).valueOrNull()?.contextPriorExecutors)
            }
            assertIs<Outcome.Failure>(
                source.subscriptions.exportPortable(
                    password, false, null,
                    contextPriors = mapOf(vpn to v, rootSocket to prior(rootSocket, 1001)),
                ),
            )
            assertIs<Outcome.Failure>(
                source.subscriptions.exportPortable(
                    password, false, null,
                    contextPriors = mapOf(vpn to r),
                ),
            )
            val plain = assertNotNull(PortableArchiveCipher.open(both, password).valueOrNull())
            try {
                val root = Json.parse(plain.decodeToString()) as com.dpsmpx.dppass.core.JsonObject
                assertEquals(Json.num(6), root["version"])
                fun reseal(fields: Map<String, com.dpsmpx.dppass.core.JsonValue>) =
                    assertNotNull(
                        PortableArchiveCipher.seal(
                            Json.write(com.dpsmpx.dppass.core.JsonObject(fields), pretty = false).encodeToByteArray(), password,
                        ).valueOrNull(),
                    )
                for (bad in listOf(
                    root.fields - setOf("vpn_context_prior", "root_socket_context_prior"),
                    root.fields + ("version" to Json.num(5)),
                    root.fields + ("vpn_context_prior" to r),
                    root.fields + (
                        "vpn_context_prior" to com.dpsmpx.dppass.core.JsonObject(v.fields + ("seed" to com.dpsmpx.dppass.core.JsonString("private")))
                        ),
                )) {
                    assertIs<Outcome.Failure>(PortableSubscriptionArchive.inspect(reseal(bad), password))
                }
                val future = assertNotNull(
                    PortableSubscriptionArchive.inspect(
                        reseal(
                            root.fields +
                                ("vpn_context_prior" to prior(vpn, 1001)),
                        ),
                        password,
                    ).valueOrNull(),
                )
                assertEquals(0, future.contextPriorFreshHeadCount(vpn, 1000))
                assertEquals(1, future.contextPriorFreshHeadCount(rootSocket, 1000))
                assertEquals(1, future.subscriptionCount)
            } finally {
                plain.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun portableServerPriorV5IsOptionalStrictAndIndependentlyFresh() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            val sub = assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            fun vector(n: Int) = com.dpsmpx.dppass.core.JsonArray(List(n) { com.dpsmpx.dppass.core.JsonNumber("0.5") })
            fun matrix(n: Int, m: Int) = com.dpsmpx.dppass.core.JsonArray(List(n) { vector(m) })
            val prior = Json.obj(
                "schema" to Json.num(1), "format" to Json.str(PortableServerPrior.FORMAT),
                "trained_millis" to Json.num(1_000), "hidden" to matrix(8, 8), "bias" to vector(8),
                "deep_hidden" to Json.arr(emptyList()), "deep_bias" to Json.arr(emptyList()),
                "output" to matrix(6, 8), "output_bias" to vector(6),
            )
            val before = source.subscriptions.state().valueOrNull()
            val old = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            assertNull(PortableSubscriptionArchive.inspect(old, password).valueOrNull()?.serverPriorTrainedMillis)
            val bytes = assertNotNull(
                source.subscriptions.exportPortable(
                    password, false, null,
                    serverPrior = prior, preferences = PortablePreferences(false, true, false), includeServiceProfiles = true,
                ).valueOrNull(),
            )
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            assertEquals(1_000L, preview.serverPriorTrainedMillis)
            assertTrue(preview.serverPriorIsFresh(1_000))
            assertFalse(preview.serverPriorIsFresh(999))
            val expired = 1_000L + PortableServerPrior.MAX_AGE_MILLIS + 1
            assertFalse(preview.serverPriorIsFresh(expired))
            assertNull(preview.serverPriorCandidate("fedcba9876543210", expired))
            assertNotNull(preview.serverPriorCandidate("fedcba9876543210", 1_000))
            assertEquals(1, preview.serviceProfileCount)
            assertNotNull(preview.preferences)
            assertEquals(1_000L, preview.selectSources(setOf(sub.id)).valueOrNull()?.serverPriorTrainedMillis)
            assertEquals(before, source.subscriptions.state().valueOrNull())
            val dest = core(2)
            assertTrue(dest.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            val plain = assertNotNull(PortableArchiveCipher.open(bytes, password).valueOrNull())
            try {
                val root = Json.parse(plain.decodeToString()) as com.dpsmpx.dppass.core.JsonObject
                assertEquals(Json.num(5), root["version"])
                fun reseal(fields: Map<String, com.dpsmpx.dppass.core.JsonValue>) =
                    assertNotNull(
                        PortableArchiveCipher.seal(
                            Json.write(com.dpsmpx.dppass.core.JsonObject(fields), pretty = false).encodeToByteArray(), password,
                        ).valueOrNull(),
                    )
                for (bad in listOf(
                    root.fields - "server_prior",
                    root.fields + ("version" to Json.num(4)),
                    root.fields + ("server_prior" to com.dpsmpx.dppass.core.JsonObject(prior.fields + ("seed" to com.dpsmpx.dppass.core.JsonString("local")))),
                    root.fields + ("server_prior" to com.dpsmpx.dppass.core.JsonObject(prior.fields + ("schema" to Json.num(2)))),
                )) {
                    assertIs<Outcome.Failure>(PortableSubscriptionArchive.inspect(reseal(bad), password))
                }
                // Even if a valid archive's model is expired or dated in the future,
                // structural inspection leaves the other sections recoverable.
                val future = com.dpsmpx.dppass.core.JsonObject(prior.fields + ("trained_millis" to Json.num(expired)))
                val futurePreview = assertNotNull(PortableSubscriptionArchive.inspect(reseal(root.fields + ("server_prior" to future)), password).valueOrNull())
                assertFalse(futurePreview.serverPriorIsFresh(1_000))
                assertEquals(1, futurePreview.subscriptionCount)
                assertIs<Outcome.Failure>(source.subscriptions.exportPortable(password, false, null, serverPrior = future))
            } finally {
                plain.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun portablePreferencesAreOptionalAndStrictlyTyped() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            val sub = assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val prefs = PortablePreferences(false, true, true)
            val old = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            assertNull(PortableSubscriptionArchive.inspect(old, password).valueOrNull()?.preferences)
            val bytes = assertNotNull(
                source.subscriptions.exportPortable(
                    password, false, null,
                    includeServiceProfiles = true, preferences = prefs,
                ).valueOrNull(),
            )
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            assertEquals(prefs, preview.preferences)
            assertEquals(1, preview.serviceProfileCount)
            assertEquals(prefs, preview.selectSources(setOf(sub.id)).valueOrNull()?.preferences)
            val dest = core(2)
            assertTrue(dest.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            assertNull(dest.subscriptions.nextDueMillis())
            val plain = assertNotNull(PortableArchiveCipher.open(bytes, password).valueOrNull())
            try {
                val text = plain.decodeToString()
                val original = Json.write(prefs.toJson(), pretty = false)
                assertTrue(original in text)
                for (bad in listOf(
                    original.replace("true", "1"),
                    original.dropLast(1) + ",\"auto_switch\":true}",
                    "{}",
                )) {
                    val modified = text.replace(original, bad).encodeToByteArray()
                    val sealed = assertNotNull(PortableArchiveCipher.seal(modified, password).valueOrNull())
                    assertIs<Outcome.Failure>(PortableSubscriptionArchive.inspect(sealed, password))
                }
            } finally {
                plain.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun newInstallCanRestoreExistingRegistrationOnlyWithExplicitMode() {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val sub = assertNotNull(original.subscriptions.add("https://sub.example.test/token-test-secret", "test").valueOrNull())
            assertTrue(original.subscriptions.setDeviceId(sub.id, true).isSuccess)
            val id = assertNotNull(original.subscriptions.state().valueOrNull()?.find(sub.id)?.deviceId)
            val archive = assertNotNull(original.subscriptions.exportPortable(password, true, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertEquals(1, preview.subscriptionCount)
            assertEquals(1, preview.registrationCount)
            assertFalse(preview.toString().contains("token-test-secret"))
            val same = core(2)
            val restored = assertNotNull(
                same.subscriptions.restorePortableSources(preview, PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS).valueOrNull(),
            )
            assertEquals(id, SubscriptionRequest.of(restored.items.single(), "test").deviceId)
            assertNull(restored.activeId)
            assertNull(restored.items.single().updatePolicy.intervalMinutes)
            assertNull(same.activation.state.activeConfig)
            assertNull(same.subscriptions.nextDueMillis())
            val other = core(3)
            val fresh = assertNotNull(other.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
            assertNull(SubscriptionRequest.of(fresh.items.single(), "test").deviceId)
            assertIs<Outcome.Failure>(same.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION))
            assertEquals(restored, same.subscriptions.state().valueOrNull())
            val without = assertNotNull(original.subscriptions.exportPortable(password, false, null).valueOrNull())
            assertEquals(0, PortableSubscriptionArchive.inspect(without, password).valueOrNull()?.registrationCount)
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun registrationSelectionIsScopedAndDoesNotEnableAutoUpdate() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val a = assertNotNull(original.subscriptions.add("https://a.example.test/token", "Same name").valueOrNull())
            val b = assertNotNull(original.subscriptions.add("https://b.example.test/token", "Same name").valueOrNull())
            val c = assertNotNull(original.subscriptions.add("https://c.example.test/token", "No registration").valueOrNull())
            for (sub in listOf(a, b)) assertTrue(original.subscriptions.setDeviceId(sub.id, true).isSuccess)
            val expected = original.subscriptions.state().valueOrNull()!!
            val fetcher = SubscriptionFetcher { _, _ ->
                Outcome.Success(
                    FetchedPayload(
                        "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                        emptyMap(), 1_000,
                    ),
                )
            }
            assertTrue(original.subscriptions.refresh(a.id, fetcher, "test").isSuccess)
            val bytes = assertNotNull(original.subscriptions.exportPortable(password, true, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            assertEquals(listOf(a.id, b.id), preview.registrationChoices.map { it.subscriptionId })
            assertEquals(listOf(1, 2), preview.registrationChoices.map { it.position })
            assertFalse(preview.registrationChoices.toString().contains("Same name"))
            val mode = PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS
            val dest = core(2)
            for (bad in listOf(setOf(c.id), setOf(SubscriptionId("s-unknown")))) {
                assertIs<Outcome.Failure>(dest.subscriptions.restorePortableSources(preview, mode, bad))
                assertIs<Outcome.Failure>(dest.subscriptions.mergePortableSources(preview, mode, bad))
                assertIs<Outcome.Failure>(dest.subscriptions.restorePortableWithConfig(preview, mode, bad))
                assertTrue(dest.subscriptions.state().valueOrNull()!!.items.isEmpty())
                assertEquals(ActivationState.EMPTY, dest.activation.state)
            }
            assertIs<Outcome.Failure>(
                dest.subscriptions.restorePortableSources(
                    preview, PortableRegistrationMode.NEW_REGISTRATION, setOf(a.id),
                ),
            )
            val selected = setOf(b.id)
            val restored = assertNotNull(dest.subscriptions.restorePortableSources(preview, mode, selected).valueOrNull())
            assertNull(restored.find(a.id)?.deviceId)
            assertEquals(expected.find(b.id)?.deviceId, restored.find(b.id)?.deviceId)
            assertTrue(restored.items.all { it.updatePolicy.intervalMinutes == null })
            val full = core(3)
            assertTrue(full.subscriptions.restorePortableWithConfig(preview, mode, selected).isSuccess)
            assertNull(full.subscriptions.state().valueOrNull()?.find(a.id)?.deviceId)
            assertEquals(expected.find(b.id)?.deviceId, full.subscriptions.state().valueOrNull()?.find(b.id)?.deviceId)
            assertNull(full.subscriptions.nextDueMillis())
            val merged = core(4)
            assertEquals(PortableMergeResult(3, 0), merged.subscriptions.mergePortableSources(preview, mode, emptySet()).valueOrNull())
            assertTrue(merged.subscriptions.state().valueOrNull()!!.items.all { it.deviceId == null })
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun conflictingPortableProfilesCanBeCopiedWithoutReplacingOrDuplicating() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val incoming = AdaptiveConnectionProfile.defaults("same", "Incoming")
            val additional = AdaptiveConnectionProfile.defaults("new", "New")
            assertTrue(source.serviceProfiles.replace(0, incoming.id, listOf(incoming, additional), false).isSuccess)
            val bytes = assertNotNull(
                source.subscriptions.exportPortable(
                    password, false, null,
                    includeServiceProfiles = true,
                ).valueOrNull(),
            )
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            val dest = core(2)
            val local = incoming.copy(name = "Local")
            val before = assertNotNull(dest.serviceProfiles.replace(0, local.id, listOf(local), true, true, true).valueOrNull())
            val ids = setOf(incoming.id, additional.id)
            assertEquals(setOf(incoming.id), preview.conflictingServiceProfileIds(before))
            assertIs<Outcome.Failure>(dest.serviceProfiles.importPortableProfiles(before.revision, preview, ids))
            assertEquals(before, dest.serviceProfiles.state().valueOrNull())
            val added = assertNotNull(dest.serviceProfiles.importPortableProfiles(before.revision, preview, ids, true).valueOrNull())
            assertEquals(local, added.profiles.first())
            assertEquals(local.id, added.activeId)
            assertTrue(added.learningEnabled && added.firewallEnabled && added.alternativeProbesEnabled)
            assertEquals(3, added.profiles.size)
            val copy = added.profiles.single { it.id.startsWith("p-import-") }
            assertEquals(incoming, copy.copy(id = incoming.id, name = incoming.name))
            assertTrue(copy.name.endsWith(" (import)"))
            assertTrue(additional in added.profiles)
            assertEquals(added, dest.serviceProfiles.importPortableProfiles(added.revision, preview, ids, true).valueOrNull())
            assertIs<Outcome.Failure>(dest.serviceProfiles.importPortableProfiles(before.revision, preview, ids, true))
            val edited = assertNotNull(
                dest.serviceProfiles.replace(
                    added.revision, added.activeId,
                    added.profiles.map { if (it.id == copy.id) it.copy(name = "Edited copy") else it }, true,
                ).valueOrNull(),
            )
            assertIs<Outcome.Failure>(dest.serviceProfiles.importPortableProfiles(edited.revision, preview, ids, true))
            assertEquals(edited, dest.serviceProfiles.state().valueOrNull())

            val full = core(3)
            val localProfiles = listOf(local) + (1..6).map { AdaptiveConnectionProfile.defaults("local-$it", "Local $it") }
            val fullState = assertNotNull(full.serviceProfiles.replace(0, local.id, localProfiles, false).valueOrNull())
            assertIs<Outcome.Failure>(full.serviceProfiles.importPortableProfiles(fullState.revision, preview, ids, true))
            assertEquals(fullState, full.serviceProfiles.state().valueOrNull())
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun portableServiceProfilesAreOptInInactiveAndRevisionChecked() {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val sub = assertNotNull(original.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val profile = AdaptiveConnectionProfile.defaults("games-test", "Games test")
            assertTrue(original.serviceProfiles.replace(0, profile.id, listOf(profile), true, true, true).isSuccess)
            val configured = assertNotNull(original.serviceProfiles.state().valueOrNull())
            assertTrue(ServiceProfileEditor(original.serviceProfiles).automatic(configured, true).valueOrNull()!!.automaticAdaptationEnabled)

            val legacy = assertNotNull(original.subscriptions.exportPortable(password, false, null).valueOrNull())
            val oldPreview = assertNotNull(PortableSubscriptionArchive.inspect(legacy, password).valueOrNull())
            assertEquals(0, oldPreview.serviceProfileCount)
            val bytes = assertNotNull(
                original.subscriptions.exportPortable(
                    password, false, null,
                    includeServiceProfiles = true,
                ).valueOrNull(),
            )
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            assertEquals(1, preview.serviceProfileCount)
            assertEquals(listOf(profile.id), preview.serviceProfileChoices.map { it.id })
            assertFalse(preview.serviceProfileChoices.toString().contains("Games test"))
            assertEquals(1, preview.selectSources(setOf(sub.id)).valueOrNull()?.serviceProfileCount)
            val projected = assertNotNull(preview.serviceProfileState)
            assertEquals(0L, projected.revision)
            assertFalse(projected.learningEnabled)
            assertFalse(projected.firewallEnabled)
            assertFalse(projected.alternativeProbesEnabled)
            assertFalse(projected.automaticAdaptationEnabled)
            val portable = assertNotNull(ServiceProfileCodec.encodePortable(projected).valueOrNull()).decodeToString()
            assertTrue(portable.contains("\"version\":3"))
            assertFalse(portable.contains("automatic_adaptation"))

            val destination = core(2)
            assertTrue(destination.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            val baseline = assertNotNull(destination.serviceProfiles.state().valueOrNull())
            assertEquals(1, baseline.profiles.size)
            assertIs<Outcome.Failure>(destination.serviceProfiles.importPortableProfiles(0, oldPreview, setOf(profile.id)))
            assertIs<Outcome.Failure>(destination.serviceProfiles.importPortableProfiles(1, preview, setOf(profile.id)))
            assertIs<Outcome.Failure>(destination.serviceProfiles.importPortableProfiles(0, preview, emptySet()))
            assertIs<Outcome.Failure>(destination.serviceProfiles.importPortableProfiles(0, preview, setOf("missing")))
            assertEquals(baseline, destination.serviceProfiles.state().valueOrNull())
            val imported = assertNotNull(destination.serviceProfiles.importPortableProfiles(0, preview, setOf(profile.id)).valueOrNull())
            assertEquals(1L, imported.revision)
            assertEquals(baseline.activeId, imported.activeId)
            assertEquals(baseline.profiles + profile, imported.profiles)
            assertFalse(imported.learningEnabled)
            assertFalse(imported.firewallEnabled)
            assertFalse(imported.alternativeProbesEnabled)
            assertEquals(imported, destination.serviceProfiles.importPortableProfiles(1, preview, setOf(profile.id)).valueOrNull())

            val independent = core(4)
            val existing = AdaptiveConnectionProfile.defaults("local", "Local")
            assertTrue(independent.serviceProfiles.replace(0, existing.id, listOf(existing), true, true, true).isSuccess)
            val bookBefore = independent.subscriptions.state().valueOrNull()
            val activationBefore = independent.activation.state
            val added = assertNotNull(independent.serviceProfiles.importPortableProfiles(1, preview, setOf(profile.id)).valueOrNull())
            assertEquals(existing.id, added.activeId)
            assertTrue(added.learningEnabled)
            assertTrue(added.firewallEnabled)
            assertTrue(added.alternativeProbesEnabled)
            assertEquals(bookBefore, independent.subscriptions.state().valueOrNull())
            assertEquals(activationBefore, independent.activation.state)

            val conflict = core(3)
            assertTrue(conflict.serviceProfiles.replace(0, profile.id, listOf(profile.copy(name = "Other")), false).isSuccess)
            val before = conflict.serviceProfiles.state().valueOrNull()
            assertIs<Outcome.Failure>(conflict.serviceProfiles.importPortableProfiles(1, preview, setOf(profile.id)))
            assertEquals(before, conflict.serviceProfiles.state().valueOrNull())
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun selectiveServiceProfileExportUsesReviewedRevisionAndNoRuntimeConsent() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            assertNotNull(source.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val a = AdaptiveConnectionProfile.defaults("a-profile", "A")
            val b = AdaptiveConnectionProfile.defaults("b-profile", "B")
            val c = AdaptiveConnectionProfile.defaults("c-profile", "C")
            val state = assertNotNull(source.serviceProfiles.replace(0, b.id, listOf(a, b, c), true, true, true).valueOrNull())
            val book = source.subscriptions.state().valueOrNull()
            val activation = source.activation.state
            fun export(ids: Set<String>, revision: Long = state.revision, include: Boolean = true) =
                source.subscriptions.exportPortable(
                    password, false, null, includeServiceProfiles = include,
                    serviceProfileIds = ids, serviceProfileRevision = revision,
                )
            for (bad in listOf(emptySet(), setOf("missing"), setOf(a.id, "missing"))) {
                assertIs<Outcome.Failure>(export(bad))
            }
            assertIs<Outcome.Failure>(export(setOf(a.id), include = false))
            assertIs<Outcome.Failure>(export(setOf(a.id), revision = 0))
            assertIs<Outcome.Failure>(
                source.subscriptions.exportPortable(
                    password, false, null,
                    includeServiceProfiles = true, serviceProfileIds = setOf(a.id),
                ),
            )
            val bytes = assertNotNull(export(linkedSetOf(c.id, a.id)).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            val projected = assertNotNull(preview.serviceProfileState)
            assertEquals(listOf(a, c), projected.profiles)
            assertEquals(a.id, projected.activeId)
            assertEquals(0L, projected.revision)
            assertFalse(projected.learningEnabled)
            assertFalse(projected.firewallEnabled)
            assertFalse(projected.alternativeProbesEnabled)
            assertFalse(projected.automaticAdaptationEnabled)
            assertEquals(state, source.serviceProfiles.state().valueOrNull())
            assertEquals(book, source.subscriptions.state().valueOrNull())
            assertEquals(activation, source.activation.state)
            val edited = assertNotNull(ServiceProfileEditor(source.serviceProfiles).rename(state, "Changed").valueOrNull())
            assertIs<Outcome.Failure>(export(setOf(a.id)))
            assertEquals(edited, source.serviceProfiles.state().valueOrNull())
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun selectiveExportExcludesUnselectedSourcesAndOptionalSnapshot() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val a = assertNotNull(original.subscriptions.add("https://a.example.test/token", "A").valueOrNull())
            val b = assertNotNull(original.subscriptions.add("https://b.example.test/token", "B").valueOrNull())
            for (sub in listOf(a, b)) assertTrue(original.subscriptions.setDeviceId(sub.id, true).isSuccess)
            val fetcher = SubscriptionFetcher { _, _ ->
                Outcome.Success(
                    FetchedPayload(
                        "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                        emptyMap(), 1_000,
                    ),
                )
            }
            assertTrue(original.subscriptions.refresh(a.id, fetcher, "test").valueOrNull()!!.applied)
            val before = assertNotNull(original.subscriptions.state().valueOrNull())
            val activation = original.activation.state
            val profile = assertNotNull(activation.activeConfig).profiles.single().id
            assertIs<Outcome.Failure>(original.subscriptions.exportPortable(password, true, profile, emptySet()))
            assertIs<Outcome.Failure>(original.subscriptions.exportPortable(password, true, profile, setOf(a.id, SubscriptionId("s-unknown"))))

            fun exported(ids: Set<SubscriptionId>, registrations: Boolean, snapshot: Boolean): PortableSubscriptionPreview {
                val archive = assertNotNull(original.subscriptions.exportPortable(password, registrations, profile, ids, snapshot).valueOrNull())
                return assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            }

            val onlyB = exported(setOf(b.id), true, true)
            assertEquals(listOf(b.id), onlyB.sourceChoices.map { it.subscriptionId })
            assertEquals(listOf(b.id), onlyB.registrationChoices.map { it.subscriptionId })
            assertEquals(0, onlyB.acceptedProfileCount)
            assertNull(onlyB.selectedProfile)
            val restored = core(2)
            assertTrue(restored.subscriptions.restorePortableSources(onlyB, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            assertEquals(listOf(b.id), restored.subscriptions.state().valueOrNull()!!.items.map { it.id })
            assertNull(restored.subscriptions.nextDueMillis())

            val withoutSnapshot = exported(setOf(a.id), false, false)
            assertEquals(0, withoutSnapshot.registrationCount)
            assertEquals(0, withoutSnapshot.acceptedProfileCount)
            assertNull(withoutSnapshot.selectedProfile)
            val withSnapshot = exported(setOf(a.id), false, true)
            assertEquals(1, withSnapshot.acceptedProfileCount)
            assertEquals(profile, withSnapshot.selectedProfile)
            assertEquals(0, withSnapshot.registrationCount)
            assertEquals(before, original.subscriptions.state().valueOrNull())
            assertEquals(activation, original.activation.state)
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun selectedSourcesKeepOnlyTheirRegistrationsAndMatchingSnapshot() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val a = assertNotNull(original.subscriptions.add("https://a.example.test/token", "Same name").valueOrNull())
            val b = assertNotNull(original.subscriptions.add("https://b.example.test/token", "Same name").valueOrNull())
            for (sub in listOf(a, b)) assertTrue(original.subscriptions.setDeviceId(sub.id, true).isSuccess)
            val fetcher = SubscriptionFetcher { _, _ ->
                Outcome.Success(
                    FetchedPayload(
                        "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                        emptyMap(), 1_000,
                    ),
                )
            }
            assertTrue(original.subscriptions.refresh(a.id, fetcher, "test").valueOrNull()!!.applied)
            val profile = assertNotNull(original.activation.state.activeConfig).profiles.single().id
            val bytes = assertNotNull(original.subscriptions.exportPortable(password, true, profile).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            assertEquals(listOf(a.id, b.id), preview.sourceChoices.map { it.subscriptionId })
            assertEquals(listOf(true, false), preview.sourceChoices.map { it.ownsAcceptedConfig })
            assertFalse(preview.sourceChoices.toString().contains("Same name"))
            assertIs<Outcome.Failure>(preview.selectSources(emptySet()))
            assertIs<Outcome.Failure>(preview.selectSources(setOf(a.id, SubscriptionId("s-unknown"))))
            val onlyB = assertNotNull(preview.selectSources(setOf(b.id)).valueOrNull())
            assertEquals(1, onlyB.subscriptionCount)
            assertEquals(listOf(b.id), onlyB.registrationChoices.map { it.subscriptionId })
            assertEquals(0, onlyB.acceptedProfileCount)
            assertNull(onlyB.selectedProfile)
            val destination = core(2)
            val mode = PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS
            assertIs<Outcome.Failure>(destination.subscriptions.mergePortableSources(onlyB, mode, setOf(a.id)))
            assertTrue(destination.subscriptions.state().valueOrNull()!!.items.isEmpty())
            assertEquals(PortableMergeResult(1, 0), destination.subscriptions.mergePortableSources(onlyB, mode, setOf(b.id)).valueOrNull())
            assertEquals(listOf(b.id), destination.subscriptions.state().valueOrNull()!!.items.map { it.id })
            assertNull(destination.subscriptions.nextDueMillis())
            val onlyA = assertNotNull(preview.selectSources(setOf(a.id)).valueOrNull())
            assertEquals(1, onlyA.acceptedProfileCount)
            assertEquals(profile, onlyA.selectedProfile)
            val full = core(3)
            assertTrue(full.subscriptions.restorePortableWithConfig(onlyA, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            assertEquals(listOf(a.id), full.subscriptions.state().valueOrNull()!!.items.map { it.id })
            assertEquals(profile, onlyA.selectedProfile)
            assertEquals(2, preview.subscriptionCount)
            assertEquals(2, original.subscriptions.state().valueOrNull()!!.items.size)
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun importedSubscriptionsRequireManualSuccessAndExplicitSchedule() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val sub = assertNotNull(original.subscriptions.add("https://sub.example.test/offline", "test").valueOrNull())
            val good = SubscriptionFetcher { _, _ ->
                Outcome.Success(
                    FetchedPayload(
                        "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                        emptyMap(), 1_000,
                    ),
                )
            }
            assertTrue(original.subscriptions.refresh(sub.id, good, "test").valueOrNull()!!.applied)
            val archive = assertNotNull(original.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val mode = PortableRegistrationMode.NEW_REGISTRATION
            val raw = InMemoryBlobStore()
            val dest = core(2, raw)
            assertTrue(dest.subscriptions.restorePortableWithConfig(preview, mode).isSuccess)
            val sourceOnly = core(3)
            assertTrue(sourceOnly.subscriptions.restorePortableSources(preview, mode).isSuccess)
            val merged = core(4)
            assertTrue(merged.subscriptions.mergePortableSources(preview, mode).isSuccess)
            for (target in listOf(dest, sourceOnly, merged)) {
                val before = target.subscriptions.state().valueOrNull()
                assertTrue(target.subscriptions.requiresManualRefreshBeforeAutoUpdate(sub.id))
                assertIs<Outcome.Failure>(target.subscriptions.setUpdateInterval(sub.id, 360))
                assertEquals(before, target.subscriptions.state().valueOrNull())
                assertNull(target.subscriptions.nextDueMillis())
                assertNull(target.subscriptions.refreshDue(SubscriptionFetcher { _, _ -> error("no background request") }, "test"))
            }
            val restarted = core(2, raw)
            restarted.restore()
            assertTrue(restarted.subscriptions.isRestoredSnapshot(sub.id))
            val config = restarted.activation.state.activeConfig
            val failed = restarted.subscriptions.refresh(
                sub.id,
                SubscriptionFetcher { _, _ ->
                    Outcome.failure(DiagCode.SUBSCRIPTION_FETCH_FAILED, "synthetic refusal")
                },
                "test",
            ).valueOrNull()!!
            assertFalse(failed.applied)
            assertEquals(config, restarted.activation.state.activeConfig)
            assertTrue(restarted.subscriptions.isRestoredSnapshot(sub.id))
            assertIs<Outcome.Failure>(restarted.subscriptions.setUpdateInterval(sub.id, 360))
            assertTrue(restarted.subscriptions.refresh(sub.id, good, "test").valueOrNull()!!.applied)
            assertFalse(restarted.subscriptions.isRestoredSnapshot(sub.id))
            assertFalse(restarted.subscriptions.requiresManualRefreshBeforeAutoUpdate(sub.id))
            assertNull(restarted.subscriptions.nextDueMillis(), "manual success is not consent to scheduling")
            assertTrue(restarted.subscriptions.setUpdateInterval(sub.id, 360).isSuccess)
            assertEquals(360 * 60_000L, restarted.subscriptions.nextDueMillis())
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun duplicateSourcesAndNonemptyDestinationAreRejected() {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            original.subscriptions.add("https://sub.example.test/same", "first")
            val archive = assertNotNull(original.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val target = core(2)
            target.subscriptions.add("https://sub.example.test/other", "existing")
            val before = target.subscriptions.state().valueOrNull()
            assertIs<Outcome.Failure>(target.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION))
            assertEquals(before, target.subscriptions.state().valueOrNull())
            original.subscriptions.add("https://sub.example.test/same", "second")
            assertIs<Outcome.Failure>(original.subscriptions.exportPortable(password, false, null))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun authenticatedArchiveRejectsUnfetchableSubscriptionUrls() {
        val password = "synthetic archive password".toCharArray()
        val valid = "https://sub.example.test/token"
        try {
            val source = core(1)
            assertNotNull(source.subscriptions.add(valid, "test").valueOrNull())
            val archive = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            val plain = assertNotNull(PortableArchiveCipher.open(archive, password).valueOrNull())
            try {
                val text = plain.decodeToString()
                assertTrue(valid in text)
                for (bad in listOf("https://sub.example.test:0/token", "https://sub.example.test:/token")) {
                    val modified = text.replace(valid, bad).encodeToByteArray()
                    try {
                        val sealed = assertNotNull(PortableArchiveCipher.seal(modified, password).valueOrNull())
                        assertIs<Outcome.Failure>(PortableSubscriptionArchive.inspect(sealed, password))
                    } finally {
                        modified.fill(0)
                    }
                    val before = source.subscriptions.state().valueOrNull()
                    assertIs<Outcome.Failure>(source.subscriptions.add(bad, "invalid"))
                    assertEquals(before, source.subscriptions.state().valueOrNull())
                }
            } finally {
                plain.fill(0)
            }
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun fullRestoreUsesOfflineActivationAndSurvivesProcessRestart() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val original = core(1)
            val sub = assertNotNull(original.subscriptions.add("https://sub.example.test/test", "test").valueOrNull())
            val fetcher = SubscriptionFetcher { _, _ ->
                Outcome.Success(
                    FetchedPayload(
                        "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                        emptyMap(), 1_000,
                    ),
                )
            }
            assertTrue(original.subscriptions.refresh(sub.id, fetcher, "test").isSuccess)
            val ir = assertNotNull(original.activation.state.activeConfig)
            val selected = ir.profiles.single().id
            val archive = assertNotNull(original.subscriptions.exportPortable(password, false, selected).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            assertEquals(1, preview.acceptedProfileCount)
            val raw = InMemoryBlobStore()
            val engine = MockProxyEngine()
            val destination = core(2, raw, engine)
            val result = assertNotNull(destination.subscriptions.restorePortableWithConfig(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
            assertEquals(selected, result.selectedProfile)
            assertEquals(ir, destination.activation.state.activeConfig)
            assertTrue(engine.startedProfiles.isEmpty())
            assertNull(destination.subscriptions.nextDueMillis())
            val restarted = core(2, raw)
            restarted.restore()
            assertEquals(ir, restarted.activation.state.activeConfig)
            assertEquals(sub.id, restarted.subscriptions.state().valueOrNull()?.activeId)
            val reexport = assertNotNull(restarted.subscriptions.exportPortable(password, false, selected).valueOrNull())
            assertEquals(1, PortableSubscriptionArchive.inspect(reexport, password).valueOrNull()?.acceptedProfileCount)
            assertIs<Outcome.Failure>(restarted.subscriptions.restorePortableWithConfig(preview, PortableRegistrationMode.NEW_REGISTRATION))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun rejectedActivationDoesNotWriteBookOrHistory() = runBlocking<Unit> {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            val sub = assertNotNull(
                source.subscriptions.addInline(
                    "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A", "test",
                ).valueOrNull(),
            )
            assertTrue(source.subscriptions.refresh(sub.id, SubscriptionFetcher { _, _ -> error("no network") }, "test").isSuccess)
            assertNotNull(source.activation.state.activeConfig)
            val archive = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val raw = InMemoryBlobStore()
            val dest = core(2, raw, MockProxyEngine(behavior = MockBehavior(rejectConfig = true)))
            val before = raw.rawSnapshot()
            assertIs<Outcome.Failure>(dest.subscriptions.restorePortableWithConfig(preview, PortableRegistrationMode.NEW_REGISTRATION))
            assertEquals(ActivationState.EMPTY, dest.activation.state)
            assertTrue(dest.subscriptions.state().valueOrNull()!!.items.isEmpty())
            assertEquals(before.keys, raw.rawSnapshot().keys)
            for ((key, bytes) in before) assertTrue(bytes.contentEquals(raw.rawSnapshot()[key]))
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun mergeSkipsExistingSourceAndPreservesRegistration() {
        val password = "synthetic archive password".toCharArray()
        try {
            val source = core(1)
            source.subscriptions.add("https://sub.example.test/shared", "incoming")
            source.subscriptions.add("https://sub.example.test/new", "new")
            val archive = assertNotNull(source.subscriptions.exportPortable(password, false, null).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(archive, password).valueOrNull())
            val dest = core(2)
            val existing = assertNotNull(dest.subscriptions.add("https://sub.example.test/shared", "existing").valueOrNull())
            assertTrue(dest.subscriptions.setDeviceId(existing.id, true).isSuccess)
            val before = assertNotNull(dest.subscriptions.state().valueOrNull()?.find(existing.id))
            assertEquals(PortableMergeResult(1, 1), dest.subscriptions.mergePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
            assertEquals(before, dest.subscriptions.state().valueOrNull()?.find(existing.id))
            assertEquals(PortableMergeResult(0, 2), dest.subscriptions.mergePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).valueOrNull())
        } finally {
            password.fill('\u0000')
        }
    }

    @Test
    fun reinstallWithNewLocalKeyKeepsOneProviderRegistration() = runBlocking<Unit> {
        val root = Files.createTempDirectory("dppass-portable-reinstall")
        val password = "DPpass тестовый пароль 🔐".toCharArray()
        try {
            val oldDir = root.resolve("old").toFile()
            val old = core(1, FileBlobStore(oldDir))
            val provider = SingleDeviceProvider()
            val id = assertNotNull(old.subscriptions.add("https://sub.example.test/synthetic", "test").valueOrNull()).id
            assertTrue(old.subscriptions.setDeviceId(id, true).isSuccess)
            val registration = assertNotNull(old.subscriptions.state().valueOrNull()?.find(id)?.deviceId)
            val first = assertNotNull(old.subscriptions.refresh(id, provider.fetcher, "test").valueOrNull())
            assertTrue(first.applied)
            assertEquals(1, provider.registeredCount)
            assertEquals(1, provider.requests)
            val config = assertNotNull(old.activation.state.activeConfig)
            val profile = config.profiles.single().id
            val archive = assertNotNull(old.subscriptions.exportPortable(password, true, profile).valueOrNull())
            val archivePath = root.resolve("backup.dppsub")
            Files.write(archivePath, archive)
            archive.fill(0)
            assertTrue(oldDir.deleteRecursively())
            assertFalse(oldDir.exists())

            val raw = FileBlobStore(root.resolve("new").toFile())
            val same = core(2, raw)
            val bytes = Files.readAllBytes(archivePath)
            val wrong = "incorrect archive password".toCharArray()
            try {
                assertIs<Outcome.Failure>(PortableSubscriptionArchive.inspect(bytes, wrong))
            } finally { wrong.fill('\u0000') }
            assertNull(raw.read(SubscriptionBook.KEY).valueOrNull())
            assertNull(raw.read(ActivationStore.KEY).valueOrNull())
            val preview = assertNotNull(PortableSubscriptionArchive.inspect(bytes, password).valueOrNull())
            bytes.fill(0)
            assertEquals(1, provider.requests)
            val restored = assertNotNull(
                same.subscriptions.restorePortableWithConfig(
                    preview, PortableRegistrationMode.SAME_DEVICE_PROVIDER_PERMITS,
                ).valueOrNull(),
            )
            assertEquals(profile, restored.selectedProfile)
            assertEquals(config, same.activation.state.activeConfig)
            assertEquals(1, provider.requests)
            assertNull(same.subscriptions.nextDueMillis())
            val restarted = core(2, raw)
            restarted.restore()
            assertEquals(registration, restarted.subscriptions.state().valueOrNull()?.find(id)?.deviceId)
            val refreshed = assertNotNull(restarted.subscriptions.refresh(id, provider.fetcher, "test").valueOrNull())
            assertTrue(refreshed.applied)
            assertEquals(2, provider.requests)
            assertEquals(1, provider.registeredCount)
            assertEquals(config.profiles, restarted.activation.state.activeConfig?.profiles)
            val stored = assertNotNull(raw.read(SubscriptionBook.KEY).valueOrNull())
            assertFalse(stored.toString(Charsets.ISO_8859_1).contains(registration.reveal()))
            assertFalse(stored.toString(Charsets.ISO_8859_1).contains("https://sub.example.test/synthetic"))

            // An import onto another device must not send the old identity.
            val other = core(3, FileBlobStore(root.resolve("other").toFile()))
            assertTrue(other.subscriptions.restorePortableSources(preview, PortableRegistrationMode.NEW_REGISTRATION).isSuccess)
            assertNull(other.subscriptions.state().valueOrNull()?.find(id)?.deviceId)
            val refused = assertNotNull(other.subscriptions.refresh(id, provider.fetcher, "test").valueOrNull())
            assertTrue(refused.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DEVICE_ID_REQUIRED })
            assertTrue(other.subscriptions.setDeviceId(id, true).isSuccess)
            val denied = assertNotNull(other.subscriptions.refresh(id, provider.fetcher, "test").valueOrNull())
            assertTrue(denied.diagnostics.any { it.code == DiagCode.SUBSCRIPTION_DEVICE_LIMIT_REACHED })
            assertEquals(4, provider.requests)
            assertEquals(1, provider.registeredCount)
            assertNull(other.activation.state.activeConfig)
        } finally {
            password.fill('\u0000')
            root.toFile().deleteRecursively()
        }
    }

    /** In-memory HTTPS adapter: the real fetcher writes actual request headers,
     * but no socket, real account or vendor service is involved.
     */
    private class SingleDeviceProvider {
        private var registered: String? = null
        var requests: Int = 0
            private set
        val registeredCount: Int get() = if (registered == null) 0 else 1

        val fetcher = HttpsSubscriptionFetcher(ManualClock(1_000)) { url ->
            requests++
            object : HttpURLConnection(url) {
                private val headers = mutableMapOf<String, String>()
                private var denial: String? = null
                override fun setRequestProperty(key: String, value: String) {
                    headers[key] = value
                }
                override fun getResponseCode(): Int {
                    val candidate = headers[SubscriptionRequest.DEVICE_ID_HEADER]
                    denial = when {
                        candidate.isNullOrEmpty() -> "x-hwid-not-supported"
                        registered != null && candidate != registered -> "x-hwid-max-devices-reached"
                        else -> null
                    }
                    if (denial != null) return 404
                    registered = candidate
                    return 200
                }
                override fun getHeaderFields(): Map<String?, List<String>> =
                    denial?.let { mapOf(it to listOf("true")) } ?: emptyMap()
                override fun getInputStream() = ByteArrayInputStream(
                    "vless://00000000-0000-4000-8000-000000000031@203.0.113.31:443?security=tls&sni=a.example.com#A".toByteArray(),
                )
                override fun getErrorStream() = ByteArrayInputStream(byteArrayOf())
                override fun connect() = Unit
                override fun disconnect() = Unit
                override fun usingProxy() = false
            }
        }
    }

    private fun core(key: Int, raw: BlobStore = InMemoryBlobStore(), engine: MockProxyEngine = MockProxyEngine()): DPpassCore = DPpassCore(
        MockBackendCompiler(), engine,
        EncryptingBlobStore(raw, KeyProvider { Outcome.Success(ByteArray(32) { key.toByte() }) }),
        ManualClock(1_000), "com.dpsmpx.dppass", PlatformTraits(true),
    )
}
