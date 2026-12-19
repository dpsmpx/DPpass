package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.routing.ClassificationConfidence
import com.dpsmpx.dppass.routing.DomainEvidence
import com.dpsmpx.dppass.routing.RouteQuery
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceObservation
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ServiceProfileEditorTest {
    @Test
    fun roundTripAndAtomicEdits() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val original = assertNotNull(service.state().valueOrNull())
        val created = assertNotNull(e.create(original, "Games").valueOrNull())
        assertFalse(e.rename(original, "stale").isSuccess)
        val group = assertNotNull(e.active(created)).groups.first { it.id == "games" }
        val text = "suffix=example.org; protocol=tcp; port=443\napp=org.example.game; ip=203.0.113.0/24"
        val edited = assertNotNull(e.editGroup(created, group.id, "Games", ServiceAccess.BLOCK, ServiceStrategy.LOW_LATENCY, 70, text).valueOrNull())
        val rules = assertNotNull(e.active(edited)).groups.first { it.id == group.id }.selectors
        assertEquals(rules, ServiceSelectorText.parse(ServiceSelectorText.format(rules), rules))
        assertEquals(2, rules.size)
        assertFalse(e.editGroup(edited, group.id, "Games", ServiceAccess.BLOCK, ServiceStrategy.OFF, 70, "port=443").isSuccess)
        assertEquals(edited, service.state().valueOrNull())
        val added = assertNotNull(e.addGroup(edited, "Custom").valueOrNull())
        val custom = assertNotNull(e.active(added)).groups.last()
        assertTrue(e.removeGroup(added, custom.id).isSuccess)
    }

    @Test
    fun duplicateKeepsOriginalSelectedAndCopiesOnlyAuthoredPolicy() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val edited = assertNotNull(
            e.editGroup(
                start, "games", "Games", ServiceAccess.BLOCK,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example",
            ).valueOrNull(),
        )
        val learning = assertNotNull(e.learning(edited, true).valueOrNull())
        val alternatives = assertNotNull(e.alternatives(learning, true).valueOrNull())
        val automatic = assertNotNull(e.automatic(alternatives, true).valueOrNull())
        assertTrue(automatic.automaticAdaptationEnabled)
        val copied = assertNotNull(e.duplicate(automatic, " Copy ").valueOrNull())
        val original = assertNotNull(e.active(automatic))
        val copy = copied.profiles.last()
        assertEquals(automatic.revision + 1, copied.revision)
        assertEquals(automatic.activeId, copied.activeId)
        assertEquals(original, e.active(copied))
        assertTrue(copy.id != original.id)
        assertEquals(original.copy(id = copy.id, name = "Copy"), copy)
        assertTrue(copied.learningEnabled)
        assertTrue(copied.alternativeProbesEnabled)
        assertFalse(copied.automaticAdaptationEnabled)
        assertEquals(copied, ServiceProfiles(blobs, clock).state().valueOrNull())
        assertFalse(e.duplicate(automatic, "Stale").isSuccess)
        val selected = assertNotNull(e.select(copied, copy.id).valueOrNull())
        val changed = assertNotNull(
            e.editGroup(
                selected, "games", "Games", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.OFF, 0, "domain=b.example",
            ).valueOrNull(),
        )
        assertEquals(original, changed.profiles.single { it.id == original.id })
        assertTrue(changed.profiles.single { it.id == copy.id } != copy)
    }

    @Test
    fun duplicateRejectsInvalidNamesAndCapacityWithoutWriting() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        var state = assertNotNull(service.state().valueOrNull())
        for (invalid in listOf(" ", "x".repeat(81))) {
            assertFalse(e.duplicate(state, invalid).isSuccess)
            assertEquals(state, service.state().valueOrNull())
        }
        repeat(ServiceProfileCodec.MAX_PROFILES - 1) { n ->
            state = assertNotNull(e.duplicate(state, "Copy $n").valueOrNull())
        }
        assertEquals(ServiceProfileCodec.MAX_PROFILES, state.profiles.size)
        assertEquals(state.profiles.size, state.profiles.map { it.id }.toSet().size)
        assertFalse(e.duplicate(state, "Overflow").isSuccess)
        assertEquals(state, service.state().valueOrNull())
    }

    @Test
    fun inactiveDeletionNeverSwitchesOrChangesAuthoredActivePolicy() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val copied = assertNotNull(e.duplicate(start, "Other").valueOrNull())
        val other = copied.profiles.last().id
        assertFalse(e.removeInactive(copied, copied.activeId).isSuccess)
        assertFalse(e.removeInactive(copied, "missing").isSuccess)
        assertEquals(copied, service.state().valueOrNull())
        val renamed = assertNotNull(e.rename(copied, "Active").valueOrNull())
        assertFalse(e.removeInactive(copied, other).isSuccess)
        val removed = assertNotNull(e.removeInactive(renamed, other).valueOrNull())
        assertEquals(renamed.revision + 1, removed.revision)
        assertEquals(renamed.activeId, removed.activeId)
        assertEquals(listOf(e.active(renamed)), removed.profiles)
        assertEquals(removed, ServiceProfiles(blobs, clock).state().valueOrNull())
    }

    @Test
    fun observationWindowIsBoundedPersistedAndIsolatedByProfile() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val copied = assertNotNull(e.duplicate(start, "Other").valueOrNull())
        val learning = assertNotNull(e.learning(copied, true).valueOrNull())
        val alternatives = assertNotNull(e.alternatives(learning, true).valueOrNull())
        val automatic = assertNotNull(e.automatic(alternatives, true).valueOrNull())
        for (invalid in listOf(Long.MIN_VALUE, 59_999L, 30L * 24 * 60 * 60 * 1000 + 1, Long.MAX_VALUE)) {
            assertFalse(e.observationWindow(automatic, invalid).isSuccess)
            assertEquals(automatic, service.state().valueOrNull())
        }
        val changed = assertNotNull(e.observationWindow(automatic, 60_000L).valueOrNull())
        assertEquals(automatic.revision + 1, changed.revision)
        assertEquals(60_000L, e.active(changed)?.observationWindowMillis)
        assertEquals(automatic.profiles.last(), changed.profiles.last())
        assertEquals(automatic.activeId, changed.activeId)
        assertFalse(changed.automaticAdaptationEnabled)
        assertFalse(e.observationWindow(automatic, 120_000L).isSuccess)
        val maximum = assertNotNull(e.observationWindow(changed, 30L * 24 * 60 * 60 * 1000).valueOrNull())
        assertEquals(maximum, ServiceProfiles(blobs, clock).state().valueOrNull())
    }

    @Test
    fun splitAndMergePreserveRulesAndPolicyWithAtomicRevision() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val edited = assertNotNull(
            e.editGroup(
                start, "games", "Games", ServiceAccess.BLOCK,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example\ndomain=b.example",
            ).valueOrNull(),
        )
        val group = assertNotNull(e.active(edited)).groups.single { it.id == "games" }
        val first = group.selectors.first()
        assertFalse(e.splitGroup(edited, group.id, emptySet(), "Split").isSuccess)
        assertFalse(e.splitGroup(edited, group.id, group.selectors.map { it.id }.toSet(), "Split").isSuccess)
        assertFalse(e.splitGroup(edited, group.id, setOf("missing"), "Split").isSuccess)
        val split = assertNotNull(e.splitGroup(edited, group.id, setOf(first.id), "Split").valueOrNull())
        assertEquals(edited.revision + 1, split.revision)
        val child = assertNotNull(e.active(split)).groups.last()
        assertEquals(listOf(first), child.selectors)
        assertEquals(group.access, child.access)
        assertEquals(group.strategy, child.strategy)
        assertEquals(group.priority, child.priority)
        assertFalse(e.splitGroup(edited, group.id, setOf(first.id), "Stale").isSuccess)
        assertFalse(e.mergeGroups(split, child.id, "streaming").isSuccess)
        assertFalse(e.mergeGroups(split, group.id, child.id).isSuccess)
        assertEquals(split, service.state().valueOrNull())
        val merged = assertNotNull(e.mergeGroups(split, child.id, group.id).valueOrNull())
        assertEquals(split.revision + 1, merged.revision)
        val restored = assertNotNull(e.active(merged)).groups.single { it.id == group.id }
        assertEquals(group.selectors.toSet(), restored.selectors.toSet())
        assertEquals(group.access, restored.access)
        assertTrue(assertNotNull(e.active(merged)).groups.none { it.id == child.id })
    }

    @Test
    fun moveAndRemoveSelectorsPreserveIdentityAndRejectConflicts() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val source = assertNotNull(
            e.editGroup(
                start, "games", "Games", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example\ndomain=b.example",
            ).valueOrNull(),
        )
        val target = assertNotNull(
            e.editGroup(
                source, "streaming", "Video", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.STABLE_TRANSFER, 50, "domain=b.example",
            ).valueOrNull(),
        )
        val ready = assertNotNull(
            e.editGroup(
                target, "servers", "Servers", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, "domain=c.example",
            ).valueOrNull(),
        )
        val rules = assertNotNull(e.active(ready)).groups.single { it.id == "games" }.selectors
        val a = rules.first()
        val b = rules.last()
        assertTrue(e.moveTargets(ready, "games", setOf(a.id)).any { it.id == "streaming" })
        assertFalse(e.moveSelectors(ready, "games", "streaming", setOf(b.id)).isSuccess)
        assertFalse(e.moveSelectors(ready, "games", "servers", setOf(a.id)).isSuccess)
        assertFalse(e.moveSelectors(ready, "games", "unknown", setOf(a.id)).isSuccess)
        assertFalse(e.moveSelectors(ready, "games", "games", setOf(a.id)).isSuccess)
        assertFalse(e.moveSelectors(ready, "games", "streaming", setOf("missing")).isSuccess)
        assertEquals(ready, service.state().valueOrNull())
        val moved = assertNotNull(e.moveSelectors(ready, "games", "streaming", setOf(a.id)).valueOrNull())
        assertEquals(ready.revision + 1, moved.revision)
        val groups = assertNotNull(e.active(moved)).groups
        assertEquals(listOf(b), groups.single { it.id == "games" }.selectors)
        val video = groups.single { it.id == "streaming" }
        assertEquals(a, video.selectors.last())
        assertEquals(ServiceStrategy.STABLE_TRANSFER, video.strategy)
        assertEquals(50, video.priority)
        assertFalse(e.removeSelector(ready, "games", b.id).isSuccess)
        val removed = assertNotNull(e.removeSelector(moved, "games", b.id).valueOrNull())
        assertEquals(moved.revision + 1, removed.revision)
        assertTrue(assertNotNull(e.active(removed)).groups.single { it.id == "games" }.selectors.isEmpty())
        assertFalse(e.removeSelector(removed, "games", b.id).isSuccess)
        assertEquals(removed, service.state().valueOrNull())
    }

    @Test
    fun individualStrategyKeepsAccessAndStopsOnAmbiguousOrBlockedMatch() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val first = assertNotNull(
            e.editGroup(
                start, "games", "Games", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example\nsuffix=example.org\ndomain=b.example,c.example",
            ).valueOrNull(),
        )
        val group = assertNotNull(e.active(first)).groups.single { it.id == "games" }
        val rule = group.selectors.first()
        assertEquals(listOf(rule), e.individualRules(first, group.id))
        assertFalse(e.individualStrategy(first, group.id, group.selectors[1].id, "Invalid", ServiceStrategy.OFF).isSuccess)
        val pinned = assertNotNull(e.individualStrategy(first, group.id, rule.id, "Individual", ServiceStrategy.OFF).valueOrNull())
        val child = assertNotNull(e.active(pinned)).groups.last()
        assertEquals(listOf(rule), child.selectors)
        assertEquals(100, child.priority)
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, child.access)
        val observation = ServiceObservation(RouteQuery(domain = "a.example"), DomainEvidence.FLOW_NAME)
        val disabled = assertNotNull(service.decide(observation).valueOrNull()).decision
        assertEquals(child.id, disabled.selectedGroup)
        assertEquals(ServiceStrategy.OFF, disabled.strategy)
        assertFalse(e.individualStrategy(first, group.id, rule.id, "Stale", ServiceStrategy.BALANCED).isSuccess)
        val enabled = assertNotNull(
            e.editGroup(
                pinned, child.id, child.name, child.access, ServiceStrategy.BALANCED,
                child.priority, ServiceSelectorText.format(child.selectors),
            ).valueOrNull(),
        )
        assertEquals(ServiceStrategy.BALANCED, assertNotNull(service.decide(observation).valueOrNull()).decision.strategy)
        val overlap = assertNotNull(
            e.editGroup(
                enabled, "streaming", "Video", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.STABLE_TRANSFER, 100, "domain=a.example",
            ).valueOrNull(),
        )
        val ambiguous = assertNotNull(service.decide(observation).valueOrNull()).decision
        assertEquals(ClassificationConfidence.AMBIGUOUS, ambiguous.confidence)
        assertEquals(ServiceStrategy.OFF, ambiguous.strategy)
        val blocked = assertNotNull(
            e.editGroup(
                overlap, "servers", "Blocked", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, "domain=a.example",
            ).valueOrNull(),
        )
        assertEquals(ServiceAccess.BLOCK, assertNotNull(service.decide(observation).valueOrNull()).decision.access)
        assertTrue(e.individualRules(blocked, "servers").isEmpty())
    }

    @Test
    fun classificationPreviewIsOfflineReadOnlyAndExplainsConflicts() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val first = assertNotNull(
            e.editGroup(
                start, "games", "Games", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example; port=443",
            ).valueOrNull(),
        )
        val tied = assertNotNull(
            e.editGroup(
                first, "streaming", "Video", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.STABLE_TRANSFER, 70, "domain=a.example",
            ).valueOrNull(),
        )
        val text = "domain=a.example; port=443; protocol=tcp"
        val preview = assertNotNull(e.preview(tied, text))
        assertEquals(tied.revision, preview.revision)
        assertEquals(ClassificationConfidence.AMBIGUOUS, preview.decision.confidence)
        assertEquals(setOf("games", "streaming"), preview.groups.map { it.id }.toSet())
        assertEquals(2, preview.groups.sumOf { it.selectors.size })
        assertEquals("streaming", assertNotNull(e.preview(tied, "domain=a.example")).decision.selectedGroup)
        val blocked = assertNotNull(
            e.editGroup(
                tied, "servers", "Block", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, "domain=a.example",
            ).valueOrNull(),
        )
        assertEquals(ServiceAccess.BLOCK, assertNotNull(e.preview(blocked, text)).decision.access)
        assertEquals(ClassificationConfidence.UNKNOWN, assertNotNull(e.preview(blocked, "ip=192.0.2.1")).decision.confidence)
        assertEquals(blocked, service.state().valueOrNull())
        assertEquals(tied.revision, assertNotNull(e.preview(tied, text)).revision)
        for (invalid in listOf(
            "", "domain=Example.org", "domain=192.0.2.1", "port=0", "protocol=icmp",
            "domain=a.example; domain=b.example", "ip=example.org", "suffix=a.example", "app=a/b",
        )) {
            assertNull(e.preview(blocked, invalid))
        }
    }

    @Test
    fun previewInactiveProfileDoesNotSelectOrChangeLivePolicy() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val copied = assertNotNull(e.duplicate(start, "Other").valueOrNull())
        val other = copied.profiles.last().id
        val selected = assertNotNull(e.select(copied, other).valueOrNull())
        val edited = assertNotNull(
            e.editGroup(
                selected, "games", "Block", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, "domain=a.example",
            ).valueOrNull(),
        )
        val original = assertNotNull(e.select(edited, start.activeId).valueOrNull())
        val text = "domain=a.example; protocol=tcp; port=443"
        val current = assertNotNull(e.preview(original, text))
        assertEquals(current, e.preview(original, original.activeId, text))
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, current.decision.access)
        val inactive = assertNotNull(e.preview(original, other, text))
        assertEquals(original.revision, inactive.revision)
        assertEquals(ServiceAccess.BLOCK, inactive.decision.access)
        assertEquals(listOf("games"), inactive.groups.map { it.id })
        assertNull(e.preview(original, "missing", text))
        assertNull(e.preview(original, other, "port=0"))
        assertEquals(original, service.state().valueOrNull())
        assertEquals(start.activeId, service.state().valueOrNull()?.activeId)
    }

    @Test
    fun comparesAllSavedProfilesWithTheSameHypotheticalObservation() {
        val service = ServiceProfiles(InMemoryBlobStore(), ManualClock(1_000))
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val allowed = assertNotNull(
            e.editGroup(
                start, "games", "Game", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example",
            ).valueOrNull(),
        )
        val copied = assertNotNull(e.duplicate(allowed, "Other").valueOrNull())
        val selected = assertNotNull(e.select(copied, copied.profiles.last().id).valueOrNull())
        val blocked = assertNotNull(
            e.editGroup(
                selected, "games", "Block", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, "domain=a.example",
            ).valueOrNull(),
        )
        val text = "domain=a.example; protocol=tcp; port=443"
        val results = assertNotNull(e.previewAll(blocked, text))
        assertEquals(blocked.profiles.map { it.id }, results.map { it.decision.profileId })
        assertTrue(results.all { it.revision == blocked.revision })
        assertEquals(listOf(ServiceAccess.KEEP_BASE_POLICY, ServiceAccess.BLOCK), results.map { it.decision.access })
        assertEquals(listOf(ServiceStrategy.LOW_LATENCY, ServiceStrategy.OFF), results.map { it.decision.strategy })
        assertEquals(blocked.profiles.map { e.preview(blocked, it.id, text) }, results)
        assertNull(e.previewAll(blocked, "port=0"))
        assertEquals(blocked, service.state().valueOrNull())
        assertEquals(selected.activeId, service.state().valueOrNull()?.activeId)
    }

    @Test
    fun copyGroupAcrossProfilesPreservesAuthoredPolicyAndIndependentIdentities() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val duplicate = assertNotNull(e.duplicate(start, "Other").valueOrNull())
        val targetId = duplicate.profiles.last().id
        val edited = assertNotNull(
            e.editGroup(
                duplicate, "games", "Game", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 70, "domain=a.example",
            ).valueOrNull(),
        )
        val original = assertNotNull(e.active(edited))
        val group = original.groups.single { it.id == "games" }
        assertEquals(listOf(targetId), e.copyGroupTargets(edited, group.id).map { it.id })
        assertFalse(e.copyGroup(edited, "unknown", targetId, "Copy").isSuccess)
        assertFalse(e.copyGroup(edited, group.id, edited.activeId, "Copy").isSuccess)
        assertFalse(e.copyGroup(edited, group.id, "missing", "Copy").isSuccess)
        assertFalse(e.copyGroup(edited, group.id, targetId, " ").isSuccess)
        assertEquals(edited, service.state().valueOrNull())
        val copied = assertNotNull(e.copyGroup(edited, group.id, targetId, "Copy").valueOrNull())
        val newGroup = copied.profiles.single { it.id == targetId }.groups.last()
        assertTrue(newGroup.id != group.id)
        assertEquals(com.dpsmpx.dppass.routing.ServiceKind.CUSTOM, newGroup.kind)
        assertEquals(group.access, newGroup.access)
        assertEquals(group.priority, newGroup.priority)
        assertEquals(group.strategy, newGroup.strategy)
        assertEquals(group.selectors.map { it.conditions }, newGroup.selectors.map { it.conditions })
        assertTrue(newGroup.selectors.single().id != group.selectors.single().id)
        assertEquals(original, e.active(copied))
        assertEquals(edited.activeId, copied.activeId)
        assertEquals(edited.revision + 1, copied.revision)
        assertEquals(copied, ServiceProfiles(blobs, clock).state().valueOrNull())
        assertFalse(e.copyGroup(edited, group.id, targetId, "Stale").isSuccess)
        assertEquals(copied, service.state().valueOrNull())
        assertEquals(ServiceAccess.BLOCK, e.preview(copied, targetId, "domain=a.example")?.decision?.access)
    }

    @Test
    fun copyBetweenInactiveProfilesLeavesActiveAndSourceUnchanged() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val first = assertNotNull(e.create(start, "Draft A", select = false).valueOrNull())
        val source = first.profiles.last().id
        val second = assertNotNull(e.create(first, "Draft B", select = false).valueOrNull())
        val target = second.profiles.last().id
        val edited = assertNotNull(
            e.editGroup(
                second, source, "games", "Game", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 70, "domain=a.example",
            ).valueOrNull(),
        )
        assertEquals(listOf(target), e.copyGroupTargets(edited, source, "games").map { it.id })
        assertTrue(e.copyGroupSources(edited).any { it.id == source })
        assertFalse(e.copyGroup(edited, source, "games", edited.activeId, "Copy").isSuccess)
        assertFalse(e.copyGroup(edited, source, "games", source, "Copy").isSuccess)
        assertFalse(e.copyGroup(edited, source, "unknown", target, "Copy").isSuccess)
        assertFalse(e.copyGroup(edited, "missing", "games", target, "Copy").isSuccess)
        assertEquals(edited, service.state().valueOrNull())
        val copied = assertNotNull(e.copyGroup(edited, source, "games", target, "Copy").valueOrNull())
        assertEquals(edited.activeId, copied.activeId)
        assertEquals(e.active(edited), e.active(copied))
        assertEquals(edited.profiles.single { it.id == source }, copied.profiles.single { it.id == source })
        assertEquals(ServiceAccess.BLOCK, e.preview(copied, target, "domain=a.example")?.decision?.access)
        assertEquals(copied, ServiceProfiles(blobs, clock).state().valueOrNull())
        assertFalse(e.copyGroup(edited, source, "games", target, "Stale").isSuccess)
    }

    @Test
    fun prepareAndManageInactiveProfilesWithoutSwitchingSelection() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val edited = assertNotNull(e.observationWindow(start, 60_000L).valueOrNull())
        val active = assertNotNull(e.active(edited))
        val created = assertNotNull(e.create(edited, "Draft", select = false).valueOrNull())
        val draft = created.profiles.last()
        assertEquals(edited.activeId, created.activeId)
        assertEquals(active, e.active(created))
        assertTrue(draft.observationWindowMillis != active.observationWindowMillis)
        assertTrue(draft.groups.all { it.selectors.isEmpty() })
        assertFalse(e.rename(edited, draft.id, "Stale").isSuccess)
        assertFalse(e.rename(created, "missing", "Invalid").isSuccess)
        assertFalse(e.rename(created, draft.id, " ").isSuccess)
        assertEquals(created, service.state().valueOrNull())
        val renamed = assertNotNull(e.rename(created, draft.id, " Prepared ").valueOrNull())
        assertEquals(draft.copy(name = "Prepared"), renamed.profiles.last())
        assertFalse(e.duplicate(renamed, "missing", "Invalid").isSuccess)
        val copied = assertNotNull(e.duplicate(renamed, draft.id, "Copy").valueOrNull())
        val copy = copied.profiles.last()
        assertTrue(copy.id != draft.id)
        assertEquals(draft.copy(id = copy.id, name = "Copy"), copy)
        assertEquals(active, e.active(copied))
        assertEquals(edited.activeId, copied.activeId)
        assertEquals(edited.revision + 3, copied.revision)
        assertEquals(copied, ServiceProfiles(blobs, clock).state().valueOrNull())
        assertFalse(e.duplicate(renamed, draft.id, "Stale").isSuccess)
        var full = copied
        repeat(ServiceProfileCodec.MAX_PROFILES - full.profiles.size) { i ->
            full = assertNotNull(e.create(full, "Draft $i", select = false).valueOrNull())
        }
        assertFalse(e.create(full, "Overflow", select = false).isSuccess)
        assertFalse(e.duplicate(full, draft.id, "Overflow").isSuccess)
        assertEquals(full, service.state().valueOrNull())
        assertEquals(active, e.active(full))
    }

    @Test
    fun inactiveGroupEditsUseExplicitProfileIdentityWithoutSwitchingSelection() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val created = assertNotNull(e.create(start, "Draft", select = false).valueOrNull())
        val target = created.profiles.last().id
        val active = assertNotNull(e.active(created))
        val added = assertNotNull(e.addGroup(created, target, "Draft group").valueOrNull())
        val group = added.profiles.last().groups.last()
        val edited = assertNotNull(
            e.editGroup(
                added, target, group.id, "Block", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 90, "domain=a.example",
            ).valueOrNull(),
        )
        assertEquals(ServiceAccess.BLOCK, e.preview(edited, target, "domain=a.example")?.decision?.access)
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, e.preview(edited, "domain=a.example")?.decision?.access)
        assertFalse(e.removeGroup(added, target, group.id).isSuccess)
        assertFalse(e.removeGroup(edited, target, "games").isSuccess)
        assertFalse(e.removeGroup(edited, edited.activeId, group.id).isSuccess)
        assertFalse(e.addGroup(edited, "missing", "Invalid").isSuccess)
        assertFalse(e.observationWindow(edited, target, 59_999L).isSuccess)
        assertFalse(
            e.editGroup(edited, target, "unknown", "Invalid", ServiceAccess.BLOCK, ServiceStrategy.OFF, 0, "domain=a.example").isSuccess,
        )
        assertEquals(edited, service.state().valueOrNull())
        val window = assertNotNull(e.observationWindow(edited, target, 60_000L).valueOrNull())
        assertEquals(60_000L, window.profiles.last().observationWindowMillis)
        val removed = assertNotNull(e.removeGroup(window, target, group.id).valueOrNull())
        assertEquals(created.profiles.last().groups, removed.profiles.last().groups)
        assertEquals(active, e.active(removed))
        assertEquals(created.activeId, removed.activeId)
        assertEquals(created.revision + 4, removed.revision)
        assertEquals(removed, ServiceProfiles(blobs, clock).state().valueOrNull())
    }

    @Test
    fun reorganizeInactiveRulesKeepsActiveProfileAndRevisionIsolation() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val draft = assertNotNull(e.create(start, "Draft", select = false).valueOrNull())
        val profileId = draft.profiles.last().id
        val edited = assertNotNull(
            e.editGroup(
                draft, profileId, "games", "Games", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 70, "domain=a.example\ndomain=b.example",
            ).valueOrNull(),
        )
        val rules = edited.profiles.last().groups.single { it.id == "games" }.selectors
        val ruleId = rules.first().id
        assertFalse(e.splitGroup(edited, "missing", "games", setOf(ruleId), "Split").isSuccess)
        assertFalse(e.splitGroup(edited, profileId, "games", rules.map { it.id }.toSet(), "Split").isSuccess)
        val split = assertNotNull(e.splitGroup(edited, profileId, "games", setOf(ruleId), "Split").valueOrNull())
        val child = split.profiles.last().groups.last()
        assertEquals(ruleId, child.selectors.single().id)
        assertTrue(e.mergeTargets(split, profileId, child.id).any { it.id == "games" })
        assertFalse(e.mergeGroups(edited, profileId, child.id, "games").isSuccess)
        assertFalse(e.moveSelectors(split, profileId, child.id, "unknown", setOf(ruleId)).isSuccess)
        val merged = assertNotNull(e.mergeGroups(split, profileId, child.id, "games").valueOrNull())
        val again = assertNotNull(e.splitGroup(merged, profileId, "games", setOf(ruleId), "Again").valueOrNull())
        val next = again.profiles.last().groups.last()
        assertTrue(e.moveTargets(again, profileId, next.id, setOf(ruleId)).any { it.id == "games" })
        val moved = assertNotNull(e.moveSelectors(again, profileId, next.id, "games", setOf(ruleId)).valueOrNull())
        assertEquals(ServiceAccess.BLOCK, e.preview(moved, profileId, "domain=a.example")?.decision?.access)
        val removed = assertNotNull(e.removeSelector(moved, profileId, "games", ruleId).valueOrNull())
        assertEquals(ServiceAccess.KEEP_BASE_POLICY, e.preview(removed, profileId, "domain=a.example")?.decision?.access)
        assertEquals(ServiceAccess.BLOCK, e.preview(removed, profileId, "domain=b.example")?.decision?.access)
        assertEquals(e.active(start), e.active(removed))
        assertEquals(start.activeId, removed.activeId)
        assertEquals(removed, ServiceProfiles(blobs, clock).state().valueOrNull())
        assertFalse(e.removeSelector(moved, profileId, "games", ruleId).isSuccess)
    }

    @Test
    fun individualStrategyInInactiveProfileKeepsSelectionAndExistingBlocks() {
        val blobs = InMemoryBlobStore()
        val clock = ManualClock(1_000)
        val service = ServiceProfiles(blobs, clock)
        val e = ServiceProfileEditor(service)
        val start = assertNotNull(service.state().valueOrNull())
        val draft = assertNotNull(e.create(start, "Draft", select = false).valueOrNull())
        val profileId = draft.profiles.last().id
        val edited = assertNotNull(
            e.editGroup(
                draft, profileId, "games", "Games", ServiceAccess.KEEP_BASE_POLICY,
                ServiceStrategy.LOW_LATENCY, 70, "domain=a.example\nsuffix=example.org",
            ).valueOrNull(),
        )
        val rules = edited.profiles.last().groups.single { it.id == "games" }.selectors
        assertEquals(listOf(rules.first()), e.individualRules(edited, profileId, "games"))
        assertTrue(e.individualRules(edited, "missing", "games").isEmpty())
        assertFalse(e.individualStrategy(edited, profileId, "games", rules.last().id, "Invalid", ServiceStrategy.OFF).isSuccess)
        val pinned = assertNotNull(
            e.individualStrategy(edited, profileId, "games", rules.first().id, "Individual", ServiceStrategy.BALANCED).valueOrNull(),
        )
        val child = pinned.profiles.last().groups.last()
        assertEquals(listOf(rules.first()), child.selectors)
        assertEquals(100, child.priority)
        assertEquals(ServiceStrategy.BALANCED, e.preview(pinned, profileId, "domain=a.example")?.decision?.strategy)
        val blocked = assertNotNull(
            e.editGroup(
                pinned, profileId, "servers", "Blocked", ServiceAccess.BLOCK,
                ServiceStrategy.OFF, 0, "domain=a.example",
            ).valueOrNull(),
        )
        assertEquals(ServiceAccess.BLOCK, e.preview(blocked, profileId, "domain=a.example")?.decision?.access)
        assertTrue(e.individualRules(blocked, profileId, "servers").isEmpty())
        assertFalse(e.individualStrategy(edited, profileId, "games", rules.first().id, "Stale", ServiceStrategy.OFF).isSuccess)
        assertEquals(e.active(start), e.active(blocked))
        assertEquals(start.activeId, blocked.activeId)
        assertEquals(blocked, ServiceProfiles(blobs, clock).state().valueOrNull())
    }

    @Test
    fun invalidSelectorsDoNotSilentlyNormalize() {
        for (text in listOf(
            "ip=203.0.113.4/24", "domain=Example.org", "port=0", "protocol=icmp",
            "domain=example.org; domain=other.org", "suffix=org", "domain=example.org\ndomain=example.org",
        )) {
            assertNull(ServiceSelectorText.parse(text, emptyList()))
        }
        assertNotNull(
            ServiceSelectorText.parse(
                "domain=example.org,other.org; suffix=service.example; app=org.example.app; protocol=tcp,udp; port=1-443",
                emptyList(),
            ),
        )
    }
}
