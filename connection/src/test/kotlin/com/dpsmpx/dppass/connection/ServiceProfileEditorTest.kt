package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.routing.ServiceAccess
import com.dpsmpx.dppass.routing.ServiceStrategy
import com.dpsmpx.dppass.storage.InMemoryBlobStore
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.test.assertFalse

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
    fun invalidSelectorsDoNotSilentlyNormalize() {
        for (text in listOf("ip=203.0.113.4/24", "domain=Example.org", "port=0", "protocol=icmp", "domain=example.org; domain=other.org", "suffix=org", "domain=example.org\ndomain=example.org")) {
            assertNull(ServiceSelectorText.parse(text, emptyList()))
        }
        assertNotNull(ServiceSelectorText.parse("domain=example.org,other.org; suffix=service.example; app=org.example.app; protocol=tcp,udp; port=1-443", emptyList()))
    }
}
