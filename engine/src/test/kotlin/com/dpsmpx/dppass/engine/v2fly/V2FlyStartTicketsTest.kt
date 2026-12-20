package com.dpsmpx.dppass.engine.v2fly

import com.dpsmpx.dppass.core.ProfileId
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class V2FlyStartTicketsTest {
    private var time = 10L
    private val tickets = V2FlyStartTickets<List<Int>> { time }
    private val config = listOf(1)
    private val server = ProfileId("server")
    private val other = ProfileId("other")
    private fun issue() = assertNotNull(tickets.issue(1, config, server, ComparisonEngine.V2FLY))
    private fun dispatch(id: String) = tickets.dispatch(id, 1, config, server)
    private fun take(id: String) = tickets.take(id, 1, config, server)

    @Test
    fun engineIsFixedBeforeConsentAndCannotBeReplacedByALateCommand() {
        val old = issue()
        assertTrue(dispatch(old))
        tickets.clear()
        val id = assertNotNull(tickets.issue(1, config, server, ComparisonEngine.XRAY))
        assertNull(tickets.issue(1, config, server, ComparisonEngine.V2FLY))
        assertTrue(dispatch(id))
        assertNull(take(old))
        assertEquals(ComparisonEngine.XRAY, assertNotNull(take(id)).engine)
        assertNull(take(id))
        val next = issue()
        assertTrue(dispatch(next))
        assertEquals(ComparisonEngine.V2FLY, assertNotNull(take(next)).engine)
    }

    @Test
    fun exactlyOneDispatchAndStart() {
        val id = issue()
        assertNull(tickets.issue(1, config, server, ComparisonEngine.V2FLY))
        assertTrue(dispatch(id))
        assertFalse(dispatch(id))
        assertNull(take("unknown"))
        val selected = assertNotNull(take(id))
        assertTrue(selected.matches(config, server))
        assertFalse(selected.matches(listOf(1), server))
        assertFalse(selected.matches(config, other))
        assertNull(take(id))
        assertNull(take(issue()))
    }

    @Test
    fun consentCannotFollowChangedIdentityOrRevision() {
        assertFalse(tickets.dispatch(issue(), 1, listOf(1), server))
        assertFalse(tickets.dispatch(issue(), 1, config, other))
        assertFalse(tickets.dispatch(issue(), 2, config, server))
        val id = issue()
        assertTrue(dispatch(id))
        assertNull(tickets.take(id, 2, config, server))
        assertNull(take(id))
        val next = issue()
        assertTrue(dispatch(next))
        assertNull(tickets.take(next, 1, config, other))
        assertNull(take(next))
    }

    @Test
    fun stopOrLateResultCannotConsumeReplacement() {
        val old = issue()
        assertTrue(dispatch(old))
        tickets.clear()
        val next = issue()
        tickets.discard(old)
        assertNull(take(old))
        assertTrue(dispatch(next))
        assertNotNull(take(next))
        val denied = issue()
        tickets.discard(denied)
        assertFalse(dispatch(denied))
    }

    @Test
    fun consentAndServiceShareOneDeadline() {
        val id = issue()
        time += 29_999
        assertTrue(dispatch(id))
        time++
        assertNull(take(id))
        val next = issue()
        time += 100
        assertTrue(dispatch(next))
        time--
        assertNull(take(next))
        time++
        assertNull(take(next))
    }
}
