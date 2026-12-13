package com.dpsmpx.dppass.app.paths

import com.dpsmpx.dppass.R
import com.dpsmpx.dppass.app.AppPrefs
import com.dpsmpx.dppass.app.ui.Host
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.engine.ServerlessPlan
import com.dpsmpx.dppass.routing.DnsPolicy
import com.dpsmpx.dppass.routing.DnsRoute
import com.dpsmpx.dppass.routing.DnsServer
import com.dpsmpx.dppass.routing.DnsTransport
import com.dpsmpx.dppass.routing.SplitSites
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotEquals
import kotlin.test.assertTrue

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class AdultFilterPathTest {
    @Test
    fun defaultFilterValidatesWithInstalledGeodataAndTogglesIndependently() = Act().use { act ->
        val activity = act.launch()
        val core = act.graph(activity).core
        val server = DnsServer("local", DnsTransport.System, DnsRoute.DIRECT)
        val plan = ServerlessPlan(DnsPolicy(listOf(server), "local", leakProtection = false), SplitSites.NONE, splitRest = true)
        fun compile() = checkNotNull(core.compiler.compileServerless(plan).valueOrNull())
        val prefs = AppPrefs(activity)
        assertTrue(prefs.blockAdult)
        val enabled = compile()
        assertTrue(runBlocking { core.engine.validate(enabled) } is Outcome.Success)
        val ads = core.userPolicy.currentOrDefault().blockAds
        act.d.main { (activity as Host).showTab(Host.TAB_SETTINGS) }
        val label = activity.getString(R.string.settings_block_adult)
        act.tap(activity, label)
        assertFalse(AppPrefs(activity).blockAdult)
        assertNotEquals(enabled.checksum, compile().checksum)
        assertEquals(ads, core.userPolicy.currentOrDefault().blockAds)
        act.tap(activity, label)
        assertTrue(prefs.blockAdult)
        assertEquals(enabled.checksum, compile().checksum)
    }
}
