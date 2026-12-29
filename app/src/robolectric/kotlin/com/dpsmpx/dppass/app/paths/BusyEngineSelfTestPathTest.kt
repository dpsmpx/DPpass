package com.dpsmpx.dppass.app.paths

import com.dpsmpx.dppass.app.DeviceSelfTest
import com.dpsmpx.dppass.engine.CompilePlan
import com.dpsmpx.dppass.engine.EngineState
import com.dpsmpx.dppass.engine.TrafficStats
import com.dpsmpx.dppass.engine.xray.XrayCompiler
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import kotlin.test.assertEquals
import kotlin.test.assertNotNull

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [26, 29, 36])
class BusyEngineSelfTestPathTest {
    @Test
    fun nativeValidationDuringSessionKeepsTheSameOwnerAndNoTraffic() = Act().use { act ->
        val engine = act.graph(act.launch()).engine
        val template = assertNotNull(DeviceSelfTest.profileTemplate())
        val plan = CompilePlan(template.profiles.single().id, withTun = false)
        val config = assertNotNull(XrayCompiler().compile(template, plan).valueOrNull())
        runBlocking {
            val session = assertNotNull(engine.start(config, null).valueOrNull())
            try {
                val busy = DeviceSelfTest.validateProfiles(template, engine::validate)
                assertEquals(
                    "profiles_total=17 imported_compiled=17 native_accepted=0 native_partial=17 native_failed=0",
                    DeviceSelfTest.profileSummary(busy),
                )
                assertEquals(EngineState.RUNNING, session.state())
                assertEquals(TrafficStats(0, 0), session.stats())
            } finally {
                session.stop()
            }
            val idle = DeviceSelfTest.validateProfiles(template, engine::validate)
            assertEquals(
                "profiles_total=17 imported_compiled=17 native_accepted=17 native_partial=0 native_failed=0",
                DeviceSelfTest.profileSummary(idle),
            )
        }
    }
}
