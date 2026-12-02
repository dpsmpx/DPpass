package com.dpsmpx.dppass.app.screens

import com.dpsmpx.dppass.app.device.DeviceTests
import com.dpsmpx.dppass.app.device.RootHotspotDeviceTests
import org.junit.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class DeviceSuiteSelectionTest {
    @Test
    fun manualRootCasesRequireExactSelection() {
        val manual = RootHotspotDeviceTests
        assertTrue(manual in DeviceTests.ALL)
        assertFalse(manual in DeviceTests.AUTOMATIC)
        assertEquals(
            DeviceTests.AUTOMATIC.flatMap { suite -> suite.cases.map { suite.name to it } },
            DeviceTests.select(emptyList()),
        )
        assertTrue(DeviceTests.select(listOf(manual.name)).isEmpty())
        for (case in manual.cases) {
            assertEquals(listOf(manual.name to case), DeviceTests.select(listOf("${manual.name}.${case.name}")))
        }
    }
}
