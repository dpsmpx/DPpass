package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

class RootSocketNetworkEpochTest {
    @Test fun repeatedEventsKeepGenerationAndNetworkLossInvalidatesIt() {
        val directory = Files.createTempDirectory("dppass-root-socket-epoch-test").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            epoch.publish(null, networkChanged = false)
            assertFalse(file.exists())
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v1 $token 1 WIFI\n", file.readText())
            assertEquals(RootSocketTrainingEpoch(token, 1, "WIFI"), epoch.published)
            epoch.publish("WIFI", networkChanged = false)
            assertEquals("v1 $token 1 WIFI\n", file.readText())
            epoch.publish(null, networkChanged = true)
            assertEquals("v1 $token 2 NONE\n", file.readText())
            assertNull(epoch.published)
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v1 $token 3 WIFI\n", file.readText())
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v1 $token 4 WIFI\n", file.readText())
            assertEquals(listOf("epoch"), directory.list().orEmpty().toList())
            epoch.clear()
            assertFalse(file.exists())
            assertNull(epoch.published)
        } finally {
            directory.deleteRecursively()
        }
    }
}
