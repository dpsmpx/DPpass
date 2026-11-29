package com.dpsmpx.dppass.app

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull

class RootSocketNetworkEpochTest {
    @Test fun rankChangesSelectTheCurrentNetworkWithoutRotatingEvidence() {
        val directory = Files.createTempDirectory("dppass-root-socket-ranking-test").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            val allNetworks = 0b100111 // WIFI HTTP, MOBILE TLS, OTHER both
            epoch.publish("WIFI", networkChanged = true, passRanks = allNetworks)
            assertEquals("v2 $token 1 WIFI 2\n", file.readText())
            val before = epoch.published
            epoch.publish("WIFI", networkChanged = false, passRanks = 0)
            assertEquals("v2 $token 1 WIFI 0\n", file.readText())
            assertEquals(before, epoch.published)
            epoch.publish("MOBILE", networkChanged = true, passRanks = allNetworks)
            assertEquals("v2 $token 2 MOBILE 1\n", file.readText())
            epoch.publish("OTHER", networkChanged = true, passRanks = allNetworks)
            assertEquals("v2 $token 3 OTHER 3\n", file.readText())
            epoch.publish("OTHER", networkChanged = true, passRanks = 0)
            assertEquals("v2 $token 4 OTHER 0\n", file.readText())
        } finally {
            directory.deleteRecursively()
        }
    }

    @Test fun repeatedEventsKeepGenerationAndNetworkLossInvalidatesIt() {
        val directory = Files.createTempDirectory("dppass-root-socket-epoch-test").toFile()
        try {
            val file = File(directory, "epoch")
            val token = "0123456789abcdef0123456789abcdef"
            val epoch = RootSocketEpochFile(RootSocketEpochSource(file, token))
            epoch.publish(null, networkChanged = false)
            assertFalse(file.exists())
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v2 $token 1 WIFI 0\n", file.readText())
            assertEquals(RootSocketTrainingEpoch(token, 1, "WIFI"), epoch.published)
            epoch.publish("WIFI", networkChanged = false)
            assertEquals("v2 $token 1 WIFI 0\n", file.readText())
            epoch.publish(null, networkChanged = true)
            assertEquals("v2 $token 2 NONE 0\n", file.readText())
            assertNull(epoch.published)
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v2 $token 3 WIFI 0\n", file.readText())
            epoch.publish("WIFI", networkChanged = true)
            assertEquals("v2 $token 4 WIFI 0\n", file.readText())
            assertEquals(listOf("epoch"), directory.list().orEmpty().toList())
            epoch.clear()
            assertFalse(file.exists())
            assertNull(epoch.published)
        } finally {
            directory.deleteRecursively()
        }
    }
}
