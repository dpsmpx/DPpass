package com.dpsmpx.dppass.app.ui

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

class AboutNoticeCatalogTest {
    @Test
    fun onlyPackagedOptionalGroupsAreShownButCoreIsAlwaysRequired() {
        val optional = listOf("zapret2", "byedpi", "localdpi", "alpine", "v2fly", "personal-vpn")
        for (mask in 0 until (1 shl optional.size)) {
            val present = optional.filterIndexed { i, _ -> mask and (1 shl i) != 0 }
            val groups = AboutNoticeCatalog.installed { if (it in present) listOf("marker") else emptyList() }
            assertEquals(listOf("notices", "geodata") + present, groups.map { it.directory })
            assertTrue(groups.all { it.files.isNotEmpty() && it.files.all { name -> '/' !in name && name != ".." } })
            assertEquals(
                present.filter { it in listOf("alpine", "v2fly", "personal-vpn") },
                groups.filter { it.reviewPending }.map { it.directory },
            )
        }
    }

    @Test
    fun v2flyShowsNoticesAndManifestWithReviewPending() {
        val groups = AboutNoticeCatalog.installed { if (it == "v2fly") listOf("NOTICES.txt", "manifest.json") else emptyList() }
        val worker = groups.single { it.directory == "v2fly" }
        assertEquals(listOf("NOTICES.txt", "manifest.json"), worker.files)
        assertTrue(worker.reviewPending)
    }

    @Test
    fun blankNoticeDoesNotPretendToContainLicenseText() {
        assertTrue(AboutNoticeCatalog.split("").isEmpty())
        assertTrue(AboutNoticeCatalog.split("  \n\t").isEmpty())
    }

    @Test
    fun licenseHeadingsAndLongSectionsStayReadable() {
        assertEquals(listOf("text", "--- [1] ---\nlicense"), AboutNoticeCatalog.split("text\n--- [1] ---\nlicense"))
        val huge = "x".repeat(20001)
        val chunks = AboutNoticeCatalog.split(huge)
        assertTrue(chunks.all { it.length <= 8192 })
        assertEquals(huge, chunks.joinToString(""))
    }
}
