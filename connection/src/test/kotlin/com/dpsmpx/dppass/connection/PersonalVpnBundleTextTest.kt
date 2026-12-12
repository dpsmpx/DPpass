package com.dpsmpx.dppass.connection

import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PersonalVpnBundleTextTest {
    private val wire = Base64.getUrlEncoder().withoutPadding().encodeToString(
        "DPPSUB01".encodeToByteArray() + ByteArray(100),
    )

    @Test fun recognizesRoleButNotAuthentication() {
        assertEquals(PersonalVpnBundleText.Role.CLIENT, PersonalVpnBundleText.role("dppass-client-v1:$wire"))
        assertEquals(PersonalVpnBundleText.Role.SERVER, PersonalVpnBundleText.role("dppass-server-v1:$wire"))
        for (text in listOf(
            "dppass-client-v2:$wire", "dppass-client-v1:bad!", "dppass-server-v1:$wire=",
            "dppass-server-v1:" + "A".repeat(8192), " dppass-client-v1:$wire",
        )) {
            assertTrue(PersonalVpnBundleText.candidate(text))
            assertNull(PersonalVpnBundleText.role(text))
        }
        assertFalse(PersonalVpnBundleText.candidate("https://example.test/subscription"))
        assertNull(PersonalVpnBundleText.role("https://example.test/subscription"))
    }
}
