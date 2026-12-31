package com.dpsmpx.dppass.subscriptions

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

class SubscriptionHttpsTargetTest {
    @Test
    fun preservesValidEncodedTargets() {
        for (raw in listOf(
            "https://example.test", "HTTPS://example.test/", "https://example.test:1",
            "https://example.test:65535/path", "https://[::1]:443/a%2Fb?q=%23",
            "https://127.0.0.1", "https://xn--e1afmkfd.xn--p1ai/path",
            "https://example.test/a%20b", "https://example.test/?q=a@b",
            "https://example.test/a%23b", "https://example.test:00443/path",
            "https://example.test/a?x=1&x=2", "https://example.test/?",
        )) {
            assertEquals(raw, SubscriptionHttpsTarget.parse(raw)?.toString())
        }
    }

    @Test
    fun rejectsInvalidAndAmbiguousTargets() {
        for (raw in listOf(
            "", "http://example.test", "https://", "https:///path", "https:example.test",
            "https://example.test:", "https://example.test:0", "https://example.test:-1",
            "https://example.test:65536", "https://example.test:2147483648",
            "https://user@example.test/a", "https://user:pass@example.test", "https://@example.test",
            "https://example.test/a#fragment", "https://example.test/#", "https://example.test/a b",
            "https://example.test/a\t", "https://example.test/a\nq", "https://example.test/a\u0000",
            "https://example.test/a%", "https://bad_host.test", "https://example.test:+1",
            "https://[::1", "https://[::1]:", "https://пример.рф/a", "//example.test",
            "https://example.test/\\foo", "https://example.test/\u007f", " https://example.test/",
            "https://example.test/\u00a0",
        )) {
            assertNull(SubscriptionHttpsTarget.parse(raw))
        }
    }
}
