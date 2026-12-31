package com.dpsmpx.dppass.cli

import com.dpsmpx.dppass.connection.PersonalVpnRendezvousBrokerApi
import com.sun.net.httpserver.Headers
import java.net.URI
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class BrokerCliTest {
    private fun headers() = Headers().apply {
        set("Authorization", "Bearer " + "A".repeat(42) + "E")
        set("Content-Length", "43")
        set("Content-Type", "application/octet-stream")
    }

    @Test fun acceptsOnlyKnownPostAndExactOriginPath() {
        val request = assertNotNull(brokerHttpRequest("POST", URI("/v1/receive"), headers()))
        assertEquals(43, request.length)
        assertEquals("/v1/receive", request.path)
        for (path in listOf("/v1/register", "/v1/issue", "/v1/receive?x=1", "/v1/%72eceive", "https://example.test/v1/receive")) {
            assertNull(brokerHttpRequest("POST", URI(path), headers()))
        }
        assertNull(brokerHttpRequest("GET", URI("/v1/receive"), headers()))
    }

    @Test fun rejectsDuplicateHeadersEncodingAndOversizedBodyBeforeRead() {
        for (h in listOf(
            headers().apply { add("Authorization", "Bearer invalid") },
            headers().apply { add("Content-Length", "43") },
            headers().apply { add("Content-Type", "application/octet-stream") },
            headers().apply { set("Transfer-Encoding", "chunked") },
            headers().apply { set("Content-Encoding", "gzip") },
            headers().apply { set("Content-Length", (PersonalVpnRendezvousBrokerApi.MAX_BODY + 1).toString()) },
            headers().apply { set("Content-Length", "0") },
            headers().apply { set("Authorization", "Bearer invalid") },
        )) {
            assertNull(brokerHttpRequest("POST", URI("/v1/receive"), h))
        }
    }
}
