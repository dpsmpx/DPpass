package com.dpsmpx.dppass.connection

import com.dpsmpx.dppass.diagnostics.Secret
import java.util.concurrent.atomic.AtomicInteger

internal class PersonalVpnRelayTlsFixture private constructor(
    private val tls: LoopbackHttpsFixture,
    val acceptedRequests: AtomicInteger,
) : AutoCloseable {
    val origin: String get() = tls.origin

    fun transport(credential: Secret, host: String = origin): PersonalVpnRelayHttps =
        PersonalVpnRelayHttps(host, credential, open = tls::open)

    override fun close() = tls.close()

    companion object {
        fun start(api: PersonalVpnRelayApi): PersonalVpnRelayTlsFixture {
            val count = AtomicInteger()
            val tls = LoopbackHttpsFixture.start("/v1/relay/") { http ->
                try {
                    val h = http.requestHeaders
                    val auth = h["Authorization"]?.singleOrNull()
                    val size = h["Content-Length"]?.singleOrNull()?.toIntOrNull()
                    if (http.requestMethod != "POST" || http.requestURI.rawQuery != null ||
                        auth == null || !auth.startsWith("Bearer ") || size == null ||
                        size !in 1..PersonalVpnRelayFrames.MAX_FRAME_BYTES ||
                        h["Transfer-Encoding"] != null ||
                        h["Content-Type"]?.singleOrNull() != PersonalVpnRendezvousHttps.MEDIA_TYPE
                    ) {
                        http.sendResponseHeaders(400, -1)
                    } else {
                        val body = http.requestBody.readNBytes(size + 1)
                        if (body.size != size) {
                            http.sendResponseHeaders(400, -1)
                        } else {
                            val reply = api.post(http.requestURI.rawPath, Secret(auth.removePrefix("Bearer ")), body)
                            val bytes = reply.body()
                            if (reply.status != 200) {
                                http.sendResponseHeaders(reply.status, -1)
                            } else {
                                count.incrementAndGet()
                                http.responseHeaders.set("Content-Type", PersonalVpnRendezvousHttps.MEDIA_TYPE)
                                http.sendResponseHeaders(200, bytes.size.toLong())
                                http.responseBody.write(bytes)
                            }
                        }
                    }
                } finally {
                    http.close()
                }
            }
            return PersonalVpnRelayTlsFixture(tls, count)
        }
    }
}
