package com.dpsmpx.dppass.subscriptions

import com.dpsmpx.dppass.core.ManualClock
import com.dpsmpx.dppass.core.SubscriptionId
import com.dpsmpx.dppass.diagnostics.DiagCode
import com.dpsmpx.dppass.diagnostics.Outcome
import com.dpsmpx.dppass.diagnostics.Secret
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayInputStream
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** Соединение без сети: ответ задан тестом, заголовки запроса записываются. */
private class FakeConnection(
    url: URL,
    private val code: Int,
    private val headers: Map<String, String> = emptyMap(),
    private val body: () -> InputStream = { ByteArrayInputStream(ByteArray(0)) },
) : HttpURLConnection(url) {
    val sent = LinkedHashMap<String, String>()

    override fun setRequestProperty(key: String, value: String) {
        sent[key] = value
    }

    override fun getResponseCode(): Int = code
    override fun getHeaderFields(): Map<String?, List<String>> = headers.mapValues { listOf(it.value) } + mapOf(null to listOf("HTTP/1.1 $code"))
    override fun getHeaderField(name: String): String? = headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value
    override fun getInputStream(): InputStream = body()
    override fun getErrorStream(): InputStream = body()
    override fun connect() = Unit
    override fun disconnect() = Unit
    override fun usingProxy(): Boolean = false
}

class HttpsSubscriptionFetcherTest {
    @Test
    fun redirectToAnotherOriginDoesNotReceiveDeviceIdentifier() {
        val first = FakeConnection(URL("https://sub.example.test/one"), 302, mapOf("Location" to "https://other.example.test/two"))
        val second = FakeConnection(URL("https://other.example.test/two"), 200)
        val (result, _) = fetch(request("https://sub.example.test/one", Secret("device-id")), first, second)
        assertIs<Outcome.Success<*>>(result)
        assertEquals("device-id", first.sent[SubscriptionRequest.DEVICE_ID_HEADER])
        assertFalse(SubscriptionRequest.DEVICE_ID_HEADER in second.sent)
    }

    @Test
    fun continuousSmallReadsCannotExtendTheTotalDeadline() = runBlocking {
        var reads = 0
        val connection = FakeConnection(URL("https://sub.example.test/slow"), 200, body = {
            object : InputStream() {
                override fun read(): Int = error("используется пакетное чтение")
                override fun read(bytes: ByteArray, off: Int, len: Int): Int {
                    reads++
                    clock.advance(600)
                    bytes[off] = 1
                    return 1
                }
            }
        })
        val fetcher = HttpsSubscriptionFetcher(clock, deadlineClock = clock) { connection }
        val result = fetcher.fetch(request("https://sub.example.test/slow"), FetchPolicy(timeoutMillis = 1000))
        assertIs<Outcome.Failure>(result)
        assertEquals(2, reads)
    }

    @Test
    fun partialOrDeltaResponseNeverBecomesCandidate() {
        val url = URL("https://sub.example.test/token")
        for ((status, headers) in listOf(
            206 to emptyMap(),
            226 to emptyMap(),
            200 to mapOf("Content-Range" to "bytes 0-5/100"),
            206 to mapOf("x-hwid-max-devices-reached" to "true"),
        )) {
            val (result, _) = fetch(
                request(url.toString()),
                FakeConnection(url, status, headers) {
                    error("partial response body must not be read")
                },
            )
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
        }
    }

    @Test
    fun notModifiedAndOtherNonRedirectStatusesNeverFollowLocation() {
        val url = URL("https://sub.example.test/token")
        for (status in listOf(300, 304, 305, 306)) {
            val (result, opened) = fetch(
                request(url.toString()),
                FakeConnection(
                    url, status,
                    mapOf("Location" to "https://other.example.test/next", "x-hwid-max-devices-reached" to "true"),
                ) {
                    error("non-redirect body must not be read")
                },
            )
            assertIs<Outcome.Failure>(result)
            assertEquals(listOf(url), opened)
        }
    }

    @Test
    fun normalRelativeRedirectStillWorksWithIdentifier() {
        val first = URL("https://sub.example.test/first")
        val second = URL("https://sub.example.test/second")
        val a = FakeConnection(first, 307, mapOf("Location" to "/second"))
        val b = FakeConnection(second, 200) { ByteArrayInputStream("complete".toByteArray()) }
        val (result, opened) = fetch(request(first.toString(), Secret("id")), a, b)
        assertEquals(listOf(first, second), opened)
        assertEquals("id", b.sent[SubscriptionRequest.DEVICE_ID_HEADER])
        assertEquals("complete", result.valueOrNull()!!.bytes.toString(Charsets.UTF_8))
    }

    @Test
    fun zeroProgressReadFailsRatherThanSpinning() {
        val url = URL("https://sub.example.test/token")
        var reads = 0
        val (result, _) = fetch(
            request(url.toString()),
            FakeConnection(url, 200) {
                object : InputStream() {
                    override fun read(): Int = error("bulk read required")
                    override fun read(bytes: ByteArray, off: Int, len: Int): Int {
                        reads++
                        check(reads == 1)
                        return 0
                    }
                }
            },
        )
        assertEquals(1, reads)
        assertEquals(DiagCode.ENDPOINT_UNREACHABLE, result.errors.single().code)
    }

    @Test
    fun cancellationDuringReadDoesNotReturnPayload() = runBlocking {
        var returned = false
        var opened = 0
        val child = launch {
            val job = currentCoroutineContext()[Job]!!
            val url = URL("https://sub.example.test/token")
            val conn = FakeConnection(url, 200) {
                object : InputStream() {
                    override fun read(): Int = error("bulk read required")
                    override fun read(bytes: ByteArray, off: Int, len: Int): Int {
                        job.cancel()
                        return -1
                    }
                }
            }
            HttpsSubscriptionFetcher(clock) { opened++; conn }.fetch(request(url.toString()), policy)
            returned = true
        }
        child.join()
        assertTrue(child.isCancelled)
        assertEquals(1, opened)
        assertFalse(returned)
    }

    @Test
    fun expiredDeadlineAfterFinalClockReadRejectsPayload() = runBlocking {
        val deadline = ManualClock(0)
        val wall = object : com.dpsmpx.dppass.core.Clock {
            override fun nowMillis(): Long {
                deadline.advance(1000)
                return 100L
            }
        }
        val url = URL("https://sub.example.test/token")
        val conn = FakeConnection(url, 200) { ByteArrayInputStream("complete".toByteArray()) }
        val result = HttpsSubscriptionFetcher(wall, deadlineClock = deadline) { conn }
            .fetch(request(url.toString()), FetchPolicy(timeoutMillis = 1000))
        assertEquals(DiagCode.ENDPOINT_UNREACHABLE, result.errors.single().code)
    }

    private val clock = ManualClock(0)
    private val policy = FetchPolicy()

    private fun request(url: String, deviceId: Secret? = null) =
        SubscriptionRequest(SubscriptionSource.Url(Secret(url)), "DPpass/test", deviceId)

    private fun fetch(req: SubscriptionRequest, vararg answers: FakeConnection, p: FetchPolicy = policy): Pair<Outcome<FetchedPayload>, List<URL>> {
        val opened = mutableListOf<URL>()
        val queue = ArrayDeque(answers.toList())
        val f = HttpsSubscriptionFetcher(clock) { url -> opened += url; queue.removeFirst() }
        return runBlocking { f.fetch(req, p) } to opened
    }

    @Test
    fun onlyHttpsIsFetched() {
        val (r, opened) = fetch(request("http://sub.example.com/token-1"))
        assertIs<Outcome.Failure>(r)
        assertTrue(opened.isEmpty(), "по http:// соединение не открывается")
    }

    @Test
    fun malformedInitialAuthorityNeverOpensConnection() {
        for (address in listOf(
            "https:/token",
            "https:///token",
            "https:token",
            "https://sub.example.test:/token",
            "https://sub.example.test:0/token",
            "https://sub.example.test:65536/token",
        )) {
            val (result, opened) = fetch(request(address))
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
            assertTrue(opened.isEmpty())
        }
    }

    @Test
    fun initialUserInfoAndFragmentAreRejectedWithoutLeakingSecrets() {
        for (address in listOf(
            "https://user:fixture-secret@sub.example.test/token",
            "https://sub.example.test/token#fixture-secret",
        )) {
            val (result, opened) = fetch(request(address, Secret("device-id")))
            assertIs<Outcome.Failure>(result)
            assertFalse("fixture-secret" in result.errors.single().message)
            assertTrue(opened.isEmpty())
        }
    }

    @Test
    fun initialWhitespaceAndControlsAreNotSilentlyTrimmed() {
        for (address in listOf(
            " https://sub.example.test/token",
            "https://sub.example.test/token ",
            "https://sub.example.test/\u0000token",
            "https://sub.example.test/token\n",
        )) {
            val (result, opened) = fetch(request(address))
            assertIs<Outcome.Failure>(result)
            assertTrue(opened.isEmpty())
        }
    }

    @Test
    fun malformedRedirectDoesNotOpenSecondConnection() {
        val first = URL("https://sub.example.test/token")
        for (location in listOf(
            "https:next",
            "///next",
            "https://other.example.test:0/next",
            "https://other.example.test:65536/next",
            "https://other.example.test:/next",
            "https://user:fixture-secret@other.example.test/next",
            "/next#fixture-secret",
            "/next\r\n",
        )) {
            val (result, opened) = fetch(request(first.toString()), FakeConnection(first, 302, mapOf("Location" to location)))
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
            assertFalse("fixture-secret" in result.errors.single().message)
            assertEquals(listOf(first), opened)
        }
    }

    @Test
    fun duplicateLocationWithDifferentCaseIsRejected() {
        val url = URL("https://sub.example.test/token")
        val response = FakeConnection(url, 302, mapOf("Location" to "/one", "location" to "/two"))
        val (result, opened) = fetch(request(url.toString()), response)
        assertIs<Outcome.Failure>(result)
        assertEquals(listOf(url), opened)
    }

    @Test
    fun caseInsensitiveLocationStillWorks() {
        val first = URL("https://sub.example.test/token")
        val next = URL("https://sub.example.test/next")
        val (result, opened) = fetch(
            request(first.toString()),
            FakeConnection(first, 302, mapOf("lOcAtIoN" to "/next")),
            FakeConnection(next, 200),
        )
        assertIs<Outcome.Success<*>>(result)
        assertEquals(listOf(first, next), opened)
    }

    @Test
    fun duplicateControlHeadersFailBeforeBodyIsRead() {
        val url = URL("https://sub.example.test/token")
        for (name in listOf("routing", "x-hwid-not-supported", "x-hwid-max-devices-reached")) {
            val (result, opened) = fetch(
                request(url.toString()),
                FakeConnection(url, 200, mapOf(name to "true", name.uppercase() to "false")) {
                    error("ambiguous response body must not be read")
                },
            )
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
            assertEquals(listOf(url), opened)
        }
    }

    @Test
    fun repeatedInformationalHeadersAreNotSilentlyOverwritten() {
        val url = URL("https://sub.example.test/token")
        val (result, _) = fetch(
            request(url.toString()),
            FakeConnection(url, 200, mapOf("X-Fixture" to "one", "x-fixture" to "two")),
        )
        assertEquals("one, two", result.valueOrNull()!!.headers["x-fixture"])
    }

    @Test
    fun validExplicitPortAndEncodedPathStillWork() {
        val url = URL("https://sub.example.test:8443/a%20b?token=a%2Bb")
        val (result, opened) = fetch(request(url.toString()), FakeConnection(url, 200))
        assertIs<Outcome.Success<*>>(result)
        assertEquals(listOf(url), opened)
    }

    @Test
    fun redirectToDifferentPortDoesNotReceiveDeviceIdentifier() {
        val first = URL("https://sub.example.test/token")
        val next = URL("https://sub.example.test:8443/next")
        val a = FakeConnection(first, 302, mapOf("Location" to next.toString()))
        val b = FakeConnection(next, 200)
        val (result, opened) = fetch(request(first.toString(), Secret("id")), a, b)
        assertIs<Outcome.Success<*>>(result)
        assertEquals(listOf(first, next), opened)
        assertEquals("id", a.sent[SubscriptionRequest.DEVICE_ID_HEADER])
        assertFalse(SubscriptionRequest.DEVICE_ID_HEADER in b.sent)
    }

    @Test
    fun queryOnlyRedirectPreservesEncodedPathAndPort() {
        val first = URL("https://sub.example.test:8443/a%20b/token?old=1")
        for (query in listOf("?new=2", "?", "?token=a%2Bb")) {
            val next = URL("https://sub.example.test:8443/a%20b/token$query")
            val a = FakeConnection(first, 302, mapOf("Location" to query))
            val b = FakeConnection(next, 200)
            val (result, opened) = fetch(request(first.toString(), Secret("id")), a, b)
            assertIs<Outcome.Success<*>>(result)
            assertEquals(listOf(first.toExternalForm(), next.toExternalForm()), opened.map { it.toExternalForm() })
            assertEquals("id", b.sent[SubscriptionRequest.DEVICE_ID_HEADER])
        }
    }

    @Test
    fun queryOnlyRedirectNeverReinterpretsPathAsAuthority() {
        val first = URL("https://sub.example.test//other.example.test/token")
        val next = URL("https://sub.example.test//other.example.test/token?new=2")
        val a = FakeConnection(first, 302, mapOf("Location" to "?new=2"))
        val b = FakeConnection(next, 200)
        val (result, opened) = fetch(request(first.toString(), Secret("id")), a, b)
        assertIs<Outcome.Success<*>>(result)
        assertEquals(listOf(first.toExternalForm(), next.toExternalForm()), opened.map { it.toExternalForm() })
        assertEquals("id", b.sent[SubscriptionRequest.DEVICE_ID_HEADER])
    }

    @Test
    fun exactDeclaredLengthAcceptedIncludingZero() {
        val url = URL("https://sub.example.test/token")
        for (body in listOf("", "complete", "тест")) {
            val bytes = body.toByteArray()
            val (result, _) = fetch(
                request(url.toString()),
                FakeConnection(url, 200, mapOf("Content-Length" to bytes.size.toString())) { ByteArrayInputStream(bytes) },
            )
            assertIs<Outcome.Success<*>>(result)
            assertTrue(bytes.contentEquals(result.valueOrNull()!!.bytes))
        }
    }

    @Test
    fun prematureEofOrExcessBodyCannotBecomeCandidate() {
        val url = URL("https://sub.example.test/token")
        for (declared in listOf("7", "9", "0")) {
            val (result, _) = fetch(
                request(url.toString()),
                FakeConnection(url, 200, mapOf("Content-Length" to declared)) {
                    ByteArrayInputStream("complete".toByteArray())
                },
            )
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
        }
    }

    @Test
    fun malformedAndAmbiguousContentLengthsFailBeforeReading() {
        val url = URL("https://sub.example.test/token")
        val invalid = listOf("", "-1", "+1", "1, 1", "1 2", "9223372036854775808", "١", "1\r\n")
        val headers = invalid.map { mapOf("Content-Length" to it) } + listOf(
            mapOf("Content-Length" to "1", "content-length" to "2"),
            mapOf("Content-Length" to "1", "content-length" to "1"),
            mapOf("Content-Length" to "1", "Transfer-Encoding" to "chunked"),
        )
        for (header in headers) {
            val (result, _) = fetch(
                request(url.toString()),
                FakeConnection(url, 200, header) { error("ambiguous response body must not be read") },
            )
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
        }
    }

    @Test
    fun declaredOversizeFailsBeforeReading() {
        val url = URL("https://sub.example.test/token")
        val (result, _) = fetch(
            request(url.toString()),
            FakeConnection(url, 200, mapOf("Content-Length" to "5")) { error("oversize response body must not be read") },
            p = FetchPolicy(maxBytes = 4),
        )
        assertEquals(DiagCode.SUBSCRIPTION_TOO_LARGE, result.errors.single().code)
    }

    @Test
    fun responseWithoutLengthStillUsesStreamingLimit() {
        val url = URL("https://sub.example.test/token")
        val (result, _) = fetch(
            request(url.toString()),
            FakeConnection(url, 200, mapOf("Transfer-Encoding" to "chunked")) { ByteArrayInputStream("complete".toByteArray()) },
            p = FetchPolicy(maxBytes = 8),
        )
        assertEquals("complete", result.valueOrNull()!!.bytes.toString(Charsets.UTF_8))
    }

    @Test
    fun ambiguousDeviceRefusalFlagNeverReadsBody() {
        val url = URL("https://sub.example.test/token")
        for (name in listOf("x-hwid-not-supported", "x-hwid-max-devices-reached")) {
            for (value in listOf("true, false", "true, true", "1", "yes", "true\r", "\ntrue")) {
                val (result, _) = fetch(
                    request(url.toString()),
                    FakeConnection(url, 200, mapOf(name to value)) { error("ambiguous response must not be read") },
                )
                assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
            }
        }
    }

    @Test
    fun deviceRefusalOnErrorStatusAcceptsCaseAndHttpWhitespace() {
        val url = URL("https://sub.example.test/token")
        for (name in listOf("X-HWID-NOT-SUPPORTED", "X-HWID-MAX-DEVICES-REACHED")) {
            val (result, _) = fetch(request(url.toString()), FakeConnection(url, 404, mapOf(name to " \tTRUE\t ")))
            assertIs<Outcome.Success<*>>(result)
        }
    }

    @Test
    fun falseOrAbsentDeviceRefusalDoesNotMakeHttpErrorSuccessful() {
        val url = URL("https://sub.example.test/token")
        for (value in listOf("", "FALSE", " \tfalse\t ")) {
            val (result, _) = fetch(
                request(url.toString()),
                FakeConnection(url, 404, mapOf("x-hwid-not-supported" to value)) { error("HTTP error must not be read") },
            )
            assertEquals(DiagCode.SUBSCRIPTION_FETCH_FAILED, result.errors.single().code)
        }
    }

    @Test
    fun sendsExactlyTheRequestHeaders() {
        val url = URL("https://sub.example.com/token-1")
        val plain = FakeConnection(url, 200)
        fetch(request(url.toString()), plain)
        assertEquals(setOf("User-Agent", "Accept"), plain.sent.keys)
        assertEquals("DPpass/test", plain.sent["User-Agent"])

        val id = DeviceId.generate()
        val withId = FakeConnection(url, 200)
        fetch(request(url.toString(), id), withId)
        assertEquals(setOf("User-Agent", "Accept", "x-hwid"), withId.sent.keys)
        assertEquals(id.reveal(), withId.sent["x-hwid"])
    }

    @Test
    fun timeoutIsSetForConnectAndReadWithinBounds() {
        assertEquals(20_000L, FetchPolicy().timeoutMillis, "как в PERFORMANCE_BUDGET §2")
        val url = URL("https://sub.example.com/token-1")
        for ((asked, applied) in listOf(20_000L to 20_000, 10L to 1_000, 600_000L to 120_000)) {
            val c = FakeConnection(url, 200)
            fetch(request(url.toString()), c, p = FetchPolicy(timeoutMillis = asked))
            assertEquals(applied to applied, c.connectTimeout to c.readTimeout, "срок $asked мс")
        }
        // Срок вышел посреди тела: отказ «сервер недоступен», а не обрезанная подписка.
        val stalled = FakeConnection(url, 200, body = {
            object : InputStream() {
                override fun read(): Int = throw SocketTimeoutException("Read timed out")
            }
        })
        val (r, _) = fetch(request(url.toString()), stalled)
        assertEquals(DiagCode.ENDPOINT_UNREACHABLE, assertIs<Outcome.Failure>(r).errors.single().code)
    }

    @Test
    fun sizeLimitStopsReadingEarly() {
        var read = 0L
        val endless = object : InputStream() {
            override fun read(): Int = 'A'.code.also { read++ }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                b.fill('A'.code.toByte(), off, off + len)
                read += len
                return len
            }
        }
        val url = URL("https://sub.example.com/token-1")
        val (r, _) = fetch(request(url.toString()), FakeConnection(url, 200) { endless }, p = FetchPolicy(maxBytes = 1000))
        assertEquals(DiagCode.SUBSCRIPTION_TOO_LARGE, r.errors.single().code)
        assertTrue(read <= 1001, "прочитано $read байт при пределе 1000")
    }

    @Test
    fun redirectsFollowOnlyHttps() {
        val a = URL("https://sub.example.com/token-1")
        val b = URL("https://sub2.example.com/token-1")
        val (ok, opened) = fetch(
            request(a.toString()),
            FakeConnection(a, 302, mapOf("Location" to b.toString())),
            FakeConnection(b, 200, mapOf("Profile-Title" to "T")) { ByteArrayInputStream("x".toByteArray()) },
        )
        assertEquals(listOf(a, b), opened)
        assertEquals("T", ok.valueOrNull()!!.headers["profile-title"], "имена заголовков — в нижнем регистре")

        val (bad, opened2) = fetch(request(a.toString()), FakeConnection(a, 301, mapOf("Location" to "http://sub.example.com/token-1")))
        assertIs<Outcome.Failure>(bad)
        assertEquals(listOf(a), opened2)
    }

    @Test
    fun httpErrorNamesStatusNotAddress() {
        val url = URL("https://sub.example.com/token-1")
        val (r, _) = fetch(request(url.toString()), FakeConnection(url, 500))
        val message = r.errors.single().message
        assertTrue("500" in message, message)
        assertFalse("token-1" in message, message)
    }

    @Test
    fun deviceRefusalOnErrorStatusReachesThePipeline() = runBlocking {
        // Remnawave может ответить и 404 с признаками лимита устройств: это отказ D-33, а не «ошибка HTTP».
        val url = URL("https://sub.example.com/token-1")
        val conn = FakeConnection(url, 404, mapOf("x-hwid-active" to "true", "x-hwid-not-supported" to "true"))
        val f = HttpsSubscriptionFetcher(clock) { conn }
        val sub = Subscription(SubscriptionId("s1"), "S", SubscriptionSource.Url(Secret(url.toString())))
        val r = SubscriptionUpdater(f, clock, "test").update(sub) { ps, _ -> FilterResult(ps, emptyList()) }
        assertEquals(DiagCode.SUBSCRIPTION_DEVICE_ID_REQUIRED, (r as UpdateResult.Failed).subscription.lastFailed!!.reason.code)
    }
}
