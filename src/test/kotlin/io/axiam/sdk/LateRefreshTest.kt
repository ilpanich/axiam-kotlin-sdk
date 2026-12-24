package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

/** CONTRACT.md §9 rule 8 (contract 1.75): a late refresh does not bring a session back. */
class LateRefreshTest {

    private val first = TestSupport.fakeJwt(jti = "first")
    private val second = TestSupport.fakeJwt(jti = "second")
    private val stale = TestSupport.fakeJwt(jti = "stale")

    private val refreshArrived = CountDownLatch(1)
    private val release = CountDownLatch(1)

    private fun dispatcher() = object : Dispatcher() {
        private val logins = AtomicInteger()

        override fun dispatch(request: RecordedRequest): MockResponse = when (request.path) {
            "/api/v1/auth/login" ->
                TestSupport.loginOkResponse(if (logins.incrementAndGet() == 1) first else second)
            "/api/v1/auth/refresh" -> {
                refreshArrived.countDown()
                release.await(10, TimeUnit.SECONDS)
                TestSupport.loginOkResponse(stale, "stale-refresh").setHeader("X-CSRF-Token", "csrf-stale")
            }
            "/api/v1/auth/logout" -> MockResponse()
                .addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=; Max-Age=0; Path=/")
            else -> TestSupport.json(200, """{"allowed":true}""")
        }
    }

    /** Signs in, starts a refresh the server holds, runs [newer], releases it and expects it discarded. */
    private fun overtakenBy(newer: suspend (AxiamClient) -> Unit, check: suspend (AxiamClient, MockWebServer) -> Unit) {
        MockWebServer().use { server ->
            server.dispatcher = dispatcher()
            server.start()
            TestSupport.clientFor(server).use { client ->
                runBlocking {
                    client.login("a@example.com", "pw")
                    val late = async(Dispatchers.IO) { runCatching { client.refresh() } }
                    assertTrue(refreshArrived.await(10, TimeUnit.SECONDS))
                    newer(client)
                    release.countDown()
                    assertTrue(late.await().exceptionOrNull() is AuthError, "the overtaken refresh must fail")
                    check(client, server)
                }
            }
        }
    }

    @Test
    fun `refresh in flight, then login`() = overtakenBy({ it.login("b@example.com", "pw") }) { client, server ->
        repeat(3) { server.takeRequest() }
        client.checkAccess("read", "55555555-5555-5555-5555-555555555555")
        val next = server.takeRequest()
        assertEquals("Bearer $second", next.getHeader("Authorization"))
        assertEquals("csrf-abc", next.getHeader("X-CSRF-Token"))
        val cookies = next.getHeader("Cookie")!!
        assertTrue(cookies.contains(second))
        assertFalse(cookies.contains(stale) || cookies.contains("stale-refresh"))
    }

    @Test
    fun `refresh in flight, then logout`() = overtakenBy({ it.logout() }) { client, server ->
        assertNull(client.resolvedTenantId())
        val before = server.requestCount
        assertThrows(AuthError::class.java) { runBlocking { client.refresh() } }
        assertEquals(before, server.requestCount)
    }

    @Test
    fun `refresh in flight, then close`() = overtakenBy({ it.close() }) { client, _ ->
        assertEquals(TestSupport.TENANT_UUID, client.resolvedTenantId())
    }
}
