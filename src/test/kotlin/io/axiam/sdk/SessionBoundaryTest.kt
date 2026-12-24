package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.internal.DpopVerifier
import io.axiam.sdk.internal.DpopVerifier.DpopRequest
import io.axiam.sdk.internal.RefreshGuard
import io.axiam.sdk.internal.TokenPair
import io.axiam.sdk.reactor.ReactorNonceStore
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.net.CookieManager
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.time.Duration.Companion.seconds

/** CONTRACT.md §9 rules 6(d), 8 and 9 (contract 1.75): late 401, logout/close, refresh after expiry. */
class SessionBoundaryTest {

    private val first = TestSupport.fakeJwt(jti = "first")
    private val second = TestSupport.fakeJwt(jti = "second")
    private val resource = "55555555-5555-5555-5555-555555555555"

    private val paths = CopyOnWriteArrayList<String>()
    private val checkArrived = CountDownLatch(1)
    private val release = CountDownLatch(1)

    @Volatile private var holdFirstCheck = false
    @Volatile private var firstCheckUnauthorized = false
    @Volatile private var accessMaxAge = ""
    @Volatile private var logoutAnswer = MockResponse().setResponseCode(204)

    private fun cookies(access: String, csrf: String, maxAge: String = "") = MockResponse()
        .addHeader("Set-Cookie", "axiam_access=$access; Path=/$maxAge")
        .addHeader("Set-Cookie", "axiam_refresh=r-$csrf; Path=/api/v1/auth/refresh")
        .addHeader("X-CSRF-Token", csrf)
        .setBody("""{"session_id":"s","expires_in":900}""")

    private fun server() = MockWebServer().apply {
        val logins = AtomicInteger()
        val checks = AtomicInteger()
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                paths.add(request.path!!)
                return when (request.path) {
                    "/api/v1/auth/login" ->
                        if (logins.incrementAndGet() == 1) cookies(first, "c1", accessMaxAge) else cookies(second, "c2")
                    "/api/v1/auth/refresh" -> cookies(second, "c2")
                    "/api/v1/auth/logout" -> logoutAnswer
                    else -> {
                        if (checks.incrementAndGet() == 1) {
                            if (holdFirstCheck) {
                                checkArrived.countDown()
                                release.await(10, TimeUnit.SECONDS)
                                return MockResponse().setResponseCode(401)
                            }
                            if (firstCheckUnauthorized) return MockResponse().setResponseCode(401)
                        }
                        TestSupport.json(200, """{"allowed":true}""")
                    }
                }
            }
        }
        start()
    }

    private fun count(path: String) = paths.count { it == path }

    private fun client(server: MockWebServer, readTimeout: Duration = Duration.ofSeconds(15)) = AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID)
        .orgId(TestSupport.ORG_ID)
        .acceptAnyTenantAudience()
        .readTimeout(readTimeout)
        .retryDisabled()
        .build()

    private fun field(owner: Any, name: String): Any =
        owner.javaClass.getDeclaredField(name).apply { isAccessible = true }.get(owner)!!

    private fun AxiamClient.sessionForTest(): Any = field(field(this, "core"), "session")

    private fun assertNothingLeft(client: AxiamClient) {
        val session = client.sessionForTest()
        val manager = field(session, "cookieManager") as CookieManager
        assertEquals(emptyList<Any>(), manager.cookieStore.cookies)
        assertEquals(null, (field(session, "csrf") as java.util.concurrent.atomic.AtomicReference<*>).get())
    }

    @Test
    fun `a late 401 is neither refreshed nor replayed under the next login`() {
        holdFirstCheck = true
        server().use { server ->
            client(server).use { client ->
                runBlocking {
                    client.login("a@example.com", "pw")
                    val asA = async(Dispatchers.IO) { runCatching { client.checkAccess("read", resource) } }
                    assertTrue(checkArrived.await(10, TimeUnit.SECONDS))
                    client.login("b@example.com", "pw")
                    release.countDown()

                    assertTrue(asA.await().exceptionOrNull() is AuthError)
                    assertEquals(1, count("/api/v1/authz/check"))
                    assertEquals(0, count("/api/v1/auth/refresh"))
                }
            }
        }
    }

    @Test
    fun `logout clears everything whatever the server answers`() {
        val answers = listOf(
            MockResponse().setResponseCode(204),
            MockResponse().setResponseCode(500),
            MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE),
        )
        for (answer in answers) {
            logoutAnswer = answer
            server().use { server ->
                client(server, Duration.ofMillis(800)).use { client ->
                    runBlocking {
                        client.login("a@example.com", "pw")
                        runCatching { client.logout() } // a failed logout still surfaces its error
                        assertNothingLeft(client)
                        val sent = paths.size
                        assertThrows(AuthError::class.java) { runBlocking { client.checkAccess("read", resource) } }
                        assertThrows(AuthError::class.java) { runBlocking { client.refresh() } }
                        assertThrows(AuthError::class.java) { runBlocking { client.logout() } }
                        assertThrows(AuthError::class.java) { runBlocking { client.checkAccess("read", resource) } }
                        assertEquals(sent, paths.size, "an authenticated call after logout went to the wire")
                    }
                }
            }
        }
    }

    @Test
    fun `logout with the access cookie gone refreshes once and ends the session`() {
        accessMaxAge = "; Max-Age=3"
        server().use { server ->
            client(server).use { client ->
                runBlocking {
                    client.login("a@example.com", "pw")
                    Thread.sleep(3500)
                    client.logout()
                    assertEquals(
                        listOf("/api/v1/auth/login", "/api/v1/auth/refresh", "/api/v1/auth/logout"),
                        paths.toList(),
                    )
                    assertNothingLeft(client)
                }
            }
        }
    }

    @Test
    fun `close clears the credentials`() {
        server().use { server ->
            val client = client(server)
            runBlocking { client.login("a@example.com", "pw") }
            client.close()
            assertNothingLeft(client)
        }
    }

    @Test
    fun `refresh still works once the access cookie has expired`() {
        accessMaxAge = "; Max-Age=3"
        firstCheckUnauthorized = true
        server().use { server ->
            client(server).use { client ->
                runBlocking {
                    client.login("a@example.com", "pw")
                    client.resolvedTenantId()
                    Thread.sleep(3500)
                    assertTrue(client.checkAccess("read", resource).allowed)
                    assertEquals(1, count("/api/v1/auth/refresh"))
                    assertEquals(2, count("/api/v1/authz/check"))
                }
            }
        }
    }

    @Test
    fun `only a holder of the replaced token is handed the settled result`() = runBlocking {
        val guard = RefreshGuard()
        val calls = AtomicInteger()
        val refresh: suspend () -> TokenPair = { TokenPair("access-${calls.incrementAndGet()}", "r", 0L) }
        guard.refreshIfNeeded("access-0", refresh)
        assertEquals("access-1", guard.refreshIfNeeded("access-0", refresh).access)
        assertEquals(1, calls.get())
        delay(200) // the slot is vacated: a settled attempt is no longer joinable
        assertEquals("access-2", guard.refreshIfNeeded("", refresh).access)
        delay(200) // the slot is vacated: a settled attempt is no longer joinable
        assertEquals("access-3", guard.refreshIfNeeded("something-else", refresh).access)
    }

    @Test
    fun `a nonce is still known at the last instant its message is accepted`() {
        val store = ReactorNonceStore(60.seconds)
        val now = Instant.parse("2026-01-01T00:00:00Z")
        store.observe("n", now)
        assertFalse(store.observe("n", now.plusSeconds(60)))
    }
}
