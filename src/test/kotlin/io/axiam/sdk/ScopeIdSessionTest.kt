package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.management.ManagementApi
import io.axiam.sdk.management.PageRequest
import io.axiam.sdk.opaque.FakeOpaqueNative
import io.axiam.sdk.opaque.installFakeOpaque
import io.axiam.sdk.opaque.resetOpaque
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.assertThrows
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference

/**
 * CONTRACT.md §27.4 rule 3: an organization or tenant id taken from the session goes out only under
 * the credentials of that session. The session changes in the transport's open check, which runs
 * after the ids are in the path and before anything of the request is tied to a session.
 */
@Timeout(value = 90, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ScopeIdSessionTest {

    private companion object {
        const val LOGIN = "/api/v1/auth/login"
        const val REFRESH = "/api/v1/auth/refresh"
        const val ENROL = "/api/v1/auth/opaque/register/start"
        val NAMED: UUID = UUID.fromString("99999999-9999-9999-9999-999999999999")
        val ORGS = mapOf(
            "a" to "aaaaaaaa-0000-0000-0000-000000000001",
            "b" to "bbbbbbbb-0000-0000-0000-000000000001",
        )
        val TENANTS = mapOf(
            "a" to "aaaaaaaa-0000-0000-0000-000000000002",
            "b" to "bbbbbbbb-0000-0000-0000-000000000002",
        )

        fun token(who: String): String {
            val enc = Base64.getUrlEncoder().withoutPadding()
            val claims = "{\"sub\":\"$who\",\"tenant_id\":\"${TENANTS[who]}\",\"org_id\":\"${ORGS[who]}\"," +
                "\"jti\":\"${UUID.randomUUID()}\",\"exp\":${System.currentTimeMillis() / 1000 + 900}}"
            return enc.encodeToString("{}".toByteArray()) + "." + enc.encodeToString(claims.toByteArray()) + ".s"
        }

        fun signedIn(who: String) = MockResponse()
            .addHeader("Set-Cookie", "axiam_access=${token(who)}; Path=/")
            .addHeader("Set-Cookie", "axiam_refresh=r-$who; Path=$REFRESH")
            .addHeader("X-CSRF-Token", "c-$who")
            .setBody(
                "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900," +
                    "\"user\":{\"id\":\"$NAMED\",\"username\":\"$who\",\"email\":\"$who@example.com\"," +
                    "\"tenant_id\":\"${TENANTS[who]}\",\"principal_tenant_id\":\"${TENANTS[who]}\"}}",
            )
    }

    /** A request the server received: whose credentials, and what it named. */
    private data class Seen(val who: String, val method: String, val path: String, val body: String)

    private val seen = CopyOnWriteArrayList<Seen>()
    private val between = AtomicReference<(suspend () -> Unit)?>()
    private val server = MockWebServer()
    private lateinit var opaque: FakeOpaqueNative
    private lateinit var client: AxiamClient

    @Volatile private var tenantsTotal = 0

    @BeforeEach
    fun start() {
        opaque = installFakeOpaque()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.requestUrl!!.encodedPath
                val body = request.body.readUtf8()
                return when {
                    path == LOGIN -> signedIn(if ("b@example.com" in body) "b" else "a")
                    path == REFRESH ->
                        signedIn(if ("axiam_refresh=r-b" in request.getHeader("Cookie").orEmpty()) "b" else "a")
                    path.endsWith("/auth/logout") -> MockResponse().setResponseCode(204)
                    else -> {
                        seen += Seen(sender(request), request.method!!, path, body)
                        answer(path, request.requestUrl!!.queryParameter("offset") ?: "0")
                    }
                }
            }
        }
        server.start()
        client = open()
    }

    private fun sender(request: RecordedRequest): String {
        val claims = request.getHeader("Authorization")?.split(".")?.get(1) ?: return ""
        return String(Base64.getUrlDecoder().decode(claims)).substring(8, 9)
    }

    private fun answer(path: String, offset: String): MockResponse = when {
        path == ENROL -> MockResponse().setBody(
            "{\"opaque_session\":\"h\",\"registration_response\":\"726573703a\",\"ksf\":\"argon2id\"," +
                "\"memory_kib\":8192,\"iterations\":1,\"parallelism\":1}",
        )
        path.endsWith("/tenants") -> {
            val item = "{\"id\":\"$NAMED\",\"organization_id\":\"$NAMED\",\"name\":\"t\",\"slug\":\"t\"," +
                "\"metadata\":{},\"status\":\"active\",\"kind\":\"standard\",\"created_at\":\"2026-01-01T00:00:00Z\",\"updated_at\":\"2026-01-01T00:00:00Z\"}"
            MockResponse().setBody(
                "{\"items\":[${if (tenantsTotal > 0) item else ""}],\"total\":$tenantsTotal," +
                    "\"offset\":$offset,\"limit\":1}",
            )
        }
        else -> MockResponse().setResponseCode(204)
    }

    private fun open(orgId: UUID? = null): AxiamClient {
        val builder = AxiamClient.builder(server.url("/").toString(), "acme")
        if (orgId != null) builder.orgId(orgId) else builder.orgSlug("acme")
        return builder.retryDisabled().build().also { runBlocking { it.login("a@example.com", "pw") } }
    }

    @AfterEach
    fun stop() {
        client.close()
        server.shutdown()
        resetOpaque()
    }

    /** The client's management API, with [between] run once when a request is about to be made. */
    private fun management() = ManagementApi(
        client.managementTransport { between.getAndSet(null)?.let { runBlocking { it() } } },
    )

    private suspend fun signInAsB() {
        client.login("b@example.com", "pw")
    }

    private suspend fun logoutThenB() {
        client.logout()
        signInAsB()
    }

    private suspend fun everyRouteIsRefused(change: suspend () -> Unit) {
        val calls = listOf<suspend () -> Unit>(
            { management().tenants().list(PageRequest.first()) },
            { management().tenants().delete(NAMED) },
            { management().settings().deleteTenantOverride() },
        )
        for (call in calls) {
            client.login("a@example.com", "pw")
            between.set(change)
            assertThrows<AuthError> { runBlocking { call() } }
            assertEquals(emptyList<Seen>(), seen.toList(), "nothing may be sent under another session")
            assertNull(between.get(), "the session never changed")
        }
    }

    @Test
    fun `an id of the session is not sent after another sign-in`() = runBlocking {
        everyRouteIsRefused(::signInAsB)
    }

    @Test
    fun `an id of the session is not sent after a logout and a sign-in`() = runBlocking {
        everyRouteIsRefused(::logoutThenB)
    }

    @Test
    fun `an id of the session is not sent after a logout`() = runBlocking {
        everyRouteIsRefused { client.logout() }
    }

    @Test
    fun `a walk of pages stays with the session its first id came from`(): Unit = runBlocking {
        tenantsTotal = 3
        between.set { between.set(::signInAsB) } // before the second page
        assertThrows<AuthError> { runBlocking { management().tenants().listAll(PageRequest(0, 1)) } }
        assertEquals(listOf("a"), seen.map { it.who })

        seen.clear()
        client.login("a@example.com", "pw")
        between.set(::signInAsB) // before the first page
        assertThrows<AuthError> { runBlocking { management().tenants().listAll(PageRequest(0, 1)) } }
        assertEquals(emptyList<Seen>(), seen.toList())
    }

    @Test
    fun `a refresh of the same session is no change`() = runBlocking {
        between.set { client.refresh() }
        management().tenants().list(PageRequest.first())
        between.set { client.refresh() }
        management().settings().deleteTenantOverride()

        assertEquals(
            listOf(
                Seen("a", "GET", "/api/v1/organizations/${ORGS["a"]}/tenants", ""),
                Seen("a", "DELETE", "/api/v1/tenants/${TENANTS["a"]}/settings", ""),
            ),
            seen.toList(),
        )
    }

    @Test
    fun `an id of the handle or the configuration is sent under the new session`() = runBlocking {
        between.set(::signInAsB)
        management().tenants().inOrg(NAMED).list(PageRequest.first())
        client.login("a@example.com", "pw")
        between.set(::signInAsB)
        management().settings().forTenant(NAMED).deleteTenantOverride()
        client.close()
        client = open(orgId = NAMED)
        between.set(::signInAsB)
        management().tenants().list(PageRequest.first())

        val org = Seen("b", "GET", "/api/v1/organizations/$NAMED/tenants", "")
        assertEquals(listOf(org, Seen("b", "DELETE", "/api/v1/tenants/$NAMED/settings", ""), org), seen.toList())
    }

    @Test
    fun `the own enrolment names the tenant of its session only`() = runBlocking {
        for (change in listOf(::signInAsB, ::logoutThenB)) {
            client.login("a@example.com", "pw")
            opaque.onRegistrationStart = { runBlocking { change() } }
            assertThrows<AuthError> { runBlocking { client.opaqueEnrollmentForSelf("pw".toCharArray()) } }
            assertEquals(emptyList<Seen>(), seen.toList())
        }
        client.login("a@example.com", "pw")
        opaque.onRegistrationStart = { runBlocking { client.refresh() } }
        client.opaqueEnrollmentForSelf("pw".toCharArray())
        assertEquals("a", seen.single().who)
        assertTrue(TENANTS["a"]!! in seen.single().body, seen.single().body)
    }
}
