package io.axiam.sdk.management

import io.axiam.sdk.TestSupport
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.management.models.AccountLockReport
import io.axiam.sdk.management.models.DirectoryConfig
import io.axiam.sdk.management.models.DirectoryKind
import io.axiam.sdk.management.models.MfaMethodResponse
import io.axiam.sdk.management.models.ServiceAccountResponse
import io.axiam.sdk.management.models.UpdateDirectoryConfig
import io.axiam.sdk.oidc.OidcTestKit
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.UUID

/** Contract 1.76: the optional members, path segments and the lock report. */
class Contract176Test : ManagementTestBase() {

    private val json = Json { ignoreUnknownKeys = true }

    private val report = """{"change_id":"${UUID(1, 1)}","changed_at":"2026-12-01T00:00:00Z",""" +
        """"id":"${UUID(1, 2)}","lock_incomplete":false,"old_email":"old@example.test",""" +
        """"new_email":"new@example.test","current_email":"now@example.test","outcome":"locked",""" +
        """"previous_address_restored":false,"reported_at":"2026-12-01T00:00:00Z","status":"open",""" +
        """"tenant_id":"${UUID(1, 3)}","user_id":"${UUID(1, 4)}"}"""

    private fun decodeReport(extra: String = "") =
        json.decodeFromString(AccountLockReport.serializer(), report.dropLast(1) + extra + "}")

    @Test
    fun `an absent address history reads as empty`() {
        assertEquals(0, decodeReport().addressHistory.size)
    }

    @Test
    fun `no address of a lock report is printed`() {
        val read = decodeReport(
            ""","address_history":[{"changed_at":"2026-12-01T00:00:00Z",""" +
                """"old_email":"first@example.test","new_email":"second@example.test"}]""",
        )
        assertEquals("first@example.test", read.addressHistory.single().oldEmail)
        val printed = "$read ${read.addressHistory}"
        assertFalse(printed.contains("@example.test"), printed)
    }

    @Test
    fun `the optional members decode when absent`() {
        assertNull(json.decodeFromString(MfaMethodResponse.serializer(),
            """{"created_at":"2026-12-01T00:00:00Z","method_id":"totp","method_type":"totp","name":"n"}""").algorithm)
    }

    @Test
    fun `the grace period is sent only when stated and survives a read-modify-write`() {
        assertEquals(
            """{"link_deletion_grace_days":0}""",
            ManagementSupport.encodeBody("t", UpdateDirectoryConfig.serializer(), UpdateDirectoryConfig(linkDeletionGraceDays = 0)),
        )
        val id = UUID.randomUUID()
        val read = json.decodeFromString(
            DirectoryConfig.serializer(),
            """{"id":"$id","tenant_id":"$id","base_dn":"dc=corp","bind_dn":"cn=svc","enabled":true,""" +
                """"kind":"active_directory","start_tls":false,"url":"ldaps://dc","user_filter":"(uid={username})",""" +
                """"group_member_attribute":"member","group_nesting_depth":1,"group_mappings":[],""" +
                """"jit_provisioning":false,"sync_interval_secs":3600,"trust_anchors_pem":[],""" +
                """"user_attribute_map":{"username":"u","email":"e","display_name":"d","external_id":"x"},""" +
                """"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z","link_deletion_grace_days":30}""",
        )
        assertEquals(30, read.toInput().linkDeletionGraceDays)
    }

    @Test
    fun `a string path parameter stays in its own segment`() = runTest {
        val org = TestSupportIds.ORG
        val route = mount("GET", "/api/v1/organizations/$org/email-templates/a%2F..%2Fb%3Fc%23d%20e", 404, "{}")
        assertThrows(io.axiam.sdk.errors.NotFoundError::class.java) {
            kotlinx.coroutines.runBlocking { client.management().emailTemplates().inOrg(org).getOrg("a/../b?c#d e") }
        }
        assertEquals(1, route.calls())
        for (bad in listOf("", ".", "..")) {
            assertThrows(ValidationError::class.java) {
                kotlinx.coroutines.runBlocking { client.management().emailTemplates().inOrg(org).getOrg(bad) }
            }
        }
    }

    /** §27 "Three are text": the values no UUID parameter could carry. */
    @Test
    fun `totp a URL client id and an opaque token reach the wire`() = runTest {
        val user = UUID.randomUUID()
        val factor = mount("DELETE", "/api/v1/users/$user/mfa-methods/totp", 204, "")
        val consent = mount(
            "DELETE",
            "/api/v1/account/consents/oidc-scopes/https%3A%2F%2Fapp.example.test%2Fclient.json",
            204, "",
        )
        val export = mount("GET", "/api/v1/account/export/ab-c_d.ef", 200, "{}")
        client.management().users().deleteMfaMethod(user, "totp")
        client.management().privacy().withdrawScopeConsent("https://app.example.test/client.json")
        client.management().privacy().downloadExport("ab-c_d.ef")
        assertEquals(listOf(1, 1, 1), listOf(factor.calls(), consent.calls(), export.calls()))
    }

    @Test
    fun `a hand-written route refuses an id that would name another route`() {
        for (bad in listOf("", ".", "..")) {
            assertThrows(ValidationError::class.java) {
                kotlinx.coroutines.runBlocking { client.umaReadResource(io.axiam.sdk.Sensitive.of("pat"), bad) }
            }
            assertThrows(ValidationError::class.java) {
                kotlinx.coroutines.runBlocking {
                    io.axiam.sdk.ssf.SsfReceiver(
                        client,
                        io.axiam.sdk.ssf.SsfReceiverConfig(
                            "https://issuer.example.test", "aud",
                            io.axiam.sdk.ssf.SsfKeySource.JwksUri(server.url("/oauth2/jwks").toString()),
                            accessTokenProvider = { io.axiam.sdk.Sensitive.of("t") },
                            replayStore = io.axiam.sdk.ssf.MemoryReplayStore(),
                        ),
                    ).poll(bad)
                }
            }
        }
    }

    /** An answer that does not decode must not put any of itself into the error. */
    @Test
    fun `an undecodable answer quotes nothing`() {
        val id = UUID.randomUUID()
        val secret = "s3cr3t-${UUID.randomUUID()}"
        for (body in listOf("""{"client_secret":"x",$secret""", """{"client_secret":{"$secret":1}}""")) {
            mount("POST", "/api/v1/service-accounts/$id/rotate-secret", 200, body)
            assertQuotesNothing(secret) { client.management().serviceAccounts().rotateSecret(id) }
        }
        mount("GET", "/api/v1/service-accounts/$id", 200, """{"created_at":"$secret"}""")
        assertQuotesNothing(secret) { client.management().serviceAccounts().get(id) }
    }

    private fun assertQuotesNothing(secret: String, call: suspend () -> Unit) {
        val failure = assertThrows(RuntimeException::class.java) { kotlinx.coroutines.runBlocking { call() } }
        var at: Throwable? = failure
        while (at != null) {
            assertFalse(at.message.orEmpty().contains(secret), at.toString())
            at = at.cause
        }
    }

    /** §27.8 "Raw bodies": the export arrives byte for byte. */
    @Test
    fun `the exports are returned exactly as received`() = runTest {
        val export = "{\"name\":\"Zo\u00eb\"}\n"
        mount("GET", "/api/v1/account/export/t1", 200, export)
        mount("POST", "/api/v1/organizations/$ORG_ID/tenants/$EXAMPLE_ID/audit-export", 200, export)
        assertEquals(export, String(client.management().privacy().downloadExport("t1")))
        assertEquals(export, String(client.management().tenants().exportAudit(tenantId = EXAMPLE_ID)))
    }

    /** §27.8: the link is spent once answered, so nothing re-sends the request. */
    @Test
    fun `a failed download is sent once`() {
        val download = suspend { client.management().privacy().downloadExport("t1") }
        mount("GET", "/api/v1/account/export/t1", 404, """{"error":"not_found"}""")
        assertThrows(NotFoundError::class.java) { kotlinx.coroutines.runBlocking { download() } }
        for (headers in listOf(emptyList(), listOf("Retry-After" to "0"))) {
            val busy = mount("GET", "/api/v1/account/export/t1", 503, "{}", headers)
            assertThrows(NetworkError::class.java) { kotlinx.coroutines.runBlocking { download() } }
            assertEquals(1, busy.calls(), "headers $headers")
        }
    }

    /** A transfer that breaks off is an error, never a short value. */
    @Test
    fun `a truncated export is an error`() {
        val mounted = server.dispatcher
        val sent = java.util.concurrent.atomic.AtomicInteger()
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): okhttp3.mockwebserver.MockResponse {
                if (!request.path.orEmpty().startsWith("/api/v1/account/export/")) return mounted.dispatch(request)
                sent.incrementAndGet()
                return okhttp3.mockwebserver.MockResponse().setBody("""{"half":"of a long export"}""")
                    .setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY)
            }
        }
        assertThrows(NetworkError::class.java) {
            kotlinx.coroutines.runBlocking { client.management().privacy().downloadExport("t1") }
        }
        assertEquals(1, sent.get())
    }

    /** §2: a transfer that breaks off is a NetworkError, and a management GET is retried (§16). */
    @Test
    fun `an answer that breaks off is a NetworkError`() {
        val secret = "s3cr3t-${UUID.randomUUID()}"
        val sent = java.util.concurrent.atomic.AtomicInteger()
        val quick = io.axiam.sdk.AxiamClient.builder(server.url("/").toString().trimEnd('/'), TENANT_SLUG).build()
        quick.use {
            kotlinx.coroutines.runBlocking { login(quick) }
            server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): okhttp3.mockwebserver.MockResponse {
                    sent.incrementAndGet()
                    return okhttp3.mockwebserver.MockResponse().setBody("""{"half":"$secret of a long answer"}""")
                        .setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY)
                }
            }
            fun broken(requests: Int, call: suspend () -> Unit) {
                sent.set(0)
                val failure = assertThrows(NetworkError::class.java) { kotlinx.coroutines.runBlocking { call() } }
                assertEquals(requests, sent.get())
                assertFalse(failure.stackTraceToString().contains(secret))
            }
            broken(3) { quick.management().serviceAccounts().get(EXAMPLE_ID) }
            broken(1) { quick.management().privacy().cancelDelete("t1") }
            broken(1) { quick.management().serviceAccounts().rotateSecret(EXAMPLE_ID) }
            broken(1) { quick.login("a@example.test", UUID.randomUUID().toString()) }
            val failure = assertThrows(NetworkError::class.java) {
                kotlinx.coroutines.runBlocking { quick.oidcDiscover() }
            }
            assertFalse(failure.stackTraceToString().contains(secret))
        }
    }

    /** A broker URL holds a password: no error and no cause repeats it. */
    @Test
    fun `no broker url reaches an error`() {
        val password = "pw-${UUID.randomUUID()}"
        for (uri in listOf(
            "amqps://user:$password@host:5671/a b",
            "amqp://user:$password@host",
        )) {
            assertQuotesNothing(password) { io.axiam.sdk.reactor.reactorConnectionFactory(uri) }
        }
    }

    /** §27.8: the token is a secret while the link is unspent; no error holds it or the URL. */
    @Test
    fun `no error of a download holds the token or the url`() {
        val token = "tok-${UUID.randomUUID()}"
        val url = server.url("/api/v1/account/export/").toString()
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) =
                okhttp3.mockwebserver.MockResponse().setBody("""{"half":"of a long export"}""")
                    .setSocketPolicy(okhttp3.mockwebserver.SocketPolicy.DISCONNECT_DURING_RESPONSE_BODY)
        }
        fun check() {
            val failure = assertThrows(NetworkError::class.java) {
                kotlinx.coroutines.runBlocking { client.management().privacy().downloadExport(token) }
            }
            val printed = failure.stackTraceToString()
            assertFalse(printed.contains(token), printed)
            assertFalse(printed.contains(url), printed)
        }
        check()
        server.shutdown()
        check()
    }

    /** A redirect of a download names the token again: no error repeats it. */
    @Test
    fun `a redirected download does not quote the location`() {
        val token = "tok-${UUID.randomUUID()}"
        for (location in listOf("ftp://elsewhere.test/$token", "/api/v1/account/export/$token")) {
            server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) =
                    okhttp3.mockwebserver.MockResponse().setResponseCode(302).addHeader("Location", location)
            }
            val failure = assertThrows(RuntimeException::class.java) {
                kotlinx.coroutines.runBlocking { client.management().privacy().downloadExport(token) }
            }
            assertFalse(failure.stackTraceToString().contains(token), failure.stackTraceToString())
        }
    }

    /** What stands before "://" may be a user name: only a scheme the SDK knows is named. */
    @Test
    fun `a malformed broker url shows nothing before the slashes`() {
        val user = "user-${UUID.randomUUID()}"
        val password = "pw-${UUID.randomUUID()}"
        for (uri in listOf("$user:$password://host", "$password://host")) {
            val failure = assertThrows(RuntimeException::class.java) {
                io.axiam.sdk.reactor.reactorConnectionFactory(uri)
            }
            val printed = failure.stackTraceToString()
            assertFalse(printed.contains(user) || printed.contains(password), printed)
        }
    }

    /** An answer of the server keeps the ordinary mapping; only a transport failure is rewritten. */
    @Test
    fun `a server error of a download keeps its message`() {
        for (status in listOf(408, 429, 500, 503)) {
            mount("GET", "/api/v1/account/export/t1", status, """{"error":"x","message":"disk full"}""")
            val failure = assertThrows(RuntimeException::class.java) {
                kotlinx.coroutines.runBlocking { client.management().privacy().downloadExport("t1") }
            }
            assertFalse(failure.message.orEmpty().contains("broke off"), "$status: ${failure.message}")
        }
    }

    /** java.net.URI reads no host out of these, and the library would dial localhost as guest. */
    @Test
    fun `a broker host that cannot be read is refused`() {
        for (uri in listOf("amqps://user:secret-word@my_broker:5671", "amqps://user:secret-word@host:99x")) {
            val failure = assertThrows(RuntimeException::class.java) {
                io.axiam.sdk.reactor.reactorConnectionFactory(uri)
            }
            assertFalse(failure.stackTraceToString().contains("secret-word"), failure.stackTraceToString())
            assertFalse(failure.message.orEmpty().contains("my_broker"), failure.message)
        }
    }

    /** A login answer holds tokens: a parse error quotes none of it. */
    @Test
    fun `an unreadable login answer is not quoted`() {
        val secret = "s3cr3t" + UUID.randomUUID().toString().replace("-", "")
        okhttp3.mockwebserver.MockWebServer().use { other ->
            other.enqueue(okhttp3.mockwebserver.MockResponse().setBody("""{"access_token":$secret}x"""))
            other.start()
            io.axiam.sdk.AxiamClient.builder(other.url("/").toString().trimEnd('/'), "acme").build().use { fresh ->
                assertQuotesNothing(secret) { fresh.login("a@example.test", UUID.randomUUID().toString()) }
            }
        }
    }

    /** §12.1 rule 3 "Reads": a redirect to another port or host is not followed. */
    @Test
    fun `a read is not redirected to another origin`() {
        okhttp3.mockwebserver.MockWebServer().use { elsewhere ->
            elsewhere.start()
            val otherPort = elsewhere.url("/x").toString()
            val otherHost = if ("//localhost:" in otherPort) otherPort.replace("//localhost:", "//127.0.0.1:")
            else otherPort.replace("//127.0.0.1:", "//localhost:")
            for (location in listOf(otherPort, otherHost)) {
                redirectAll(location)
                assertThrows(NetworkError::class.java) {
                    kotlinx.coroutines.runBlocking { client.management().privacy().downloadExport("t1") }
                }
                assertThrows(NetworkError::class.java) {
                    kotlinx.coroutines.runBlocking { client.management().serviceAccounts().get(EXAMPLE_ID) }
                }
            }
            assertEquals(0, elsewhere.requestCount)
        }
    }

    /** Within the origin a redirect is followed. */
    @Test
    fun `a read is redirected within the origin`() = runTest {
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) =
                if (request.path == "/moved") okhttp3.mockwebserver.MockResponse().setBody("here")
                else okhttp3.mockwebserver.MockResponse().setResponseCode(302).addHeader("Location", "/moved")
        }
        assertEquals("here", String(client.management().privacy().downloadExport("t1")))
    }

    private fun redirectAll(location: String) {
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) =
                okhttp3.mockwebserver.MockResponse().setResponseCode(302).addHeader("Location", location)
        }
    }

    /** No bearer goes to a discovery request. */
    @Test
    fun `discovery carries no bearer`() {
        var sent: String? = "unsent"
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): okhttp3.mockwebserver.MockResponse {
                sent = request.getHeader("Authorization")
                return okhttp3.mockwebserver.MockResponse().setResponseCode(401)
            }
        }
        client.okHttpClient().newCall(
            okhttp3.Request.Builder().url(server.url("/.well-known/openid-configuration")).build(),
        ).execute().close()
        assertEquals(null, sent)
    }

    private val sessionless = listOf<Triple<String, String, suspend (io.axiam.sdk.AxiamClient) -> Unit>>(
        Triple("/health", """{"profile":"p","status":"ok"}""") { c -> c.management().platform().health(); Unit },
        Triple("/ready", """{"database":"ok","status":"ok"}""") { c -> c.management().platform().ready(); Unit },
        Triple("/api/v1/auth/account/delete/cancel", "") { c -> c.management().privacy().cancelDelete("t1") },
    )

    private fun fresh() =
        io.axiam.sdk.AxiamClient.builder(server.url("/").toString().trimEnd('/'), TENANT_SLUG).build()

    /** §27.4 rule 1: three operations need no session, before a sign-in and after a logout. */
    @Test
    fun `health, ready and cancel delete need no session`() {
        val seen = java.util.concurrent.CopyOnWriteArrayList<okhttp3.mockwebserver.RecordedRequest>()
        var status = 200
        var body = ""
        fresh().use { never ->
            fresh().use { out ->
                mount("POST", "/api/v1/auth/logout", 204, "")
                kotlinx.coroutines.runBlocking { login(out); out.logout() }
                server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): okhttp3.mockwebserver.MockResponse {
                        seen.add(request)
                        return okhttp3.mockwebserver.MockResponse().setResponseCode(status).setBody(body)
                    }
                }
                for (c in listOf(never, out)) {
                    for ((path, answer, call) in sessionless) {
                        status = 200
                        body = answer
                        seen.clear()
                        kotlinx.coroutines.runBlocking { call(c) }
                        assertEquals(listOf(path), seen.map { it.requestUrl!!.encodedPath })
                        assertEquals(null, seen[0].getHeader("Authorization"))
                        assertEquals(null, seen[0].getHeader("Cookie"))
                        // A 401 starts no refresh.
                        status = 401
                        seen.clear()
                        assertThrows(io.axiam.sdk.errors.AuthError::class.java) {
                            kotlinx.coroutines.runBlocking { call(c) }
                        }
                        assertEquals(listOf(path), seen.map { it.requestUrl!!.encodedPath })
                    }
                    seen.clear()
                    assertThrows(io.axiam.sdk.errors.AuthError::class.java) {
                        kotlinx.coroutines.runBlocking { c.management().serviceAccounts().get(EXAMPLE_ID) }
                    }
                    assertEquals(0, seen.size)
                }
            }
        }
        val closed = fresh().also { it.close() }
        seen.clear()
        for ((_, _, call) in sessionless) {
            assertThrows(RuntimeException::class.java) { kotlinx.coroutines.runBlocking { call(closed) } }
        }
        assertEquals(0, seen.size)
    }

    /** A call made without a session adopts nothing its answer sets. */
    @Test
    fun `an anonymous answer signs nobody in`() {
        val seen = java.util.concurrent.CopyOnWriteArrayList<okhttp3.mockwebserver.RecordedRequest>()
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): okhttp3.mockwebserver.MockResponse {
                seen.add(request)
                return okhttp3.mockwebserver.MockResponse()
                    .addHeader("Set-Cookie", "axiam_access=${TestSupport.fakeJwt()}; Path=/")
                    .addHeader("Set-Cookie", "axiam_refresh=r; Path=/")
                    .addHeader("X-CSRF-Token", "c")
                    .setBody("""{"profile":"p","status":"ok"}""")
            }
        }
        fresh().use { never ->
            kotlinx.coroutines.runBlocking {
                never.management().platform().health()
                seen.clear()
                assertThrows(io.axiam.sdk.errors.AuthError::class.java) {
                    kotlinx.coroutines.runBlocking { never.management().privacy().listConsents() }
                }
                assertEquals(0, seen.size)
                never.management().platform().health()
            }
            assertEquals(null, seen.single().getHeader("Authorization"))
            assertEquals(null, seen.single().getHeader("Cookie"))
            assertEquals(null, seen.single().getHeader("X-CSRF-Token"))
        }
    }

    /** §16.2: cancel_delete spends a single-use token, so it is sent once. */
    @Test
    fun `cancel delete is sent once`() {
        for (headers in listOf(emptyList(), listOf("Retry-After" to "0"))) {
            val busy = mount("GET", "/api/v1/auth/account/delete/cancel", 503, "{}", headers)
            assertThrows(NetworkError::class.java) {
                kotlinx.coroutines.runBlocking { client.management().privacy().cancelDelete("t1") }
            }
            assertEquals(1, busy.calls(), "headers $headers")
        }
    }

    /** §12.1 rule 3, "A secret in a URL": refused, dropped and timed-out calls name no token. */
    @Test
    fun `no error of a call with a secret in its url holds it`() {
        val token = "tok-${UUID.randomUUID()}"
        val quick = io.axiam.sdk.AxiamClient.builder(server.url("/").toString().trimEnd('/'), TENANT_SLUG)
            .readTimeout(java.time.Duration.ofMillis(300)).retryDisabled().build()
        quick.use {
            val calls = listOf<suspend () -> Unit>(
                { quick.management().privacy().downloadExport(token) },
                { quick.management().privacy().cancelDelete(token) },
                { quick.passwordResetContext(io.axiam.sdk.Sensitive.of(token)) },
            )
            kotlinx.coroutines.runBlocking { login(quick) }
            fun check() {
                for (call in calls) {
                    val failure = assertThrows(NetworkError::class.java) { kotlinx.coroutines.runBlocking { call() } }
                    assertFalse(failure.stackTraceToString().contains(token), failure.stackTraceToString())
                }
            }
            for (policy in listOf(
                okhttp3.mockwebserver.SocketPolicy.NO_RESPONSE,
                okhttp3.mockwebserver.SocketPolicy.DISCONNECT_AFTER_REQUEST,
            )) {
                server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
                    override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest) =
                        okhttp3.mockwebserver.MockResponse().setSocketPolicy(policy)
                }
                check()
            }
            server.shutdown()
            check()
        }
    }

    @Test
    fun `the redirect uri is left out of the query when not given`() = runTest {
        val route = mount(
            "GET", "/api/v1/account/consents/oidc-client", 200,
            """{"client_id":"c","name":"App","redirect_origins":[],"verified":false}""",
        )
        assertEquals("App", client.management().privacy().getOidcConsentClient("c", null).name)
        assertEquals(mapOf("client_id" to "c"), route.last().query)
    }

    @Test
    fun `discovery decodes without the signing algorithm members`() = runTest {
        mount("GET", "/.well-known/openid-configuration", 200,
            OidcTestKit.discoveryJson(server.url("/").toString().trimEnd('/')))
        val document = client.oidcDiscover()
        assertNull(document.token_endpoint_auth_signing_alg_values_supported)
        assertNull(document.backchannel_authentication_request_signing_alg_values_supported)
    }
}

private object TestSupportIds {
    val ORG: UUID = UUID.fromString(io.axiam.sdk.TestSupport.ORG_ID.toString())
}
