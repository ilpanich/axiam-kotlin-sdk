package io.axiam.sdk.ktor

import io.axiam.sdk.AxiamClient
import io.axiam.sdk.TestSupport
import io.axiam.sdk.oidc.MemoryOidcStateStore
import io.axiam.sdk.oidc.OidcStateEntry
import io.axiam.sdk.oidc.OidcTestKit
import io.ktor.client.request.get
import io.ktor.http.HttpHeaders
import io.ktor.http.HttpStatusCode
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.UUID

/** CONTRACT.md §12.8 rule 5 (contract 1.75): the packaged callback passes a tenant to the code exchange. */
class OidcLoginTenantTest {

    private lateinit var server: MockWebServer
    private val tokenUrls = mutableListOf<String>()
    private val option = UUID.fromString("77777777-7777-7777-7777-777777777777")

    @BeforeEach
    fun setUp() {
        server = MockWebServer()
        val dispatcher = OidcTestKit.routingDispatcher(server, OidcTestKit.generateSigningKey())
        dispatcher.on("/oauth2/token") { request ->
            tokenUrls += request.path!!
            MockResponse().setResponseCode(200).addHeader("Content-Type", "application/json")
                .setBody(OidcTestKit.tokenResponseJson(accessToken = "acc"))
        }
        dispatcher.on("/api/v1/auth/login") { TestSupport.loginOkResponse() }
        server.dispatcher = dispatcher
        server.start()
    }

    @AfterEach
    fun tearDown() = server.shutdown()

    private fun slugClient(): AxiamClient = AxiamClient.builder(server.url("/").toString(), "acme")
        .orgSlug("acme").oidcClientId(OidcTestKit.CLIENT_ID).build()

    /** Runs login then callback; returns the two statuses (the second is null when login did not redirect). */
    private fun signIn(client: AxiamClient, tenantId: UUID?): Pair<HttpStatusCode, HttpStatusCode?> {
        var result: Pair<HttpStatusCode, HttpStatusCode?>? = null
        testApplication {
            application {
                routing { axiamOidcLogin(client, "https://app.example.com/callback", tenantId = tenantId) }
            }
            val http = createClient { followRedirects = false }
            val login = http.get("/login")
            var callback: HttpStatusCode? = null
            if (login.status == HttpStatusCode.Found) {
                val state = Regex("state=([^&]+)").find(login.headers[HttpHeaders.Location]!!)!!.groupValues[1]
                val cookie = login.headers[HttpHeaders.SetCookie]!!.substringBefore(";")
                callback = http.get("/callback?state=$state&code=c") { headers.append(HttpHeaders.Cookie, cookie) }.status
            }
            result = login.status to callback
        }
        return result!!
    }

    @Test
    fun `a slug client with no tenant is refused before the redirect and at the callback`() {
        assertEquals(HttpStatusCode.InternalServerError to null, signIn(slugClient(), null))
        val store = MemoryOidcStateStore()
        runBlocking {
            store.save(
                OidcStateEntry("st", "n", io.axiam.sdk.Sensitive.of("v"), "https://app.example.com/callback", null, bindingDigest("x")),
            )
            val outcome = completeOidcLogin(slugClient(), store, null, null, "st", "c", null, null, "x")
            assertEquals(HttpStatusCode.InternalServerError, (outcome as OidcLoginOutcome.Error).status)
        }
        assertTrue(tokenUrls.isEmpty())
    }

    @Test
    fun `the token request carries the tenant option`() {
        signIn(slugClient(), option)
        assertTrue(tokenUrls.single().contains("tenant_id=$option"), tokenUrls.toString())
    }

    @Test
    fun `the token request carries the tenant an earlier login resolved`() {
        val client = slugClient()
        runBlocking { client.login("a@example.com", "pw") }
        val resolved = client.resolvedTenantId()
        signIn(client, null)
        assertTrue(tokenUrls.single().contains("tenant_id=$resolved"), tokenUrls.toString())
    }
}
