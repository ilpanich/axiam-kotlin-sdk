package io.axiam.sdk.management

import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.AuthzError
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.management.models.CreateFederationConfigRequest
import io.axiam.sdk.management.models.TokenExchangeTrustRequest
import io.axiam.sdk.management.models.UpdateFederationConfigRequest
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * Contract 1.75 (CONTRACT.md §27.17), the management side: the members a server up to AXIAM 1.7.1
 * does not send, and revoking an initial access token.
 */
class Contract175Test : ManagementTestBase() {

    private val configs = "/api/v1/federation-configs"
    private val tokens = "/api/v1/oauth2-clients/registration-tokens"

    /** A `FederationConfigResponse` as AXIAM 1.7.1 sends it, with [extra] and [trust] members added. */
    private fun config(extra: String = "", trust: String = ""): String =
        """{"allow_sha1_signatures":false,"allow_tenant_inheritance":false,"allowed_algorithms":[],
            "allowed_issuer_tenants":[],"attribute_map":null,"client_id":"rp","created_at":"2026-10-05T00:00:00Z",
            "effective_scopes":[],"enabled":true,"has_bundled_mark":false,"id":"$EXAMPLE_ID",
            "mints_client_secret":false,"native_login":{"client_ids":[],"enabled":false,"max_token_age_secs":300},
            "pkce_required":true,"protocol":"OidcConnect","provider":"idp","provider_kind":"generic_oidc",
            "scopes":[],"tenant_id":"$TENANT_ID","updated_at":"2026-10-05T00:00:00Z",$extra
            "token_exchange":{$trust"accepted_audiences":["api"],"enabled":true,"max_token_age_secs":300,
            "scope_map":{},"subject_mapping":"email"}}"""

    /** §27.17 (p), required test. */
    @Test
    fun `a federation configuration of a server up to 1-7-1 decodes with the defaults, everywhere`() = runTest {
        mount("GET", configs, 200, """{"items":[${config()}],"total":1,"offset":0,"limit":50}""")
        mount("GET", "$configs/$EXAMPLE_ID", 200, config())
        mount("PUT", "$configs/$EXAMPLE_ID", 200, config())
        mount("POST", configs, 201, config())
        val federation = client.federation

        val reads = federation.listConfigs(PageRequest()).items + listOf(
            federation.getConfig(EXAMPLE_ID),
            federation.updateConfig(EXAMPLE_ID, UpdateFederationConfigRequest()),
            federation.createConfig(
                CreateFederationConfigRequest(
                    clientId = "rp",
                    clientSecret = Sensitive.of(io.axiam.sdk.Redaction.secret("fed-")),
                    protocol = "OidcConnect",
                    provider = "idp",
                ),
            ),
        )

        assertEquals(4, reads.size)
        for (read in reads) {
            assertFalse(read.managesAccounts)
            assertEquals(emptyList<String>(), read.tokenExchange.allowedClientIds)
            assertFalse(read.tokenExchange.singleUse)
            assertEquals(listOf("api"), read.tokenExchange.acceptedAudiences)
        }
    }

    @Test
    fun `what a newer server sends is kept`() = runTest {
        val trust = """"allowed_client_ids":["gateway"],"single_use":true,"""
        mount("GET", "$configs/$EXAMPLE_ID", 200, config(""""manages_accounts":true,""", trust))

        val read = client.federation.getConfig(EXAMPLE_ID)

        assertTrue(read.managesAccounts)
        assertEquals(listOf("gateway"), read.tokenExchange.allowedClientIds)
        assertTrue(read.tokenExchange.singleUse)
    }

    @Test
    fun `manages_accounts is sent only when set`() = runTest {
        val route = mount("PUT", "$configs/$EXAMPLE_ID", 200, config())

        client.federation.updateConfig(EXAMPLE_ID, UpdateFederationConfigRequest(managesAccounts = true))
        assertEquals(mapOf("manages_accounts" to JsonPrimitive(true)), route.last().json().toMap())

        client.federation.updateConfig(EXAMPLE_ID, UpdateFederationConfigRequest(enabled = false))
        assertEquals(mapOf("enabled" to JsonPrimitive(false)), route.last().json().toMap())
    }

    /** An empty list or string that is given clears; it does not mean "not set". */
    @Test
    fun `an empty list or string that is given is sent`() = runTest {
        val route = mount("PUT", "$configs/$EXAMPLE_ID", 200, config())

        client.federation.updateConfig(
            EXAMPLE_ID,
            UpdateFederationConfigRequest(
                allowedIssuerTenants = emptyList(),
                metadataUrl = JsonNullable.Value(""),
                tokenExchange = TokenExchangeTrustRequest(
                    acceptedAudiences = emptyList(),
                    allowedClientIds = emptyList(),
                ),
            ),
        )

        val expected = "{\"allowed_issuer_tenants\":[],\"metadata_url\":\"\"," +
            "\"token_exchange\":{\"accepted_audiences\":[],\"allowed_client_ids\":[]}}"
        assertEquals(Json.parseToJsonElement(expected), route.last().json())
    }

    /** §27.9: the server caps a page at 200, so a walk advances by the rows received. */
    @Test
    fun `a walk with limit 500 against a cap of 200 asks for offsets 0, 200 and 400`() = runTest {
        val offsets = java.util.concurrent.CopyOnWriteArrayList<String>()
        val ordinary = server.dispatcher
        server.dispatcher = object : okhttp3.mockwebserver.Dispatcher() {
            override fun dispatch(request: okhttp3.mockwebserver.RecordedRequest): okhttp3.mockwebserver.MockResponse {
                val url = request.requestUrl!!
                if (url.encodedPath != "/api/v1/users") return ordinary.dispatch(request)
                offsets += url.queryParameter("offset")
                val offset = url.queryParameter("offset")!!.toInt()
                val limit = minOf(url.queryParameter("limit")!!.toInt(), 200)
                val rows = (offset until minOf(offset + limit, 450)).joinToString(",") { row ->
                    val id = java.util.UUID(0, row.toLong())
                    "{\"id\":\"$id\",\"username\":\"u$row\",\"email\":\"u$row@example.test\",\"email_verified\":true," +
                        "\"failed_login_attempts\":0,\"is_locked\":false,\"metadata\":{},\"mfa_enabled\":false," +
                        "\"status\":\"Active\",\"tenant_id\":\"$TENANT_ID\",\"created_at\":\"2026-10-05T00:00:00Z\"," +
                        "\"updated_at\":\"2026-10-05T00:00:00Z\"}"
                }
                return okhttp3.mockwebserver.MockResponse()
                    .setBody("{\"items\":[$rows],\"total\":450,\"offset\":$offset,\"limit\":$limit}")
            }
        }

        val users = client.management().users().listAll(PageRequest.of(500))

        assertEquals(listOf("0", "200", "400"), offsets.toList())
        assertEquals(450, users.map { it.id }.distinct().size)
    }

    @Test
    fun `revoking an initial access token sends one DELETE without a body`() = runTest {
        val route = mount("DELETE", "$tokens/$EXAMPLE_ID", 204, "")
        client.oauth2Clients.revokeRegistrationToken(EXAMPLE_ID)
        assertEquals(1, route.calls())
        assertEquals("", route.last().body)
    }

    @Test
    fun `a revocation answered 404 or 409 is reported and not repeated`() {
        val expected: Map<Int, Class<out AuthzError>> =
            mapOf(404 to NotFoundError::class.java, 409 to ConflictError::class.java)
        for ((status, type) in expected) {
            val route = mount("DELETE", "$tokens/$EXAMPLE_ID", status, """{"error":"x","message":"y"}""")
            assertThrows(type) { runBlocking { client.oauth2Clients.revokeRegistrationToken(EXAMPLE_ID) } }
            assertEquals(1, route.calls())
        }
    }

    @Test
    fun `the token list says when a token was revoked`() = runTest {
        fun token(revoked: String) =
            """{"id":"$EXAMPLE_ID","tenant_id":"$TENANT_ID","created_by":"$EXAMPLE_ID","name":"ci",
                "created_at":"2026-10-05T00:00:00Z","expires_at":"2026-10-06T00:00:00Z","used_at":null$revoked}"""
        mount(
            "GET", tokens, 200,
            "[" + listOf("", ""","revoked_at":null""", ""","revoked_at":"2026-10-05T01:00:00Z"""")
                .joinToString(",") { token(it) } + "]",
        )

        val revoked = client.oauth2Clients.listRegistrationTokens().map { it.revokedAt?.toString() }

        assertEquals(listOf(null, null, "2026-10-05T01:00:00Z"), revoked)
        assertNull(revoked.first())
    }
}
