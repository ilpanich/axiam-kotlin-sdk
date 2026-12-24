package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.ktor.AxiamAuthentication
import io.axiam.sdk.ktor.axiamUser
import io.axiam.sdk.ktor.requireAccess
import io.axiam.sdk.ktor.requireAuth
import io.axiam.sdk.ktor.requireRole
import io.axiam.sdk.ktor.requireScope
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.HttpResponse
import io.ktor.client.statement.bodyAsText
import io.ktor.http.HttpStatusCode
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.ApplicationTestBuilder
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicInteger

/**
 * CONTRACT.md §10.1 "Rule 6 at start-up" and "Rule 14", and §11.2 rule 12
 * (contract 1.75): a guard states its audience, refuses a UMA permission token
 * unless opted in, and holds an admitted one within its own permissions.
 */
class GuardPolicyTest {

    private val key = AccessTokenFixtures.newKey()
    private val listed = "33333333-3333-3333-3333-3333333333ab"
    private val other = "44444444-4444-4444-4444-444444444444"
    private val checks = AtomicInteger()
    private var allow = true
    private lateinit var server: MockWebServer

    @BeforeEach
    fun setUp() {
        server = MockWebServer()
        val jwks = com.nimbusds.jose.jwk.JWKSet(key.toPublicJWK()).toString()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse =
                if (request.path!!.startsWith("/oauth2/jwks")) {
                    TestSupport.json(200, jwks)
                } else {
                    checks.incrementAndGet()
                    TestSupport.json(200, """{"allowed":$allow}""")
                }
        }
        server.start()
    }

    @AfterEach
    fun tearDown() = server.shutdown()

    private fun client(configure: AxiamClient.Builder.() -> Unit = {}): AxiamClient =
        AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID).apply(configure).build()

    private fun token(
        aud: String? = "axiam:user",
        permissions: String? = null,
        extra: Map<String, JsonElement> = emptyMap(),
        typ: String = "at+jwt",
    ): String = AccessTokenFixtures.mint(
        key,
        typ = typ,
        claims = buildMap {
            aud?.let { put("aud", JsonPrimitive(it)) }
            permissions?.let { put("permissions", Json.parseToJsonElement(it)) }
            putAll(extra)
        },
    )

    private val exp = System.currentTimeMillis() / 1000 + 300

    private fun entry(resource: String = listed, action: String = "documents:read", until: Long = exp) =
        """[{"resource_id":"$resource","resource_scopes":["$action"],"exp":$until}]"""

    private val malformed = listOf(
        "null",
        "\"all\"",
        "{}",
        """[{"resource_id":"not-a-uuid","resource_scopes":[],"exp":1}]""",
        """[{"resource_id":"$listed","resource_scopes":"read","exp":1}]""",
        """[{"resource_id":"$listed","resource_scopes":[1],"exp":1}]""",
        """[{"resource_id":"$listed","resource_scopes":[],"exp":"1"}]""",
        """[{"resource_id":"$listed","resource_scopes":[],"exp":-1}]""",
    )

    private fun install(client: AxiamClient, resourceMetadataUrl: String? = null) = testApplication {
        install(AxiamAuthentication) {
            this.client = client
            this.resourceMetadataUrl = resourceMetadataUrl
        }
        startApplication()
    }

    // ---- rule 6 at start-up ------------------------------------------------

    @Test
    fun `a guard with no audience decision does not start and names both options`() {
        val undecided = listOf<AxiamClient.Builder.() -> Unit>(
            {},
            { expectedAudience("") },
            { expectedAudiences() },
            { expectedAudiences("") },
            { expectedAudiences("axiam:user", " ") },
        )
        for (configure in undecided) {
            client(configure).use { c ->
                val error = assertThrows(ValidationError::class.java) { install(c) }
                assertTrue("expectedAudience" in error.message!!, error.message)
                assertTrue("acceptAnyTenantAudience" in error.message!!, error.message)
                // The public verify function refuses the call itself, for a valid token: not a 401.
                assertThrows(ValidationError::class.java) { c.verifySession(token()) }
            }
        }
    }

    @Test
    fun `two decisions about the audience are refused`() {
        val contradictions = listOf<AxiamClient.Builder.() -> Unit>(
            { expectedAudience("axiam:user").acceptAnyTenantAudience() },
            { expectedAudience("axiam:user").expectedAudiences("axiam:m2m") },
        )
        for (configure in contradictions) {
            client(configure).use { c -> assertThrows(ValidationError::class.java) { install(c) } }
        }
        client { acceptAnyTenantAudience() }.use { c ->
            val error = assertThrows(ValidationError::class.java) {
                install(c, "https://rs.example/.well-known/oauth-protected-resource")
            }
            assertTrue("acceptAnyTenantAudience" in error.message!!, error.message)
        }
        // The two forms naming one set are a single decision.
        client { expectedAudience("a").expectedAudiences("a") }.use { install(it) }
    }

    @Test
    fun `a client without a guard needs no audience`() {
        client().use { assertEquals(null, it.expectedAudience()) }
    }

    @Test
    fun `a token passes with any one of the expected audiences`() {
        client { expectedAudiences("axiam:user", "https://rs.example") }.use { c ->
            c.verifySession(token("axiam:user"))
            c.verifySession(token("https://rs.example"))
            assertThrows(AuthError::class.java) { c.verifySession(token("axiam:m2m")) }
            assertThrows(AuthError::class.java) { c.verifySession(token(aud = null)) }
            assertEquals(null, c.expectedAudience())
        }
    }

    @Test
    fun `the opt-out relaxes the audience and nothing else`() {
        client { acceptAnyTenantAudience() }.use { c ->
            c.verifySession(token("axiam:m2m"))
            val bad = listOf(
                token(extra = mapOf("tenant_id" to JsonPrimitive("another"))),
                token(extra = mapOf("exp" to JsonPrimitive(1))),
                token(typ = "JWT"),
            )
            bad.forEach { assertThrows(AuthError::class.java) { c.verifySession(it) } }
        }
    }

    // ---- rule 14 -----------------------------------------------------------

    @Test
    fun `a permission token is refused unless opted in, whatever the member holds`() {
        for (configure in listOf<AxiamClient.Builder.() -> Unit>(
            { expectedAudience("axiam:user") },
            { acceptAnyTenantAudience() },
        )) {
            client(configure).use { c ->
                for (claim in malformed + listOf(entry(), "[]")) {
                    assertThrows(AuthError::class.java, { c.verifySession(token(permissions = claim)) }, claim)
                }
            }
        }
    }

    @Test
    fun `with the opt-in a well-formed permission token is admitted and says what it is`() {
        client { expectedAudience("axiam:user").acceptPermissionTokens() }.use { c ->
            val user = c.verifySession(token(permissions = entry()))
            assertEquals(listOf("documents:read"), user.permissions!!.single().resourceScopes)
            assertEquals(emptyList<Any>(), c.verifySession(token(permissions = "[]")).permissions)
            assertEquals(emptyList<Any>(), c.verifySession(token(permissions = entry(until = 1))).permissions)
            assertEquals(null, c.verifySession(token()).permissions)
            for (claim in malformed) {
                assertThrows(AuthError::class.java, { c.verifySession(token(permissions = claim)) }, claim)
            }
            assertThrows(AuthError::class.java) { c.verifySession(token("axiam:m2m", permissions = entry())) }
        }
    }

    // ---- §11.2 rule 12 -----------------------------------------------------

    private fun guarded(block: suspend ApplicationTestBuilder.(AxiamClient) -> Unit) {
        client { expectedAudience("axiam:user").acceptPermissionTokens() }.use { c ->
            testApplication {
                install(AxiamAuthentication) { this.client = c }
                routing {
                    get("/auth") {
                        call.requireAuth() ?: return@get
                        call.respondText("${call.axiamUser?.permissions?.size}")
                    }
                    get("/role") {
                        call.requireRole("admin") ?: return@get
                        call.respondText("ok")
                    }
                    get("/scope") {
                        call.requireScope("openid") ?: return@get
                        call.respondText("ok")
                    }
                    get("/documents/{id}") {
                        call.requireAccess("documents:read", call.parameters["id"]!!) ?: return@get
                        call.respondText("ok")
                    }
                }
                block(c)
            }
        }
    }

    private suspend fun ApplicationTestBuilder.fetch(path: String, permissions: String): HttpResponse =
        client.get(path) {
            val roles = mapOf("roles" to Json.parseToJsonElement("""["admin"]"""))
            header("Authorization", "Bearer ${token(permissions = permissions, extra = roles)}")
        }

    @Test
    fun `a permission token passes requireAuth and never a role or scope check`() = guarded {
        assertEquals("1", fetch("/auth", entry()).bodyAsText())
        assertEquals(HttpStatusCode.Forbidden, fetch("/role", entry()).status)
        assertEquals(HttpStatusCode.Forbidden, fetch("/scope", entry()).status)
    }

    @Test
    fun `a covered pair is still checked with the server and its answer is final`() = guarded {
        // The UUID is compared as a value, not as text.
        val permissions = entry(listed.uppercase())
        assertEquals(HttpStatusCode.OK, fetch("/documents/$listed", permissions).status)
        allow = false
        assertEquals(HttpStatusCode.Forbidden, fetch("/documents/$listed", permissions).status)
        assertEquals(2, checks.get())
    }

    @Test
    fun `a pair the token does not list is refused without asking the server`() = guarded {
        val refusals = listOf(
            "/documents/$other" to entry(),
            "/documents/$listed" to entry(action = "documents:write"),
            "/documents/$listed" to entry(until = 1),
            "/documents/$listed" to "[]",
        )
        for ((path, permissions) in refusals) {
            assertEquals(HttpStatusCode.Forbidden, fetch(path, permissions).status, permissions)
        }
        assertEquals(0, checks.get())
    }

    @Test
    fun `a malformed audience list does not fall back to the single value`() {
        for (acceptAny in listOf(false, true)) {
            val policy = io.axiam.sdk.internal.GuardPolicy("axiam:user", listOf("", "axiam:m2m"), acceptAny, false)
            assertEquals(emptySet<String>(), policy.audiences)
            assertThrows(ValidationError::class.java) { policy.requireAudienceDecision("test") }
        }
    }
}
