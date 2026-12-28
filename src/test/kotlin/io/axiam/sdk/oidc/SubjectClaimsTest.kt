package io.axiam.sdk.oidc

import io.axiam.sdk.AccessTokenFixtures
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.internal.JwksVerifier
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test

/** §12.4 rule 8 and §12.7.3 rule 5 (contract 1.75): `sub` and `sid` are non-empty strings. */
class SubjectClaimsTest {

    private val key = AccessTokenFixtures.newKey()
    private lateinit var server: MockWebServer

    @BeforeEach
    fun setUp() {
        server = MockWebServer()
        server.dispatcher = OidcTestKit.routingDispatcher(server, key)
        server.start()
    }

    @AfterEach
    fun tearDown() = server.shutdown()

    private fun issuer() = server.url("/").toString().trimEnd('/')

    private fun json(value: String): JsonElement = Json.parseToJsonElement(value)

    private fun now() = System.currentTimeMillis() / 1000

    @Test
    fun `an ID token without a non-empty string sub is refused`() {
        val verifier = JwksVerifier.forJwksUri(server.url("/oauth2/jwks").toString())
        val admitted = listOf(null, "\"\"", "7", "null").filter { sub ->
            val token = AccessTokenFixtures.mint(
                key,
                typ = "JWT",
                claims = buildMap {
                    put("iss", JsonPrimitive("iss"))
                    put("aud", JsonPrimitive("app"))
                    put("iat", JsonPrimitive(now()))
                    sub?.let { put("sub", json(it)) }
                },
                omit = if (sub == null) setOf("sub") else emptySet(),
            )
            try {
                OidcIdToken.checkClaims(
                    verifier.verifyForIdToken(token),
                    OidcIdToken.Expectations("iss", "app", nonce = null, hasNonce = false),
                )
                true
            } catch (e: AuthError) {
                assertEquals("invalid_signature", e.reason, "sub=$sub")
                false
            }
        }
        assertEquals(emptyList<String?>(), admitted)
    }

    private fun logoutToken(overrides: Map<String, JsonElement>, omit: Set<String> = emptySet()) =
        AccessTokenFixtures.mint(
            key,
            typ = "logout+jwt",
            claims = mapOf(
                "iss" to JsonPrimitive(issuer()),
                "aud" to JsonPrimitive(OidcTestKit.CLIENT_ID),
                "iat" to JsonPrimitive(now()),
                "jti" to JsonPrimitive("jti-1"),
                "sid" to JsonPrimitive("sid-1"),
                "events" to json("""{"${OidcTestKit.BACKCHANNEL_LOGOUT_EVENT}":{}}"""),
            ) + overrides,
            omit = setOf("tenant_id", "scope") + omit,
        )

    private fun admitted(token: String): Boolean = try {
        runBlocking { OidcTestKit.clientFor(server).verifyLogoutToken(token) }
        true
    } catch (_: AuthError) {
        false
    }

    @Test
    fun `a logout token sid or sub that is present is a non-empty string`() {
        assertDoesNotThrow { runBlocking { OidcTestKit.clientFor(server).verifyLogoutToken(logoutToken(emptyMap())) } }
        val bad = listOf("sub", "sid").flatMap { name -> listOf("\"\"", "7", "null").map { name to it } }
            .filter { (name, value) -> admitted(logoutToken(mapOf(name to json(value)))) }
        assertEquals(emptyList<Pair<String, String>>(), bad)
        assertEquals(false, admitted(logoutToken(mapOf("sid" to json("\"\"")), omit = setOf("sub"))))
    }

    @Test
    fun `a logout token not yet valid is refused`() {
        assertEquals(false, admitted(logoutToken(mapOf("nbf" to JsonPrimitive(now() + 600)))))
        assertEquals(true, admitted(logoutToken(mapOf("nbf" to JsonPrimitive(now() - 5)))))
    }
}
