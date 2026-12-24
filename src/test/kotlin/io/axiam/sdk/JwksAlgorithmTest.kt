package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.internal.JwksVerifier
import io.axiam.sdk.ssf.SsfKeySource
import io.axiam.sdk.ssf.SsfReceiver
import io.axiam.sdk.ssf.SsfReceiverConfig
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.Base64
import java.util.UUID

/**
 * The key decides the algorithm (CONTRACT.md §12.4 rule 1, §10.1 rule 1,
 * §32.7 step 3), on every path that verifies against the JWKS: the access
 * token, the ID token (the logout token shares its path) and the SET.
 */
class JwksAlgorithmTest {

    private val key = AccessTokenFixtures.newKey()

    private fun keyEntry(alg: JsonElement? = null): String {
        val jwk = key.toPublicJWK().toJSONString().removeSuffix("}")
        return if (alg == null) "$jwk}" else """$jwk,"alg":$alg}"""
    }

    private fun <T> serving(vararg entries: String, block: (AccessTokenFixtures.Jwks) -> T): T {
        val jwks = AccessTokenFixtures.Jwks(key)
        jwks.rawBody = """{"keys":[${entries.joinToString(",")}]}"""
        return jwks.server.use { block(jwks) }
    }

    private fun AccessTokenFixtures.Jwks.url() = server.url("/oauth2/jwks").toString()

    private fun accessToken(jwks: AccessTokenFixtures.Jwks) =
        JwksVerifier.forJwksUri(jwks.url()).verifyAccessTokenSignature(AccessTokenFixtures.mint(key))

    private fun idToken(jwks: AccessTokenFixtures.Jwks) =
        JwksVerifier.forJwksUri(jwks.url()).verifyForIdToken(AccessTokenFixtures.mint(key, typ = "JWT"))

    private fun set(jwks: AccessTokenFixtures.Jwks) = runBlocking {
        val set = AccessTokenFixtures.mint(
            key,
            typ = "secevent+jwt",
            claims = mapOf(
                "iss" to JsonPrimitive("https://iam.example"),
                "aud" to JsonPrimitive("rp"),
                "iat" to JsonPrimitive(System.currentTimeMillis() / 1000),
                "jti" to JsonPrimitive(UUID.randomUUID().toString()),
                "sub_id" to JsonObject(emptyMap()),
                "events" to JsonObject(mapOf("e" to JsonObject(emptyMap()))),
            ),
            omit = setOf("sub", "exp", "tenant_id", "scope"),
        )
        AxiamClient.builder(jwks.server.url("/").toString(), TestSupport.TENANT_ID).build().use { client ->
            val config = SsfReceiverConfig("https://iam.example", "rp", SsfKeySource.JwksUri(jwks.url()))
            SsfReceiver(client, config).verifySet(set)
        }
    }

    private val paths = listOf(::accessToken, ::idToken, ::set)

    @Test
    fun `a key whose alg is present and not EdDSA verifies nothing`() {
        for (alg in listOf(JsonPrimitive("ES256"), JsonPrimitive(""), JsonNull, JsonPrimitive(7))) {
            for (path in paths) {
                serving(keyEntry(alg)) { jwks ->
                    assertThrows(AuthError::class.java, { path(jwks) }, "alg $alg on ${path.name}")
                }
            }
        }
    }

    @Test
    fun `the same key with no alg member, or EdDSA, verifies`() {
        for (alg in listOf(null, JsonPrimitive("EdDSA"))) {
            for (path in paths) {
                serving(keyEntry(alg)) { path(it) }
            }
        }
    }

    @Test
    fun `an entry of an unknown key type does not stop the set from loading`() {
        for (path in paths) {
            serving("""{"kty":"AKP","alg":"ML-DSA-65","kid":"pq","pub":"AA"}""", keyEntry()) { path(it) }
        }
    }

    @Test
    fun `a token naming ML-DSA-65 is refused before any key is fetched`() {
        val header = Base64.getUrlEncoder().withoutPadding()
            .encodeToString("""{"alg":"ML-DSA-65","kid":"k1","typ":"at+jwt"}""".toByteArray())
        val token = header + "." + AccessTokenFixtures.mint(key).substringAfter('.')
        serving(keyEntry()) { jwks ->
            val verifier = JwksVerifier.forJwksUri(jwks.url())
            assertThrows(AuthError::class.java) { verifier.verifyAccessTokenSignature(token) }
            assertThrows(AuthError::class.java) { verifier.verifyForIdToken(token) }
            assertEquals(0, jwks.fetches.get())
        }
    }
}
