package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.internal.DpopVerifier
import io.axiam.sdk.internal.JwksVerifier
import io.axiam.sdk.reactor.ReactorProtocol
import io.axiam.sdk.oidc.OidcIdToken
import io.axiam.sdk.ssf.SsfKeySource
import io.axiam.sdk.ssf.SsfReceiver
import io.axiam.sdk.ssf.SsfReceiverConfig
import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.Ed25519Signer
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.time.Duration
import java.time.Instant
import java.util.UUID

/**
 * Signed time claims near the limits of the types they are read into: 2^53,
 * 2^63-1, 1e300 and their negatives, on every path that reads one. Each is
 * refused where it would put the token outside its validity, and none may wrap
 * into the past or escape as an exception of another type.
 */
class ExtremeTimeClaimsTest {

    private val key = AccessTokenFixtures.newKey()
    private val huge = listOf("9007199254740992", "9223372036854775807", "1e300", "9223372036854776")
    private val negative = huge.map { "-$it" }

    private fun json(value: String): JsonElement = Json.parseToJsonElement(value)

    private fun <T> withJwks(block: (AccessTokenFixtures.Jwks, JwksVerifier) -> T): T {
        val jwks = AccessTokenFixtures.Jwks(key)
        return jwks.server.use { block(jwks, JwksVerifier.forJwksUri(jwks.server.url("/oauth2/jwks").toString())) }
    }

    /** A far-future `nbf`, a far-past `exp` and an `exp` or `iat` out of range are all refused. */
    @Test
    fun `access token`() = withJwks { jwks, _ ->
        AxiamClient.builder(jwks.server.url("/").toString(), TestSupport.TENANT_ID)
            .expectedAudience("axiam:user")
            .build()
            .use { client ->
                fun refused(claim: String, value: String) {
                    val token = AccessTokenFixtures.mint(
                        key,
                        claims = mapOf("aud" to JsonPrimitive("axiam:user"), claim to json(value)),
                    )
                    assertThrows(AuthError::class.java, { client.verifySession(token) }, "$claim=$value")
                }
                huge.forEach { refused("nbf", it) }
                negative.forEach { refused("exp", it) }
                listOf("9223372036854775807", "1e300").forEach {
                    refused("exp", it)
                    refused("iat", it)
                    refused("iat", "-$it")
                    refused("nbf", "-$it")
                }
            }
    }

    /** The ID token, and the logout token that shares [JwksVerifier.verifyForIdToken]. */
    @Test
    fun `ID and logout token`() = withJwks { _, verifier ->
        val now = System.currentTimeMillis() / 1000
        fun check(claim: String, value: String) {
            val token = AccessTokenFixtures.mint(
                key,
                typ = "JWT",
                claims = mapOf(
                    "iss" to JsonPrimitive("iss"),
                    "aud" to JsonPrimitive("app"),
                    "iat" to JsonPrimitive(now),
                    claim to json(value),
                ),
            )
            assertThrows(
                AuthError::class.java,
                { OidcIdToken.checkClaims(verifier.verifyForIdToken(token), OidcIdToken.Expectations("iss", "app", nonce = null, hasNonce = false)) },
                "$claim=$value",
            )
        }
        huge.forEach {
            check("nbf", it)
            check("iat", it)
        }
        negative.forEach { check("exp", it) }
    }

    @Test
    fun `security event token`() = withJwks { jwks, _ ->
        AxiamClient.builder(jwks.server.url("/").toString(), TestSupport.TENANT_ID).build().use { client ->
            val receiver = SsfReceiver(
                client,
                SsfReceiverConfig("iss", "rp", SsfKeySource.JwksUri(jwks.server.url("/oauth2/jwks").toString())),
            )
            for (iat in huge + negative) {
                val set = AccessTokenFixtures.mint(
                    key,
                    typ = "secevent+jwt",
                    claims = mapOf(
                        "iss" to JsonPrimitive("iss"),
                        "aud" to JsonPrimitive("rp"),
                        "iat" to json(iat),
                        "jti" to JsonPrimitive(UUID.randomUUID().toString()),
                        "sub_id" to JsonObject(emptyMap()),
                        "events" to JsonObject(mapOf("e" to JsonObject(emptyMap()))),
                    ),
                    omit = setOf("sub", "exp", "tenant_id", "scope"),
                )
                assertThrows(AuthError::class.java, { runBlocking { receiver.verifySet(set) } }, "iat=$iat")
            }
        }
    }

    private fun proof(iat: Number): String {
        val claims = mapOf(
            "htm" to "GET",
            "htu" to "https://rs.example/x",
            "iat" to iat,
            "jti" to UUID.randomUUID().toString(),
            "ath" to DpopVerifier.accessTokenHash("token"),
        )
        val header = JWSHeader.Builder(JWSAlgorithm.EdDSA).type(JOSEObjectType("dpop+jwt")).jwk(key.toPublicJWK()).build()
        return JWSObject(header, Payload(claims)).apply { sign(Ed25519Signer(key)) }.serialize()
    }

    private val request = DpopVerifier.DpopRequest("GET", "https://rs.example/x", "token")

    @Test
    fun `DPoP proof iat`() {
        val store = DpopVerifier.InMemoryJtiStore()
        for (iat in listOf<Number>(1L shl 53, -(1L shl 53), Long.MAX_VALUE, Long.MIN_VALUE, 1e300, -1e300, 9223372036854776L, -9223372036854776L)) {
            assertThrows(AuthError::class.java, { DpopVerifier.verifyProof(proof(iat), request, store) }, "iat=$iat")
        }
    }

    @Test
    fun `a DPoP leeway too long to add to an instant is a configuration error`() {
        val store = DpopVerifier.InMemoryJtiStore()
        val unbounded = DpopVerifier.DpopRequest(
            "GET", "https://rs.example/x", "token", leeway = Duration.ofSeconds(Long.MAX_VALUE),
        )
        assertThrows(IllegalArgumentException::class.java) {
            DpopVerifier.verifyProof(proof(Instant.now().epochSecond), unbounded, store)
        }
    }

    @Test
    fun `an issued_at too far off to count in milliseconds is stale, not an ArithmeticException`() {
        assertFalse(ReactorProtocol.isFresh(Instant.MAX, Instant.now()))
        assertFalse(ReactorProtocol.isFresh(Instant.MIN, Instant.now()))
    }
}
