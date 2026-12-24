package io.axiam.sdk

import com.nimbusds.jose.JOSEObjectType
import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSHeader
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.Payload
import com.nimbusds.jose.crypto.Ed25519Signer
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.internal.DpopVerifier
import io.axiam.sdk.internal.JwksVerifier
import io.axiam.sdk.ssf.SsfKeySource
import io.axiam.sdk.ssf.SsfReceiver
import io.axiam.sdk.ssf.SsfReceiverConfig
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertDoesNotThrow
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.time.Instant
import java.util.UUID

/**
 * CONTRACT.md §10.1 "Time claims" (contract 1.75): every `exp`, `nbf` and `iat`
 * that is judged is a number in 0..253402300799; a fraction is allowed and
 * rounded so that the token never lives longer.
 */
class TimeClaimRangeTest {

    private val key = AccessTokenFixtures.newKey()
    private val outOfRange = listOf("-1", "253402300800", "null", "\"1800000000\"")

    private fun json(value: String): JsonElement = Json.parseToJsonElement(value)

    private fun now() = System.currentTimeMillis() / 1000

    private fun <T> withClient(permissions: Boolean, block: (AccessTokenFixtures.Jwks, AxiamClient) -> T): T {
        val jwks = AccessTokenFixtures.Jwks(key)
        return jwks.server.use {
            AxiamClient.builder(jwks.server.url("/").toString(), TestSupport.TENANT_ID)
                .expectedAudience("axiam:user")
                .acceptPermissionTokens(permissions)
                .build()
                .use { block(jwks, it) }
        }
    }

    private fun access(claim: String, value: String) = AccessTokenFixtures.mint(
        key,
        claims = mapOf("aud" to JsonPrimitive("axiam:user"), claim to json(value)),
    )

    private fun refused(what: String, block: () -> Unit): String? = try {
        block()
        what
    } catch (_: AuthError) {
        null
    }

    @Test
    fun `access token time claims outside the range are refused`() = withClient(false) { _, client ->
        val admitted = listOf("exp", "nbf", "iat").flatMap { claim ->
            outOfRange.mapNotNull { value -> refused("$claim=$value") { client.verifySession(access(claim, value)) } }
        }
        assertEquals(emptyList<String>(), admitted)
    }

    @Test
    fun `a fraction rounds exp down and nbf and iat up`() = withClient(false) { jwks, _ ->
        val verifier = JwksVerifier.forJwksUri(jwks.server.url("/oauth2/jwks").toString())
        val token = AccessTokenFixtures.mint(
            key,
            claims = mapOf("exp" to json("5000.9"), "nbf" to json("1000.5"), "iat" to json("999.1")),
        )
        val claims = verifier.verifySignatureOnlyUnchecked(token)
        assertEquals(5_000_000L, claims.expirationTime.time)
        assertEquals(1_001_000L, claims.notBeforeTime.time)
        assertEquals(1_000_000L, claims.issueTime.time)
    }

    @Test
    fun `a permission entry exp is a number in the range`() = withClient(true) { _, client ->
        fun rpt(exp: String) = access(
            "permissions",
            """[{"resource_id":"55555555-5555-5555-5555-555555555555","resource_scopes":["read"],"exp":$exp}]""",
        )
        val admitted = listOf("-1", "253402300800", "1e400", "\"5\"")
            .mapNotNull { refused("exp=$it") { client.verifySession(rpt(it)) } }
        assertEquals(emptyList<String>(), admitted)
        for (exp in listOf("${now() + 600}.5", "1e10")) {
            assertDoesNotThrow({ client.verifySession(rpt(exp)) }, "exp=$exp")
        }
    }

    @Test
    fun `a DPoP iat is judged rounded up and within the range`() {
        val request = DpopVerifier.DpopRequest(
            "GET", "https://rs.example/x", "token", now = Instant.ofEpochSecond(1_800_000_000),
        )
        fun proof(iat: Any): String {
            val header = JWSHeader.Builder(JWSAlgorithm.EdDSA)
                .type(JOSEObjectType("dpop+jwt")).jwk(key.toPublicJWK()).build()
            val claims = mapOf(
                "htm" to "GET",
                "htu" to "https://rs.example/x",
                "iat" to iat,
                "jti" to UUID.randomUUID().toString(),
                "ath" to DpopVerifier.accessTokenHash("token"),
            )
            return JWSObject(header, Payload(claims)).apply { sign(Ed25519Signer(key)) }.serialize()
        }
        val store = DpopVerifier.InMemoryJtiStore()
        assertDoesNotThrow { DpopVerifier.verifyProof(proof(1_799_999_999.5), request, store) }
        val ahead = 1_800_000_000 + request.leeway.seconds + 0.5
        assertEquals(null, refused("iat=$ahead") { DpopVerifier.verifyProof(proof(ahead), request, store) })
    }

    @Test
    fun `a SET with an nbf out of range or in the future is refused`() = withClient(false) { jwks, client ->
        val receiver = SsfReceiver(
            client,
            SsfReceiverConfig("iss", "rp", SsfKeySource.JwksUri(jwks.server.url("/oauth2/jwks").toString())),
        )
        fun set(nbf: String) = AccessTokenFixtures.mint(
            key,
            typ = "secevent+jwt",
            claims = mapOf(
                "iss" to JsonPrimitive("iss"),
                "aud" to JsonPrimitive("rp"),
                "iat" to JsonPrimitive(now()),
                "nbf" to json(nbf),
                "jti" to JsonPrimitive(UUID.randomUUID().toString()),
                "sub_id" to JsonObject(emptyMap()),
                "events" to JsonObject(mapOf("e" to JsonObject(emptyMap()))),
            ),
            omit = setOf("sub", "exp", "tenant_id", "scope"),
        )
        val admitted = (outOfRange + "${now() + 600}")
            .mapNotNull { refused("nbf=$it") { runBlocking { receiver.verifySet(set(it)) } } }
        assertEquals(emptyList<String>(), admitted)
        assertDoesNotThrow { runBlocking { receiver.verifySet(set("${now() + 200}")) } }
    }
}
