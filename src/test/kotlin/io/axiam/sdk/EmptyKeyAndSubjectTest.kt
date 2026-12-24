package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.reactor.FakeReactorTransport
import io.axiam.sdk.reactor.ReactorDecision
import io.axiam.sdk.reactor.ReactorProtocol
import io.axiam.sdk.reactor.ReactorServeOptions
import io.axiam.sdk.webhook.AxiamWebhooks
import io.axiam.sdk.webhook.WebhookVerifyError
import io.axiam.sdk.webhook.WebhookVerifyResult
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.time.Instant
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.time.Duration

/**
 * Empty keys (CONTRACT.md §8 rule 1, §13.3 rule 8), the subject rule (§10.1
 * rule 13) and time values too large to compare.
 */
class EmptyKeyAndSubjectTest {

    private val key = AccessTokenFixtures.newKey()
    private val id = UUID.randomUUID()

    private fun refused(claims: Map<String, JsonElement> = emptyMap(), omit: Set<String> = emptySet()) {
        val jwks = AccessTokenFixtures.Jwks(key)
        jwks.server.use {
            AxiamClient.builder(jwks.server.url("/").toString(), TestSupport.TENANT_ID)
                .expectedAudience("axiam:user")
                .build()
                .use { client ->
                    val token = AccessTokenFixtures.mint(
                        key,
                        claims = mapOf("aud" to JsonPrimitive("axiam:user")) + claims,
                        omit = omit,
                    )
                    assertThrows(AuthError::class.java) { client.verifySession(token) }
                }
        }
    }

    @Test
    fun `a token without a sub, with an empty one or with a number is refused`() {
        refused(omit = setOf("sub"))
        refused(mapOf("sub" to JsonPrimitive("")))
        refused(mapOf("sub" to JsonPrimitive(5)))
    }

    @Test
    fun `an nbf too large to convert is refused rather than wrapping into the past`() {
        for (nbf in listOf(18446744073709552L, Long.MAX_VALUE, Long.MIN_VALUE)) {
            refused(mapOf("nbf" to JsonPrimitive(nbf)))
        }
        refused(mapOf("nbf" to JsonPrimitive(1e300)))
    }

    private fun emptyKeyRefused(call: () -> Unit) {
        val error = assertThrows(ValidationError::class.java) { call() }
        assertEquals("is empty", error.fields.single().message)
    }

    @Test
    fun `an empty signing key is refused when the reactor options are built`() {
        emptyKeyRefused {
            ReactorServeOptions(
                FakeReactorTransport(),
                id,
                Sensitive.of(ByteArray(0)),
                handler = { ReactorDecision.allow() },
                reactorId = id,
            )
        }
    }

    @Test
    fun `the sign, verify and derive primitives refuse an empty key`() {
        emptyKeyRefused { ReactorProtocol.verifyEvent(ByteArray(0), "{}".toByteArray()) }
        emptyKeyRefused {
            ReactorProtocol.signedReply(ByteArray(0), id, id, "e", ReactorDecision.allow(), id, Instant.now())
        }
        emptyKeyRefused { ReactorProtocol.deriveTenantKey(ByteArray(0), id) }
    }

    @Test
    fun `an infinite freshness window is refused`() {
        assertThrows(IllegalArgumentException::class.java) {
            ReactorServeOptions(
                FakeReactorTransport(),
                id,
                Sensitive.of(ByteArray(32)),
                handler = { ReactorDecision.allow() },
                reactorId = id,
                freshnessSkew = Duration.INFINITE,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReactorProtocol.isFresh(Instant.EPOCH, Instant.now(), Duration.INFINITE)
        }
    }

    @Test
    fun `an empty webhook secret refuses a delivery correctly signed with the empty key`() {
        val body = "{}".toByteArray()
        val now = Instant.now()
        // HMAC pads the key with zeros, so one zero byte signs as the empty key does.
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(ByteArray(1), "HmacSHA256")) }
        val signature = mac.doFinal("${now.epochSecond}.".toByteArray() + body)
            .joinToString("") { "%02x".format(it) }

        val result = AxiamWebhooks.verify(Sensitive.of(""), "t=${now.epochSecond},v1=$signature", body, now = now)

        assertEquals(WebhookVerifyResult.Failure(WebhookVerifyError.SignatureMismatch), result)
    }
}
