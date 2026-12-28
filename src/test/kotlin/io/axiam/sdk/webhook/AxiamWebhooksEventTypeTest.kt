package io.axiam.sdk.webhook

import io.axiam.sdk.Sensitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * `X-Axiam-Event` is not covered by the signature, so a replayed or intercepted
 * delivery can be relabelled. `eventType` comes from the signed body only.
 */
class AxiamWebhooksEventTypeTest {

    private val secret = "whsec_test_0123456789abcdef"
    private val now = Instant.ofEpochSecond(1_785_700_000)

    private fun verified(body: String): WebhookEvent {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(secret.toByteArray(), "HmacSHA256"))
        val hex = mac.doFinal("${now.epochSecond}.$body".toByteArray())
            .joinToString("") { "%02x".format(it) }
        val result = AxiamWebhooks.verify(
            secret = Sensitive.of(secret),
            signatureHeader = "t=${now.epochSecond},v1=$hex",
            body = body.toByteArray(),
            eventHeader = "user.deleted",
            now = now,
        )
        require(result is WebhookVerifyResult.Success)
        return result.event
    }

    @Test
    fun `a relabelled event header does not change the event type`() {
        assertEquals("user.created", verified("""{"event":"user.created","id":"1"}""").eventType)
    }

    @Test
    fun `a body that names no event yields no event type`() {
        for (body in listOf("""{"id":"1"}""", """{"event":7}""", """{"event":null}""", "[1]", "not json")) {
            assertNull(verified(body).eventType, body)
        }
    }
}
