package io.axiam.sdk.webhook

import io.axiam.sdk.Sensitive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test
import java.time.Duration
import java.time.Instant

/**
 * CONTRACT.md §13 (contract 1.75): the `v2` webhook signature, driven by the shared cross-SDK
 * vectors in `webhook-signature-vectors.json`.
 */
class AxiamWebhooksV2Test {

    private val vectors: JsonObject = Json.parseToJsonElement(
        checkNotNull(javaClass.getResource("/webhook-signature-vectors.json")).readText(),
    ).jsonObject
    private val cases = vectors.getValue("cases").jsonArray.map { it.jsonObject }
    private val delivery = "0197f3a0-0000-7000-8000-000000000001"

    private fun case(name: String) = cases.single { it.text("name") == name }

    private fun JsonObject.text(key: String): String? =
        getValue(key).takeUnless { it is JsonNull }?.jsonPrimitive?.content

    private fun bytes(hex: String) = hex.chunked(2).map { it.toInt(16).toByte() }.toByteArray()

    private fun verify(
        case: JsonObject,
        header: String = case.text("signature_header")!!,
        deliveryHeader: String? = case.text("delivery_header"),
        eventHeader: String? = case.text("event_header"),
    ) = AxiamWebhooks.verify(
        secret = Sensitive.of(case.text("secret")!!),
        signatureHeader = header,
        body = bytes(case.text("body_hex")!!),
        eventHeader = eventHeader,
        deliveryHeader = deliveryHeader,
        tolerance = Duration.ofSeconds(vectors.getValue("tolerance_secs").jsonPrimitive.long),
        now = Instant.ofEpochSecond(case.getValue("now").jsonPrimitive.long),
        requireV2 = case.getValue("require_v2").jsonPrimitive.boolean,
    )

    private fun run(case: JsonObject) {
        val name = case.text("name")
        val result = verify(case)
        if (case.text("expect") != "accept") {
            assertEquals(WebhookVerifyResult.Failure::class, result::class, name)
            return
        }
        require(result is WebhookVerifyResult.Success) { "$name: $result" }
        val event = result.event
        val body = bytes(case.text("body_hex")!!)
        assertEquals(Instant.ofEpochSecond(1_785_700_000), event.timestamp, name)
        assertArrayEquals(body, event.body, name)
        if (case.text("signed_by") == "v2") {
            assertEquals(SignatureVersion.V2, event.signatureVersion, name)
            assertEquals(case.text("delivery_header"), event.deliveryId, name)
            assertEquals(case.text("event_header"), event.eventType, name)
        } else {
            assertEquals(SignatureVersion.V1, event.signatureVersion, name)
            assertNull(event.deliveryId, name)
            val parsed = runCatching { Json.parseToJsonElement(body.decodeToString()) as? JsonObject }.getOrNull()
            assertEquals((parsed?.get("event") as? JsonPrimitive)?.content, event.eventType, name)
        }
    }

    @Test
    fun `vector v2_only`() = run(case("v2_only"))

    @Test
    fun `vector delivery_id_changed`() = run(case("delivery_id_changed"))

    @Test
    fun `vector wrong_v2_good_v1`() = run(case("wrong_v2_good_v1"))

    @Test
    fun `every shared vector`() {
        assertEquals(40, cases.size)
        cases.forEach(::run)
    }

    private fun errorOf(header: String? = null, deliveryHeader: String?, eventHeader: String?): WebhookVerifyError {
        val mixed = case("mixed")
        val signature = header ?: mixed.text("signature_header")!!
        val result = verify(mixed, signature, deliveryHeader, eventHeader)
        require(result is WebhookVerifyResult.Failure) { "accepted" }
        assertFalse(result.error.message.contains(mixed.text("signature_header")!!.substringAfter("v2=")))
        return result.error
    }

    @Test
    fun `delivery values outside the limits are refused`() {
        for (bad in listOf("", "a b", "a\u007f", "a\u00e9", "a".repeat(129))) {
            assertEquals(WebhookVerifyError.MalformedHeader, errorOf(deliveryHeader = bad, eventHeader = "user.created"), bad)
        }
        for (bad in listOf("", "a\tb", "a".repeat(256))) {
            assertEquals(WebhookVerifyError.MalformedHeader, errorOf(deliveryHeader = delivery, eventHeader = bad), bad)
        }
        // At the limits the values are signable, so only the MAC refuses them.
        assertEquals(
            WebhookVerifyError.SignatureMismatch,
            errorOf(deliveryHeader = "a".repeat(128), eventHeader = "a".repeat(255)),
        )
    }

    @Test
    fun `further candidates, missing values and a signed timestamp`() {
        val mixed = case("mixed")
        val v2 = "v2=" + mixed.text("signature_header")!!.substringAfter("v2=")
        val t = "t=1785700000,"
        val accepted = verify(mixed, "${t}v2=zz,v2=${"0".repeat(128)},$v2")
        assertEquals(WebhookVerifyResult.Success::class, accepted::class)
        assertEquals(
            WebhookVerifyError.SignatureMismatch,
            errorOf("${t}v2=${"0".repeat(64)}", delivery, "user.created"),
        )
        // An empty v2 is a v2: it decides, and a good v1 beside it does not.
        val v1 = "v1=" + mixed.text("signature_header")!!.substringAfter("v1=").substringBefore(",")
        assertEquals(WebhookVerifyResult.Success::class, verify(mixed, "$t$v1", null, null)::class)
        assertEquals(WebhookVerifyError.SignatureMismatch, errorOf("$t$v1,v2=", delivery, "user.created"))
        assertEquals(WebhookVerifyError.SignatureMismatch, errorOf("${t}v1=", null, null))
        // Only a v2, and nothing to check it with.
        assertEquals(WebhookVerifyError.MalformedHeader, errorOf("$t$v2", null, null))
        assertEquals(WebhookVerifyError.MalformedHeader, errorOf("t=+1785700000,$v2", delivery, "user.created"))
    }

    @Test
    fun `only ASCII hex is hex, and only spaces and tabs are removed`() {
        val mixed = case("mixed")
        val hex = mixed.text("signature_header")!!.substringAfter("v2=")
        val fullWidth = hex.map { if (it in '0'..'9') '\uff10' + (it - '0') else it }.joinToString("")
        assertEquals(WebhookVerifyError.SignatureMismatch, errorOf("t=1785700000,v2=$fullWidth", delivery, "user.created"))

        assertEquals(WebhookVerifyResult.Success::class, verify(mixed, "\tt = 1785700000\t, v2 =\t$hex ")::class)
        assertEquals(WebhookVerifyError.MalformedHeader, errorOf("\u00a0t=1785700000,v2=$hex", delivery, "user.created"))
    }
}
