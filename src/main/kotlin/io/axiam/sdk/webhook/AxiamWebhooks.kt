package io.axiam.sdk.webhook

import io.axiam.sdk.Sensitive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.security.MessageDigest
import java.time.Duration
import java.time.Instant
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/**
 * T-145 — the SDK-side verifier for AXIAM's Stripe-style signed-timestamp
 * webhook scheme (CONTRACT.md §13, server implementation
 * `crates/axiam-api-rest/src/webhook.rs::compute_signature_v2`).
 *
 * On every delivery the server POSTs the event body with:
 *
 * | Header | Value |
 * |---|---|
 * | `X-Axiam-Timestamp` | unix seconds, decimal ASCII |
 * | `X-Axiam-Signature` | `t=<unix_seconds>,v1=<hex>[,v1=<hex>],v2=<hex>[,v2=<hex>]` |
 * | `X-Axiam-Event` | event type string |
 * | `X-Axiam-Delivery` | delivery UUID (at-least-once dedup key) |
 *
 * `v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and (contract 1.75)
 * `v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")`,
 * where `<t>` is byte-identical to the `t=` field. `v2` covers the delivery id and the event
 * type; `v1` covers neither.
 *
 * Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or
 * later, switch on `requireV2`: without it, somebody who captured a delivery can strip the new
 * signature and replay the body for up to five minutes under another delivery id.
 *
 * **Deduplication.** The SDK ships no store. The key is the webhook plus
 * [WebhookEvent.deliveryId], only from a result verified with `v2`. Done: answer `2xx`. In progress:
 * answer `503`, so that AXIAM sends it again. New: claim it atomically with a lease shorter than the
 * retry time that remains, do the work, then mark it done and keep it at least as long as the webhook
 * retries and never less than 24 hours; release it when the work failed. Never key on the signature,
 * `t` or the body. With a `v1` result there is no safe key.
 */
object AxiamWebhooks {

    /** Default freshness window (CONTRACT.md §13.2): ±300 seconds. */
    val DEFAULT_TOLERANCE: Duration = Duration.ofSeconds(300)

    private const val V1_ALGORITHM = "HmacSHA256"
    private const val V2_ALGORITHM = "HmacSHA512"

    /** The longest delivery id and event type a `v2` signature may cover, in bytes. */
    private const val MAX_DELIVERY_ID = 128
    private const val MAX_EVENT_TYPE = 255

    /**
     * Verifies a webhook delivery and, on success, returns the parsed
     * [WebhookEvent]. Never throws on a bad signature/timestamp/header — every
     * failure is a typed [WebhookVerifyResult.Failure] (CONTRACT.md §13.3
     * rule 6: fail closed and quiet, never surface the expected signature).
     *
     * **The body MUST be the exact raw bytes received off the wire.**
     * Re-serializing parsed JSON before calling this changes key order and/or
     * whitespace and breaks the MAC — always pass the untouched request body.
     *
     * @param secret the webhook's plaintext signing secret (CONTRACT.md §7 —
     *   wrapped [Sensitive] since this SDK has that type). Its raw UTF-8 bytes
     *   are the HMAC key.
     * @param signatureHeader the raw `X-Axiam-Signature` header value. This is the ONLY
     *   source of the timestamp used in the MAC — [timestampHeader], if supplied, is
     *   cross-checked against it but never substituted for it.
     * @param body the raw request body bytes, untouched.
     * @param timestampHeader optional `X-Axiam-Timestamp` header value. When
     *   supplied it MUST equal the `t=` value parsed from [signatureHeader];
     *   a mismatch is treated as a malformed header (CONTRACT.md §13.3 rule 2).
     * @param eventHeader the `X-Axiam-Event` header exactly as received, or `null`. Covered
     *   by `v2`; never returned unverified.
     * @param deliveryHeader the `X-Axiam-Delivery` header exactly as received, or `null`.
     *   Covered by `v2`; never returned unverified.
     *
     * With a `v2` in the header and both values given, `v2` alone decides: a mismatch is a
     * failure even where `v1` matches, and the values must be visible ASCII (0x21-0x7E), at
     * most 128 and 255 bytes. Otherwise `v1` is checked, unless [requireV2] is set. An empty
     * [secret] is refused with [WebhookVerifyError.SignatureMismatch] (§13.3 rule 8).
     * @param tolerance the two-sided freshness window; a `t` further than
     *   this from [now] in EITHER direction is rejected. Defaults to
     *   [DEFAULT_TOLERANCE] (300 seconds).
     * @param now the "current time" to check freshness against — an
     *   injection seam for deterministic tests; defaults to [Instant.now].
     * @param requireV2 refuse a delivery that cannot be checked with `v2`. Off by default.
     */
    fun verify(
        secret: Sensitive<String>,
        signatureHeader: String,
        body: ByteArray,
        timestampHeader: String? = null,
        eventHeader: String? = null,
        deliveryHeader: String? = null,
        tolerance: Duration = DEFAULT_TOLERANCE,
        now: Instant = Instant.now(),
        requireV2: Boolean = false,
    ): WebhookVerifyResult {
        // §13.3 rule 8: no signature can prove anything under an empty secret.
        if (secret.expose().isEmpty()) {
            return WebhookVerifyResult.Failure(WebhookVerifyError.SignatureMismatch)
        }

        val parsed = parseSignatureHeader(signatureHeader)
            ?: return WebhookVerifyResult.Failure(WebhookVerifyError.MalformedHeader)
        val timestamp = parsed.timestamp

        // §13.3 rule 2: X-Axiam-Timestamp is redundant with `t=` — only the
        // latter is covered by the MAC. When both are supplied they MUST agree.
        if (timestampHeader != null && timestampHeader.trim() != timestamp.toString()) {
            return WebhookVerifyResult.Failure(WebhookVerifyError.MalformedHeader)
        }

        // §13.3 rule 5: freshness is two-sided — a future-dated `t` is
        // rejected exactly like a stale one (clock-skew abuse).
        val ageSec = now.epochSecond - timestamp
        val toleranceSec = tolerance.seconds
        if (ageSec > toleranceSec) {
            return WebhookVerifyResult.Failure(WebhookVerifyError.StaleTimestamp)
        }
        if (ageSec < -toleranceSec) {
            return WebhookVerifyResult.Failure(WebhookVerifyError.FutureTimestamp)
        }

        val event = if (parsed.v2.isNotEmpty() && deliveryHeader != null && eventHeader != null) {
            if (!isSignable(deliveryHeader, MAX_DELIVERY_ID) || !isSignable(eventHeader, MAX_EVENT_TYPE)) {
                return WebhookVerifyResult.Failure(WebhookVerifyError.MalformedHeader)
            }
            // A wrong v2 is final: falling back to v1 would let a good old v1 carry a changed
            // delivery id or event type.
            val prefix = "axiam-webhook-v2\n${parsed.timestampText}\n$deliveryHeader\n$eventHeader\n"
            if (!anyMatches(parsed.v2, hmac(V2_ALGORITHM, secret.expose(), prefix, body))) {
                return WebhookVerifyResult.Failure(WebhookVerifyError.SignatureMismatch)
            }
            WebhookEvent(eventHeader, deliveryHeader, Instant.ofEpochSecond(timestamp), body, SignatureVersion.V2)
        } else {
            if (requireV2) return WebhookVerifyResult.Failure(WebhookVerifyError.SignatureMismatch)
            if (parsed.v1.isEmpty()) return WebhookVerifyResult.Failure(WebhookVerifyError.MalformedHeader)
            val expected = hmac(V1_ALGORITHM, secret.expose(), "${parsed.timestampText}.", body)
            if (!anyMatches(parsed.v1, expected)) {
                return WebhookVerifyResult.Failure(WebhookVerifyError.SignatureMismatch)
            }
            // v1 covers neither header, so neither is returned.
            WebhookEvent(signedEventType(body), null, Instant.ofEpochSecond(timestamp), body)
        }

        return WebhookVerifyResult.Success(event)
    }

    /** Keeps the signature compiled into callers of 1.7.1; hidden from source. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun verify(
        secret: Sensitive<String>,
        signatureHeader: String,
        body: ByteArray,
        timestampHeader: String? = null,
        eventHeader: String? = null,
        deliveryHeader: String? = null,
        tolerance: Duration = DEFAULT_TOLERANCE,
        now: Instant = Instant.now(),
    ): WebhookVerifyResult = verify(
        secret, signatureHeader, body, timestampHeader, eventHeader, deliveryHeader, tolerance, now, false,
    )

    /** 1 to [limit] bytes of visible ASCII. */
    private fun isSignable(value: String, limit: Int): Boolean =
        value.length in 1..limit && value.all { it.code in 0x21..0x7e }

    /**
     * Compares every candidate in constant time over the DECODED bytes (§13.3 rule 4). A
     * value that does not decode does not match and does not stop the others.
     */
    private fun anyMatches(candidates: List<String>, expected: ByteArray): Boolean =
        candidates.fold(false) { matched, hex ->
            val decoded = decodeHexOrNull(hex)
            (decoded != null && MessageDigest.isEqual(decoded, expected)) || matched
        }

    /**
     * The verified body's top-level `"event"` string, or `null` when the body is not a JSON
     * object carrying one. A body that does not decode is still a verified delivery.
     */
    private fun signedEventType(body: ByteArray): String? = runCatching {
        val event = (Json.parseToJsonElement(body.decodeToString()) as? JsonObject)?.get("event")
        (event as? JsonPrimitive)?.takeIf { it.isString }?.content
    }.getOrNull()

    /** The HMAC of [prefix] followed by [body]. */
    private fun hmac(algorithm: String, secret: String, prefix: String, body: ByteArray): ByteArray {
        val mac = Mac.getInstance(algorithm)
        mac.init(SecretKeySpec(secret.toByteArray(Charsets.UTF_8), algorithm))
        mac.update(prefix.toByteArray(Charsets.UTF_8))
        return mac.doFinal(body)
    }

    private class ParsedHeader(
        val timestampText: String,
        val timestamp: Long,
        val v1: List<String>,
        val v2: List<String>,
    )

    /**
     * Parses `t=<value>,v1=<value>[,v1=…],v2=<value>[,v2=…]` (CONTRACT.md §13.3 rule 3): an
     * element without `=` is a key with an empty value, and unknown keys, the empty one included,
     * are ignored. This returns `null` (malformed) unless there is EXACTLY one `t` (ASCII digits
     * within a signed 64-bit integer) and AT LEAST one `v1` or `v2` — a header with nothing to
     * check is a failure.
     */
    private fun parseSignatureHeader(header: String): ParsedHeader? {
        var timestampText: String? = null
        var timestampCount = 0
        val v1 = mutableListOf<String>()
        val v2 = mutableListOf<String>()

        for (rawPart in header.split(',')) {
            // Not trim(): it removes more than spaces and tabs.
            val key = rawPart.substringBefore('=').trim(' ', '\t')
            val value = rawPart.substringAfter('=', "").trim(' ', '\t')
            when (key) {
                "t" -> {
                    timestampCount++
                    timestampText = value
                }
                "v1" -> v1.add(value)
                "v2" -> v2.add(value)
            }
        }

        if (timestampCount != 1) return null
        val text = timestampText ?: return null
        if (!text.all { it in '0'..'9' }) return null
        val timestamp = text.toLongOrNull() ?: return null
        if (v1.isEmpty() && v2.isEmpty()) return null
        return ParsedHeader(text, timestamp, v1, v2)
    }

    private fun decodeHexOrNull(hex: String): ByteArray? {
        if (hex.length % 2 != 0) return null
        val out = ByteArray(hex.length / 2)
        for (i in out.indices) {
            val hi = hexDigit(hex[i * 2])
            val lo = hexDigit(hex[i * 2 + 1])
            if (hi < 0 || lo < 0) return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }

    /** ASCII only: [Character.digit] also takes the digits of other scripts. */
    private fun hexDigit(c: Char): Int = if (c.code < 0x80) Character.digit(c, 16) else -1
}
