package io.axiam.sdk.webhook

import java.time.Instant
import java.util.Arrays

/**
 * A successfully-verified webhook delivery (CONTRACT.md §13.2).
 *
 * Only signed data is in it. After `v2`, [eventType] and [deliveryId] are the signed
 * `X-Axiam-Event` and `X-Axiam-Delivery` values. After `v1`, [eventType] is the body's
 * `"event"` member and [deliveryId] is `null`; AXIAM's user events have no such member, and the
 * `X-Axiam-Event` header must not be read in its place. To deduplicate, key on the webhook plus
 * [deliveryId] from a [SignatureVersion.V2] result only: claim it atomically with a short lease
 * before the work, and extend it to at least 24 hours, and as long as the webhook retries, after
 * the work succeeded (CONTRACT.md §13.3 rule 7).
 *
 * A plain `class` (not `data class`): [ByteArray]'s structural equality
 * requires [Arrays.equals]/`contentEquals`, which a synthesized data-class
 * `equals`/`hashCode` would get wrong (array reference identity instead).
 *
 * @property eventType  the signed event type, or `null` if a `v1` body carries none
 * @property deliveryId the signed `X-Axiam-Delivery` value, or `null` after `v1`
 * @property timestamp  the signed `t=` timestamp, as an [Instant]
 * @property body       the exact raw request body bytes that were verified
 * @property signatureVersion which signature was checked
 */
class WebhookEvent(
    val eventType: String?,
    val deliveryId: String?,
    val timestamp: Instant,
    val body: ByteArray,
    val signatureVersion: SignatureVersion,
) {
    /** An event verified with [SignatureVersion.V1]. */
    constructor(eventType: String?, deliveryId: String?, timestamp: Instant, body: ByteArray) :
        this(eventType, deliveryId, timestamp, body, SignatureVersion.V1)

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WebhookEvent) return false
        return eventType == other.eventType &&
            deliveryId == other.deliveryId &&
            timestamp == other.timestamp &&
            signatureVersion == other.signatureVersion &&
            body.contentEquals(other.body)
    }

    override fun hashCode(): Int =
        Arrays.hashCode(
            intArrayOf(
                eventType.hashCode(),
                deliveryId.hashCode(),
                timestamp.hashCode(),
                body.contentHashCode(),
                signatureVersion.hashCode(),
            ),
        )

    override fun toString(): String =
        "WebhookEvent(eventType=$eventType, deliveryId=$deliveryId, timestamp=$timestamp, " +
            "signatureVersion=$signatureVersion, body=<${body.size} bytes>)"
}

/** Which signature of a delivery was verified (CONTRACT.md §13.3 rule 9). */
enum class SignatureVersion {
    /** `v1`: covers the timestamp and the body only. */
    V1,

    /** `v2`: also covers the delivery id and the event type (contract 1.75). */
    V2,
}

/**
 * Outcome of [AxiamWebhooks.verify] (CONTRACT.md §13.3 rule 6): a typed
 * sealed result rather than a thrown exception, so a caller's `when` is
 * exhaustive and no failure path can accidentally surface the expected
 * signature or the secret in a message/stack trace.
 */
sealed class WebhookVerifyResult {

    /** The signature verified and the timestamp was within tolerance. */
    data class Success(val event: WebhookEvent) : WebhookVerifyResult()

    /** Verification failed; see [WebhookVerifyError] for the reason taxonomy. */
    data class Failure(val error: WebhookVerifyError) : WebhookVerifyResult()
}

/**
 * Why [AxiamWebhooks.verify] rejected a delivery (CONTRACT.md §13.3). Every
 * [message] is a fixed, generic string — never the computed/expected MAC, the
 * secret, or any other secret material (CONTRACT.md §13.3 rule 6).
 */
sealed class WebhookVerifyError(val message: String) {

    /**
     * `X-Axiam-Signature` could not be parsed: it did not contain exactly one
     * `t=` of digits, it carried no signature that can be checked (neither `v1=`
     * nor `v2=`, or only `v2=` without both delivery headers), a delivery id or
     * event type is one `v2` cannot cover, or a supplied `X-Axiam-Timestamp`
     * header disagreed with `t=`.
     */
    object MalformedHeader : WebhookVerifyError(
        "webhook signature header is malformed: expected exactly one numeric \"t=\" and a signature that can be checked",
    )

    /** No value of the checked version matched, or `requireV2` was not met. */
    object SignatureMismatch : WebhookVerifyError("webhook signature does not match the expected value")

    /** `t=` is older than the freshness tolerance allows. */
    object StaleTimestamp : WebhookVerifyError("webhook timestamp is older than the freshness tolerance")

    /** `t=` is further in the future than the freshness tolerance allows. */
    object FutureTimestamp : WebhookVerifyError("webhook timestamp is further in the future than the freshness tolerance")

    override fun toString(): String = message
}
