package io.axiam.sdk.reactor

import io.axiam.sdk.errors.FieldError
import io.axiam.sdk.errors.ValidationError
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.security.MessageDigest
import java.time.Instant
import java.time.format.DateTimeFormatter
import java.time.temporal.ChronoUnit
import java.util.UUID
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.time.Duration
import kotlin.time.Duration.Companion.seconds

/**
 * The reactor wire protocol (CONTRACT.md §22.1–§22.4): topology names, key
 * derivation, canonicalization, signing and verification.
 *
 * [ReactorServer] is built on this object, and this object is public so an
 * integrator on a transport this SDK does not wrap can satisfy §22 without
 * reimplementing the one rule that is easy to get wrong.
 *
 * ## The canonicalization rule
 *
 * A reactor body is signed with its `hmac_signature` field **present and set to
 * `null`**, in declared field order. That differs from §8's own two message
 * types (`AuthzRequest`, `AuditEventMessage`), whose `hmac_signature` is
 * *absent* from their canonical bytes — and it is the single most likely place
 * for an implementation to produce a MAC that will not verify. Everything else
 * is §8 v2 verbatim: the same HKDF-derived per-tenant subkey, the same
 * `HMAC-SHA256` compared in constant time, the same ±300 s freshness window
 * applied in **both** directions, the same `key_version` floor of 2.
 *
 * Field order, event (server → reactor): `tenant_id`, `event`,
 * `correlation_id`, `payload`, `timeout_ms`, `key_version`, `nonce`,
 * `issued_at`, `hmac_signature`.
 *
 * Field order, reply (reactor → server): `correlation_id`, `tenant_id`,
 * `event`, `decision`, `reason` (omitted when absent), `patch` (omitted when
 * absent), `require_mfa` (**omitted when `false`**), `key_version`, `nonce`,
 * `issued_at`, `hmac_signature`.
 *
 * The three conditionally-omitted fields are load-bearing: a reply that
 * serializes `"require_mfa": false` rather than omitting it produces different
 * canonical bytes and therefore a different MAC.
 *
 * ## Signing is symmetric in direction
 *
 * The server signs the event with the tenant subkey; the reactor signs its
 * reply with the same subkey. There is no second key and no asymmetric variant
 * in v1. An unsigned reply is not a weak reply — it is not a reply at all, and
 * the server discards it as though the reactor had never answered.
 */
public object ReactorProtocol {

    /** The topic exchange every reactor event is published to. */
    public const val EXCHANGE: String = "axiam.reactor.events"

    /** The §8 envelope version reactor bodies are signed under. */
    public const val KEY_VERSION: Int = 2

    /**
     * The lowest `key_version` that is even considered. A body carrying less
     * than this is refused before anything else about it is looked at — it
     * predates the mandatory `nonce`/`issued_at` replay-protection fields.
     */
    public const val MIN_ACCEPTED_KEY_VERSION: Int = 2

    /** The `timeout_ms` a registration gets when it names none (§22.8). */
    public const val DEFAULT_TIMEOUT_MS: Int = 500

    /** The largest `timeout_ms` a registration may name; above this it is refused. */
    public const val MAX_TIMEOUT_MS: Int = 5_000

    /** The chain's wall-clock ceiling: past this the remaining reactors are not contacted. */
    public const val CHAIN_CEILING_MS: Int = 5_000

    /** The server's default per-tenant in-flight interception cap. */
    public const val DEFAULT_MAX_IN_FLIGHT_PER_TENANT: Int = 64

    /** The §8 v2 freshness window applied to `issued_at`, in both directions. */
    public val DEFAULT_FRESHNESS_SKEW: Duration = 300.seconds

    /** §22.3: the largest delivery body that is looked at. */
    internal const val MAX_BODY_BYTES: Int = 1_048_576

    /** §22.3: the deepest nesting that is looked at, the event object being level 1. */
    internal const val MAX_DEPTH: Int = 128

    private const val SIGNATURE_HEX_LENGTH = 64

    /** How an event ends before the signature's value (§22.2: the signature is the last member). */
    private val SIGNATURE_MEMBER: ByteArray = ",\"hmac_signature\":".toByteArray()

    private const val HMAC_ALGORITHM = "HmacSHA256"
    private const val SIGNATURE_FIELD = "hmac_signature"

    /** HKDF salt for the AMQP subkey. Salts are not secret; domain separation is the `info`. */
    private val HKDF_SALT: ByteArray = "axiam-amqp-hkdf-salt-v1".toByteArray()

    /** HKDF domain tag, so an AMQP subkey can never collide with one derived for another purpose. */
    private val HKDF_DOMAIN_TAG: ByteArray = "axiam-amqp-v1".toByteArray()

    private val json = Json { encodeDefaults = true }

    // ---- topology (§22.1) --------------------------------------------------

    /**
     * The routing key an event for [event] in [tenantId] is published under.
     *
     * @return `<tenant_id>.<event>`
     */
    public fun routingKey(tenantId: UUID, event: String): String = "$tenantId.$event"

    /**
     * The durable per-reactor queue the **server** declares.
     *
     * Actors consume; they never declare topology. This helper exists so a
     * runtime can name the queue it was registered as — never another one. A
     * reactor that can bind is a reactor that can bind itself to
     * `*.token.pre_issue` and read another tenant's issuance events, so this SDK
     * holds no declare or bind capability at all.
     *
     * @param tenantId the tenant the reactor is registered in
     * @param reactorId this reactor's own registration id
     * @return `axiam.reactor.q.<tenant_id>.<reactor_id>`
     */
    public fun queueName(tenantId: UUID, reactorId: UUID): String =
        "axiam.reactor.q.$tenantId.$reactorId"

    // ---- key derivation (§8 v2) -------------------------------------------

    /**
     * Derives a tenant's AMQP signing subkey from the deployment master key
     * (CONTRACT.md §8 v2, restated by §22.2).
     *
     * `HKDF-SHA256(salt = "axiam-amqp-hkdf-salt-v1", ikm = masterKey,
     * info = "axiam-amqp-v1" || keyVersion || tenantId_16_raw_bytes)`, 32 bytes
     * out. The `info` is domain-separated, versioned and tenant-scoped, so a
     * signature made with tenant A's subkey never verifies under tenant B's even
     * though both derive from one master key.
     *
     * Most deployments should fetch the derived subkey from the management API
     * rather than hold the master key in the reactor process at all; this exists
     * for the ones that derive locally, and because a derivation that cannot be
     * checked against the reference vectors is a derivation nobody can trust.
     *
     * @param masterKey the deployment's AMQP master signing key
     * @param tenantId the tenant to derive for
     * @param keyVersion the envelope key version, [KEY_VERSION] today
     * @return the 32-byte per-tenant subkey
     */
    public fun deriveTenantKey(
        masterKey: ByteArray,
        tenantId: UUID,
        keyVersion: Int = KEY_VERSION,
    ): ByteArray {
        requireSigningKey(masterKey, "masterKey")
        val prk = hmac(HKDF_SALT, masterKey)
        val info = HKDF_DOMAIN_TAG + byteArrayOf(keyVersion.toByte()) + tenantIdBytes(tenantId)
        // One 32-byte output block, so the HKDF expand counter is a single 0x01.
        return hmac(prk, info + byteArrayOf(1))
    }

    // ---- canonicalization + MAC -------------------------------------------

    /**
     * The exact bytes an event was signed over: the received body with the value of
     * `hmac_signature`, and its quotes, replaced by `null`. Nothing else changes, and nothing is
     * decoded (§22.2, contract 1.77): two JSON libraries do not write the same bytes.
     *
     * @param body the raw delivery body
     * @return the signed bytes
     * @throws IllegalArgumentException when [body] does not end in `hmac_signature` with 64
     *   lower-case hex digits
     */
    public fun canonicalEventBytes(body: ByteArray): ByteArray = requireNotNull(signedBytes(body)) {
        "reactor body does not end in hmac_signature"
    }

    /**
     * Verifies an event's MAC under [signingKey], over the received bytes.
     *
     * This checks the size, the depth and the signature and nothing else. [ReactorServer] applies
     * the full §22.3 order around it — then one decoding, `key_version`, `tenant_id`, freshness and
     * the nonce.
     *
     * No body makes it throw: a body over 1 MiB or nested more than 128 levels, one that does not
     * end in `hmac_signature` with 64 lower-case hex digits, and a wrong MAC all verify as `false`.
     * There is no accept-when-absent path.
     *
     * @param signingKey the tenant's derived AMQP subkey
     * @param body the raw delivery body
     * @return `true` only when the MAC matches, compared in constant time
     * @throws ValidationError when [signingKey] is empty
     */
    public fun verifyEvent(signingKey: ByteArray, body: ByteArray): Boolean {
        requireSigningKey(signingKey, "signingKey")
        if (body.size > MAX_BODY_BYTES || !withinDepth(body)) return false
        val signed = signedBytes(body) ?: return false
        val digits = body.copyOfRange(body.size - SIGNATURE_HEX_LENGTH - 2, body.size - 2)
        val presented = bytesToHex(hmac(signingKey, signed)).toByteArray()
        return MessageDigest.isEqual(presented, digits)
    }

    /** [body] with its trailing signature value replaced by `null`, or `null` when it has none. */
    private fun signedBytes(body: ByteArray): ByteArray? {
        // ,"hmac_signature":"<64 hex>"}
        val quote = body.size - SIGNATURE_HEX_LENGTH - 3
        val member = quote - SIGNATURE_MEMBER.size
        if (member < 0) return null
        if (!body.copyOfRange(member, quote).contentEquals(SIGNATURE_MEMBER)) return null
        if (body[quote] != '"'.code.toByte() || body[body.size - 2] != '"'.code.toByte()) return null
        if (body[body.size - 1] != '}'.code.toByte()) return null
        for (i in quote + 1 until body.size - 2) {
            val c = body[i].toInt().toChar()
            if (c !in '0'..'9' && c !in 'a'..'f') return null
        }
        return body.copyOfRange(0, quote) + "null}".toByteArray()
    }

    /** §22.3: whether [body] nests no deeper than [MAX_DEPTH]. A loop over the bytes, no recursion. */
    internal fun withinDepth(body: ByteArray): Boolean {
        var depth = 0
        var inString = false
        var escaped = false
        for (byte in body) {
            val c = byte.toInt().toChar()
            when {
                escaped -> escaped = false
                inString -> if (c == '\\') escaped = true else if (c == '"') inString = false
                c == '"' -> inString = true
                c == '{' || c == '[' -> if (++depth > MAX_DEPTH) return false
                c == '}' || c == ']' -> depth--
            }
        }
        return true
    }

    /**
     * The one decoding of a verified body (§22.2): strict UTF-8, one JSON object with nothing after
     * it and no top-level name twice.
     *
     * @return the object, or `null` when the body is not one
     */
    internal fun decodeEvent(body: ByteArray): JsonObject? {
        val text = try {
            body.decodeToString(throwOnInvalidSequence = true)
        } catch (_: CharacterCodingException) {
            return null
        }
        val element = try {
            json.parseToJsonElement(text)
        } catch (_: IllegalArgumentException) {
            return null
        }
        // The decoder keeps one of two equal names, so they are counted on the text.
        return (element as? JsonObject)?.takeIf { topLevelNames(text) == it.size }
    }

    /** How many names the outermost object of the JSON [text] writes, repeats included. */
    private fun topLevelNames(text: String): Int {
        var depth = 0
        var names = 0
        var inString = false
        var escaped = false
        for (c in text) {
            when {
                escaped -> escaped = false
                inString -> if (c == '\\') escaped = true else if (c == '"') inString = false
                c == '"' -> inString = true
                c == '{' || c == '[' -> depth++
                c == '}' || c == ']' -> depth--
                c == ':' && depth == 1 -> names++
            }
        }
        return names
    }

    /** HMAC accepts a key of zero bytes, which anyone can sign with (§8 rule 1). */
    internal fun requireSigningKey(key: ByteArray, option: String) {
        if (key.isEmpty()) {
            val message = "$option is empty: a signing key is required (CONTRACT.md §8 rule 1)"
            throw ValidationError(message, listOf(FieldError(option, "is empty")))
        }
    }

    /**
     * The exact bytes a reply is signed over: the reply fields in declared
     * order, with the conditional omissions applied and `hmac_signature` present
     * and `null`.
     *
     * @param correlationId the event's correlation id, copied verbatim
     * @param tenantId the event's tenant
     * @param event the event's registry name
     * @param decision what the handler decided
     * @param nonce a fresh UUIDv4, unique per reply
     * @param issuedAt the reply's signing time; truncated to whole seconds so it
     *   round-trips through the server's RFC 3339 parser to byte-identical text
     * @return the canonical bytes
     */
    public fun canonicalReplyBytes(
        correlationId: UUID,
        tenantId: UUID,
        event: String,
        decision: ReactorDecision,
        nonce: UUID,
        issuedAt: Instant,
    ): ByteArray = encode(replyObject(correlationId, tenantId, event, decision, nonce, issuedAt))

    /**
     * Builds and signs a reply — the wire bytes a reactor publishes.
     *
     * @param signingKey the tenant's derived AMQP subkey, the same one the event
     *   was signed with
     * @param correlationId the event's correlation id, copied verbatim. The
     *   server authenticates this field inside the signed body, not the AMQP
     *   property.
     * @param tenantId the event's tenant
     * @param event the event's registry name
     * @param decision what the handler decided
     * @param nonce a fresh UUIDv4. It is inside the signed bytes, so a unique one
     *   is what keeps two replies from being byte-identical; a constant nonce
     *   removes the only uniqueness the reply body carries beyond its timestamp.
     * @param issuedAt the reply's signing time
     * @return the signed reply body, ready to publish
     * @throws ValidationError when [signingKey] is empty
     */
    public fun signedReply(
        signingKey: ByteArray,
        correlationId: UUID,
        tenantId: UUID,
        event: String,
        decision: ReactorDecision,
        nonce: UUID,
        issuedAt: Instant,
    ): ByteArray {
        requireSigningKey(signingKey, "signingKey")
        val canonicalObject = replyObject(correlationId, tenantId, event, decision, nonce, issuedAt)
        val signature = bytesToHex(hmac(signingKey, encode(canonicalObject)))
        return encode(JsonObject(canonicalObject + (SIGNATURE_FIELD to JsonPrimitive(signature))))
    }

    /**
     * Whether [issuedAt] lies within [skew] of [now], in both directions.
     *
     * A future timestamp is not "extra fresh"; it is the shape of a captured
     * message held for later.
     *
     * @param issuedAt the timestamp inside the signed body
     * @param now the verifier's clock reading
     * @param skew the acceptance window, [DEFAULT_FRESHNESS_SKEW] by default
     * @return `true` when the timestamp is inside the window
     */
    public fun isFresh(
        issuedAt: Instant,
        now: Instant,
        skew: Duration = DEFAULT_FRESHNESS_SKEW,
    ): Boolean {
        require(skew.isFinite()) { "skew must be finite" }
        // Compared as Durations: a far-off issuedAt overflows a count of milliseconds.
        val drift = java.time.Duration.between(issuedAt, now).abs()
        return drift <= java.time.Duration.ofMillis(skew.inWholeMilliseconds)
    }

    /**
     * Renders [instant] the way the server's RFC 3339 codec does, truncated to
     * whole seconds.
     *
     * The server verifies a reply by deserializing it and re-serializing the
     * body, so the timestamp text has to survive that round trip unchanged.
     * Whole seconds always do; a sub-second value whose digit count does not
     * match the server's auto-selected precision would not.
     *
     * @param instant the moment to render
     * @return an RFC 3339 UTC timestamp with no fractional part
     */
    public fun formatInstant(instant: Instant): String =
        DateTimeFormatter.ISO_INSTANT.format(instant.truncatedTo(ChronoUnit.SECONDS))

    // ---- internals ---------------------------------------------------------

    private fun replyObject(
        correlationId: UUID,
        tenantId: UUID,
        event: String,
        decision: ReactorDecision,
        nonce: UUID,
        issuedAt: Instant,
    ): JsonObject = buildJsonObject {
        put("correlation_id", JsonPrimitive(correlationId.toString()))
        put("tenant_id", JsonPrimitive(tenantId.toString()))
        put("event", JsonPrimitive(event))
        put("decision", JsonPrimitive(decision.wire))

        when (decision) {
            is ReactorDecision.Allow -> {
                // require_mfa is emitted ONLY when true: `"require_mfa": false`
                // would change the canonical bytes and therefore the MAC.
                if (decision.requireMfa) {
                    put("require_mfa", JsonPrimitive(true))
                }
            }

            is ReactorDecision.Deny -> decision.reason?.let { put("reason", JsonPrimitive(it)) }

            is ReactorDecision.Mutate -> {
                // The server's patch is a BTreeMap, so its serialization order is
                // UTF-8 byte order. Sent UNFILTERED: §22.4 rule 1 forbids
                // trimming a handler's patch to the allowed subset, because one
                // forbidden key rejects the whole reply and the author must find
                // out.
                val patch = buildJsonObject {
                    decision.patch.entries
                        .sortedWith(compareBy(Utf8Order) { it.key })
                        .forEach { put(it.key, JsonPrimitive(it.value)) }
                }
                put("patch", patch)
            }
        }

        put("key_version", JsonPrimitive(KEY_VERSION))
        put("nonce", JsonPrimitive(nonce.toString()))
        put("issued_at", JsonPrimitive(formatInstant(issuedAt)))
        put(SIGNATURE_FIELD, JsonNull)
    }

    private object Utf8Order : Comparator<String> {
        override fun compare(left: String, right: String): Int {
            val a = left.toByteArray()
            val b = right.toByteArray()
            for (i in 0 until minOf(a.size, b.size)) {
                val diff = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
                if (diff != 0) return diff
            }
            return a.size - b.size
        }
    }

    private fun encode(value: JsonObject): ByteArray =
        json.encodeToString(JsonObject.serializer(), value).toByteArray()

    private fun hmac(key: ByteArray, message: ByteArray): ByteArray = try {
        Mac.getInstance(HMAC_ALGORITHM).apply { init(SecretKeySpec(key, HMAC_ALGORITHM)) }
            .doFinal(message)
    } catch (e: Exception) {
        // An empty or otherwise unusable key. Fail loudly rather than sign with
        // something that is not the tenant's subkey.
        throw IllegalArgumentException("HMAC-SHA256 could not be initialized with this key", e)
    }

    private fun tenantIdBytes(tenantId: UUID): ByteArray =
        java.nio.ByteBuffer.allocate(16)
            .putLong(tenantId.mostSignificantBits)
            .putLong(tenantId.leastSignificantBits)
            .array()

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString("") { "%02x".format(it) }

    private val UUID_FORM = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

    /** Parses a UUID in its one spelling, returning `null` rather than throwing. */
    internal fun parseUuid(raw: String?): UUID? =
        raw?.takeIf { UUID_FORM.matches(it) }?.let { UUID.fromString(it) }

    /** Reads a field as a JSON string, or `null` when absent or not a string. */
    internal fun stringField(obj: JsonObject, field: String): String? =
        (obj[field] as? JsonPrimitive)?.takeIf { it.isString }?.content

    /** Reads a field as a JSON integer, or `null` when absent or not an integer. */
    internal fun intField(obj: JsonObject, field: String): Int? =
        (obj[field] as? JsonPrimitive)?.takeIf { !it.isString }?.jsonPrimitive?.content?.toIntOrNull()
}
