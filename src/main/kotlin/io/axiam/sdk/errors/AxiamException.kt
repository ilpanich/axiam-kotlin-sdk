package io.axiam.sdk.errors

import io.axiam.sdk.Sensitive

/**
 * Root of the AXIAM SDK error taxonomy (CONTRACT.md §2).
 *
 * Three concrete TOP-LEVEL error types exist, exposed as a sealed hierarchy so
 * a `when` over an [AxiamException] is exhaustive:
 *
 *  - [AuthError]    — authentication failure (wrong credentials, expired
 *    session, MFA failure, 401 on refresh).
 *  - [AuthzError]   — authorization failure (authenticated but not permitted).
 *  - [NetworkError] — transport-level failure (connection refused, timeout,
 *    TLS error, DNS failure, 5xx).
 *
 * CONTRACT.md §2 additionally permits language-idiomatic SUB-TYPES of those
 * three (they never replace them): [io.axiam.sdk.errors.OAuthProtocolError]
 * is one, a subclass of [AuthError] added for CONTRACT.md §12. `is AuthError`
 * therefore still matches every authentication failure, including OAuth2
 * protocol errors and §12.4 ID-token validation failures — that backward
 * compatibility is what makes contract 1.4 additive rather than breaking.
 *
 * All are unchecked ([RuntimeException]) so they compose with coroutines and
 * lambdas without a forced `throws`. Messages are English-only (no i18n);
 * classification is by type, not by localized text. No error message, context
 * field, or cause chain ever contains a raw token string (CONTRACT.md §2/§7).
 */
sealed class AxiamException(message: String, cause: Throwable? = null) :
    RuntimeException(message, cause)

/**
 * Authentication failure: wrong credentials, expired session, MFA failure, a
 * 401 on refresh, or a §12.4 ID-token validation failure (CONTRACT.md §2).
 * Carries a human-readable [message].
 *
 * `open` (not `sealed`'s usual final leaf) so
 * [io.axiam.sdk.errors.OAuthProtocolError] can subclass it (CONTRACT.md §12
 * port addendum item 17) without becoming a fourth peer error type. Because
 * [OAuthProtocolError][io.axiam.sdk.errors.OAuthProtocolError] extends
 * `AuthError` rather than the sealed [AxiamException] directly, it is an
 * INDIRECT subclass and may live outside this file/package (Kotlin's sealed-
 * class same-package restriction applies only to direct subclasses).
 *
 * @property reason an OPTIONAL stable, machine-readable failure code. Populated
 *   by the CONTRACT.md §12.4 ID-token validation checklist with one of the
 *   seven reason codes §12.3 rule 3 enumerates (`invalid_alg`, `unknown_kid`,
 *   `invalid_signature`, `invalid_issuer`, `invalid_audience`,
 *   `token_expired`, `nonce_mismatch`); `null` for every other [AuthError]
 *   construction site, which is fully backward compatible (CONTRACT.md §12
 *   port addendum item 17 — the reason code rides on this EXISTING type via
 *   an additive field, rather than a second error class).
 */
open class AuthError(message: String, val reason: String? = null) : AxiamException(message) {

    internal var refusal: Refusal = Refusal()

    /**
     * The `reason_code` of a `401`'s body, verbatim, or `null` when absent. `link_offer_invalid`:
     * the link offer cannot be used any more (CONTRACT.md §38.1 rule 17).
     */
    val reasonCode: String? get() = refusal.reasonCode
}

/**
 * Authorization failure: the caller is authenticated but lacks permission for
 * the requested operation (CONTRACT.md §2).
 *
 * [action] and [resourceId] are populated when the server's 403/409 body
 * reports them ("Error Construction Rules"); both may be `null` otherwise.
 *
 * `open` so CONTRACT.md §27.4 rule 7 can classify a 404 as
 * [io.axiam.sdk.errors.NotFoundError] *inside* this type rather than beside
 * it. `is AuthzError` therefore still matches every §27 not-found, which is
 * exactly the property the rule asks for.
 *
 * @property action     the denied action, or `null` if the server did not report it
 * @property resourceId the denied resource id, or `null` if the server did not report it
 */
open class AuthzError(
    message: String,
    val action: String? = null,
    val resourceId: String? = null,
) : AxiamException(message) {

    internal var refusal: Refusal = Refusal()

    /**
     * The body's `error` code, verbatim, or `null` when the body is not a JSON object carrying
     * one. AXIAM's own `404` says `not_found`; another server or a proxy in front does not.
     */
    val error: String? get() = refusal.error

    /** The body's `reason_code`, verbatim, or `null` when absent. The set is open. */
    val reasonCode: String? get() = refusal.reasonCode

    /** The body's `message`, for a person to read, or `null` when absent. */
    val serverMessage: String? get() = refusal.message

    /**
     * On the `409` of a first provider sign-in whose address belongs to an account: the offer to
     * link the two, for [io.axiam.sdk.AxiamClient.getProviderLinkOffer] and
     * [io.axiam.sdk.AxiamClient.acceptProviderLinkOffer]. `null` when the server made none.
     */
    val linkOffer: Sensitive<String>? get() = refusal.linkOffer
}

/**
 * A change on the caller's own account needs a proof of a second factor it already has (CONTRACT.md
 * §2, contract 1.77): `403` `step_up_required` with `reasonCode` `second_factor`. Nothing was spent,
 * and the client is still signed in: repeat the call with a
 * [io.axiam.sdk.account.SecondFactorProof] and the first proof.
 */
class SecondFactorRequired(
    message: String,
    action: String? = null,
    resourceId: String? = null,
) : AuthzError(message, action, resourceId)

/**
 * Transport-level failure: connection refused, timeout, TLS error, DNS failure,
 * or a server-side 5xx (CONTRACT.md §2).
 *
 * Carries the underlying transport error as [cause] (CONTRACT.md §2 MUST).
 * Callers building a [NetworkError] from an HTTP response MUST pass an
 * already-redacted [summary] string — never a raw response — so no
 * `Set-Cookie`/`Authorization` header or token value can reach the exception
 * chain.
 *
 * `open` so CONTRACT.md §27.4 rule 7 can classify a 409 as
 * [io.axiam.sdk.errors.ConflictError] and a 400/422 as
 * [io.axiam.sdk.errors.ValidationError] *inside* this type. Both are indirect
 * subclasses of the sealed [AxiamException], so they may live in their own
 * files, and `is NetworkError` still matches them.
 *
 * @property summary an already-redacted transport-error summary, or `null`
 */
open class NetworkError private constructor(
    message: String,
    val summary: String?,
    cause: Throwable?,
    /**
     * A server-supplied `Retry-After` hint (CONTRACT.md §16.1), `null` when the
     * response had none.
     *
     * A parsed [kotlin.time.Duration], never the raw header text, so the
     * redaction discipline this class exists to enforce is untouched: a
     * duration cannot carry a token, a URL, or anything else a header might.
     * §16 honors it as a **floor** on the backoff — the server is stating when
     * it will be ready, so retrying sooner is not permitted.
     */
    val retryAfter: kotlin.time.Duration? = null,
) : AxiamException(message, cause) {

    /** A [NetworkError] with no attached summary or cause. */
    constructor(message: String) : this(message, null, null)

    /**
     * A [NetworkError] chaining an underlying transport failure as its cause.
     * The cause is retained for diagnostics; the SDK never places raw token
     * material in a cause it constructs.
     */
    constructor(message: String, cause: Throwable) : this(message, null, cause)

    companion object {
        /**
         * Builds a [NetworkError] carrying an already-redacted transport
         * [summary] (e.g. `"http status 500, headers: ..."` with sensitive
         * headers stripped). The single path from an HTTP response into a
         * [NetworkError] (via [ErrorMapper]).
         */
        fun withSummary(
            message: String,
            summary: String?,
            retryAfter: kotlin.time.Duration? = null,
        ): NetworkError = NetworkError(message, summary, null, retryAfter)
    }
}
