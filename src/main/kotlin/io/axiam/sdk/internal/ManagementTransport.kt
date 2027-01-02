package io.axiam.sdk.internal

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.AxiamException
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.ErrorMapper.withRefusal
import io.axiam.sdk.errors.FieldError
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.telemetry.TelemetryEvent
import kotlinx.coroutines.Dispatchers
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException

/**
 * The one request path every CONTRACT.md §27 management operation goes through.
 *
 * §27.8 is explicit that the generated layer MUST sit on the SDK's existing
 * request path and MUST NOT build its own. That is what this class is: 190
 * generated operations all funnel into [send], so they inherit §3 (CSRF), §4
 * (the cookie jar), §5 (`X-Tenant-Id`), §6 (TLS), §16 (retry) and §19
 * (telemetry) by construction rather than by 190 opportunities to forget one —
 * the first four because every request goes through the same decorated
 * [OkHttpClient] the rest of the SDK uses.
 *
 * Internal plumbing. It is public only because the generated
 * `io.axiam.sdk.management` surface lives in another package; it is not part of
 * this SDK's supported API and may change without notice.
 */
class ManagementTransport internal constructor(
    private val http: OkHttpClient,
    private val baseUrl: String,
    private val sessionState: SessionState,
    private val telemetry: TelemetryDispatcher,
    private val retryEnabled: Boolean,
    private val ensureOpen: () -> Unit,
    /**
     * CONTRACT.md §5.2 rule 1 (contract 1.51) — the acting tenant of the
     * [io.axiam.sdk.AxiamClient] handle this transport was built for. `null`
     * (the default) sends no `X-Axiam-Tenant`; every §27 management request
     * this transport issues carries it when set.
     */
    private val actingTenant: java.util.UUID? = null,
    /** The client's §9 guard, shared with every other path that refreshes. */
    private val refreshGuard: RefreshGuard,
    /** The session an id of the request was taken from, or `null` for none (§27.4 rule 3). */
    private val madeUnder: Long? = null,
) {

    /**
     * This transport for a request that names [id]: when the id was taken from the session, the
     * request goes out only under the credentials of that session (§27.4 rule 3).
     */
    internal fun under(id: ScopeId): ManagementTransport {
        // Generations only grow: when two ids are of different sessions, the earlier one is gone.
        val from = id.generation?.takeIf { madeUnder == null || it < madeUnder } ?: return this
        return ManagementTransport(
            http, baseUrl, sessionState, telemetry, retryEnabled, ensureOpen, actingTenant, refreshGuard, from,
        )
    }

    /** §9 rule 8: the session this request belongs to. */
    private suspend fun sessionTag(): SessionTag =
        coroutineContext[OperationPin]?.tag(sessionState, madeUnder)
            ?: SessionTag(madeUnder ?: sessionState.sessionGeneration(), true)

    /** The client's deadline for one request; 30 seconds when its timeouts set none. */
    internal fun restoreLimitMillis(): Long = totalTimeoutMillis(http).takeIf { it > 0 } ?: 30_000L

    /** The session every management call rides on; read for §27.4 rule 3. */
    fun session(): SessionState = sessionState

    /**
     * Issues one management request and returns its parsed body.
     *
     * @param operation the canonical `namespace.operation` name, for errors and §19 labels
     * @param method the HTTP method the registry declares
     * @param pathTemplate the UNSUBSTITUTED path, used as the §19.1 telemetry label
     * @param path the substituted path actually requested
     * @param query query parameters; a `null` value is omitted rather than sent empty
     * @param body the already-encoded JSON request body, or `null` for none
     * @param untypedWhenEmpty when [body] is `null`, send an empty body that declares NO
     *     `Content-Type` instead of the empty JSON one every other bodiless write carries.
     *     For an operation whose body is optional on the wire (the `untyped` step-up body
     *     of `users.delete_mfa_method` / `users.reset_mfa`, CONTRACT §27.16 (d)): an empty
     *     body labelled `application/json` is a malformed JSON body there, not an absent one.
     * @param authenticated `false` for an operation that needs no session (§27.4 rule 1)
     * @param accepted run when a write is answered with a success, before its body is read
     * @return the parsed response body, or `null` for a 204 or an empty body
     */
    suspend fun send(
        operation: String,
        method: String,
        pathTemplate: String,
        path: String,
        query: Map<String, String?> = emptyMap(),
        body: String? = null,
        untypedWhenEmpty: Boolean = false,
        accepted: () -> Unit = {},
        authenticated: Boolean = true,
    ): JsonElement? {
        ensureOpen()
        val anonymous = withoutSession(operation, authenticated)

        // §27.4 rule 8: every GET here is read-only and retry-eligible under
        // §16.2; every POST, PUT, PATCH and DELETE is not — including the ones
        // that look idempotent. certificates.generate twice mints two
        // certificates; directory.update (the surface's first PATCH) is a write
        // like any other.
        // §9 rule 8: a retry, or a later request of one operation, is not sent for another session.
        val tag = sessionTag()
        if (method != "GET") {
            return attempt(operation, method, pathTemplate, path, query, body, 1, untypedWhenEmpty, tag, http, anonymous) {
                accepted()
                readBody(operation, it)
            }
        }
        return Retry.withRetry(
            operation = operation,
            enabled = retryEnabled,
            telemetry = telemetry,
            // A rejected body is not a transient fault: the same bytes earn the
            // same refusal, three times as slowly.
            retryable = { it !is ValidationError },
        ) { n ->
            val sent = if (n == 1) tag else SessionTag(tag.generation, true)
            attempt(operation, method, pathTemplate, path, query, body, n, untypedWhenEmpty, sent, http, anonymous) {
                readBody(operation, it)
            }
        }
    }

    /**
     * As [send], for an operation whose answer is data for the caller (§27.8, "Raw bodies"): the
     * body is returned exactly as received. Sent once: a download link is spent once the server
     * has answered, and a second request would report a `404` in place of the cause.
     */
    suspend fun sendBytes(
        operation: String,
        method: String,
        pathTemplate: String,
        path: String,
    ): ByteArray {
        ensureOpen()
        requireSession(operation)
        val tag = sessionTag()
        return attempt(operation, method, pathTemplate, path, emptyMap(), null, 1, false, tag, onceHttp) {
            try {
                it.body?.bytes() ?: ByteArray(0)
            } catch (e: IOException) {
                throw NetworkError("$operation: the server's answer broke off", IOException(e.javaClass.simpleName))
            }
        }
    }

    /**
     * As [send], for a `GET` that spends a single-use token in its URL (§16.2): sent once, and no
     * transport error quotes the URL.
     */
    suspend fun sendOnce(
        operation: String,
        method: String,
        pathTemplate: String,
        path: String,
        query: Map<String, String?>,
        authenticated: Boolean = true,
    ) {
        ensureOpen()
        val anonymous = withoutSession(operation, authenticated)
        val tag = sessionTag()
        attempt(operation, method, pathTemplate, path, query, null, 1, false, tag, onceHttp, anonymous) {
            readBody(operation, it)
        }
    }

    /**
     * For [sendBytes] and [sendOnce]: OkHttp's own re-sends are off, the one for a `503` with `Retry-After: 0`
     * included.
     */
    private val onceHttp: OkHttpClient by lazy {
        http.newBuilder()
            .retryOnConnectionFailure(false)
            .addNetworkInterceptor { chain ->
                val answer = chain.proceed(chain.request())
                if (answer.code == 503) answer.newBuilder().removeHeader("Retry-After").build() else answer
            }
            .build()
    }

    /**
     * §27.4 rule 1: whether this call goes out with no session credential. Only an operation the
     * registry marks `authenticated: false` may; every other one is refused without a session.
     */
    private fun withoutSession(operation: String, authenticated: Boolean): Boolean {
        if (!authenticated && sessionState.refreshableAccessToken() == null && sessionState.deviceToken() == null) {
            return true
        }
        if (authenticated) requireSession(operation)
        return false
    }

    /**
     * §27.4 rule 1: no session means no wire call.
     *
     * Refused here, once, rather than in 190 generated operations — and refused
     * BEFORE the socket, so an unauthenticated caller gets a message naming the
     * missing session instead of a 401 they have to interpret.
     */
    private fun requireSession(operation: String) {
        // CONTRACT.md §6.1 rule 10: an adopted device token (aud axiam:m2m)
        // is a service-account session that authorizes §27 operations exactly
        // as a user's would — it carries no cookie, so the cookie-derived
        // check alone would wrongly refuse every management call a device
        // makes.
        // An access cookie that has expired is still a session: the `401` it earns is refreshed.
        if (sessionState.refreshableAccessToken() == null && sessionState.deviceToken() == null) {
            throw AuthError(
                "$operation: no active session. The management API acts as the logged-in " +
                    "administrator, so call login() (or complete an OAuth2 flow) first — " +
                    "this call was refused locally and never reached the network.",
            )
        }
    }

    private suspend fun <T> attempt(
        operation: String,
        method: String,
        pathTemplate: String,
        path: String,
        query: Map<String, String?>,
        body: String?,
        attemptNumber: Int,
        untypedWhenEmpty: Boolean,
        session: SessionTag,
        client: OkHttpClient,
        anonymous: Boolean = false,
        read: (Response) -> T,
    ): T {
        val url = (baseUrl + path).toHttpUrlOrNull()?.newBuilder()
            ?: throw NetworkError("$operation: could not build a URL for $path")
        // Sorted so a request is reproducible from its telemetry, and so two
        // otherwise-identical requests cannot differ by map iteration order.
        for ((name, value) in query.toSortedMap()) {
            if (value != null) {
                url.addQueryParameter(name, value)
            }
        }

        val request = Request.Builder().url(url.build()).tag(SessionTag::class.java, session)
        // Detached: neither bearer nor cookie is sent, and nothing the answer sets is adopted.
        if (anonymous) {
            request.tag(Detached::class.java, Detached)
                .header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER, "1")
                .header("X-Tenant-ID", sessionState.tenantId())
        }
        // §5.2 rule 1: every §27 management request carries the acting tenant
        // when this handle has one, beside §5's X-Tenant-ID (already added by
        // AuthHeaderInterceptor on the shared httpClient).
        actingTenant?.let { request.header(io.axiam.sdk.AxiamClient.ACTING_TENANT_HEADER, it.toString()) }
        // §27.4 rule 8 (and §29.7, §30.7, §31.7, §32's writes) forbids retrying a write on any status
        // or transport error, and CONTRACT.md §34.2 P11 (contract 1.59) makes explicit that this
        // includes the HTTP library's transparent re-send: left on, OkHttp re-sends a write whose
        // pooled connection dropped after the server had read it — a second credential, a second
        // stream, a `409` that reads like a failure of the first. Every write body is therefore
        // ONE-SHOT (a bodiless DELETE sends an empty one): OkHttp still falls back to the next
        // resolved address when a connect fails (nothing was sent), which
        // `retryOnConnectionFailure(false)` would also have switched off (C164-50).
        val payload = body?.toRequestBody(JSON_MEDIA)
        when {
            method == "GET" -> request.method(method, null)
            payload != null -> request.method(method, OneShotBody(payload))
            untypedWhenEmpty -> request.method(method, OneShotBody(EMPTY_BODY.toRequestBody(null)))
            else -> request.method(method, OneShotBody(EMPTY_BODY.toRequestBody(JSON_MEDIA)))
        }

        // §19.1: the label is the TEMPLATE, never the substituted path — a label
        // carrying a tenant's user identifiers is a cardinality explosion and a
        // disclosure at once.
        val span = telemetry.startRequest(operation, method, pathTemplate, attemptNumber)

        val response = try {
            refreshedAndReplayed(operation, client, request.build(), body, session)
        } catch (e: Throwable) {
            span.end(null, TelemetryEvent.Outcome.FAILURE)
            throw e
        }

        response.use {
            if (!it.isSuccessful) {
                span.end(it.code, TelemetryEvent.Outcome.FAILURE)
                throw classify(operation, it)
            }
            span.end(it.code, TelemetryEvent.Outcome.SUCCESS)
            return read(it)
        }
    }

    /**
     * §9 rules 1 and 2: a `401` is answered by one single-flight refresh and one replay, within
     * the session the request belongs to. A second `401` goes to the caller. Not replayed: a
     * device token's request (nothing to refresh), one carrying `current_password` (§5.2 rule 4:
     * a refresh does not cure a wrong password), and one whose session a login, logout or close
     * has replaced, before the refresh or after it.
     */
    private suspend fun refreshedAndReplayed(
        operation: String,
        client: OkHttpClient,
        request: Request,
        body: String?,
        session: SessionTag,
    ): Response {
        val first = execute(operation, client, request)
        if (first.code != 401 || request.tag(Detached::class.java) != null || sessionState.deviceToken() != null || body != null && SINGLE_USE.any(body::contains)) {
            return first
        }
        val observed = sessionState.refreshableAccessToken() ?: return first
        val sentUnder = session.generation
        if (sessionState.sessionGeneration() != sentUnder) return first
        try {
            // §9 rule 6(d): a token changed since the send is not refreshed again.
            if (!sessionState.rotatedSince(first.request)) {
                refreshGuard.refreshIfNeeded(observed, sentUnder) { sessionState.doHttpRefresh(actingTenant, sentUnder) }
            }
        } catch (_: AxiamException) {
            // The refresh failed (§9 rule 2): the caller gets the 401, an AuthError, whatever
            // the refresh's own failure was, and a GET's §16 runner does not try again.
            return first
        }
        first.close()
        // Compared again after any wait for the refresh, immediately before the replay.
        if (sessionState.sessionGeneration() != sentUnder) {
            throw AuthError("$operation: the session changed while the call was in flight; it is not repeated")
        }
        return execute(operation, client, request.newBuilder().tag(SessionTag::class.java, SessionTag(sentUnder, true)).build())
    }

    private suspend fun execute(operation: String, client: OkHttpClient, request: Request): Response =
        withContext(Dispatchers.IO) {
            try {
                client.newCall(request).execute()
            } catch (e: IOException) {
                // A download's path holds its token, and the library's own text can quote the URL.
                if (client === onceHttp) {
                    throw NetworkError(
                        "$operation: the request failed or its answer broke off",
                        IOException(e.javaClass.simpleName),
                    )
                }
                throw NetworkError("$operation: request failed: ${e.message}", e)
            }
        }

    private fun readBody(operation: String, response: Response): JsonElement? {
        if (response.code == 204) return null
        val text = response.readText(operation)
        if (text.isBlank()) return null
        return try {
            Json.parseToJsonElement(text)
        } catch (e: Exception) {
            // The parser's own message quotes the body, which may hold a secret or an address.
            throw NetworkError("$operation: could not parse the server's response", IOException(e.javaClass.simpleName))
        }
    }

    /**
     * Maps a failed management response onto the §2 taxonomy.
     *
     * §27.4 rule 7 adds three classifications and widens the taxonomy no
     * further: everything the table does not name falls through to
     * [ErrorMapper], which is §2's own mapping and stays the single source of
     * truth for it.
     */
    private fun classify(operation: String, response: Response): Throwable {
        val body = peek(response)
        val detail = describe(body)
        return when (response.code) {
            404 -> NotFoundError("$operation: not found$detail").withRefusal(response)
            409 -> ConflictError("$operation: conflict$detail").withRefusal(response)
            400, 422 -> ValidationError("$operation: rejected$detail", parseFieldErrors(body))
            // A 403 carries the server's own words beside `action` and `resource_id` (§36.3
            // rule 1, §27.6.2 item 3): the write gate's H3 refusal names no permission, so its
            // message ("session_timeout_secs is above the tenant's cap of ...") is the whole
            // explanation, and an `apply` reports it as given.
            403 -> ErrorMapper.fromHttpStatus(response.code, "$operation failed$detail", response)
            else -> ErrorMapper.fromHttpStatus(response.code, "$operation failed", response)
        }
    }

    /** At most a few KB of an error body is needed to explain the refusal. */
    private fun peek(response: Response): String =
        try {
            response.peekBody(MAX_ERROR_PEEK_BYTES).string()
        } catch (_: IOException) {
            ""
        }

    private fun describe(body: String): String {
        if (body.isBlank()) return ""
        return try {
            val obj = Json.parseToJsonElement(body).jsonObject
            val message = obj["message"] ?: obj["error"]
            if (message == null || message is JsonNull) {
                ""
            } else {
                ": " + message.jsonPrimitive.content
            }
        } catch (_: Exception) {
            ": " + body.take(MAX_ERROR_TEXT_CHARS)
        }
    }

    /**
     * Pulls field-level detail out of an error body, on a best-effort basis.
     *
     * Two shapes are recognised — an array of `{field, message}` and an object
     * keyed by field name. A body in neither shape yields no fields rather than
     * an error: failing to parse an error body would replace a useful message
     * with a useless one.
     */
    private fun parseFieldErrors(body: String): List<FieldError> {
        if (body.isBlank()) return emptyList()
        val errors = try {
            Json.parseToJsonElement(body).jsonObject["errors"] ?: return emptyList()
        } catch (_: Exception) {
            return emptyList()
        }
        return try {
            when {
                errors is JsonNull -> emptyList()
                errors.toString().startsWith("[") -> errors.jsonArray.mapNotNull { item ->
                    val obj = item.jsonObject
                    val field = obj["field"]?.jsonPrimitive?.content ?: return@mapNotNull null
                    FieldError(field, obj["message"]?.jsonPrimitive?.content ?: "is invalid")
                }
                else -> errors.jsonObject.map { (field, value) ->
                    FieldError(field, fieldMessage(value))
                }
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun fieldMessage(value: JsonElement): String =
        try {
            if (value.toString().startsWith("[")) {
                value.jsonArray.joinToString("; ") { it.jsonPrimitive.content }
            } else {
                value.jsonPrimitive.content
            }
        } catch (_: Exception) {
            value.toString()
        }

    companion object {
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
        private val EMPTY_BODY = ByteArray(0)
        /** §5.2 rule 4: a body with one of these is never sent again after a `401`. */
        private val SINGLE_USE = listOf("\"current_password\"", "\"step_up_token\"", "\"factor_proof\"")
        private const val MAX_ERROR_PEEK_BYTES = 8192L
        private const val MAX_ERROR_TEXT_CHARS = 200

        /**
         * Reads §27 responses. Secrets deserialize into `Sensitive`, and
         * re-serializing one renders `[SENSITIVE]` (§27.5).
         */
        val READER: Json = Json {
            ignoreUnknownKeys = true
            explicitNulls = false
            serializersModule = kotlinx.serialization.modules.SerializersModule {
                contextual(io.axiam.sdk.Sensitive::class) {
                    io.axiam.sdk.management.SensitiveRedactingSerializer
                }
            }
        }

        /**
         * The ONE writer that serializes a `Sensitive` in the clear.
         *
         * `internal`, and hidden from Java as well (`@JvmSynthetic`): CONTRACT.md
         * §7 rules 2 – 3 allow one explicit public path to a raw value,
         * `Sensitive.expose()`, and a public writer that renders every
         * `Sensitive` in the clear would be a second (contract 1.59, R-19). Only
         * the request path — [io.axiam.sdk.management.ManagementSupport.encodeBody]
         * — encodes with it.
         *
         * `encodeDefaults = false` is what gives §27.4 rule 5 its teeth: a
         * sparse body's properties all default to `null`, so a property the
         * caller never named is absent from the JSON entirely rather than sent
         * as `null` — which the server reads as "clear this field". A
         * replacement body has no defaults, so every one of its fields is
         * written.
         */
        @get:JvmSynthetic
        internal val WIRE: Json = Json {
            encodeDefaults = false
            explicitNulls = false
            serializersModule = kotlinx.serialization.modules.SerializersModule {
                contextual(io.axiam.sdk.Sensitive::class) {
                    io.axiam.sdk.management.SensitiveExposingSerializer
                }
            }
        }
    }
}
