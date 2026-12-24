package io.axiam.sdk.internal

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.NetworkError
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.net.CookieManager
import java.net.URI
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicReference

/**
 * Per-[io.axiam.sdk.AxiamClient] session/cookie/CSRF/tenant/org state
 * (CONTRACT.md §3/§4/§5).
 *
 * Holds no token copy of its own: [cachedAccessToken] always reads the live
 * `axiam_access` cookie from the shared [CookieManager], which OkHttp's
 * `JavaNetCookieJar` keeps in sync on every response — avoiding a second,
 * potentially-stale in-memory token.
 *
 * [doHttpRefresh] is the `suspend` function the [RefreshGuard] invokes: it
 * performs the real `POST /api/v1/auth/refresh`, whose body carries the
 * tenant/org UUIDs decoded (unverified) from the current access token. That
 * decode is only ever an operational hint (tenant/org resolution, near-expiry),
 * never an authorization decision — [JwksVerifier] owns signature verification.
 */
class SessionState(
    private val cookieManager: CookieManager,
    baseUrl: String,
    private val tenantId: String,
    private val configuredOrgSlug: String?,
    private val configuredOrgId: UUID?,
) {
    private val baseUrl: String = baseUrl.trimEnd('/')
    private val baseUri: URI = URI.create(this.baseUrl)
    private val csrf = AtomicReference<String?>(null)
    private val httpClient = AtomicReference<OkHttpClient?>(null)

    /**
     * CONTRACT.md §6.1 rule 6 (contract 1.51) — the mTLS device token adopted
     * by [io.axiam.sdk.AxiamClient.authenticateDevice], if any.
     *
     * A bearer credential, never a cookie: [AuthHeaderInterceptor] sends it as
     * `Authorization` and withholds `Cookie` entirely while it is set, so a
     * device token can never ride next to a stale cookie session — the
     * defect the TypeScript port's own device-auth test first caught (its
     * mock intercepted above the layer where the cookie jar attaches
     * cookies, so a "withholds the stale cookie" assertion passed even with
     * the withholding removed; this SDK's test observes the header at the
     * real OkHttp client instead). `null` means no device token is active,
     * which is the default and what [cachedAccessToken] alone governs.
     */
    private val deviceToken = AtomicReference<String?>(null)

    /** Adopts [token] as this session's bearer credential (§6.1 rule 6). */
    fun adoptDeviceToken(token: String) = deviceToken.set(token)

    /** The adopted device token, or `null` if none is active. */
    fun deviceToken(): String? = deviceToken.get()

    /**
     * Releases an adopted device token without touching anything else
     * (CONTRACT.md §6.1 rule 11 / CONTRACT 1.52 N4.4, C-12).
     *
     * Called only from the success path of a later session-establishing
     * call — `login`, `verifyMfa`, an OPAQUE finish, the MFA-setup and
     * WebAuthn-setup completions, a plain WebAuthn authentication, or an SSO
     * completion — never proactively before the wire call, so a *refused*
     * one leaves a previously-adopted device token exactly as it was (N4.2).
     * `refresh()` never calls this: N4.4 point 4 is explicit that refresh
     * does not clear the device credential.
     */
    fun clearDeviceToken() = deviceToken.set(null)

    fun tenantId(): String = tenantId
    fun baseUrl(): String = baseUrl
    fun configuredOrgSlug(): String? = configuredOrgSlug
    fun configuredOrgId(): UUID? = configuredOrgId

    /** Two-phase wiring: set once by AxiamClient after it builds the OkHttpClient. */
    fun attachHttpClient(client: OkHttpClient) = httpClient.set(client)

    /**
     * Host-isolation guard: `true` only when [host] is this session's own
     * origin. Tenant id, bearer, and CSRF token attach only to same-origin
     * requests, so they never leak to a third-party URL or off-origin redirect.
     * A `null` host fails closed.
     */
    fun isBaseHost(host: String?): Boolean = host != null && host.equals(baseUri.host, ignoreCase = true)

    /**
     * `true` when [encodedPath] is under this session's own `/oauth2/` prefix
     * (the base URL's path, if any, then `/oauth2/`). CONTRACT.md §12.1 rule 3
     * (contract 1.62): no session or adopted credential is attached to such a
     * request. Anchored to the base path, so `/api/v1/auth/federation/oauth2/...`
     * is not one.
     *
     * This is the conventional layout only; the endpoints the server actually
     * advertises are matched by [isOauth2Request] (C163-19).
     */
    fun isOauth2Path(encodedPath: String): Boolean =
        encodedPath.startsWith(baseUri.rawPath.orEmpty().trimEnd('/') + "/oauth2/")

    /** Origin + path of every endpoint the discovery document advertised, see [registerOauth2Endpoints]. */
    private val discoveredOauth2Endpoints = java.util.concurrent.ConcurrentHashMap.newKeySet<String>()

    /**
     * Records the endpoints of a discovery document as `/oauth2/…` requests
     * (C163-19): the document, not the conventional `/oauth2/` layout, says
     * where the token, device-authorization, PAR, revocation, introspection
     * and JWKS endpoints are, and a deployment may serve them elsewhere on the
     * same host. A string that is not an absolute URL is ignored.
     */
    fun registerOauth2Endpoints(endpoints: Collection<String?>) {
        for (endpoint in endpoints) {
            val url = endpoint?.toHttpUrlOrNull() ?: continue
            discoveredOauth2Endpoints += endpointKey(url)
        }
    }

    /**
     * `true` when [url] is an `/oauth2/…` request (CONTRACT.md §12.1 rule 3):
     * under this session's `/oauth2/` prefix on its own host, or exactly an
     * endpoint its discovery document advertised ([registerOauth2Endpoints]).
     */
    fun isOauth2Request(url: HttpUrl): Boolean =
        (isBaseHost(url.host) && isOauth2Path(url.encodedPath)) ||
            endpointKey(url) in discoveredOauth2Endpoints

    private fun endpointKey(url: HttpUrl): String =
        "${url.scheme}://${url.host.lowercase()}:${url.port}${url.encodedPath.trimEnd('/')}"

    // CONTRACT.md §9 rule 8: guards generation, and the storing of a refresh response's cookies.
    private val commitLock = Any()
    private var generation = 0L

    // §9 rule 9: the last access token seen in the jar, for a refresh after the cookie expired.
    @Volatile private var lastAccess: Pair<Long, String>? = null

    // Set by logout and close, until a credential arrives.
    @Volatile private var signedOut = false

    /** Whether this client authenticates its connections with a client certificate. */
    @Volatile internal var presentsClientCertificate = false

    /** One refresh call: the session it was started for. */
    private class RefreshAttempt(val generation: Long)

    /** How many times this session has been replaced or ended; an older refresh is discarded. */
    fun sessionGeneration(): Long = synchronized(commitLock) { generation }

    /** Marks the session as replaced or ended: a login, a logout or a close. */
    fun beginNewSession() {
        synchronized(commitLock) { generation++ }
    }

    /**
     * The network interceptor behind CONTRACT.md §9 rule 8. It runs below OkHttp's cookie
     * handling, so it takes the refresh response's cookies and CSRF token off the response and
     * stores them itself, only while the session that asked is still the current one. Any other
     * response that sets or clears a session cookie starts a new session.
     */
    fun guardSessionCookies(chain: okhttp3.Interceptor.Chain): okhttp3.Response {
        val attempt = chain.request().tag(RefreshAttempt::class.java)
        val response = chain.proceed(chain.request())
        if (attempt == null) {
            val setsSession = response.headers("Set-Cookie")
                .any { it.startsWith("$ACCESS_COOKIE=") || it.startsWith("$REFRESH_COOKIE=") }
            if (setsSession) beginNewSession()
            return response
        }
        synchronized(commitLock) {
            if (attempt.generation == generation) {
                val url = response.request.url
                okhttp3.JavaNetCookieJar(cookieManager)
                    .saveFromResponse(url, okhttp3.Cookie.parseAll(url, response.headers))
                response.header("X-CSRF-Token")?.let { csrf.set(it) }
            }
        }
        return response.newBuilder().removeHeader("Set-Cookie").removeHeader("X-CSRF-Token").build()
    }

    fun csrfToken(): String? = csrf.get()
    fun setCsrfToken(token: String) = csrf.set(token)

    /** Live `axiam_access` cookie value, or `null`. Never blocks. */
    fun cachedAccessToken(): String? {
        val seenUnder = sessionGeneration()
        val cookie = cookieValue(ACCESS_COOKIE) ?: return null
        signedOut = false
        lastAccess = seenUnder to cookie
        return cookie
    }

    /**
     * The access token a refresh starts from: the current one, or, when its cookie has expired out
     * of the jar (its `Max-Age` is the token's lifetime), the last one seen in this session.
     * `null` when this session never held one, or was replaced, logged out or closed.
     */
    fun refreshableAccessToken(): String? =
        cachedAccessToken() ?: lastAccess?.takeIf { it.first == sessionGeneration() }?.second

    /**
     * Forgets every credential of this session (CONTRACT.md §9 rule 9): the cookies at every path,
     * the CSRF token and an adopted device token. Called by logout, whatever the server answered,
     * and by close.
     */
    fun signOut() {
        clear()
        // A client that never held a session has nothing to be signed out of.
        if (lastAccess != null || cookieManager.cookieStore.cookies.isNotEmpty()) signedOut = true
        cookieManager.cookieStore.removeAll()
        lastAccess = null
    }

    /** Whether a logout or close left this session with no credential of its own to send. */
    fun isSignedOut(): Boolean =
        !presentsClientCertificate && deviceToken() == null && cachedAccessToken() == null && signedOut

    /**
     * Unverified `exp`-claim near-expiry hint (no network round trip). `false`
     * when the token has no decodable `exp` (conservatively not-near, since
     * this is only a proactive hint).
     */
    fun isNearExpiry(accessToken: String, bufferMillis: Long): Boolean {
        val claims = decodeUnverifiedClaims(accessToken) ?: return false
        if (claims.exp <= 0) return false
        return System.currentTimeMillis() >= (claims.exp * 1000L) - bufferMillis
    }

    /** Resets locally-derived state after logout (the cookie jar is cleared by the server's Set-Cookie). */
    fun clear() {
        beginNewSession()
        csrf.set(null)
        deviceToken.set(null)
    }

    /**
     * Evicts the session cookies from the shared jar, in addition to [clear].
     *
     * The ordinary way a cookie leaves the jar is the server expiring it, which
     * is exactly what is unavailable to the one caller here: the `M2` mismatch
     * in `AxiamClient.loginSrp`, where the response came from an endpoint that
     * has just failed to prove it holds the account's verifier. CONTRACT.md
     * §23.3 rule 6 requires the session discarded "including any cookies the
     * response set", so the client evicts them itself rather than trusting the
     * other side to.
     */
    fun discardSessionCookies() {
        clear()
        val store = cookieManager.cookieStore
        store.get(baseUri).toList().forEach { store.remove(baseUri, it) }
    }

    private fun cookieValue(name: String): String? =
        cookieManager.cookieStore.get(baseUri).firstOrNull { it.name == name }?.value

    /**
     * Performs `POST /api/v1/auth/refresh` (CONTRACT.md §1). The body carries
     * the tenant/org UUIDs resolved from the current access token's claims (the
     * real handler requires both). Runs on [Dispatchers.IO]; the refresh path is
     * special-cased by the header interceptor so this can never recursively
     * trigger a nested refresh.
     */
    suspend fun doHttpRefresh(actingTenant: UUID? = null): TokenPair = withContext(Dispatchers.IO) {
        val attempt = RefreshAttempt(sessionGeneration())
        val observed = refreshableAccessToken()
            ?: throw AuthError("no access token to refresh — call login() first")
        val observedClaims = decodeUnverifiedClaims(observed)
        if (observedClaims?.tenantId == null) {
            throw AuthError("tenant_id could not be resolved; login() must succeed before refresh()")
        }
        val tenantUuid = parseUuidOrThrow(observedClaims.tenantId, "tenant_id")
        val orgUuid = resolveOrgId(observedClaims)
            ?: throw AuthError(
                "org_id could not be resolved; supply orgId()/orgSlug() or call login() first",
            )

        val body = buildJsonObject {
            put("tenant_id", tenantUuid.toString())
            put("org_id", orgUuid.toString())
        }
        val requestBuilder = Request.Builder()
            .url(baseUrl + REFRESH_PATH)
            .tag(RefreshAttempt::class.java, attempt)
            .post(JSON.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA))
        // CONTRACT.md §5.2 rule 1 (contract 1.51): the acting tenant of whichever
        // handle triggered this refresh — single-flight-shared, but the value is
        // the CALLER's, passed in rather than read off shared state.
        if (actingTenant != null) {
            requestBuilder.header(io.axiam.sdk.AxiamClient.ACTING_TENANT_HEADER, actingTenant.toString())
        }
        val request = requestBuilder.build()

        val client = httpClient.get()
            ?: throw IllegalStateException("SessionState.attachHttpClient() was never called")

        val response = try {
            client.newCall(request).execute()
        } catch (e: Exception) {
            throw NetworkError("refresh request failed: ${e.message}", e)
        }
        response.use {
            if (!it.isSuccessful) {
                // §9.3: no retry — propagated as-is to every waiter.
                throw ErrorMapper.fromHttpStatus(it.code, "token refresh failed", it)
            }
            val newAccess = cookieValue(ACCESS_COOKIE)
                ?: throw AuthError("refresh response did not set the axiam_access cookie")
            val newRefresh = cookieValue(REFRESH_COOKIE) ?: ""
            val newClaims = decodeUnverifiedClaims(newAccess)
            val expiresAt = if (newClaims != null && newClaims.exp > 0) {
                newClaims.exp * 1000L
            } else {
                System.currentTimeMillis()
            }
            // Read after the cookies: a newer session's token is never handed out as this one's.
            if (attempt.generation != sessionGeneration()) {
                throw AuthError(
                    "the session changed while it was being refreshed (login, logout or close); " +
                        "the refresh result was discarded",
                )
            }
            TokenPair(newAccess, newRefresh, expiresAt)
        }
    }

    /**
     * The organization UUID this session can address, or `null`.
     *
     * The client's configured `orgId` first, then the live access token's
     * `org_id` claim. A configured value outranks the claim so that naming an
     * organization on the builder is a decision rather than a hint, and an
     * unparseable claim reads as no claim: a malformed UUID cannot go into a
     * path, and pretending otherwise turns a local refusal into a server-side
     * 404.
     */
    fun resolvedOrgId(): UUID? {
        configuredOrgId?.let { return it }
        val claims = refreshableAccessToken()?.let { decodeUnverifiedClaims(it) } ?: return null
        return resolveOrgId(claims)
    }

    /**
     * The tenant UUID this session can address, or `null`.
     *
     * Read from the live access token's `tenant_id` claim. The client's
     * configured tenant identifier is deliberately not consulted: it is a slug
     * as often as a UUID (CONTRACT.md §5), and resolving a slug would take a
     * wire call the caller did not ask for.
     */
    fun resolvedTenantId(): UUID? {
        val raw = refreshableAccessToken()?.let { decodeUnverifiedClaims(it) }?.tenantId ?: return null
        return try {
            UUID.fromString(raw)
        } catch (_: IllegalArgumentException) {
            null
        }
    }

    private fun resolveOrgId(fallback: Claims): UUID? {
        configuredOrgId?.let { return it }
        fallback.orgId?.let {
            return try {
                UUID.fromString(it)
            } catch (_: IllegalArgumentException) {
                null
            }
        }
        return null
    }

    /**
     * Subset of access-token claims decoded WITHOUT verifying the signature —
     * tenant/org resolution and near-expiry only, never an authz decision.
     *
     * @property roles the names in the `roles` claim (CONTRACT.md §11.2 rule 11);
     *   empty when it is absent or not an array of strings. NEVER derived from
     *   `scope`.
     * @property rolesClaimPresent whether the `roles` claim was an array of strings.
     * @property scopes the entries of the space-separated `scope` claim.
     */
    data class Claims(
        val sub: String?,
        val tenantId: String?,
        val orgId: String?,
        val jti: String?,
        val roles: List<String>,
        val exp: Long,
        val scopes: List<String> = emptyList(),
        val rolesClaimPresent: Boolean = roles.isNotEmpty(),
    )

    companion object {
        private const val ACCESS_COOKIE = "axiam_access"
        private const val REFRESH_COOKIE = "axiam_refresh"

        /** The refresh path; special-cased so a refresh cannot nest. */
        const val REFRESH_PATH = "/api/v1/auth/refresh"

        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
        private val JSON = Json { ignoreUnknownKeys = true }

        fun isRefreshPath(encodedPath: String): Boolean = REFRESH_PATH == encodedPath

        private fun parseUuidOrThrow(value: String, claimName: String): UUID =
            try {
                UUID.fromString(value)
            } catch (e: IllegalArgumentException) {
                throw AuthError("$claimName claim is not a valid UUID")
            }

        /** Decodes [token]'s claims without verifying its signature; `null` if malformed. */
        fun decodeUnverifiedClaims(token: String): Claims? {
            val parts = token.split(".")
            if (parts.size != 3) return null
            val payloadBytes = try {
                Base64.getUrlDecoder().decode(padBase64Url(parts[1]))
            } catch (_: IllegalArgumentException) {
                return null
            }
            val node = try {
                JSON.parseToJsonElement(String(payloadBytes)) as? JsonObject ?: return null
            } catch (_: Exception) {
                return null
            }
            val scope = node["scope"]?.jsonPrimitiveContentOrNull()
            val scopes = scope?.split(' ')?.filter { it.isNotEmpty() } ?: emptyList()
            val rolesArray = node["roles"] as? kotlinx.serialization.json.JsonArray
            val roles: List<String>? = rolesArray
                ?.takeIf { arr -> arr.all { it is kotlinx.serialization.json.JsonPrimitive && it.isString } }
                ?.map { (it as kotlinx.serialization.json.JsonPrimitive).content }
            val exp = node["exp"]?.jsonPrimitiveContentOrNull()?.toLongOrNull() ?: 0L
            return Claims(
                sub = node["sub"]?.jsonPrimitiveContentOrNull(),
                tenantId = node["tenant_id"]?.jsonPrimitiveContentOrNull(),
                orgId = node["org_id"]?.jsonPrimitiveContentOrNull(),
                jti = node["jti"]?.jsonPrimitiveContentOrNull(),
                roles = roles ?: emptyList(),
                exp = exp,
                scopes = scopes,
                rolesClaimPresent = roles != null,
            )
        }

        private fun kotlinx.serialization.json.JsonElement.jsonPrimitiveContentOrNull(): String? {
            val prim = (this as? kotlinx.serialization.json.JsonPrimitive) ?: return null
            if (prim is kotlinx.serialization.json.JsonNull) return null
            return prim.jsonPrimitive.content
        }

        private fun padBase64Url(s: String): String {
            val rem = s.length % 4
            return if (rem == 0) s else s + "====".substring(rem)
        }
    }
}
