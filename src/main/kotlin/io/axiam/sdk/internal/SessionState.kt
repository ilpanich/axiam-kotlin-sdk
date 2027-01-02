package io.axiam.sdk.internal

import kotlinx.coroutines.sync.Mutex
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.NetworkError
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.Call
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import java.io.IOException
import java.net.CookieManager
import java.net.URI
import java.util.Base64
import java.util.UUID
import java.util.concurrent.TimeUnit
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

    /**
     * Drops the adopted device token when it is [subject]'s own: its account's secret was just
     * rotated, and the server no longer accepts it (§12.1). A session change.
     */
    internal fun dropDeviceTokenOf(subject: String) {
        synchronized(commitLock) {
            val held = deviceToken.get() ?: return
            if (!subject.equals(decodeUnverifiedClaims(held)?.sub, ignoreCase = true)) return
            generation++
            deviceToken.set(null)
            credentialsChanged()
        }
    }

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
     * `true` only when [url] is at the base URL's origin: scheme, host and port. Only such a request
     * may carry the session.
     */
    fun isBaseOrigin(url: HttpUrl): Boolean = baseOrigin.let {
        url.scheme == it.scheme && url.host == it.host && url.port == it.port
    }

    private val baseOrigin: HttpUrl by lazy { baseUrl.toHttpUrl() }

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

    // CONTRACT.md §9 rule 8: every write of the jar, the generation and the CSRF token that a
    // response or a sign-in makes happens under this lock.
    /** One manifest plan or apply of this client runs at a time (CONTRACT.md §27.6.1). */
    internal val manifestGate = Mutex()

    private val commitLock = Any()
    private var generation = 0L

    // How many times logout or close ran: a sign-in started before one adopts nothing.
    private var endings = 0L
    private var signInStarted = false
    // §9 rule 8: sign-ins are ordered by when they were started, not by when they finish.
    private var signInsStarted = 0L
    private var lastAdopted = 0L
    // §5.2.2 rule 2: the tenant of the signed-in principal's record, held for this session only.
    val principalTenant = AtomicReference<java.util.UUID?>(null)

    // The refresh on the wire, for a logout that must not spend the same token again.
    private var inFlight: RefreshAttempt? = null

    @Volatile private var credentialsChanged: () -> Unit = {}

    // §9 rule 9: the last access token seen in the jar, for a refresh after the cookie expired.
    @Volatile private var lastAccess: Pair<Long, String>? = null

    // Set by logout and close, until a credential arrives.
    @Volatile private var signedOut = false

    /** Whether this client authenticates its connections with a client certificate. */
    @Volatile internal var presentsClientCertificate = false

    /** One refresh call: the session it was started for, and its answer. */
    private class RefreshAttempt(val generation: Long) {
        val answer = CompletableDeferred<Departure.Answer>()
    }

    /** How many times this session has been replaced or ended; an older refresh is discarded. */
    fun sessionGeneration(): Long = synchronized(commitLock) { generation }

    /** Marks the session as replaced or ended: a login, a logout or a close. */
    fun beginNewSession() {
        synchronized(commitLock) { generation++ }
    }

    /** Run whenever new credentials are stored. */
    internal fun onCredentialsChanged(action: () -> Unit) {
        credentialsChanged = action
    }

    /** Throws once the session [askedUnder] names has been replaced or ended. */
    internal fun requireSameSession(askedUnder: Long) {
        if (askedUnder != sessionGeneration()) {
            throw AuthError("the session changed (login, logout or close); nothing is sent or kept for an earlier one")
        }
    }

    /** Throws once a logout or close, or the adoption of a later sign-in, has overtaken [signIn]. */
    internal fun requireNotOvertaken(signIn: SignIn) {
        synchronized(commitLock) {
            requireNotEnded(signIn)
            if (signIn.order < lastAdopted) {
                throw AuthError(
                    "a sign-in started after this one has already signed in; nothing was signed in by this one",
                )
            }
        }
    }

    private fun requireNotEnded(signIn: SignIn) {
        synchronized(commitLock) {
            if (signIn.endings != endings) {
                throw AuthError("logout or close happened while signing in; nothing was signed in")
            }
        }
    }

    internal fun beginSignIn(): SignIn = synchronized(commitLock) {
        signInStarted = true
        SignIn(endings, ++signInsStarted)
    }

    /**
     * Replaces the session with what [signIn] received, in one step: cookies, CSRF token, device
     * token, generation, and whatever [record] keeps. Throws, adopting nothing, if logout or close
     * ran since the sign-in began, or a sign-in started after it has been adopted.
     */
    internal fun adopt(signIn: SignIn, adoptedDeviceToken: String? = null, record: () -> Unit = {}) {
        synchronized(commitLock) {
            requireNotOvertaken(signIn)
            // rule l: an answer that carries no session replaces none
            if (adoptedDeviceToken == null && !signIn.hasLiveAccessCookie()) {
                throw AuthError("the sign-in was answered without an access token; nothing was signed in")
            }
            lastAdopted = signIn.order
            principalTenant.set(null)
            generation++
            val store = cookieManager.cookieStore
            store.cookies.toList()
                .filter { it.name in SESSION_COOKIES || it.name.startsWith("axiam_op") }
                .forEach { store.remove(null, it) }
            signIn.url?.let { okhttp3.JavaNetCookieJar(cookieManager).saveFromResponse(it, signIn.cookies) }
            csrf.set(signIn.csrfToken)
            deviceToken.set(adoptedDeviceToken)
            signedOut = false
            // Kept for a refresh after the cookie expired, even if nothing reads it before then.
            lastAccess = signIn.accessToken?.takeIf { adoptedDeviceToken == null }?.let { generation to it }
            credentialsChanged()
            record()
        }
    }

    /** Runs [action] only while the session [askedUnder] names is still the current one. */
    internal fun ifCurrent(askedUnder: Long, action: () -> Unit) {
        synchronized(commitLock) { if (askedUnder == generation) action() }
    }

    /** Whether the access token has changed since [sent] went out with the one it carries. */
    fun rotatedSince(sent: okhttp3.Request): Boolean {
        val bearer = sent.header("Authorization") ?: return false
        val current = cachedAccessToken() ?: return false
        return bearer.startsWith("Bearer ") && bearer != "Bearer $current"
    }

    /** Takes the current session's credentials with it and signs the client out. */
    internal fun depart(): Departure? = synchronized(commitLock) {
        // §6.1 rule 11: a device-certificate token names no session at the server, so there is
        // nothing to send: the token is discarded here and that is the whole logout.
        if (deviceToken() != null) {
            signOut()
            return@synchronized null
        }
        val access = cachedAccessToken()
        // the ids a refresh names outlive the access cookie
        val claims = refreshableAccessToken()?.let { decodeUnverifiedClaims(it) }
        val usable = access != null &&
            (claims == null || claims.exp <= 0 || claims.exp * 1000L > System.currentTimeMillis())
        val jar = okhttp3.JavaNetCookieJar(cookieManager)
        val departure = Departure(
            access = access,
            usable = usable,
            csrfToken = csrf.get(),
            logoutCookies = jar.loadForRequest((baseUrl + LOGOUT_PATH).toHttpUrl()),
            refreshCookies = jar.loadForRequest((baseUrl + REFRESH_PATH).toHttpUrl()),
            tenantId = claims?.tenantId,
            orgId = claims?.let { resolveOrgId(it) }?.toString(),
            // §9 rule 9: an earlier session's refresh has no part in ending this one
            inFlight = inFlight?.takeIf { it.generation == generation }?.answer,
        )
        inFlight = null
        signOut()
        departure
    }

    /** [request] without the access, refresh and CSRF cookies the jar attached; any other stays. */
    private fun withoutSessionCookies(request: okhttp3.Request): okhttp3.Request {
        val kept = request.header("Cookie")?.split("; ")
            ?.filterNot { it.substringBefore('=') in SESSION_COOKIES } ?: return request
        val builder = request.newBuilder()
        return if (kept.isEmpty()) {
            builder.removeHeader("Cookie").build()
        } else {
            builder.header("Cookie", kept.joinToString("; ")).build()
        }
    }

    /**
     * The network interceptor behind CONTRACT.md §9 rule 8, and the only writer of the jar (the
     * client's cookie handler is read-only). It runs below OkHttp's cookie handling: a request that
     * belongs to a replaced session or an overtaken sign-in is not sent, and a response's cookies and CSRF token are
     * stored only while the session that asked is still the current one. A sign-in's are held for
     * [adopt].
     */
    fun guardSessionCookies(chain: okhttp3.Interceptor.Chain): okhttp3.Response {
        val request = chain.request()
        if (request.tag(Detached::class.java) != null) return chain.proceed(request)
        val attempt = request.tag(RefreshAttempt::class.java)
        val signIn = request.tag(SignIn::class.java)
        val sent = request.tag(SessionTag::class.java)
        if (signIn != null) {
            requireNotOvertaken(signIn)
        } else if (attempt == null && sent != null && sent.required) {
            requireSameSession(sent.generation)
        }
        val askedUnder = attempt?.generation ?: sent?.generation ?: sessionGeneration()
        if (attempt != null) {
            synchronized(commitLock) {
                requireSameSession(attempt.generation)
                inFlight = attempt // sent: a logout from here on waits for it
            }
        }

        val response = try {
            chain.proceed(if (signIn != null) withoutSessionCookies(request) else request)
        } catch (e: Exception) {
            if (attempt != null) {
                settled(attempt)
                attempt.answer.completeExceptionally(e)
            }
            throw e
        }

        if (signIn != null) {
            signIn.hold(response)
            return response
        }
        val url = response.request.url
        val cookies = okhttp3.Cookie.parseAll(url, response.headers)
        val token = response.header("X-CSRF-Token")
        synchronized(commitLock) {
            if (attempt != null) {
                settled(attempt)
                attempt.answer.complete(Departure.Answer(response.code, cookies, token))
            }
            if (askedUnder != generation) return response
            if (cookies.isNotEmpty()) okhttp3.JavaNetCookieJar(cookieManager).saveFromResponse(url, cookies)
            if (token != null && isBaseOrigin(url)) csrf.set(token)
            val setsSession = cookies.any { it.name == ACCESS_COOKIE || it.name == REFRESH_COOKIE }
            // Cookies re-issued outside a refresh: a refresh in flight is stale.
            if (attempt == null && setsSession) generation++
            if (setsSession || (attempt != null && response.isSuccessful)) {
                cookies.firstOrNull { it.name == ACCESS_COOKIE && it.value.isNotEmpty() }
                    ?.let { lastAccess = generation to it.value }
                credentialsChanged()
            }
        }
        return response
    }

    private fun settled(attempt: RefreshAttempt) {
        synchronized(commitLock) { if (inFlight === attempt) inFlight = null }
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
        synchronized(commitLock) {
            endings++
            // A client that never held or asked for a session has nothing to be signed out of.
            if (signInStarted || lastAccess != null || cookieManager.cookieStore.cookies.isNotEmpty()) {
                signedOut = true
            }
            clear()
            cookieManager.cookieStore.removeAll()
            lastAccess = null
        }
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
        principalTenant.set(null)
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
    suspend fun doHttpRefresh(actingTenant: UUID? = null): TokenPair =
        doHttpRefresh(actingTenant, sessionGeneration())

    /** As [doHttpRefresh], for a caller whose need arose under [askedUnder]. */
    internal suspend fun doHttpRefresh(actingTenant: UUID?, askedUnder: Long): TokenPair = withContext(Dispatchers.IO) {
        val attempt = RefreshAttempt(askedUnder)
        requireSameSession(askedUnder)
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
            // One-shot: the transport never re-sends a single-use refresh token on a fresh connection.
            .post(OneShotBody(JSON.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA)))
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
            client.newCall(request).withTotalDeadline(client).execute()
        } catch (e: IOException) {
            // An earlier session's failure is not this one's: its waiters get the AuthError.
            requireSameSession(askedUnder)
            throw NetworkError("refresh request failed: ${e.message}", e)
        }
        response.use {
            if (!it.isSuccessful) {
                requireSameSession(askedUnder)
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
            requireSameSession(askedUnder)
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

    /** [resolvedOrgId], with the session it was taken from unless it is the configured one. */
    internal fun orgScope(): ScopeId? =
        configuredOrgId?.let { ScopeId(it, null) } ?: ofSession(::resolvedOrgId)

    /** [resolvedTenantId], with the session it was taken from. */
    internal fun tenantScope(): ScopeId? = ofSession(::resolvedTenantId)

    /** The tenant of the signed-in principal's record, with the session it was taken from. */
    internal fun principalTenantScope(): ScopeId? = ofSession(principalTenant::get)

    /** Reads an id and the generation it belongs to in one step. */
    private fun ofSession(read: () -> UUID?): ScopeId? =
        synchronized(commitLock) { read()?.let { ScopeId(it, generation) } }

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
        internal const val ACCESS_COOKIE = "axiam_access"
        internal const val REFRESH_COOKIE = "axiam_refresh"
        private val SESSION_COOKIES = setOf(ACCESS_COOKIE, REFRESH_COOKIE, "axiam_csrf")
        internal const val LOGOUT_PATH = "/api/v1/auth/logout"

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

/**
 * The whole-call deadline of a client: its call timeout, or else its three phase timeouts
 * together; `0` for none. A phase timeout alone does not end a body that trickles.
 */
internal fun totalTimeoutMillis(client: OkHttpClient): Long =
    if (client.callTimeoutMillis > 0) {
        client.callTimeoutMillis.toLong()
    } else {
        client.connectTimeoutMillis.toLong() + client.readTimeoutMillis + client.writeTimeoutMillis
    }

/** Bounds this call, body included, by [totalTimeoutMillis]. */
internal fun Call.withTotalDeadline(client: OkHttpClient): Call =
    also { it.timeout().timeout(totalTimeoutMillis(client), TimeUnit.MILLISECONDS) }
