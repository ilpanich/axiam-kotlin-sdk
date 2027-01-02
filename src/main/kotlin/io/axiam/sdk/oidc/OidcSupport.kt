package io.axiam.sdk.oidc

import io.axiam.sdk.internal.readText
import io.axiam.sdk.management.ManagementSupport
import io.axiam.sdk.internal.withTotalDeadline
import io.axiam.sdk.internal.SignIn
import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.AxiamException
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.OAuthProtocolError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.internal.OneShotBody
import io.axiam.sdk.internal.AuthHeaderInterceptor
import io.axiam.sdk.internal.JwksVerifier
import io.axiam.sdk.internal.UrlPolicy
import io.axiam.sdk.internal.SessionState
import io.axiam.sdk.internal.SingleFlight
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.FormBody
import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException

/**
 * The networking/orchestration engine behind [io.axiam.sdk.AxiamClient]'s nine
 * §12 operations (CONTRACT.md §12) — one instance per `AxiamClient`, holding
 * the discovery cache, the per-`jwks_uri` verifier cache, and `oidcRefresh`'s
 * own single-flight guard.
 *
 * Split out of `AxiamClient` purely for file-size hygiene: every method here
 * is reached ONLY through the corresponding `suspend fun` on `AxiamClient`,
 * which is the "operations on the existing client" shape CONTRACT.md §12
 * asks for. Everything besides PKCE ([OidcPkce]) and ID-token validation
 * ([OidcIdToken]) is reuse, not reimplementation (§12 forbids forking):
 *
 *  - transport + §4 cookie jar + §5 tenant header + §6 TLS -> the SAME shared
 *    [httpClient] `AxiamClient` already built (its `AuthHeaderInterceptor`
 *    decorates every request to the client's own host, and its cookie jar
 *    captures `ssoComplete`'s `Set-Cookie` automatically — no separate wiring
 *    needed);
 *  - §2 error mapping -> [ErrorMapper], extended with the endpoint-qualified
 *    §12.3 rule 3 `OAuth2ErrorResponse` -> [OAuthProtocolError] mapping;
 *  - §12.4 signature verification -> [JwksVerifier.verifyForIdToken], the SAME
 *    verifier the §10 middleware uses;
 *  - §7/§12.5 redaction -> the existing [Sensitive] wrapper.
 *
 * `oidcRefresh` uses its OWN single-flight guard ([refreshFlight]), a SEPARATE
 * [SingleFlight] instance from [io.axiam.sdk.internal.RefreshGuard] — that
 * type's `refreshIfNeeded` API compares an "observed" `axiam_access` cookie
 * value against a cached [io.axiam.sdk.internal.TokenPair], which has no
 * meaning for an OAuth2 `refresh_token` grant operating on an entirely
 * different, cookie-independent token namespace (documented deviation from the
 * TypeScript reference, matching the Go port's reasoning). §9 rule 5 permits
 * exactly that — a dedicated INSTANCE of an equally strong mechanism — and
 * because both guards are instances of the one [SingleFlight] implementation,
 * both satisfy §9 rules 1-3 and rule 6's four invariants identically: one
 * in-flight refresh per burst, every caller gets that one outcome, no retry on
 * failure.
 */
internal class OidcSupport(
    private val httpClient: OkHttpClient,
    private val baseUrl: String,
    private val configuredTenantId: String,
    private val session: SessionState,
    private val oidcClientId: String?,
    private val oidcClientSecret: Sensitive<String>?,
    discoveryTtlMs: Long,
    clockSkewSecInput: Int?,
    /**
     * Whether the owning client was built with a §6.1 mTLS identity, and so
     * whether CONTRACT.md §21.3 rule 2 applies to the calls it makes.
     *
     * The identity is configured once and presented on every request, so "is
     * this call going over mutual TLS" has a whole-client answer here rather
     * than a per-call one.
     */
    private val presentsClientCertificate: Boolean = false,
    /** The client's TLS for the JWKS fetch (§6 `customCa`; the §6.1 identity only to the base URL's origin). */
    private val jwksTls: io.axiam.sdk.internal.JwksTls = io.axiam.sdk.internal.JwksTls(null, null),
    private val epochSeconds: () -> Long = { System.currentTimeMillis() / 1000 },
    private val expectedIssuer: String? = null,
    /**
     * CONTRACT.md §5.2 rule 1 (contract 1.51) — invoked exactly once after
     * every SSO/federation completion that establishes a NEW session
     * ([ssoComplete], [ssoCompleteOauth2], [ssoCompleteHandoff]; WebAuthn's
     * own plain login has the equivalent call in `AxiamClient` directly),
     * so the owning client's acting-tenant gate and §17 decision memo reset
     * to "nothing known" rather than carry a PREVIOUS principal's login
     * result into a session that reports none of its own (none of the three
     * responses here carry `LoginUserInfo`/`organization_level`). Called
     * only on a `200` — a failed completion leaves the gate exactly as it
     * was, since no session changed.
     */
    private val onSessionEstablishedWithUnknownScope: () -> Unit = {},
    /** §16.1 switch, for the one §12-family call that follows §16: `cibaPoll` (§33.7 rule 5). */
    private val retryEnabled: Boolean = true,
    /** §16.5 retry telemetry for `cibaPoll`. */
    private val telemetry: io.axiam.sdk.internal.TelemetryDispatcher = io.axiam.sdk.internal.TelemetryDispatcher(),
    /** §16 jitter draw for `cibaPoll`, injectable for tests. */
    private val jitter: () -> Double = { kotlin.random.Random.Default.nextDouble() },
    // Throws once the client has been closed: a polling loop stops with it.
    private val ensureOpen: () -> Unit = {},
) {
    private val discoveryTtlMs: Long = discoveryTtlMs.coerceAtLeast(MIN_DISCOVERY_TTL_MS)
    private val clockSkewSec: Int = OidcIdToken.resolveClockSkewSec(clockSkewSecInput)

    // -- 1. oidcDiscover: per-client discovery cache, single-flight fetch ---

    private val discoveryFlight = SingleFlight<OidcConfiguration>()

    @Volatile
    private var cachedDoc: OidcConfiguration? = null

    @Volatile
    private var cachedExpiresAtMs: Long = 0L

    /**
     * `GET /.well-known/openid-configuration` (§12.1) — fetch and cache the
     * OIDC discovery document, with a >=5-minute TTL and single-flight
     * de-duplication of concurrent callers (§12.3 rule 6).
     *
     * Because an `AxiamClient` is bound to exactly ONE base URL for its whole
     * lifetime, this cache needs no origin-keyed map the way a multi-origin
     * SDK would: every call for a given client always targets the same
     * origin, so a single cached document already satisfies §12.3 rule 6's
     * "keyed by origin, never process-global, never shared across tenants"
     * requirement (each `AxiamClient` owns its own `OidcSupport`).
     *
     * De-duplication uses the same [SingleFlight] coalescer — and therefore the
     * same §9 rule 6 invariants — as the two refresh guards; only the cached
     * DOCUMENT (never the settled in-flight slot) outlives an attempt.
     */
    suspend fun oidcDiscover(): OidcConfiguration {
        ensureOpen()
        return discoveryFlight.run(
            fastPath = { cachedDoc?.takeIf { System.currentTimeMillis() < cachedExpiresAtMs } },
            beforePublish = { doc ->
                cachedDoc = doc
                cachedExpiresAtMs = System.currentTimeMillis() + this.discoveryTtlMs
            },
            block = { fetchDiscoveryDocument() },
        )
    }

    /** The caller's document or the discovered one, on a client that is open (§18.1 rule 4). */
    private suspend fun configured(given: OidcConfiguration?): OidcConfiguration {
        ensureOpen()
        return given ?: oidcDiscover()
    }

    private suspend fun fetchDiscoveryDocument(): OidcConfiguration {
        val request = Request.Builder().url(baseUrl + DISCOVERY_PATH).get().build()
        val response = executeRequest(request)
        response.use {
            if (it.code != 200) throw ErrorMapper.fromHttpStatus(it.code, "oidc discovery request failed", it)
            val document = parseDiscoveryDocument(parseJsonObject(it))
            // §12.3 rule 6 (contract 1.77): refused before any of its endpoints is used.
            if (expectedIssuer != null && document.issuer != expectedIssuer) {
                throw AuthError("the discovery document's issuer is not the configured expected issuer")
            }
            return document.also(::registerAdvertisedEndpoints)
        }
    }

    /**
     * C163-19: the endpoints the document advertises are `/oauth2/…` requests
     * for §12.1 rule 3 wherever they sit, so the session and CSRF exclusion
     * follows them rather than the conventional `{base}/oauth2/` layout.
     */
    private fun registerAdvertisedEndpoints(doc: OidcConfiguration) {
        val aliases = doc.mtls_endpoint_aliases
        session.registerOauth2Endpoints(
            listOf(
                doc.authorization_endpoint, doc.token_endpoint, doc.jwks_uri, doc.revocation_endpoint,
                doc.introspection_endpoint, doc.device_authorization_endpoint,
                doc.pushed_authorization_request_endpoint, doc.backchannel_authentication_endpoint,
                aliases?.token_endpoint, aliases?.revocation_endpoint, aliases?.introspection_endpoint,
                aliases?.device_authorization_endpoint, aliases?.pushed_authorization_request_endpoint,
                aliases?.backchannel_authentication_endpoint,
            ),
        )
    }

    private fun parseDiscoveryDocument(json: JsonObject): OidcConfiguration = OidcConfiguration(
        issuer = json.str("issuer"),
        authorization_endpoint = json.str("authorization_endpoint"),
        token_endpoint = json.str("token_endpoint"),
        userinfo_endpoint = json.str("userinfo_endpoint"),
        jwks_uri = json.str("jwks_uri"),
        revocation_endpoint = json.str("revocation_endpoint"),
        introspection_endpoint = json.str("introspection_endpoint"),
        response_types_supported = json.strList("response_types_supported"),
        subject_types_supported = json.strList("subject_types_supported"),
        id_token_signing_alg_values_supported = json.strList("id_token_signing_alg_values_supported"),
        scopes_supported = json.strList("scopes_supported"),
        token_endpoint_auth_methods_supported = json.strList("token_endpoint_auth_methods_supported"),
        claims_supported = json.strList("claims_supported"),
        grant_types_supported = json.strList("grant_types_supported"),
        device_authorization_endpoint = json.strOrNull("device_authorization_endpoint"),
        pushed_authorization_request_endpoint = json.strOrNull("pushed_authorization_request_endpoint"),
        end_session_endpoint = json.strOrNull("end_session_endpoint"),
        backchannel_logout_supported = json.boolOrFalse("backchannel_logout_supported"),
        backchannel_logout_session_supported = json.boolOrFalse("backchannel_logout_session_supported"),
        mtls_endpoint_aliases = parseMtlsEndpointAliases(json),
        code_challenge_methods_supported = json.strListOrNull("code_challenge_methods_supported"),
        token_endpoint_auth_signing_alg_values_supported =
            json.strListOrNull("token_endpoint_auth_signing_alg_values_supported"),
        backchannel_authentication_endpoint = json.strOrNull("backchannel_authentication_endpoint"),
        backchannel_token_delivery_modes_supported =
            json.strListOrNull("backchannel_token_delivery_modes_supported"),
        backchannel_user_code_parameter_supported =
            (json["backchannel_user_code_parameter_supported"] as? JsonPrimitive)?.booleanOrNull,
        backchannel_authentication_request_signing_alg_values_supported =
            json.strListOrNull("backchannel_authentication_request_signing_alg_values_supported"),
    )

    /**
     * Parses the RFC 8705 §5 `mtls_endpoint_aliases` object (contract 1.40,
     * CONTRACT.md §21.3 rule 2), or `null` when the document carries none.
     *
     * Absence is never an error: it means "no separate mTLS host", not "mTLS
     * unsupported". Each member is read independently, so a partial object —
     * which RFC 8705 §5 permits — aliases what it names and leaves the rest
     * falling back to the top-level entries, rather than failing the whole
     * document.
     */
    private fun parseMtlsEndpointAliases(json: JsonObject): MtlsEndpointAliases? {
        val aliases = json["mtls_endpoint_aliases"]
        if (aliases == null || aliases is JsonNull) return null
        val obj = aliases.jsonObject
        return MtlsEndpointAliases(
            token_endpoint = obj.strOrNull("token_endpoint"),
            userinfo_endpoint = obj.strOrNull("userinfo_endpoint"),
            revocation_endpoint = obj.strOrNull("revocation_endpoint"),
            introspection_endpoint = obj.strOrNull("introspection_endpoint"),
            device_authorization_endpoint = obj.strOrNull("device_authorization_endpoint"),
            pushed_authorization_request_endpoint =
                obj.strOrNull("pushed_authorization_request_endpoint"),
            backchannel_authentication_endpoint = obj.strOrNull("backchannel_authentication_endpoint"),
        )
    }

    /**
     * The endpoint a call should use, preferring its RFC 8705 §5 alias when
     * this client presents a §6.1 certificate (CONTRACT.md §21.3 rule 2).
     *
     * Three things this deliberately does NOT do, each of them a documented
     * way to get rule 2 wrong:
     *
     *  * An absent `mtls_endpoint_aliases` is never an error. It means "no
     *    separate mTLS host", not "mTLS unsupported" — a deployment running
     *    `client_auth = optional` on one listener serves both populations at
     *    the conventional endpoints and correctly publishes nothing.
     *  * [pick] can only reach [MtlsEndpointAliases], so
     *    `authorization_endpoint`, `end_session_endpoint` and `jwks_uri` are
     *    unreachable rather than merely unused: they are front-channel or
     *    public, and an mTLS host would raise a certificate-chooser dialog in
     *    the user's browser.
     *  * `issuer` is untouched. It is an identifier, not an endpoint, and
     *    §12.4 rule 3 still compares a token's `iss` against
     *    `configuration.issuer` by exact string — including for a token minted
     *    at an alias endpoint.
     *
     * A `null` result for a conditionally-advertised endpoint still means
     * "this server does not support the feature" — the caller raises that, and
     * never concatenates a URL onto the issuer.
     */
    private fun preferredEndpoint(
        configuration: OidcConfiguration,
        pick: (MtlsEndpointAliases) -> String?,
        topLevel: String?,
    ): String? {
        if (presentsClientCertificate) {
            configuration.mtls_endpoint_aliases?.let { aliases ->
                pick(aliases)?.takeIf { it.isNotEmpty() }?.let { alias ->
                    assertUsableMtlsAlias(alias, topLevel)
                    return alias
                }
            }
        }
        return topLevel
    }

    /**
     * Refuses an `mtls_endpoint_aliases` entry that cannot carry a client
     * certificate (CONTRACT.md §21.3.1 vector C, contract 1.43).
     *
     * Falling back to the top-level endpoint looks like the safe answer and is
     * the dangerous one: the caller asked to authenticate with a certificate,
     * the operator published something unusable, and sending the certificate to
     * the front-channel host authenticates nothing while appearing to work.
     *
     * Two defects, each a refusal on its own:
     *
     *  * **Not an absolute URL.** A relative alias resolves against nothing the
     *    client holds, and the base that might seem obvious — the issuer's host
     *    — is precisely the host the alias exists to name a different one from.
     *  * **A scheme weaker than the endpoint it replaces.** An alias
     *    substitutes for exactly one top-level endpoint, so that is what it is
     *    compared against: `https` -> `http` is a downgrade, while
     *    `http` -> `http` is a development deployment, which AXIAM's own
     *    `build_mtls_aliases` supports and this suite's harness is.
     *
     * The refusal is an [AuthError], matching every other "the discovery
     * document advertises something this client cannot use" in this file. It
     * also matters operationally: §16.3 retries
     * [io.axiam.sdk.errors.NetworkError] and only that, so the other choice
     * would have attempted a permanent, deterministic misconfiguration three
     * times and reported it as transient.
     */
    private fun assertUsableMtlsAlias(alias: String, replaces: String?) {
        val scheme = schemeOf(alias)
        // An absolute URL is scheme://authority — a `://` with something before
        // it AND something after it. "https://" alone names no host.
        if (scheme == null || alias.length <= scheme.length + 3) {
            throw AuthError(
                "mtls_endpoint_aliases publishes \"$alias\", which is not an absolute URL. " +
                    "Refusing rather than falling back to the top-level endpoint: this call " +
                    "presents a client certificate, and sending it to the front-channel host " +
                    "would authenticate nothing while appearing to work " +
                    "(CONTRACT.md §21.3.1 vector C)",
            )
        }
        if (schemeOf(replaces) == "https" && scheme != "https") {
            throw AuthError(
                "mtls_endpoint_aliases publishes \"$alias\", whose scheme is \"$scheme\", in " +
                    "place of an https endpoint. That is a downgrade, and mutual TLS over " +
                    "cleartext is a contradiction; refusing rather than falling back to the " +
                    "top-level endpoint (CONTRACT.md §21.3.1 vector C)",
            )
        }
    }

    /** The lowercased scheme of [url], or `null` when there is no `://`. */
    private fun schemeOf(url: String?): String? {
        if (url == null) return null
        val separator = url.indexOf("://")
        if (separator <= 0) return null
        return url.substring(0, separator).lowercase()
    }

    // -- 2. oidcBegin: pure local computation, no network I/O ---------------

    /**
     * Builds an [AuthorizationRequest] (§12.1) — PURE LOCAL COMPUTATION, no
     * network I/O, hence not `suspend` on [io.axiam.sdk.AxiamClient].
     *
     * Generates a 32-byte CSPRNG `state`/`nonce` (base64url, unpadded) and a
     * fresh PKCE verifier/challenge pair using S256 ONLY. The URL is built
     * from [OidcBeginParams.configuration]'s `authorization_endpoint` with
     * exactly the eight parameters §12.1 rule 5 mandates, plus any
     * `extraParams` the caller adds.
     *
     * Nothing is stored: persist the returned `state`/`nonce`/`codeVerifier`
     * yourself (§12.3 rule 1).
     *
     * @throws IllegalArgumentException a PROGRAMMING error (deliberately NOT
     *   the auth-error taxonomy, CONTRACT.md §12 port addendum item 9) when
     *   `extraParams` tries to override one of the eight SDK-owned parameters.
     * @throws AuthError client-side, no wire call, when no `oidcClientId` was
     *   configured at `AxiamClient` construction time.
     */
    fun oidcBegin(params: OidcBeginParams): AuthorizationRequest {
        val clientId = requireClientId()
        // §12.1 `idp_hint` rule 2: refuse before anything is generated or built.
        params.idpHint?.let { checkIdpHint(it) }
        val state = OidcPkce.randomUrlSafeToken()
        val nonce = OidcPkce.randomUrlSafeToken()
        val codeVerifier = OidcPkce.generateCodeVerifier()
        val codeChallenge = OidcPkce.computeCodeChallenge(codeVerifier.expose())

        val query = LinkedHashMap<String, String>()
        for ((key, value) in params.extraParams) {
            require(key !in RESERVED_AUTHORIZE_PARAMS) {
                "oidcBegin: extraParams may not override the SDK-owned authorization parameter " +
                    "\"$key\" (CONTRACT.md §12.1 rule 5)."
            }
            query[key] = value
        }
        query["response_type"] = "code"
        query["client_id"] = clientId
        query["redirect_uri"] = params.redirectUri
        query["scope"] = normalizeScope(params.scope)
        query["state"] = state
        query["nonce"] = nonce
        query["code_challenge"] = codeChallenge
        query["code_challenge_method"] = OidcPkce.CODE_CHALLENGE_METHOD_S256
        // §12.1 `idp_hint` rule 3: the input is the single source. Assigning the key
        // replaces any caller-supplied `axiam_idp_hint` extra, so it is emitted once.
        params.idpHint?.let { query[IDP_HINT_PARAM] = it }

        securedEndpoint("authorization_endpoint", params.configuration.authorization_endpoint)
        val url = appendQuery(params.configuration.authorization_endpoint, query)
        return AuthorizationRequest(url = url, state = state, nonce = nonce, codeVerifier = codeVerifier)
    }

    // -- 2b. oidcPar: §26 Pushed Authorization Requests (RFC 9126) ----------

    /**
     * `POST /oauth2/par` (CONTRACT.md §26.1) — push the authorization request
     * over the back channel and get an opaque handle to redirect with.
     *
     * Not retried on a `5xx` or a transport failure: it is a POST that creates
     * server state, so it falls outside §16.2's read-only eligibility exactly
     * as [oidcExchange] does. The safe recovery is a fresh push, which costs one
     * round trip and cannot double-consume anything (§26.2 rule 4).
     *
     * @throws AuthError client-side, with no wire call, when the discovery
     *   document advertises no PAR endpoint — §12.7.2 rule 1's discipline:
     *   never synthesise the URL from the issuer.
     */
    suspend fun oidcPar(params: OidcParParams): PushedAuthorizationRequest {
        params.idpHint?.let { checkIdpHint(it) }
        // §26.2 rule 8 (D-N36): the argument wins; when it is unset, the hint `oidcBegin`
        // already put on the begin URL is pushed rather than silently dropped.
        val idpHint = params.idpHint
            ?: params.request.url.toHttpUrlOrNull()?.queryParameter(IDP_HINT_PARAM)?.takeIf { it.isNotEmpty() }
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val endpoint = preferredEndpoint(
            configuration,
            { it.pushed_authorization_request_endpoint },
            configuration.pushed_authorization_request_endpoint,
        )
        if (endpoint.isNullOrEmpty()) {
            throw AuthError(
                "the authorization server's discovery document advertises no " +
                    "pushed_authorization_request_endpoint: this server does not support RFC 9126 " +
                    "(CONTRACT.md §26.1).",
            )
        }

        // §26.2 rule 1: everything below was computed by oidcBegin. There is no
        // second generator here, and there must not be — two sources for state
        // or the PKCE pair are two things that can disagree.
        val form = buildForm(
            "client_id" to clientId,
            "response_type" to "code",
            "redirect_uri" to params.redirectUri,
            "scope" to normalizeScope(params.scope),
            "state" to params.request.state,
            "nonce" to params.request.nonce,
            "code_challenge" to OidcPkce.computeCodeChallenge(params.request.codeVerifier.expose()),
            "code_challenge_method" to OidcPkce.CODE_CHALLENGE_METHOD_S256,
            // RFC 9449 §10.1: the JWK SHA-256 thumbprint of the key the client
            // will prove possession of at the token endpoint, pinned at push
            // time so the binding cannot be re-pointed by whoever holds the
            // browser. Caller-supplied — this SDK VERIFIES DPoP proofs and
            // does not generate them, so it is not in a position to compute
            // the thumbprint of a key it does not hold. Omitted entirely when
            // null: `buildForm` drops null values, and an empty `dpop_jkt` is
            // not the same request as no `dpop_jkt`.
            "dpop_jkt" to params.dpopJkt,
            // §26.2 rule 8 (contract 1.65): the hint rides the pushed body, exactly once,
            // and is absent when unset. It is never added to the redirect URL below.
            IDP_HINT_PARAM to idpHint,
            "client_secret" to oidcClientSecret?.expose(),
        )

        // 201, not 200. RFC 9126 §2.2 specifies Created, and this is the one
        // thing an implementation of this section gets wrong: a success
        // predicate written == 200 treats every successful push as a failure
        // while passing every other assertion. postOAuth2Form tests
        // isSuccessful, which admits both.
        val url = endpointUrl("pushed_authorization_request_endpoint", endpoint, params.tenantId)
        val wire = postOAuth2Form(url, form, "pushed authorization request failed")
        val requestUri = wire["request_uri"]?.jsonPrimitive?.contentOrNull
            ?: throw NetworkError("pushed authorization response carried no request_uri")

        // §26.2 rule 2: exactly two AUTHORIZATION parameters. The server
        // refuses to merge an inline authorization parameter with a
        // request_uri — an attacker supplies the inline value they want and
        // lets the pushed copy satisfy whichever check reads the other one —
        // so any query the discovered endpoint already carried is dropped
        // here rather than preserved.
        //
        // `tenant_id` is the one exception, and it is not an exception to
        // rule 2 so much as outside its subject. It is not an RFC 6749
        // authorization request parameter; it is the tenant-routing parameter
        // the server itself publishes on `authorization_endpoint` (contract
        // 1.42 `tenant_scoped()`), and the authorize handler documents it as
        // "read only when the request carries no authenticated principal —
        // ignored whenever a principal was resolved from a token". For a
        // browser arriving at the login hop with no session it is the ONLY
        // thing that resolves a tenant, and without it that browser gets a
        // 401 instead of a login page.
        //
        // It also has to be the SAME tenant the push used: `/oauth2/par` was
        // called with the resolved tenant just above, and the handle is
        // consumed with `consume(tenant_id, client_id, request_uri)`. A
        // redirect naming a different tenant looks up the handle in a store
        // that does not hold it. So the resolved value is carried through
        // here, not the published one, exactly as `endpointUrl` resolves it.
        securedEndpoint("authorization_endpoint", configuration.authorization_endpoint)
        val authorizationEndpoint = configuration.authorization_endpoint.toHttpUrlOrNull()
            ?: throw NetworkError(
                "discovery document authorization_endpoint is not a valid URL: " +
                    configuration.authorization_endpoint,
            )
        val authorizationUrl = authorizationEndpoint.newBuilder()
            .query(null)
            .addQueryParameter("tenant_id", resolveTenantId(params.tenantId))
            .addQueryParameter("client_id", clientId)
            .addQueryParameter("request_uri", requestUri)
            .build()
            .toString()

        return PushedAuthorizationRequest(
            url = authorizationUrl,
            requestUri = Sensitive.of(requestUri),
            expiresIn = wire["expires_in"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L,
            state = params.request.state,
            nonce = params.request.nonce,
            codeVerifier = params.request.codeVerifier,
        )
    }

    // -- 3. oidcExchange ------------------------------------------------------

    /**
     * `POST /oauth2/token` with `grant_type=authorization_code` (§12.1) —
     * exchange an authorization code for a token set, validating the returned
     * ID token in full before returning. [OidcExchangeParams.nonce] is
     * mandatory: this grant always requests the `openid` scope, so §12.4
     * rule 6 always applies.
     */
    suspend fun oidcExchange(params: OidcExchangeParams): OidcTokenSet {
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val form = buildForm(
            "grant_type" to "authorization_code",
            "code" to params.code,
            "code_verifier" to params.codeVerifier.expose(),
            "redirect_uri" to params.redirectUri,
            "client_id" to clientId,
            "client_secret" to oidcClientSecret?.expose(),
        )
        val json = postToken(configuration, form, params.tenantId)
        requireIdToken(json, params.nonce)
        val expectations = OidcIdToken.Expectations(
            issuer = configuration.issuer,
            clientId = clientId,
            nonce = params.nonce,
            hasNonce = true,
            clockSkewSec = clockSkewSec,
        )
        return toTokenSet(json, configuration, expectations)
    }

    // -- 4. oidcRefresh -------------------------------------------------------

    private val refreshFlight = SingleFlight<OidcTokenSet>()

    /**
     * Visible-for-testing seam; see [SingleFlight.afterPublishHook]. Never set
     * in production.
     */
    internal var afterRefreshPublishHook: (() -> Unit)?
        get() = refreshFlight.afterPublishHook
        set(value) {
            refreshFlight.afterPublishHook = value
        }

    /** Visible-for-testing: the refresh single-flight's occupied keys. */
    internal suspend fun refreshOccupiedKeys(): Set<Any> = refreshFlight.occupiedKeys()

    /**
     * `POST /oauth2/token` with `grant_type=refresh_token` (§12.1) — refresh
     * an [OidcTokenSet] under [refreshFlight]'s single-flight guard (§9),
     * keyed by a digest of the resolved tenant and the refresh token (callers presenting different
     * tokens are different bursts and never share an outcome; rule 6a–6d hold
     * per token): concurrent callers with the same token collapse into ONE HTTP request and all receive the
     * same result (or the same failure), with no retry loop on failure
     * (§9 rule 3). See [SingleFlight] for how §9 rule 6's four invariants are
     * met — in particular why cancelling one caller can never strand the rest
     * of the burst, which matters most here: `/oauth2/token` consumes a
     * single-use, rotating `refresh_token`, so a discarded outcome is an
     * unrecoverable session and a second wire call is an `invalid_grant`.
     *
     * A DISTINCT operation from `AxiamClient.refresh()`, which drives the
     * cookie/opaque-token session path at `POST /api/v1/auth/refresh` — the
     * two are never merged, aliased, or made to fall back to one another, and
     * (§9 rule 5) each owns its own guard instance because the two run on
     * different token namespaces.
     *
     * An `id_token` in the response is validated against §12.4 rules 1-5
     * and 7; rule 6 (nonce) is skipped, since OIDC Core §12.2 does not
     * require a nonce in a refresh-issued ID token.
     */
    suspend fun oidcRefresh(params: OidcRefreshParams): OidcTokenSet =
        // Resolve, validate and canonicalise the tenant ONCE, before the guard: an
        // invalid or unresolvable tenant is an immediate client-side AuthError (no
        // slot, no request), and the same value keys the flight and goes on the wire.
        resolveTenantId(params.tenantId).lowercase().let { tenant ->
            refreshFlight.run(key = refreshFlightKey(tenant, params.refreshToken.expose())) {
                doOidcRefresh(params, tenant)
            }
        }

    /**
     * The single-flight key: SHA-256 over the RESOLVED tenant UUID (explicit
     * argument or the client's default, so both spell the same key), a NUL
     * separator, and the refresh token. The raw single-use token is never a
     * map key and so can never reach a log or error through one; `scope` is
     * deliberately not part of it. Different tokens or tenants are different
     * bursts.
     */
    internal fun refreshFlightKey(tenantId: String, token: String): String =
        java.security.MessageDigest.getInstance("SHA-256")
            .digest("${tenantId.lowercase()}\u0000$token".toByteArray(Charsets.UTF_8))
            .joinToString("") { "%02x".format(it) }

    private suspend fun doOidcRefresh(params: OidcRefreshParams, tenantId: String): OidcTokenSet {
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val form = buildForm(
            "grant_type" to "refresh_token",
            "refresh_token" to params.refreshToken.expose(),
            "client_id" to clientId,
            "client_secret" to oidcClientSecret?.expose(),
            "scope" to params.scope,
        )
        val json = postToken(configuration, form, tenantId)
        // No nonce: rule 6 does not apply to a refresh-issued ID token.
        val expectations = OidcIdToken.Expectations(
            issuer = configuration.issuer,
            clientId = clientId,
            nonce = null,
            hasNonce = false,
            clockSkewSec = clockSkewSec,
        )
        return toTokenSet(json, configuration, expectations)
    }

    // -- 5. loginClientCredentials --------------------------------------------

    /**
     * `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) —
     * service-account machine-to-machine login. Requests no `openid` scope,
     * so the response carries no `id_token`.
     *
     * Note: this SDK does NOT implement the §12.1 "adopt the returned
     * `access_token` as this client's own bearer credential" allowance — it
     * is an explicit contract MAY, and this port skips it (matching the
     * Python reference port; CONTRACT.md §12 port addendum item 13).
     *
     * @throws AuthError client-side, no wire call, when no `oidcClientSecret`
     *   was configured — this grant cannot be performed by a public client.
     */
    suspend fun loginClientCredentials(params: LoginClientCredentialsParams): OidcTokenSet {
        ensureOpen()
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val secret = requireClientSecret("loginClientCredentials")
        val form = buildForm(
            "grant_type" to "client_credentials",
            "client_id" to clientId,
            "client_secret" to secret,
            "scope" to params.scope,
        )
        val json = postToken(configuration, form, params.tenantId)
        // No nonce: rule 6 does not apply to this grant.
        val expectations = OidcIdToken.Expectations(
            issuer = configuration.issuer,
            clientId = clientId,
            nonce = null,
            hasNonce = false,
            clockSkewSec = clockSkewSec,
        )
        return toTokenSet(json, configuration, expectations)
    }

    // -- 5b. loginWithProviderIdToken: §37 native sign-in (contract 1.65) ------

    /**
     * `POST /oauth2/token` with `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`
     * (CONTRACT.md §37) — exchange the ID token a provider's native SDK produced for the
     * client's ordinary token set.
     *
     * Posture, all normative in §37.2:
     *  - the form carries exactly `grant_type`, `client_id`, `provider`, `id_token`, `nonce`,
     *    `scope`/`resource` only when given, and the client's `client_secret` only when it has one;
     *    `tenant_id` is a query parameter;
     *  - the three inputs are checked for emptiness BEFORE any wire call (including discovery),
     *    and so is the tenant (§12.3 rule 4); nothing else about them is validated;
     *  - the raw nonce is sent byte for byte; no `openid` or other scope is added;
     *  - NEVER retried: the provider token is single-use across the deployment. Not through
     *    the §16 retry layer, not through the §9 refresh guard, and `invalid_grant` is neither
     *    refined nor parsed;
     *  - any failure is built from the RESPONSE only, so neither the ID token nor the raw nonce
     *    can reach an exception message; the SDK logs nothing and keeps neither value;
     *  - the result is NOT adopted as the client's own credential (the posture of
     *    [loginClientCredentials] and [deviceLogin] in this SDK).
     */
    suspend fun loginWithProviderIdToken(params: ProviderIdTokenLoginParams): OidcTokenSet {
        ensureOpen()
        // §37.2 rule 4, in this order, all before any wire call: client id, the three
        // inputs, the tenant. Messages name the argument and never quote it.
        val clientId = requireClientId()
        if (params.provider.isEmpty()) {
            throw ValidationError("loginWithProviderIdToken: provider must not be empty (CONTRACT.md §37.2 rule 4)")
        }
        val idToken = params.idToken.expose()
        if (idToken.isEmpty()) {
            throw ValidationError("loginWithProviderIdToken: idToken must not be empty (CONTRACT.md §37.2 rule 4)")
        }
        val nonce = params.nonce.expose()
        if (nonce.isEmpty()) {
            throw ValidationError("loginWithProviderIdToken: nonce must not be empty (CONTRACT.md §37.2 rule 4)")
        }
        val tenantId = resolveTenantId(params.tenantId)

        val configuration = configured(params.configuration)
        val form = buildForm(
            "grant_type" to PROVIDER_ID_TOKEN_GRANT_TYPE,
            "client_id" to clientId,
            "provider" to params.provider,
            "id_token" to idToken,
            "nonce" to nonce,
            "scope" to params.scopes?.takeIf { it.isNotEmpty() }?.joinToString(" "),
            "resource" to params.resource,
            "client_secret" to oidcClientSecret?.expose(),
        )
        val url = endpointUrl(
            "token_endpoint",
            preferredEndpoint(configuration, { it.token_endpoint }, configuration.token_endpoint)!!,
            tenantId,
        )
        // Sent at most once (§37.2 rule 10): a one-shot body keeps OkHttp from silently
        // replaying a request that was already written — the provider token is spent by then.
        val request = Request.Builder().url(url).post(OneShotBody(form)).build()
        val response = executeOAuth2Post(request)
        val json = response.use {
            if (!it.isSuccessful) throw mapProviderIdTokenError(it)
            parseJsonObject(it)
        }
        // §12.4 under the SAME rules as oidcExchange, with the RAW nonce as the expected nonce:
        // the AXIAM ID token carries the request's nonce as sent. When no `openid` was granted
        // there is no id_token and nothing to check.
        val expectations = OidcIdToken.Expectations(
            issuer = configuration.issuer,
            clientId = clientId,
            nonce = nonce,
            hasNonce = true,
            clockSkewSec = clockSkewSec,
        )
        return toTokenSet(json, configuration, expectations)
    }

    /**
     * §37.3: a well-formed `OAuth2ErrorResponse` is an [OAuthProtocolError] at ANY status
     * (a `500` with a body included); a response without one is [NetworkError] for a `5xx`
     * and falls through to [ErrorMapper] otherwise. Built from the response alone — the request
     * is never embedded — and `invalid_grant` is surfaced as received.
     */
    private fun mapProviderIdTokenError(response: Response): AxiamException {
        val mapped = ErrorMapper.fromOAuth2ResponseAtAnyStatus("provider ID token sign-in failed", response)
        if (mapped is OAuthProtocolError && response.code == 429) {
            mapped.retryAfter = ErrorMapper.retryAfterOf(response)
        }
        return mapped
    }

    /** §12.1 `idp_hint` rule 2: emptiness and 256 UTF-8 bytes, nothing else. Never quotes the value. */
    private fun checkIdpHint(hint: String) {
        if (hint.isEmpty()) {
            throw ValidationError("idpHint must not be empty; leave it null to send no hint (CONTRACT.md §12.1)")
        }
        if (hint.toByteArray(Charsets.UTF_8).size > MAX_IDP_HINT_BYTES) {
            throw ValidationError("idpHint must not exceed $MAX_IDP_HINT_BYTES bytes (CONTRACT.md §12.1)")
        }
    }

    // -- 6. introspect ---------------------------------------------------------

    /**
     * `POST /oauth2/introspect` (RFC 7662, §12.1) — ask the server whether a
     * token is active and, if so, for its metadata. Requires
     * confidential-client credentials (§12.1 note 4). A `401` here is a
     * CLIENT-CREDENTIAL failure surfaced as [OAuthProtocolError]; it never
     * touches [refreshFlight] or [io.axiam.sdk.internal.RefreshGuard] —
     * refreshing a session cannot fix a bad `client_secret` (§12.3 rule 3).
     */
    suspend fun introspect(params: IntrospectParams): IntrospectionResult {
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val secret = requireClientSecret("introspect")
        val form = buildForm(
            "token" to params.token.expose(),
            "client_id" to clientId,
            "client_secret" to secret,
            "token_type_hint" to params.tokenTypeHint,
        )
        val url = endpointUrl(
            "introspection_endpoint",
            preferredEndpoint(configuration, { it.introspection_endpoint }, configuration.introspection_endpoint)!!,
            params.tenantId,
        )
        val json = postOAuth2Form(url, form, "introspect request failed", read = true)
        return IntrospectionResult(
            active = json["active"]?.jsonPrimitive?.boolean ?: false,
            sub = json.strOrNull("sub"),
            clientId = json.strOrNull("client_id"),
            scope = json.strOrNull("scope"),
            tokenType = json.strOrNull("token_type"),
            exp = json.longOrNull("exp"),
            iat = json.longOrNull("iat"),
            cnf = json["cnf"]?.takeUnless { it is JsonNull }?.let {
                val members = it as? JsonObject ?: JsonObject(emptyMap())
                TokenConfirmation(members.strOrNull("x5t#S256"), members.strOrNull("jkt"))
            },
            aud = json.strOrNull("aud"),
            permissions = (json["permissions"] as? JsonArray)?.map { element ->
                val entry = element.jsonObject
                RptPermission(
                    resourceId = entry.str("resource_id"),
                    resourceScopes = (entry["resource_scopes"] as? JsonArray).orEmpty()
                        .map { it.jsonPrimitive.content },
                    exp = entry.long("exp"),
                )
            },
        )
    }

    // -- 7. revoke ---------------------------------------------------------------

    /**
     * `POST /oauth2/revoke` (RFC 7009, §12.1) — revoke an access or refresh
     * token. Per RFC 7009 the server answers `200` for unknown, expired, and
     * already-revoked tokens alike, so revocation is IDEMPOTENT: any `200` is
     * success and no error is raised for a token the server has never seen.
     * Only a `401` (client authentication failed) is mapped to
     * [OAuthProtocolError]; a `5xx` stays a [NetworkError] — returning `Unit`
     * does not make a server error "success" (CONTRACT.md §12 port addendum
     * item 20). A confidential client sends its secret; a public client, one
     * built without a secret, sends `client_id` alone. `introspect` still needs
     * a secret.
     */
    suspend fun revoke(params: RevokeParams) {
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val form = buildForm(
            "token" to params.token.expose(),
            "client_id" to clientId,
            // a public client sends client_id alone
            "client_secret" to oidcClientSecret?.expose(),
            "token_type_hint" to params.tokenTypeHint,
        )
        val url = endpointUrl(
            "revocation_endpoint",
            preferredEndpoint(configuration, { it.revocation_endpoint }, configuration.revocation_endpoint)!!,
            params.tenantId,
        )
        val request = Request.Builder().url(url).post(OneShotBody(form)).build()
        val response = executeOAuth2Post(request)
        response.use {
            if (!it.isSuccessful) throw mapOAuth2ErrorResponse(it, "revoke request failed")
        }
    }

    // -- 8. ssoStart ---------------------------------------------------------------

    /**
     * The JSON body shared by [ssoStart] and [ssoStartOauth2]: the tenant and
     * org forms resolved from the arguments or the client's construction
     * context (§5.1). Throws [AuthError] client-side, with no wire call, when
     * organization context cannot be resolved.
     */
    private fun ssoStartBody(
        operation: String,
        federationConfigId: String,
        redirectUri: String,
        paramTenantId: String?,
        paramTenantSlug: String?,
        paramOrgId: String?,
        paramOrgSlug: String?,
    ): JsonObject {
        val tenantIsUuid = UUID_RE.matches(configuredTenantId)
        val tenantId = paramTenantId ?: configuredTenantId.takeIf { tenantIsUuid }
        val tenantSlug = paramTenantSlug ?: configuredTenantId.takeUnless { tenantIsUuid }
        val orgId = paramOrgId ?: session.configuredOrgId()?.toString()
        val orgSlug = paramOrgSlug ?: session.configuredOrgSlug()

        if (orgId == null && orgSlug == null) {
            throw AuthError(
                "$operation requires organization context: pass orgId or orgSlug, or construct the " +
                    "client with one (CONTRACT.md §5.1).",
            )
        }

        return buildJsonObject {
            put("federation_config_id", federationConfigId)
            put("redirect_uri", redirectUri)
            if (tenantId != null) put("tenant_id", tenantId) else put("tenant_slug", tenantSlug)
            if (orgId != null) put("org_id", orgId) else put("org_slug", orgSlug)
        }
    }

    /**
     * `POST /api/v1/auth/federation/oidc/start` (§12.1) — step 1 of
     * first-time SSO against an UPSTREAM IdP. No JWT required.
     *
     * One tenant form ([SsoStartParams.tenantId] / [SsoStartParams.tenantSlug])
     * and one org form ([SsoStartParams.orgId] / [SsoStartParams.orgSlug])
     * must be resolvable, from the arguments or from the client's own
     * construction context (§5.1). Redirect the browser to the returned
     * `authorizeUrl` and round-trip `state` back into [ssoComplete] unmodified
     * — the server keeps the nonce to itself (§12.1 note 7).
     *
     * @throws AuthError client-side, no wire call, when organization context
     *   cannot be resolved. (Tenant context, by contrast, is always
     *   resolvable: [io.axiam.sdk.AxiamClient]'s builder requires a non-blank
     *   tenant identifier — CONTRACT.md §5 — which is either a UUID or a
     *   slug, so one of [SsoStartParams.tenantId] / [SsoStartParams.tenantSlug]
     *   always resolves.)
     */
    suspend fun ssoStart(params: SsoStartParams): SsoStartResult {
        ensureOpen()
        val body = ssoStartBody(
            "ssoStart", params.federationConfigId, params.redirectUri,
            params.tenantId, params.tenantSlug, params.orgId, params.orgSlug,
        )
        val response = postJsonAbsolute(baseUrl + SSO_START_PATH, body)
        response.use {
            // §12 port addendum item 12: the federation error body shape is
            // undocumented — fall through to the generic §2 status mapping,
            // never attempt to parse an OAuth2ErrorResponse here.
            if (it.code != 200) throw ErrorMapper.fromHttpStatus(it.code, "ssoStart request failed", it)
            val json = parseJsonObject(it)
            return SsoStartResult(
                authorizeUrl = json.str("authorize_url"),
                state = json.str("state"),
                expiresInSecs = json.long("expires_in_secs"),
            )
        }
    }

    // -- 9. ssoComplete ---------------------------------------------------------------

    /**
     * `POST /api/v1/auth/federation/oidc/callback` (§12.1) — step 2 of
     * upstream SSO: consumes the single-use `state`, provisions or links the
     * user, and establishes the session.
     *
     * The session arrives as `Set-Cookie`, NOT in the response body (§12.1
     * note 6). Because this request runs through the SAME shared
     * [httpClient] every other call in this SDK uses, the §4 cookie jar
     * captures it automatically — no separate absorption step is needed.
     *
     * §12.4 does not apply here: no ID token ever reaches the SDK on the
     * federation path.
     */
    suspend fun ssoComplete(params: SsoCompleteParams): SsoCompleteResult {
        ensureOpen()
        val body = buildJsonObject {
            put("state", params.state)
            put("code", params.code)
            params.callbackConfigId?.let { put("callback_config_id", it.toString()) }
            params.iss?.let { put("iss", it) }
        }
        // The response replaces the session only once it has been read in full (§9 rule 8).
        val signIn = session.beginSignIn()
        val response = postJsonAbsolute(baseUrl + SSO_CALLBACK_PATH, body, signIn)
        response.use {
            if (it.code != 200) throw ErrorMapper.fromHttpStatus(it.code, "ssoComplete request failed", it)
            val json = parseJsonObject(it)
            val result = SsoCompleteResult(
                userId = json.str("user_id"),
                sessionId = json.str("session_id"),
                expiresIn = json.long("expires_in"),
                redirectUri = json.str("redirect_uri"),
            )
            session.adopt(signIn) { onSessionEstablishedWithUnknownScope() }
            return result
        }
    }

    // -- 10-13. Public "Sign in with X" login providers (contract 1.38) ---------

    /**
     * `GET /api/v1/auth/federation/providers` (§12.1) — which "Sign in with X"
     * buttons to render for a workspace.
     *
     * The identifiers travel as QUERY parameters; this is a `GET` and sends no
     * body. The neighbouring start operations take the same four in a JSON
     * body, and the two are one copy-paste apart.
     *
     * **An empty list is a success.** An unknown organization, a known one
     * with nothing configured, and a request naming no workspace at all all
     * answer `200` with an empty `providers` array (§12.1 note 9). Every one
     * of them comes back as an ordinary result and nothing here synthesises a
     * not-found: the endpoint is deliberately shaped so it cannot be used to
     * enumerate organization or tenant slugs, and an SDK that reintroduced the
     * distinction would reintroduce the oracle. A caller learns it named the
     * workspace wrongly at the start operations, where every failure is a
     * uniform `401`.
     *
     * For the same reason this is the one federation operation that does NOT
     * throw client-side when no workspace resolves.
     */
    suspend fun ssoProviders(params: SsoProvidersParams): FederationProviderList {
        ensureOpen()
        val tenantIsUuid = UUID_RE.matches(configuredTenantId)
        val tenantId = params.tenantId ?: configuredTenantId.takeIf { tenantIsUuid }
        val tenantSlug = params.tenantSlug ?: configuredTenantId.takeUnless { tenantIsUuid }
        val orgId = params.orgId ?: session.configuredOrgId()?.toString()
        val orgSlug = params.orgSlug ?: session.configuredOrgSlug()

        val url = (baseUrl + SSO_PROVIDERS_PATH).toHttpUrlOrNull()
            ?.newBuilder()
            ?.apply {
                if (orgId != null) addQueryParameter("org_id", orgId)
                else if (orgSlug != null) addQueryParameter("org_slug", orgSlug)
                if (tenantId != null) addQueryParameter("tenant_id", tenantId)
                else if (tenantSlug != null) addQueryParameter("tenant_slug", tenantSlug)
            }
            ?.build()
            ?: throw NetworkError("ssoProviders: the client base URL is not a valid HTTP URL")

        val response = executeRequest(Request.Builder().url(url).get().build())
        response.use {
            if (it.code != 200) throw ErrorMapper.fromHttpStatus(it.code, "ssoProviders request failed", it)
            val json = parseJsonObject(it)
            val providers = (json["providers"] as? JsonArray).orEmpty().map { element ->
                val provider = element.jsonObject
                FederationProvider(
                    id = provider.str("id"),
                    providerKind = provider.str("provider_kind"),
                    displayName = provider.str("display_name"),
                    protocol = provider.str("protocol"),
                    hasBundledMark = provider.boolOrFalse("has_bundled_mark"),
                    inherited = provider.boolOrFalse("inherited"),
                    buttonIcon = provider.strOrNull("button_icon"),
                )
            }
            return FederationProviderList(providers)
        }
    }

    /**
     * `POST /api/v1/auth/federation/oauth2/start` (§12.1) — step 1 of a login
     * through a PLAIN-OAUTH2 upstream (GitHub, Facebook, `generic_oauth2`).
     *
     * Call this, rather than [ssoStart], exactly when the provider's
     * `protocol` is [PROTOCOL_OAUTH2] (§12.1 note 10). The server refuses a
     * mismatch with `400` rather than accepting it silently, so a client that
     * assumes OIDC fails on every GitHub button.
     *
     * PKCE is mandatory on this path and is generated and stored SERVER-SIDE;
     * nothing about it appears in the request or the response (§12.1 note 11).
     *
     * A `400` here can mean the `redirectUri` is not on an origin the
     * deployment accepts (§12.1 rule 12a). §2's `400` row makes that a
     * [NetworkError] — this taxonomy's configuration/programming-error member,
     * as distinct from the [AuthError] a `401` gets. It is not retried.
     */
    suspend fun ssoStartOauth2(params: SsoStartOauth2Params): SsoStartResult {
        ensureOpen()
        val body = ssoStartBody(
            "ssoStartOauth2", params.federationConfigId, params.redirectUri,
            params.tenantId, params.tenantSlug, params.orgId, params.orgSlug,
        )
        val response = postJsonAbsolute(baseUrl + SSO_OAUTH2_START_PATH, body)
        response.use {
            // The federation endpoints document no error schema — fall through
            // to the generic §2 status mapping, never an OAuth2ErrorResponse
            // parse, which §12.3 rule 3 scopes to /oauth2/*.
            if (it.code != 200) {
                throw ErrorMapper.fromHttpStatus(it.code, "ssoStartOauth2 request failed", it)
            }
            val json = parseJsonObject(it)
            return SsoStartResult(
                authorizeUrl = json.str("authorize_url"),
                state = json.str("state"),
                expiresInSecs = json.long("expires_in_secs"),
            )
        }
    }

    /**
     * `POST /api/v1/auth/federation/oauth2/callback` (§12.1) — step 2 of a
     * plain-OAuth2 login.
     *
     * The session arrives as `Set-Cookie` (§12.1 note 6) and, because this
     * request runs through the SAME shared [httpClient] every other call uses,
     * the §4 cookie jar captures it automatically.
     *
     * §12.4 does not apply: an `OAuth2` provider issues no ID token, so there
     * is nothing to validate — the server authenticated the user by calling a
     * configured userinfo endpoint with the access token it had just received
     * (§12.1 note 11).
     */
    suspend fun ssoCompleteOauth2(params: SsoCompleteOauth2Params): SsoCompleteResult {
        val body = buildJsonObject {
            put("state", params.state)
            put("code", params.code)
            params.callbackConfigId?.let { put("callback_config_id", it.toString()) }
            params.iss?.let { put("iss", it) }
        }
        return completeFederationSession(SSO_OAUTH2_CALLBACK_PATH, body, "ssoCompleteOauth2")
    }

    /**
     * `POST /api/v1/auth/federation/handoff` (§12.1) — redeem the single-use
     * code the SAML and Apple flows deliver.
     *
     * Those two protocols return CROSS-SITE, so the server cannot set
     * `SameSite=Strict` session cookies on that response. It instead redirects
     * the browser to the SPA's callback URL with a [HANDOFF_QUERY_PARAM] query
     * parameter; this call posts that code back same-origin, and THIS response
     * is the one that carries the cookies (§12.1 note 12).
     *
     * **The code is gone either way.** It is valid for
     * [HANDOFF_CODE_TTL_SECONDS] seconds and redeemable ONCE. Redeem it from
     * the same origin, immediately, and never retry a failed redemption: a
     * `401` is terminal, and this makes exactly one wire call so that it
     * cannot become a retry by accident. Unknown, expired and already-redeemed
     * all answer the same `401`, deliberately.
     */
    suspend fun ssoCompleteHandoff(params: SsoCompleteHandoffParams): SsoCompleteResult {
        val body = buildJsonObject { put("code", params.code) }
        return completeFederationSession(SSO_HANDOFF_PATH, body, "ssoCompleteHandoff")
    }

    /**
     * The shared body of the two session-establishing federation POSTs: one
     * wire call, the §2 status mapping on anything but `200`, and the §4
     * cookie jar absorbing the session because the request went through the
     * shared [httpClient].
     */
    private suspend fun completeFederationSession(
        path: String,
        body: JsonObject,
        operation: String,
    ): SsoCompleteResult {
        ensureOpen()
        // The response replaces the session only once it has been read in full (§9 rule 8).
        val signIn = session.beginSignIn()
        val response = postJsonAbsolute(baseUrl + path, body, signIn)
        response.use {
            if (it.code != 200) throw ErrorMapper.fromHttpStatus(it.code, "$operation request failed", it)
            val json = parseJsonObject(it)
            val result = SsoCompleteResult(
                userId = json.str("user_id"),
                sessionId = json.str("session_id"),
                expiresIn = json.long("expires_in"),
                redirectUri = json.str("redirect_uri"),
            )
            session.adopt(signIn) { onSessionEstablishedWithUnknownScope() }
            return result
        }
    }

    // -- shared wire mechanics -------------------------------------------------

    // -- §14 Device Authorization Grant (RFC 8628) -------------------------

    /**
     * `POST /oauth2/device_authorization` (§14.1) — start the grant and obtain
     * the code pair.
     *
     * **Client authentication (contract 1.62, §14.1 rules 1–2).** A **public**
     * client — one built with no `oidcClientSecret` and no client certificate,
     * the usual device — sends `client_id` and **no** credential, and is never
     * refused here for having none. A client built with a secret sends it as
     * `client_secret` **in the form body**, exactly as it does at the token
     * endpoint (§12.1 rule 3), and **never** as `Authorization: Basic`, even
     * when the client is registered `client_secret_basic`: the server accepts
     * either form, and the SDK's choice is the body. A client built with a §6.1
     * client certificate presents it on the connection (and, as at every other
     * token request, uses the `mtls_endpoint_aliases` host when one is
     * published). A credential is sent **only** when the caller configured one:
     * none is borrowed from elsewhere, and none is invented. No session
     * credential rides on the request either (no `Authorization` header, no
     * cookie), so the one credential that reaches the server is the client's.
     *
     * This SDK has no `private_key_jwt` client role (§21.8 is optional), so no
     * `client_assertion` is ever sent.
     *
     * @throws AuthError when the discovery document advertises no
     *   `device_authorization_endpoint`. The URL is never built by
     *   concatenation onto the issuer: that works against AXIAM and breaks
     *   against every other OP the same code is pointed at.
     * @throws io.axiam.sdk.errors.OAuthProtocolError `invalid_client` on a `401`
     *   (an unknown client, a failed or missing credential, a credential sent
     *   by a public client): never retried, never refreshed (§14.2 rule 5). At
     *   this endpoint a client that does not hold the grant is `400
     *   unauthorized_client`.
     */
    suspend fun deviceAuthorize(params: DeviceAuthorizeParams): DeviceAuthorization {
        val configuration = configured(params.configuration)
        val endpoint = preferredEndpoint(
            configuration,
            { it.device_authorization_endpoint },
            configuration.device_authorization_endpoint,
        )
            ?: throw AuthError(
                "the authorization server's discovery document advertises no " +
                    "device_authorization_endpoint: this server does not support the device " +
                    "grant (CONTRACT.md §14.1)",
            )

        val form = buildForm(
            "client_id" to requireClientId(),
            "scope" to params.scope,
            // §14.1 rule 2: the configured credential, in the form body — never
            // `Authorization: Basic` (§12.1 rule 3 stands). Null for a public client.
            "client_secret" to oidcClientSecret?.expose(),
        )
        val url = endpointUrl("device_authorization_endpoint", endpoint, params.tenantId)
        val json = postOAuth2Form(url, form, "device authorization request failed", withoutSession = true)

        val interval = json.intOrNull("interval")
        return DeviceAuthorization(
            deviceCode = Sensitive.of(json.str("device_code")),
            userCode = json.str("user_code"),
            verificationUri = json.str("verification_uri"),
            verificationUriComplete = json.strOrNull("verification_uri_complete"),
            expiresIn = json.str("expires_in").toInt(),
            // §14.2 rule 2: the interval comes from the response; only its
            // absence falls back to the RFC default. A server-sent 0 is treated
            // as absent — polling with no delay is never what the server meant.
            interval = if (interval != null && interval > 0) interval else DEFAULT_POLL_INTERVAL_SECONDS,
        )
    }

    /**
     * `POST /oauth2/token` with the device-code grant (§14.1) — **one** poll
     * attempt.
     *
     * The raw single call, so an application driving its own loop (a UI
     * rendering a countdown, say) can. All five RFC 8628 §3.5 answers surface
     * as [OAuthProtocolError] — `authorization_pending` and `slow_down`
     * included — so a hand-rolled loop sees exactly what [deviceLogin] sees.
     * Most callers want [deviceLogin].
     *
     * **Client authentication (contract 1.62, §14.1 rules 2–4).** The poll names
     * its client — `client_id` goes on **every** poll — and a client configured
     * with a secret sends it as `client_secret` in the form body, by the same
     * rules as [deviceAuthorize]: never `Authorization: Basic`, no credential for
     * a public client, the §6.1 certificate on the connection for an mTLS client.
     * A `401 invalid_client` (an unknown client, a failed or missing credential,
     * a client that no longer holds the grant, or a bound client's missing proof
     * or certificate) is an [io.axiam.sdk.errors.OAuthProtocolError] with that
     * `error`: terminal, never retried, and it never enters the §9 refresh guard
     * (§14.2 rule 5).
     *
     * **DPoP (§14.2 rule 8).** This SDK verifies DPoP proofs but does not generate
     * them, so it cannot drive a client registered for DPoP-bound tokens: such a
     * client's poll is refused `401 invalid_client`, and that refusal surfaces as
     * above. A client registered for mTLS-bound tokens works: the certificate
     * accompanies each poll.
     */
    suspend fun devicePoll(params: DevicePollParams): OidcTokenSet =
        devicePoll(params, null, null, session.sessionGeneration())

    /**
     * A device or CIBA poll belongs to the session in effect when it started, or to "no
     * session": a sign-in, logout or close since then abandons it, and nothing more is sent.
     */
    private fun requirePollSession(askedUnder: Long) {
        if (session.sessionGeneration() != askedUnder) {
            throw AuthError("the session changed (login, logout or close) while polling; the poll is abandoned")
        }
    }

    /**
     * [devicePoll] inside `deviceLogin`'s loop (C164-36): a §16 retry whose wait would end at or
     * past [deadline] on [clock] is not made, so nothing is sent after the `expires_in` deadline
     * (§14.2 rule 4); the failure is surfaced and the loop's next check raises `expired_token`.
     * A bare `devicePoll` has no deadline and keeps the plain §16 behaviour.
     */
    private suspend fun devicePoll(
        params: DevicePollParams,
        deadline: java.time.Instant?,
        clock: CibaClock?,
        askedUnder: Long,
    ): OidcTokenSet {
        val configuration = configured(params.configuration)
        val clientId = requireClientId()
        val form = buildForm(
            "grant_type" to DEVICE_CODE_GRANT_TYPE,
            "device_code" to params.deviceCode.expose(),
            "client_id" to clientId,
            "client_secret" to oidcClientSecret?.expose(),
        )
        // §14.2 rule 6 / §16.2 (C164-25): a 5xx or a transport failure is retried under §16
        // INSIDE this poll (the budget is per poll attempt, the same runner `cibaPoll` uses),
        // never a 429 (an OAuthProtocolError here, the loop's wait) nor any other 4xx. The 200 is
        // parsed outside the retry.
        val trace = PollTrace()
        val json = io.axiam.sdk.internal.Retry.withRetry(
            operation = "devicePoll",
            enabled = retryEnabled,
            telemetry = telemetry,
            random = jitter,
            retryable = { trace.lastStatus.let { it == null || it >= 500 } },
            mayWait = { wait ->
                deadline == null || clock!!.now().plusMillis(wait.inWholeMilliseconds).isBefore(deadline)
            },
            // The in-poll waits sleep on the injected clock inside the loop (C164-48).
            sleep = { wait -> if (clock != null) clock.sleep(java.time.Duration.ofMillis(wait.inWholeMilliseconds)) else delay(wait) },
        ) { _ ->
            ensureOpen()
            requirePollSession(askedUnder)
            trace.lastStatus = null
            postToken(configuration, form, params.tenantId, withoutSession = true, devicePoll = true, trace = trace)
        }
        requirePollSession(askedUnder)
        // No nonce: the device grant has no authorization request to carry one.
        val expectations = OidcIdToken.Expectations(
            issuer = configuration.issuer,
            clientId = clientId,
            nonce = null,
            hasNonce = false,
            clockSkewSec = clockSkewSec,
        )
        return toTokenSet(json, configuration, expectations)
    }

    /**
     * The composed §14.3 helper: start the grant, hand the caller the user
     * code, poll to completion.
     *
     * [DeviceLoginParams.onUserCode] is a `suspend` function and is **awaited
     * before the first poll** — §14.3 rule 2 requires the caller to have had
     * the chance to display the code before polling begins, and a device
     * rendering a QR code may need to await a paint. The SDK never prints it.
     *
     * Per §14.3 rule 4 (contract 1.7 errata) the token set is **returned**;
     * this SDK does not adopt it, matching its `loginClientCredentials`
     * posture.
     *
     * Polling follows §14.2: the interval comes from the response; `slow_down`
     * adds 5 s **permanently**; `authorization_pending` loops; `access_denied`
     * and `expired_token` raise distinct errors; polling stops at `expiresIn`
     * even if the server has not yet said `expired_token`. A 5xx or transport
     * failure mid-poll is **not** terminal (rule 6) — a server restart must not
     * lose a grant the user has already approved.
     *
     * A `429 rate_limit_exceeded` on a poll is waited out (rule 9, contract 1.64):
     * `Retry-After` is a minimum, the wait counts as one interval, and the
     * interval is not raised for it.
     *
     * The inter-poll wait is `delay`, so cancelling the calling coroutine
     * cancels the login promptly rather than after the current interval.
     */
    suspend fun deviceLogin(params: DeviceLoginParams): OidcTokenSet {
        ensureOpen()
        val askedUnder = session.sessionGeneration()
        val configuration = configured(params.configuration)
        requirePollSession(askedUnder)
        val authorization = deviceAuthorize(
            DeviceAuthorizeParams(
                scope = params.scope,
                tenantId = params.tenantId,
                configuration = configuration,
            ),
        )

        val clock = params.clock
        // §14.2 rule 4 (C164-05, C164-28): the deadline is an instant on the clock, taken when the
        // authorization arrives and BEFORE the user-code callback, so the callback's time, request
        // time and slow answers all count against it.
        val deadline = clock.now().plusSeconds(authorization.expiresIn.toLong())

        // §14.3 rule 2 — before any polling.
        params.onUserCode(authorization)

        var intervalSeconds = authorization.interval
        // §14.2 rule 9 (contract 1.64): after a `429`, the wait that stands in for the next
        // interval — at least the Retry-After, never less than the interval itself.
        var rateLimitedWaitSeconds: Long? = null

        while (true) {
            val waitSeconds = rateLimitedWaitSeconds ?: intervalSeconds.toLong()
            rateLimitedWaitSeconds = null
            // §14.2 rule 4: the deadline is authoritative. Checking before
            // waiting keeps the SDK from issuing a request that can only be
            // refused, and reports it under the same `expired_token` code the
            // server would have used — so a caller's branch does not care which
            // side noticed first. A Retry-After past the deadline is capped by
            // the same rule, at once (§14.6, contract 1.64).
            if (!clock.now().plusSeconds(waitSeconds).isBefore(deadline)) {
                throw OAuthProtocolError(
                    error = "expired_token",
                    errorDescription = "the device authorization expired before the user " +
                        "completed it (client-side deadline from expires_in; " +
                        "CONTRACT.md §14.2 rule 4)",
                )
            }
            clock.sleep(java.time.Duration.ofSeconds(waitSeconds))
            ensureOpen()
            requirePollSession(askedUnder)

            try {
                return devicePoll(
                    DevicePollParams(
                        deviceCode = authorization.deviceCode,
                        tenantId = params.tenantId,
                        configuration = configuration,
                    ),
                    deadline,
                    clock,
                    askedUnder,
                )
            } catch (e: OAuthProtocolError) {
                when (e.error) {
                    "authorization_pending" -> continue
                    // §14.2 rule 1: cumulative, never reset.
                    "slow_down" -> {
                        intervalSeconds += SLOW_DOWN_INCREMENT_SECONDS
                        continue
                    }
                    // §14.2 rule 9 (contract 1.64): not terminal. Wait the Retry-After out as
                    // a minimum, count it as one interval, leave the interval alone.
                    "rate_limit_exceeded" -> {
                        val retryAfterSeconds = e.retryAfter?.let { ceilSeconds(it) } ?: 0L
                        rateLimitedWaitSeconds = maxOf(intervalSeconds.toLong(), retryAfterSeconds)
                        continue
                    }
                    // expired_token / access_denied / invalid_grant — terminal.
                    else -> throw e
                }
            } catch (e: NetworkError) {
                // §14.2 rule 6: transport and 5xx failures are not among the
                // five protocol answers and are not terminal. A 5xx's Retry-After that outlived the
                // in-poll retry stays the floor of the next wait, as for a 429 (C164-48).
                e.retryAfter?.let { rateLimitedWaitSeconds = maxOf(intervalSeconds.toLong(), ceilSeconds(it)) }
                continue
            }
        }
    }

    private fun ceilSeconds(d: kotlin.time.Duration): Long =
        (d.inWholeMilliseconds + 999L) / 1000L

    // -- §33 CIBA -------------------------------------------------------------


    /**
     * The client's credential for a CIBA call (§33.1): `client_secret_post`,
     * or the §6.1 client certificate the transport presents
     * (`tls_client_auth`, which sends `client_id` only). A CIBA client is never
     * public, so neither is a local [AuthError] — no anonymous request is sent.
     */
    private fun cibaClientAuth(operation: String): Pair<String, String?> {
        val clientId = requireClientId()
        val secret = oidcClientSecret?.expose()
        if (secret == null && !presentsClientCertificate) {
            throw AuthError(
                "$operation requires client authentication: a CIBA client is never public — build " +
                    "the client with oidcClientSecret(...) or a §6.1 client certificate " +
                    "(CONTRACT.md §33.1)",
            )
        }
        return clientId to secret
    }

    /** See [io.axiam.sdk.AxiamClient.cibaInitiate]. */
    suspend fun cibaInitiate(params: CibaInitiateParams): CibaInitiateResponse {
        val (clientId, secret) = cibaClientAuth("cibaInitiate")
        val delivery = params.delivery
        if (delivery is CibaDelivery.Ping && delivery.clientNotificationToken.expose().isEmpty()) {
            throw io.axiam.sdk.errors.ValidationError(
                "cibaInitiate: a ping-mode request needs a non-empty client_notification_token — " +
                    "without one AXIAM has nothing to ping with (CONTRACT.md §33.2)",
            )
        }
        val configuration = configured(params.configuration)
        val endpoint = preferredEndpoint(
            configuration,
            { it.backchannel_authentication_endpoint },
            configuration.backchannel_authentication_endpoint,
        ) ?: throw AuthError(
            "the authorization server's discovery document advertises no " +
                "backchannel_authentication_endpoint: this server does not support CIBA " +
                "(CONTRACT.md §33.1)",
        )
        val url = endpointUrl("backchannel_authentication_endpoint", endpoint, params.tenantId)

        val form = FormBody.Builder().add("client_id", clientId)
        secret?.let { form.add("client_secret", it) }
        val signer = params.signer
        if (signer != null) {
            val members = LinkedHashMap<String, Any>()
            for ((name, value) in cibaMembers(params)) {
                // A number inside the JWT (CIBA Core §7.1), a string on the form.
                members[name] = if (name == "requested_expiry") params.requestedExpiry!! else value
            }
            form.add("request", signer.sign(clientId, configuration.issuer, members).expose())
        } else {
            for ((name, value) in cibaMembers(params)) form.add(name, value)
        }

        val request = Request.Builder().url(url).post(OneShotBody(form.build())).build()
        // §33.7 rule 1: never retried — not by §16, not by OkHttp (a one-shot body is not replayed).
        // §12.1 rule 3: on the no-redirect transport — a 3xx is a NetworkError, never followed.
        val response = executeOAuth2Post(request)
        val json = response.use {
            if (!it.isSuccessful) {
                throw ErrorMapper.fromOAuth2ResponseAtAnyStatus("cibaInitiate request failed", it)
            }
            parseJsonObject(it)
        }
        val authReqId = (json["auth_req_id"] as? JsonPrimitive)?.takeIf { it.isString }?.content
            ?: throw NetworkError("cibaInitiate: the response carries no auth_req_id")
        val expiresIn = (json["expires_in"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()
            ?: throw NetworkError("cibaInitiate: the response carries no numeric expires_in")
        val interval = (json["interval"] as? JsonPrimitive)?.takeIf { !it.isString }?.content?.toLongOrNull()
        return CibaInitiateResponse(
            authReqId = Sensitive.of(authReqId),
            expiresIn = expiresIn,
            // §33.7 rule 2: an absent (or zero) interval is 5 s, never faster.
            interval = if (interval != null && interval > 0) interval else DEFAULT_CIBA_INTERVAL_SECONDS,
            receivedAt = java.time.Instant.now(),
        )
    }

    /** The plain form's authentication-request members, exactly those set (§33.2). */
    private fun cibaMembers(params: CibaInitiateParams): List<Pair<String, String>> = buildList {
        add("scope" to params.scope)
        when (val hint = params.hint) {
            is CibaUserHint.LoginHint -> add("login_hint" to hint.value)
            is CibaUserHint.IdTokenHint -> add("id_token_hint" to hint.value)
        }
        params.bindingMessage?.let { add("binding_message" to it) }
        params.requestedExpiry?.let { add("requested_expiry" to it.toString()) }
        params.acrValues?.let { add("acr_values" to it) }
        params.resource?.let { add("resource" to it) }
        (params.delivery as? CibaDelivery.Ping)?.let {
            add("client_notification_token" to it.clientNotificationToken.expose())
        }
    }

    /** See [io.axiam.sdk.AxiamClient.cibaPoll]. */
    suspend fun cibaPoll(params: CibaPollParams): OidcTokenSet = cibaPollTracked(params, PollTrace())

    /** What the last attempt of a `cibaPoll` saw — `cibaAwait` classifies a failure by it. */
    private class PollTrace {
        /** The final attempt's HTTP status; `null` for a transport failure. */
        var lastStatus: Int? = null
    }

    private suspend fun cibaPollTracked(
        params: CibaPollParams,
        trace: PollTrace,
        deadline: java.time.Instant? = null,
        clock: CibaClock? = null,
        askedUnder: Long = session.sessionGeneration(),
    ): OidcTokenSet {
        val (clientId, secret) = cibaClientAuth("cibaPoll")
        val configuration = configured(params.configuration)
        val url = endpointUrl(
            "token_endpoint",
            preferredEndpoint(configuration, { it.token_endpoint }, configuration.token_endpoint)!!,
            params.tenantId,
        )
        val form = OneShotBody(
            buildForm(
                "grant_type" to CIBA_GRANT_TYPE,
                "auth_req_id" to params.authReqId.expose(),
                "client_id" to clientId,
                "client_secret" to secret,
            ),
        )
        val json = io.axiam.sdk.internal.Retry.withRetry(
            operation = "cibaPoll",
            enabled = retryEnabled,
            telemetry = telemetry,
            random = jitter,
            // §34.2 P10 (C164-43): a §16 retry inside the poll as `cibaAwait` calls it never waits
            // past the deadline; nothing is sent after it. The wait sleeps on the injected clock.
            mayWait = { wait -> deadline == null || clock!!.now().plusMillis(wait.inWholeMilliseconds).isBefore(deadline) },
            sleep = { wait -> if (clock != null) clock.sleep(java.time.Duration.ofMillis(wait.inWholeMilliseconds)) else delay(wait) },
            // §33.7 rule 5: transport failures, 5xx, 408 and a bodiless 429 are
            // retried; a protocol answer (an OAuthProtocolError, which is not a
            // NetworkError) and any other 4xx are decisive. A 5xx is a
            // NetworkError whatever its body (below).
            retryable = { trace.lastStatus.let { it == null || io.axiam.sdk.internal.Retry.isRetryableStatus(it) } },
        ) { _ ->
            ensureOpen()
            requirePollSession(askedUnder)
            trace.lastStatus = null
            val request = Request.Builder().url(url).post(form).build()
            val response = executeOAuth2Post(request, trace)
            response.use {
                trace.lastStatus = it.code
                if (it.code >= 500) {
                    // §33.4 / §33.7 rule 5 (contract 1.59, §34.2 P8): on ciba_poll a
                    // 5xx is transient WHATEVER its body — AXIAM's own token
                    // endpoint answers `500 {"error":"server_error"}`, and a
                    // `503 {"error":"temporarily_unavailable"}` is the same kind of
                    // answer. Mapped by status, so §16 retries it and cibaAwait
                    // never ends on it; rule 5 prevails over the any-status
                    // OAuthProtocolError dispatch for this operation only.
                    throw ErrorMapper.fromHttpStatus(it.code, "cibaPoll request failed", it)
                }
                if (!it.isSuccessful) {
                    throw ErrorMapper.fromOAuth2ResponseAtAnyStatus("cibaPoll request failed", it)
                }
                // §33.7 rule 7: the 200 is consumed before anything else.
                parseJsonObject(it)
            }
        }
        requirePollSession(askedUnder)
        // No nonce: a CIBA request carries none.
        val expectations = OidcIdToken.Expectations(
            issuer = configuration.issuer,
            clientId = clientId,
            nonce = null,
            hasNonce = false,
            clockSkewSec = clockSkewSec,
        )
        return toTokenSet(json, configuration, expectations)
    }

    /** See [io.axiam.sdk.AxiamClient.cibaAwait]. */
    suspend fun cibaAwait(initiated: CibaInitiateResponse, params: CibaAwaitParams): OidcTokenSet {
        val askedUnder = session.sessionGeneration()
        val clock = params.clock
        val configuration = configured(params.configuration)
        val deadline = initiated.receivedAt.plusSeconds(initiated.expiresIn)
        var interval = if (initiated.interval > 0) initiated.interval else DEFAULT_CIBA_INTERVAL_SECONDS
        while (true) {
            val wait = java.time.Duration.ofSeconds(interval)
            // §33.7 rule 4: the deadline is authoritative. Checking before
            // waiting keeps the SDK from issuing a request that can only be
            // refused, and reports it under the code the server would use.
            if (!clock.now().plus(wait).isBefore(deadline)) {
                throw OAuthProtocolError(
                    error = "expired_token",
                    errorDescription = "the CIBA request expired before it was decided (client-side " +
                        "deadline from expires_in; CONTRACT.md §33.7 rule 4)",
                )
            }
            clock.sleep(wait)
            ensureOpen()
            requirePollSession(askedUnder)
            val trace = PollTrace()
            try {
                return cibaPollTracked(
                    CibaPollParams(initiated.authReqId, params.tenantId, configuration),
                    trace,
                    deadline,
                    clock,
                    askedUnder,
                )
            } catch (e: OAuthProtocolError) {
                when (e.error) {
                    "authorization_pending" -> continue
                    // §33.7 rule 3: cumulative, never reset.
                    "slow_down" -> interval += CIBA_SLOW_DOWN_INCREMENT_SECONDS
                    // §33.3 rule 13: never terminal for a poll; counts as one interval.
                    "rate_limit_exceeded" -> continue
                    // access_denied, expired_token, invalid_grant, a refused call, an unknown code.
                    else -> throw e
                }
            } catch (e: NetworkError) {
                // §33.7 rule 5: a transport failure, 5xx, 408 or 429 that outlived
                // §16 is not terminal. Any other status is the answer.
                val status = trace.lastStatus
                if (status == null || io.axiam.sdk.internal.Retry.isRetryableStatus(status)) continue
                throw e
            }
        }
    }

    // -- §15 Token Exchange (RFC 8693) -------------------------------------

    /**
     * `POST /oauth2/token` with the RFC 8693 grant (§15.1) — exchange a token
     * for a **narrower** one.
     *
     * The exchanging client authenticates (`client_secret_post`): unlike §14's
     * device, this is a confidential service, so a client with no secret fails
     * here client-side, with no wire call.
     *
     * What this method deliberately does **not** do:
     *
     * - **No default `actorToken`** (§15.2 rule 1). Leaving it `null` asks for
     *   *impersonation*; the SDK will not quietly reuse the client's own
     *   session token as the actor and turn that into a delegation.
     * - **No actor token of its own** (rule 9, contract 1.60). The server accepts
     *   only an `actorToken` issued to the exchanging client, so the usual one is
     *   this same client's `client_credentials` token
     *   (`loginClientCredentials().accessToken`); the caller obtains and passes it.
     *   One issued to another client answers `400 invalid_request` (`actor_token
     *   was not issued to the exchanging client`), which surfaces unchanged — not
     *   retried, not rewritten into an impersonation, not repaired by substitution.
     * - **No retry or downgrade on `unauthorized_client`** (rule 2) — a
     *   registration fact an operator must fix.
     * - **No auto-narrowing on `invalid_scope`** (rule 3). The server refuses
     *   instead of silently narrowing precisely so the caller finds out here.
     * - **No adoption** (rule 5). The returned token is handed onward in one
     *   outbound call.
     *
     * A cross-tenant subject token answers `invalid_grant`, identically to an
     * expired one. The SDK does not try to tell them apart (§15.3): the server
     * collapses them because distinguishing them is a tenant-enumeration signal.
     */
    suspend fun tokenExchange(params: TokenExchangeParams): ExchangedToken {
        val configuration = configured(params.configuration)
        val form = buildForm(
            "grant_type" to TOKEN_EXCHANGE_GRANT_TYPE,
            "subject_token" to params.subjectToken.expose(),
            // Whatever the caller named, verbatim. The subject token is NEVER
            // decoded to pick this (§15.7): which kind of token the caller
            // holds is the caller's to know, and a guess here is the
            // difference between a request that is refused and one that is
            // silently reinterpreted.
            "subject_token_type" to params.subjectTokenType,
            "actor_token" to params.actorToken?.expose(),
            // Sent exactly when `actor_token` is: RFC 8693 §2.1 requires the
            // pair, and the type alone is a malformed request. `buildForm`
            // drops a null value, so this stays paired without a branch.
            "actor_token_type" to params.actorToken?.let { ACCESS_TOKEN_TYPE },
            "scope" to params.scopes?.takeIf { it.isNotEmpty() }?.joinToString(" "),
            "audience" to params.audience,
            "resource" to params.resource,
            "axiam_client_ip" to params.clientIp,
            "client_id" to requireClientId(),
            "client_secret" to requireClientSecret("tokenExchange"),
        )
        val url = endpointUrl(
            "token_endpoint",
            preferredEndpoint(configuration, { it.token_endpoint }, configuration.token_endpoint)!!,
            params.tenantId,
        )
        val json = postOAuth2Form(url, form, "token exchange request failed")

        return ExchangedToken(
            accessToken = Sensitive.of(json.str("access_token")),
            issuedTokenType = json.str("issued_token_type"),
            tokenType = json.str("token_type"),
            expiresIn = json.long("expires_in"),
            scope = json.strOrNull("scope"),
        )
    }

    // -- §20 UMA 2.0 — Protection API and ticket grant ---------------------

    /**
     * `POST /uma2/rreg/resource_set` — register a resource set (§20.1).
     *
     * The [pat] is an explicit parameter, not this client's session. A
     * Protection API Token must be a **client-credentials** token, because a
     * ticket binds to the `client_id` that minted it — and this client's
     * session is usually a *user* session, which names no client to bind to
     * (§20.2 rule 1).
     */
    suspend fun umaRegisterResource(pat: Sensitive<String>, resource: ResourceSet): ResourceSet =
        resourceSetFromJson(
            umaProtectionJson(
                "POST", RREG_PATH, pat, umaResourcePayload(resource),
                "uma resource registration failed",
            )!!,
        )

    /** `GET /uma2/rreg/resource_set/{id}` — read a resource set (§20.1). */
    suspend fun umaReadResource(pat: Sensitive<String>, resourceId: String): ResourceSet =
        resourceSetFromJson(
            umaProtectionJson("GET", resourceSetPath(resourceId), pat, null, "uma resource read failed")!!,
        )

    /**
     * `PUT /uma2/rreg/resource_set/{id}` — replace a resource set (§20.1).
     *
     * **The scope list is replaced, not merged** (§20.2 rule 8). Whatever
     * [ResourceSet.resourceScopes] holds becomes the complete declared set;
     * omitting a scope removes it, which is how a resource server drops an
     * authority. This method performs no read-before-write.
     */
    suspend fun umaUpdateResource(
        pat: Sensitive<String>,
        resourceId: String,
        resource: ResourceSet,
    ): ResourceSet =
        resourceSetFromJson(
            umaProtectionJson(
                "PUT", resourceSetPath(resourceId), pat, umaResourcePayload(resource),
                "uma resource update failed",
            )!!,
        )

    /** `DELETE /uma2/rreg/resource_set/{id}` — deregister (§20.1). */
    suspend fun umaDeleteResource(pat: Sensitive<String>, resourceId: String) {
        umaProtectionJson("DELETE", resourceSetPath(resourceId), pat, null, "uma resource delete failed")
    }

    /**
     * `GET /uma2/rreg/resource_set` — list the ids **this client** registered
     * (§20.1).
     *
     * Not the tenant's whole resource tree: a protection scope does not
     * entitle a caller to enumerate it.
     */
    suspend fun umaListResources(pat: Sensitive<String>): List<String> {
        val body = umaProtectionArray("GET", RREG_PATH, pat, "uma resource list failed")
        return body.mapNotNull { (it as? JsonPrimitive)?.content }
    }

    /**
     * `POST /uma2/perm` — mint a permission ticket (§20.1).
     *
     * Scope names are validated **here**, against each resource's declared
     * set. Asking for an undeclared scope is a `400`, not a denial — the two
     * are different failures, and this SDK surfaces the distinction the server
     * draws rather than flattening it.
     */
    suspend fun umaRequestTicket(
        pat: Sensitive<String>,
        permissions: List<RequestedPermission>,
    ): Sensitive<String> {
        val body = JsonArray(
            permissions.map { permission ->
                JsonObject(
                    mapOf(
                        "resource_id" to JsonPrimitive(permission.resourceId),
                        "resource_scopes" to JsonArray(permission.resourceScopes.map(::JsonPrimitive)),
                    ),
                )
            },
        )
        val json = umaProtectionJsonBody("POST", "/uma2/perm", pat, body, "uma ticket request failed")
        return Sensitive.of(json.str("ticket"))
    }

    /**
     * `POST /oauth2/token` with the uma-ticket grant (§20.1) — exchange a
     * ticket for an RPT.
     *
     * **This method never retries.** It issues exactly one request and is
     * outside the §16 retry policy — not on `5xx`, not on timeout, not on any
     * transport failure (§20.2 rule 6). The ticket is consumed *before* the
     * request is evaluated, so a failed exchange has already spent it: a retry
     * cannot succeed, and under concurrency it is precisely the concurrent
     * redemption a server whose storage engine this SDK cannot attest may
     * admit twice (ilpanich/axiam#302). On failure, request a **new** ticket.
     *
     * What this method deliberately does not do:
     *
     * * **No default `claimToken`** (rule 2) — it is required. Defaulting it
     *   to the resource server's own PAT would mint an RPT for the resource
     *   server instead of for the user.
     * * **No auto-narrowing on `access_denied`** (rule 3). A partial grant is
     *   refused whole.
     * * **No adoption** (rule 4). The RPT is the *requesting party's* token.
     *
     * The four ticket refusals — unknown, expired, already used, wrong client
     * — all answer `invalid_grant` with one message. This SDK does not try to
     * tell them apart (§20.4): the server collapses them so a caller cannot
     * probe for live ticket handles.
     */
    suspend fun umaExchangeTicket(params: UmaExchangeTicketParams): RequestingPartyToken {
        val configuration = configured(params.configuration)
        val form = buildForm(
            "grant_type" to UMA_TICKET_GRANT_TYPE,
            "ticket" to params.ticket.expose(),
            "claim_token" to params.claimToken.expose(),
            "claim_token_format" to UMA_CLAIM_TOKEN_FORMAT,
            "client_id" to requireClientId(),
            "client_secret" to requireClientSecret("umaExchangeTicket"),
        )
        val url = endpointUrl(
            "token_endpoint",
            preferredEndpoint(configuration, { it.token_endpoint }, configuration.token_endpoint)!!,
            params.tenantId,
        )
        // One POST, no retry wrapper. See the rule-6 note above — this is the
        // §16 exception, and it is load-bearing rather than stylistic.
        val request = Request.Builder().url(url).post(OneShotBody(form)).build()
        val response = executeOAuth2Post(request)
        response.use {
            if (!it.isSuccessful) throw mapUmaGrantError(it, "uma ticket exchange request failed")
            val json = parseJsonObject(it)
            return RequestingPartyToken(
                accessToken = Sensitive.of(json.str("access_token")),
                tokenType = json.str("token_type"),
                expiresIn = json.long("expires_in"),
            )
        }
    }

    /**
     * Maps an error from the **uma-ticket grant**, where `access_denied`
     * arrives as HTTP **403** (UMA 2.0 §3.3.6) rather than the 400 every other
     * OAuth2 error uses.
     *
     * §20.4 requires dispatching on the `error` field rather than the status,
     * so the code reaches the caller whichever status carries it. This is kept
     * local to the ticket grant on purpose: [mapOAuth2ErrorResponse] applies
     * the OAuth2 mapping to 400/401 only, and widening that globally would
     * change how every OAuth2 endpoint's 403 is reported — a cross-cutting
     * change this grant does not need. An ordinary REST 403 keeps mapping to
     * `AuthzError`.
     */
    private fun mapUmaGrantError(response: Response, fallbackMessage: String): Throwable {
        if (response.code == 403) {
            try {
                val body = response.peekBody(MAX_ERROR_BODY_PEEK_BYTES).string()
                if (body.isNotBlank()) {
                    val root = Json.parseToJsonElement(body) as? JsonObject
                    val error = (root?.get("error") as? JsonPrimitive)?.content
                    if (error != null) {
                        val description = (root?.get("error_description") as? JsonPrimitive)?.content
                            ?: fallbackMessage
                        return OAuthProtocolError(error, description)
                    }
                }
            } catch (_: Exception) {
                // Malformed/non-JSON body: fall through rather than let a parse
                // failure mask the real status.
            }
        }
        return mapOAuth2ErrorResponse(response, fallbackMessage)
    }

    /**
     * The wire body for a register/update.
     *
     * `resource_scopes` is always sent, even when empty: an update
     * **replaces** the scope list, and omitting the key would leave the
     * server's copy untouched (§20.2 rule 8).
     */
    private fun umaResourcePayload(resource: ResourceSet): JsonObject {
        val fields = mutableMapOf<String, JsonElement>(
            "name" to JsonPrimitive(resource.name),
            "resource_scopes" to JsonArray(resource.resourceScopes.map(::JsonPrimitive)),
        )
        resource.type?.let { fields["type"] = JsonPrimitive(it) }
        return JsonObject(fields)
    }

    private fun resourceSetFromJson(json: JsonObject): ResourceSet = ResourceSet(
        name = json.str("name"),
        id = json.strOrNull("_id"),
        type = json.strOrNull("type"),
        resourceScopes = (json["resource_scopes"] as? JsonArray)
            ?.mapNotNull { (it as? JsonPrimitive)?.content }
            ?: emptyList(),
    )

    /** §27.4 rule 2: a resource set id is a UUID, refused before any request when it is not. */
    private fun resourceSetPath(resourceId: String): String {
        if (!UUID_FORM.matches(resourceId)) {
            throw ValidationError("uma: resource_id must be a UUID in its 36-character form (CONTRACT.md §27.4 rule 2)")
        }
        return "$RREG_PATH/$resourceId"
    }

    /**
     * A PAT-authenticated Protection API request returning a JSON object.
     *
     * The PAT goes in `Authorization`. It is an explicit argument on every
     * Protection API call rather than this client's own session, because a PAT
     * must be a **client-credentials** token — a ticket binds to the
     * `client_id` that minted it — and this client's session is usually a
     * *user* session (§20.2 rule 1).
     */
    private suspend fun umaProtectionJson(
        method: String,
        path: String,
        pat: Sensitive<String>,
        body: JsonObject?,
        fallbackMessage: String,
    ): JsonObject? {
        val response = umaProtectionRequest(method, path, pat, body?.let { it as JsonElement })
        response.use {
            if (!it.isSuccessful) throw mapOAuth2ErrorResponse(it, fallbackMessage)
            if (it.code == 204) return null
            return parseJsonObject(it)
        }
    }

    private suspend fun umaProtectionJsonBody(
        method: String,
        path: String,
        pat: Sensitive<String>,
        body: JsonElement,
        fallbackMessage: String,
    ): JsonObject {
        val response = umaProtectionRequest(method, path, pat, body)
        response.use {
            if (!it.isSuccessful) throw mapOAuth2ErrorResponse(it, fallbackMessage)
            return parseJsonObject(it)
        }
    }

    private suspend fun umaProtectionArray(
        method: String,
        path: String,
        pat: Sensitive<String>,
        fallbackMessage: String,
    ): JsonArray {
        val response = umaProtectionRequest(method, path, pat, null)
        response.use {
            if (!it.isSuccessful) throw mapOAuth2ErrorResponse(it, fallbackMessage)
            val text = it.readText()
            return (Json.parseToJsonElement(text) as? JsonArray) ?: JsonArray(emptyList())
        }
    }

    private suspend fun umaProtectionRequest(
        method: String,
        path: String,
        pat: Sensitive<String>,
        body: JsonElement?,
    ): Response {
        ensureOpen()
        val payload = body?.let {
            Json.encodeToString(JsonElement.serializer(), it).toRequestBody(JSON_MEDIA)
        }
        val request = Request.Builder()
            .url(baseUrl + path)
            // §20 (contract 1.77): the PAT is the only credential here, never the client's session.
            .header("Authorization", "Bearer ${pat.expose()}")
            .header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER, "1")
            .method(
                method,
                if (method == "GET") payload else OneShotBody(payload ?: ByteArray(0).toRequestBody(null)),
            )
            .build()
        return executeRequest(request)
    }

    // -- §12.7 Logout helpers ----------------------------------------------

    /**
     * Build the RP-initiated logout URL to redirect the user agent to (§12.7.2).
     *
     * Performs **no network I/O** beyond the discovery fetch the SDK caches
     * anyway, and does **not** clear this client's own session: whether the
     * local session ends is the application's decision — a backend holding a
     * service-account session must not lose it because a *user* logged out.
     *
     * `end_session_endpoint` is read from discovery and never synthesised from
     * the issuer (rule 1). [LogoutUrlParams.postLogoutRedirectUri] is passed
     * through **unvalidated against any local list** (rule 3): the allow-list
     * lives in the client's server-side registration, and a client-side copy
     * would drift and reject a URI an operator had just registered.
     */
    suspend fun logoutUrl(params: LogoutUrlParams): String {
        val configuration = configured(params.configuration)
        val endpoint = configuration.end_session_endpoint
            ?: throw AuthError(
                "the authorization server's discovery document advertises no " +
                    "end_session_endpoint: this server does not support RP-initiated logout " +
                    "(CONTRACT.md §12.7.2 rule 1)",
            )
        val httpUrl = securedEndpoint("end_session_endpoint", endpoint)

        val builder = httpUrl.newBuilder().addQueryParameter("id_token_hint", params.idToken.expose())
        params.postLogoutRedirectUri?.let { builder.addQueryParameter("post_logout_redirect_uri", it) }
        params.state?.let { builder.addQueryParameter("state", it) }
        return builder.build().toString()
    }

    /**
     * Verify a back-channel logout token the OP POSTed to this application's
     * `backchannel_logout_uri` (§12.7.3).
     *
     * Every check exists because skipping it has a name:
     *
     * 1. **Signature**, through the same §12.4 JWKS verifier the ID-token path
     *    uses — no second key-fetching path — which already pins EdDSA and ES384 and
     *    requires a `kid`, so rotation cannot be defeated by omitting it.
     * 2. **`iss`/`aud`**: a token minted for another RP is not accepted here.
     * 3. **`events` carries the back-channel-logout key.** This is what
     *    distinguishes a logout token from an ID token; skipping it means
     *    accepting a replayed ID token as a logout instruction.
     * 4. **`nonce` is absent.** Back-Channel Logout 1.0 §2.4 forbids it, and
     *    its presence is the documented signature of an ID token being
     *    replayed. Rejected, not ignored.
     * 5. **At least one of `sid`/`sub`** — a token naming neither identifies
     *    nothing.
     * 6. **`exp` in the future, `iat` recent.**
     *
     * @return the `sid`/`sub`/`jti` the token names — never a bare `Boolean`,
     *   because the RP has to know *which* session to end.
     */
    suspend fun verifyLogoutToken(
        logoutToken: String,
        configuration: OidcConfiguration? = null,
    ): VerifiedLogoutToken {
        val config = configured(configuration)
        val verifier = verifierFor(config.jwks_uri)

        val claims = try {
            // The verifier may wait, bounded, on a JWKS fetch: keep that off the caller's dispatcher (#108).
            withContext(Dispatchers.IO) { verifier.verifyForIdToken(logoutToken) }
        } catch (e: CancellationException) {
            throw e // the caller cancelled: not a verification failure
        } catch (e: AuthError) {
            throw e
        } catch (e: Exception) {
            // The message never embeds the token: an unverifiable logout token
            // is exactly the case a naive implementation logs verbatim.
            throw AuthError("logout token signature verification failed: ${e.message}")
        }

        if (claims.issuer != config.issuer) {
            throw AuthError("logout token issuer does not match the discovery document")
        }
        if (claims.audience?.contains(requireClientId()) != true) {
            throw AuthError("logout token audience does not match this client_id")
        }

        // Without this check the whole method is an elaborate way to accept an
        // ID token.
        val events = claims.getClaim("events")
        if (events !is Map<*, *> || events[BACKCHANNEL_LOGOUT_EVENT] !is Map<*, *>) {
            throw AuthError(
                "not a logout token: the events claim does not carry $BACKCHANNEL_LOGOUT_EVENT",
            )
        }

        if (claims.getClaim("nonce") != null) {
            throw AuthError(
                "logout token carries a nonce, which Back-Channel Logout 1.0 §2.4 forbids: " +
                    "this is an ID token being replayed as a logout token",
            )
        }

        // §12.7.3 rule 5: a sid, where present, is a non-empty string too (the verifier has
        // checked sub). One good claim does not excuse the other.
        val sid = (claims.getClaim("sid") as? String)?.takeIf { it.isNotEmpty() }
        if (sid == null && "sid" in claims.claims) {
            throw AuthError("logout token sid is not a non-empty string")
        }
        val sub = claims.subject
        if (sid == null && sub == null) {
            throw AuthError("logout token names neither sid nor sub, so it identifies no session")
        }

        val nowSec = epochSeconds()
        val skew = clockSkewSec?.toLong() ?: 0L
        val exp = claims.expirationTime?.time?.div(1000L)
        val iat = claims.issueTime?.time?.div(1000L)
        val nbf = claims.notBeforeTime?.time?.div(1000L)
        if (nbf != null && nbf - minOf(skew, 60L) > nowSec) {
            throw AuthError("logout token is not yet valid (nbf)")
        }
        if (exp == null || exp + skew < nowSec) {
            throw AuthError("logout token has expired")
        }
        if (iat == null || iat - skew > nowSec) {
            throw AuthError("logout token was issued in the future")
        }
        if (nowSec - iat > MAX_LOGOUT_TOKEN_AGE_SECONDS + skew) {
            throw AuthError("logout token is too old to be a live delivery")
        }

        val jti = claims.jwtid
        if (jti.isNullOrEmpty()) {
            throw AuthError("logout token carries no jti, so the RP cannot dedup redeliveries")
        }

        return VerifiedLogoutToken(sid = sid, sub = sub, jti = jti)
    }

    private suspend fun postToken(
        configuration: OidcConfiguration,
        form: RequestBody,
        tenantIdOverride: String?,
        withoutSession: Boolean = false,
        devicePoll: Boolean = false,
        trace: PollTrace? = null,
    ): JsonObject {
        val url = endpointUrl(
            "token_endpoint",
            preferredEndpoint(configuration, { it.token_endpoint }, configuration.token_endpoint)!!,
            tenantIdOverride,
        )
        return postOAuth2Form(url, form, "token request failed", withoutSession, devicePoll, trace)
    }

    /**
     * POSTs a form-encoded body (§12.1 note 1) through the SAME shared
     * [httpClient] every other request in this SDK uses (so §5's
     * `X-Tenant-ID` header and §6 TLS transport apply unconditionally).
     * Non-2xx responses are mapped via [mapOAuth2ErrorResponse].
     */
    private suspend fun postOAuth2Form(
        url: String,
        form: RequestBody,
        fallbackMessage: String,
        withoutSession: Boolean = false,
        devicePoll: Boolean = false,
        trace: PollTrace? = null,
        // A read (introspection) changes nothing: the transport may still recover it.
        read: Boolean = false,
    ): JsonObject {
        // [withoutSession]: the §14 device operations carry the CLIENT's credential
        // and nothing else — no session bearer, no cookie (contract 1.62, §14.6).
        // Every grant is sent once: OkHttp falls back to the next address but never replays a sent
        // request. A device poll is retried by §16 alone (cap 3 in total, C164-39, C164-44).
        val builder = Request.Builder().url(url).post(if (read) form else OneShotBody(form))
        if (withoutSession) builder.header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER, "1")
        val request = builder.build()
        val response = executeOAuth2Post(request, trace)
        response.use {
            trace?.lastStatus = it.code
            if (!it.isSuccessful) throw mapOAuth2ErrorResponse(it, fallbackMessage, devicePoll)
            return parseJsonObject(it)
        }
    }

    private suspend fun postJsonAbsolute(url: String, body: JsonObject, signIn: SignIn? = null): Response {
        val payload = Json.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA)
        val request = Request.Builder().url(url).post(OneShotBody(payload))
        signIn?.let { request.tag(SignIn::class.java, it) }
        return executeRequest(request.build())
    }

    /**
     * The `/oauth2/` transport (§12.1 rule 3, contract 1.65): [httpClient]'s
     * configuration with redirects switched off, so a `307`/`308` cannot replay a
     * form body carrying `refresh_token`/`client_secret` to another host.
     */
    private val oauth2Client: OkHttpClient by lazy {
        httpClient.newBuilder().followRedirects(false).followSslRedirects(false).build()
    }

    /**
     * POSTs to an `/oauth2/` endpoint without following a redirect. A `3xx` is a
     * [NetworkError] whatever its body (C165-25) and its `Location` is not echoed;
     * [trace] records the status so the §16 loop does not retry it.
     */
    private suspend fun executeOAuth2Post(request: Request, trace: PollTrace? = null): Response {
        val response = executeRequest(request, oauth2Client)
        if (response.code in 300..399) {
            val code = response.code
            response.close()
            trace?.lastStatus = code
            throw NetworkError("oauth2 endpoint answered with a redirect (HTTP $code), which is not followed")
        }
        return response
    }

    /**
     * Transport seam for every §12 wire call (discovery, token, introspect,
     * revoke, ssoStart/ssoComplete). CONTRACT.md §12.3 rule 3: a `401` from
     * any `/oauth2/` endpoint must NEVER enter the §9 single-flight refresh guard.
     *
     * This SDK realizes that invariant STRUCTURALLY (F-14, contract 1.5
     * §1.2 note): [httpClient] carries only [io.axiam.sdk.internal.AuthHeaderInterceptor]
     * (request-side headers) — there is no OkHttp [okhttp3.Authenticator] and
     * no response interceptor here that reacts to a `401` by calling
     * [io.axiam.sdk.internal.RefreshGuard] or [refreshFlight]. `execute()`
     * below returns the raw response and every §12 caller (`postOAuth2Form`,
     * `mapOAuth2ErrorResponse`, …) maps a `401` straight to
     * [OAuthProtocolError]/[AuthError] without ever touching a refresh path.
     *
     * That structural guarantee holds only as long as nobody adds a generic
     * 401-reactive interceptor/authenticator to THIS [httpClient] — the
     * shared instance §1's `AxiamClient.httpPost` also uses, whose OWN
     * 401-handling lives one layer up, in the coroutine call site
     * (`AxiamClient.kt`), not on the client itself. If a future change moves
     * that reactive refresh onto an OkHttp-level interceptor/authenticator
     * instead, it would silently start firing for `/oauth2/` calls too and
     * break this rule — see `OidcIntrospectRevokeTest` for the regression
     * test that would catch it.
     */
    private suspend fun executeRequest(
        request: Request,
        client: OkHttpClient = httpClient,
    ): Response = withContext(Dispatchers.IO) {
        try {
            val call = client.newCall(request)
            if (request.tag(SignIn::class.java) != null) call.withTotalDeadline(client)
            call.execute()
        } catch (e: IOException) {
            throw NetworkError("request failed: ${e.message}", e)
        }
    }

    /**
     * Maps a non-2xx response from an `/oauth2/...` endpoint (CONTRACT.md §2,
     * §12.1, §12.3 rule 3): a `400` (token endpoint) or `401`
     * (introspect/revoke) carrying a well-formed `OAuth2ErrorResponse` body
     * maps to [OAuthProtocolError]; anything else — including a `400`/`401`
     * WITHOUT that body shape, and every other status — falls through to
     * [ErrorMapper], which does NOT special-case `400` as an
     * [OAuthProtocolError] (the endpoint-qualified row only wins when the
     * body actually matches).
     */
    private fun mapOAuth2ErrorResponse(
        response: Response,
        fallbackMessage: String,
        devicePoll: Boolean = false,
    ): AxiamException {
        if (response.code == 400 || response.code == 401) {
            val bodyText = try {
                response.peekBody(MAX_OAUTH2_ERROR_BODY_BYTES).string()
            } catch (_: Exception) {
                null
            }
            val parsed = bodyText?.let(::parseOAuth2ErrorBody)
            if (parsed != null) return OAuthProtocolError(parsed.first, parsed.second)
        }
        if (devicePoll && response.code == 429) {
            // §14.2 rule 9 (contract 1.64, amended; C164-04, C164-17): the STATUS decides on a
            // poll. Any 429 is the rate-limit wait whatever its body names (a `slow_down` from a
            // server before 1.1.2 or an intermediary does not raise the interval), and a
            // bodiless one still carries its Retry-After as the floor of the wait.
            val description = ErrorMapper.fromOAuth2ResponseAtAnyStatus(fallbackMessage, response)
                .let { (it as? OAuthProtocolError)?.errorDescription ?: "" }
            return OAuthProtocolError("rate_limit_exceeded", description).also {
                it.retryAfter = ErrorMapper.retryAfterOf(response)
            }
        }
        if (response.code == 429) {
            // §14.2 rule 9 (contract 1.63): a `429 {"error":"rate_limit_exceeded"}` is the §2
            // OAuthProtocolError dispatched on `error`, carrying its Retry-After for the loop.
            val limited = ErrorMapper.fromOAuth2ResponseAtAnyStatus(fallbackMessage, response)
            if (limited is OAuthProtocolError) {
                limited.retryAfter = ErrorMapper.retryAfterOf(response)
                return limited
            }
        }
        return ErrorMapper.fromHttpStatus(response.code, fallbackMessage, response)
    }

    private fun parseOAuth2ErrorBody(text: String): Pair<String, String>? {
        if (text.isBlank()) return null
        return try {
            val obj = Json.parseToJsonElement(text).jsonObject
            val error = obj.strOrNull("error")
            if (error.isNullOrBlank()) return null
            val description = obj.strOrNull("error_description") ?: ""
            error to description
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Converts a `TokenResponse` JSON body into an [OidcTokenSet], validating
     * any `id_token` FIRST (§12.4). Validation precedes construction, so a
     * failure discards the whole set — the caller never sees the access or
     * refresh token from a response whose ID token was rejected (§12.4
     * rule 7).
     */
    /**
     * OIDC Core 3.1.3.3: a code exchange that asked for `openid` (the answer's `scope` says so, or
     * a nonce is expected) is answered with an ID token. Without one nothing would be checked, so
     * the other tokens are dropped.
     */
    private fun requireIdToken(json: JsonObject, nonce: String?) {
        val openid = !nonce.isNullOrEmpty() || "openid" in json.strOrNull("scope").orEmpty().split(" ")
        if (openid && json.strOrNull("id_token") == null) {
            throw AuthError(
                "the authorization server answered the code exchange without an id_token; its tokens are discarded",
                "id_token_missing",
            )
        }
    }

    private suspend fun toTokenSet(
        json: JsonObject,
        configuration: OidcConfiguration,
        expectations: OidcIdToken.Expectations,
    ): OidcTokenSet {
        val accessToken = json.str("access_token")
        val tokenType = json.str("token_type")
        val expiresIn = json.long("expires_in")
        val scope = json.strOrNull("scope")
        val refreshToken = json.strOrNull("refresh_token")
        val idToken = json.strOrNull("id_token")

        val idClaims = if (!idToken.isNullOrEmpty()) {
            val verifier = verifierFor(configuration.jwks_uri)
            val claims = withContext(Dispatchers.IO) { verifier.verifyForIdToken(idToken) }
            OidcIdToken.checkClaims(claims, expectations, epochSeconds())
        } else {
            null
        }

        return OidcTokenSet(
            accessToken = Sensitive.of(accessToken),
            tokenType = tokenType,
            expiresIn = expiresIn,
            scope = scope,
            refreshToken = refreshToken?.let { Sensitive.of(it) },
            idToken = idToken?.let { Sensitive.of(it) },
            idClaims = idClaims,
        )
    }

    private val verifiersMutex = Mutex()
    private val verifiers = mutableMapOf<String, JwksVerifier>()

    /**
     * Lazily builds (and reuses) the JWKS verifier for a `jwks_uri` (§12.3
     * rule 6): JWKS is a single global key set, not per-tenant, so this cache
     * is keyed on `jwks_uri`, never on tenant — and built against the
     * discovery document's `jwks_uri` DIRECTLY
     * ([JwksVerifier.forJwksUri]), never a re-derived
     * `baseUrl + "/oauth2/jwks"`, since the two may legitimately differ
     * behind a proxy — UNLESS [resolveJwksUri] rejects it (SEC-075), in
     * which case the fallback path IS the re-derived URL.
     */
    private suspend fun verifierFor(jwksUri: String): JwksVerifier = verifiersMutex.withLock {
        val resolved = resolveJwksUri(jwksUri)
        verifiers.getOrPut(resolved) { JwksVerifier.forJwksUri(resolved, baseUrl, jwksTls) }
    }

    /**
     * SEC-075 anti-key-substitution / anti-SSRF guard (the `SDK-19` class,
     * first fixed in the PHP SDK): the discovery document is itself fetched
     * from [baseUrl], but its `jwks_uri` field is otherwise unconstrained
     * server-provided data. Following it blindly would let a compromised or
     * misconfigured discovery response point key resolution at a host
     * of the attacker's choosing — substituting their own signing keys — or
     * coerce this client into fetching an arbitrary URL.
     *
     * Only a `jwks_uri` that is an absolute `https` URL AND same-origin
     * (case-insensitive host, exact port) with [baseUrl] is honoured; every
     * other shape — a relative path, plaintext `http`, or an off-origin
     * absolute URL — falls back to the conventional `{baseUrl}/oauth2/jwks`,
     * the path every sibling SDK hardcodes. This mirrors the PHP SDK's
     * `isSameOriginHttps` exactly (no loopback carve-out here, unlike
     * SEC-073's base-URL check: this guard runs against SERVER-SUPPLIED
     * data, not developer-supplied configuration).
     */
    private fun resolveJwksUri(candidate: String): String =
        if (isSameOriginHttps(candidate)) candidate else baseUrl + FALLBACK_JWKS_PATH

    private fun isSameOriginHttps(candidate: String): Boolean {
        val candidateUrl = candidate.toHttpUrlOrNull() ?: return false
        val baseHttpUrl = baseUrl.toHttpUrlOrNull() ?: return false
        if (!candidateUrl.scheme.equals("https", ignoreCase = true)) return false
        return candidateUrl.host.equals(baseHttpUrl.host, ignoreCase = true) && candidateUrl.port == baseHttpUrl.port
    }

    /** §6 (contract 1.77): the address the document member [member] names, when a request may go there. */
    private fun securedEndpoint(member: String, endpoint: String): HttpUrl = UrlPolicy.parse(endpoint)
        ?: throw NetworkError(
            "the discovery document's $member is not an https URL (http only on a loopback host): $endpoint",
        )

    /**
     * Builds the final endpoint URL: the discovery document's endpoint (read
     * from the document, NEVER hardcoded — §12.3 rule 6) plus the mandatory
     * `?tenant_id=<uuid>` query parameter (§12.1 note 2). Existing query
     * parameters on the endpoint, if any, are preserved.
     *
     * **`tenant_id` is REPLACED, never appended.** As of contract 1.42 the
     * server's own discovery document publishes the tenant inside the
     * endpoints it advertises: `tenant_scoped()` appends `?tenant_id=<uuid>`
     * to the token, revocation, introspection, device-authorization, PAR and
     * end-session URLs whenever the discovery request named a tenant, or the
     * deployment sets `oauth2_default_tenant_id`. OkHttp's
     * [HttpUrl.Builder.addQueryParameter] appends, so adding ours on top of
     * that produced `?tenant_id=A&tenant_id=B` — two values for a parameter
     * that selects a tenant, resolved by whichever end of the query string
     * the server's extractor happens to read.
     *
     * [removeAllQueryParameters] first, then add exactly one. Every *other*
     * query parameter the endpoint carried is still preserved: RFC 6749
     * §3.1/§3.2 require a client to retain the endpoint's own query
     * component, and only `tenant_id` is ours to own.
     *
     * The resolved value wins on a disagreement with the published one. It is
     * what this caller or session actually authenticated against (§12.3
     * rule 4's precedence), and a deterministic mismatch is a better failure
     * than one that depends on parser order.
     */
    private fun endpointUrl(member: String, endpoint: String, tenantIdOverride: String?): String {
        val tenantId = resolveTenantId(tenantIdOverride)
        val httpUrl = securedEndpoint(member, endpoint)
        return httpUrl.newBuilder()
            .removeAllQueryParameters("tenant_id")
            .addQueryParameter("tenant_id", tenantId)
            .build()
            .toString()
    }

    /**
     * Resolves the tenant UUID for the mandatory `?tenant_id=` query
     * parameter (CONTRACT.md §12.3 rule 4): the explicit per-call argument
     * when given; else the client's configured tenant identifier when it is
     * itself a UUID (the client "was constructed in UUID form"); else the
     * `tenant_id` claim decoded (unverified, operational-hint-only — mirrors
     * [SessionState.doHttpRefresh]) from the current session's cached access
     * token, when a prior `login()` resolved one. Neither source available is
     * a CLIENT-SIDE [AuthError], no wire call (same discipline as §1.1
     * rule 3).
     */
    private fun resolveTenantId(explicit: String?): String {
        val candidate = explicit
            ?: configuredTenantId.takeIf { UUID_RE.matches(it) }
            ?: sessionResolvedTenantId()
            ?: throw AuthError(
                "this operation requires a tenant_id UUID for the /oauth2 query parameter: pass " +
                    "tenantId explicitly, or construct the client with a UUID tenantId " +
                    "(CONTRACT.md §12.3 rule 4).",
            )
        if (!UUID_RE.matches(candidate)) {
            throw AuthError(
                "tenant_id must be a UUID for the /oauth2 query parameter; a tenant slug cannot be " +
                    "substituted (CONTRACT.md §12.3 rule 4).",
            )
        }
        return candidate
    }

    private fun sessionResolvedTenantId(): String? {
        val access = session.cachedAccessToken() ?: return null
        return SessionState.decodeUnverifiedClaims(access)?.tenantId
    }

    private fun requireClientId(): String = oidcClientId
        ?: throw AuthError(
            "this OIDC operation requires oidcClientId to be configured at AxiamClient construction " +
                "time (CONTRACT.md §12).",
        )

    private fun requireClientSecret(operation: String): String = oidcClientSecret?.expose()
        ?: throw AuthError(
            "$operation requires confidential-client credentials: construct the client with " +
                "oidcClientSecret (CONTRACT.md §12.1 note 4).",
        )

    private fun buildForm(vararg pairs: Pair<String, String?>): RequestBody {
        val builder = FormBody.Builder()
        for ((key, value) in pairs) {
            if (value != null) builder.add(key, value)
        }
        return builder.build()
    }

    private fun parseJsonObject(response: Response): JsonObject {
        val text = response.readText()
        if (text.isBlank()) return JsonObject(emptyMap())
        return try {
            Json.parseToJsonElement(text).jsonObject
        } catch (e: Exception) {
            // The parser's own message quotes the answer, which may hold a token.
            throw NetworkError("failed to parse response body", IOException(e.javaClass.simpleName))
        }
    }

    private fun normalizeScope(scope: String?): String {
        val requested = (scope ?: "").split(" ").map { it.trim() }.filter { it.isNotEmpty() }
        val ordered = LinkedHashSet<String>()
        ordered.add(OPENID_SCOPE)
        ordered.addAll(requested)
        return ordered.joinToString(" ")
    }

    /**
     * Appends [params] to [endpoint] as RFC 3986-percent-encoded query
     * parameters (§12.1 rule 5), preserving any existing query string. Spaces
     * are percent-encoded as `%20` (CONTRACT.md §12 port addendum item 10) —
     * unlike `application/x-www-form-urlencoded`, which would use `+`.
     */
    private fun appendQuery(endpoint: String, params: Map<String, String>): String {
        val query = params.entries.joinToString("&") { (key, value) -> "${percentEncode(key)}=${percentEncode(value)}" }
        return if (endpoint.contains('?')) "$endpoint&$query" else "$endpoint?$query"
    }

    private fun percentEncode(value: String): String {
        val encoded = StringBuilder()
        for (byte in value.toByteArray(Charsets.UTF_8)) {
            val code = byte.toInt() and 0xFF
            val ch = code.toChar()
            val isUnreserved = ch in 'A'..'Z' || ch in 'a'..'z' || ch in '0'..'9' ||
                ch == '-' || ch == '.' || ch == '_' || ch == '~'
            if (isUnreserved) {
                encoded.append(ch)
            } else {
                encoded.append('%').append(String.format("%02X", code))
            }
        }
        return encoded.toString()
    }

    companion object {
        private val UUID_FORM = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")

        /** Path of the OIDC discovery document, relative to the client base URL. */
        const val DISCOVERY_PATH: String = "/.well-known/openid-configuration"

        /** Path of the federation SSO step-1 endpoint. */
        const val SSO_START_PATH: String = "/api/v1/auth/federation/oidc/start"

        /** Path of the federation SSO step-2 (callback) endpoint. */
        const val SSO_CALLBACK_PATH: String = "/api/v1/auth/federation/oidc/callback"

        /** Path of the public provider-listing endpoint (contract 1.38). */
        const val SSO_PROVIDERS_PATH: String = "/api/v1/auth/federation/providers"

        /** Path of the plain-OAuth2 federation step-1 endpoint (contract 1.38). */
        const val SSO_OAUTH2_START_PATH: String = "/api/v1/auth/federation/oauth2/start"

        /** Path of the plain-OAuth2 federation step-2 (callback) endpoint (contract 1.38). */
        const val SSO_OAUTH2_CALLBACK_PATH: String = "/api/v1/auth/federation/oauth2/callback"

        /** Path of the handoff-code redemption endpoint (contract 1.38). */
        const val SSO_HANDOFF_PATH: String = "/api/v1/auth/federation/handoff"

        /** Minimum — and default — discovery-cache TTL (CONTRACT.md §12.3 rule 6). */
        const val MIN_DISCOVERY_TTL_MS: Long = 300_000L

        /** `grant_type` of the device access-token request (RFC 8628 §3.4). */
        const val DEVICE_CODE_GRANT_TYPE: String = "urn:ietf:params:oauth:grant-type:device_code"

        /**
         * Polling interval used when the authorization response omits
         * `interval` (RFC 8628 §3.2, §14.2 rule 2). An SDK MUST NOT hard-code
         * a faster floor.
         */
        const val DEFAULT_POLL_INTERVAL_SECONDS: Int = 5

        /**
         * Seconds added to the polling interval on each `slow_down` (§14.2
         * rule 1). The increase is permanent and cumulative.
         */
        const val SLOW_DOWN_INCREMENT_SECONDS: Int = 5

        /** `grant_type` of an RFC 8693 exchange. */
        const val TOKEN_EXCHANGE_GRANT_TYPE: String =
            "urn:ietf:params:oauth:grant-type:token-exchange"

        /**
         * The `actor_token_type` this SDK sends, and the `subject_token_type` a
         * caller names for the same-domain exchange of §15.1. There is no
         * default: the type is a required property of [TokenExchangeParams].
         */
        const val ACCESS_TOKEN_TYPE: String = io.axiam.sdk.oidc.ACCESS_TOKEN_TYPE

        /**
         * A JWT from a trusted external issuer — the cross-domain exchange of
         * §15.7.
         *
         * Pass it as [TokenExchangeParams.subjectTokenType] to exchange a
         * partner IdP's token. AXIAM also accepts [ACCESS_TOKEN_TYPE] for an
         * external issuer, and refuses refresh and ID token types **by name**.
         */
        const val JWT_TOKEN_TYPE: String = io.axiam.sdk.oidc.JWT_TOKEN_TYPE

        /** `grant_type` of the UMA ticket grant (UMA 2.0 §3.3.1, §20.1). */
        const val UMA_TICKET_GRANT_TYPE: String = "urn:ietf:params:oauth:grant-type:uma-ticket"

        /** The scope that makes an access token a Protection API Token (§20.2 rule 1). */
        const val UMA_PROTECTION_SCOPE: String = "uma_protection"

        /** The only `claim_token_format` AXIAM v1 accepts (§20.2 rule 2). */
        const val UMA_CLAIM_TOKEN_FORMAT: String = "urn:ietf:params:oauth:token-type:access_token"

        /** UMA 2.0 FedAuthz §2.2 fixes this path at the host root. */
        private const val RREG_PATH: String = "/uma2/rreg/resource_set"

        /** Bytes of a non-2xx body peeked when classifying a UMA grant error. */
        private const val MAX_ERROR_BODY_PEEK_BYTES: Long = 8192

        /**
         * The `events` member that distinguishes a logout token from an ID
         * token (OIDC Back-Channel Logout 1.0 §2.4).
         */
        const val BACKCHANNEL_LOGOUT_EVENT: String =
            "http://schemas.openid.net/event/backchannel-logout"

        /**
         * Maximum accepted age for a logout token's `iat`, in seconds. AXIAM
         * issues them with a 120 s lifetime; this bound is the same order and
         * stops a token captured from a mis-configured RP being replayed days
         * later.
         */
        const val MAX_LOGOUT_TOKEN_AGE_SECONDS: Long = 300L

        /** SEC-075 fallback path for a `jwks_uri` that fails the same-origin-https check. */
        private const val FALLBACK_JWKS_PATH = "/oauth2/jwks"

        private const val OPENID_SCOPE = "openid"
        private const val MAX_OAUTH2_ERROR_BODY_BYTES = 8192L

        /** The grant URN of the native sign-in operation (CONTRACT.md §37.1). */
        const val PROVIDER_ID_TOKEN_GRANT_TYPE: String = "urn:axiam:params:oauth:grant-type:provider-id-token"

        /** The ninth `oidcBegin` query parameter and the PAR body field (§12.1, §26.2 rule 8). */
        private const val IDP_HINT_PARAM = "axiam_idp_hint"

        /** §12.1 `idp_hint` rule 2: the longest hint accepted, in UTF-8 bytes. */
        private const val MAX_IDP_HINT_BYTES = 256

        /** The eight query parameters [oidcBegin] owns (§12.1 rule 5). */
        private val RESERVED_AUTHORIZE_PARAMS = setOf(
            "response_type",
            "client_id",
            "redirect_uri",
            "scope",
            "state",
            "nonce",
            "code_challenge",
            "code_challenge_method",
        )

        /** Shape of a UUID, used to reject a slug where §12.3 rule 4 requires a UUID. */
        private val UUID_RE = Regex(
            "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
            RegexOption.IGNORE_CASE,
        )

        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
    }
}

private fun JsonObject.str(key: String): String =
    this[key]?.jsonPrimitive?.let { if (it is JsonNull) null else it.content }
        ?: throw NetworkError("response is missing the required field \"$key\"")

private fun JsonObject.strOrNull(key: String): String? =
    this[key]?.jsonPrimitive?.let { if (it is JsonNull) null else it.content }

private fun JsonObject.strList(key: String): List<String> =
    this[key]?.jsonArray?.map { it.jsonPrimitive.content } ?: emptyList()

/**
 * The `null`-distinguishing sibling of [strList]: `null` when the member is
 * absent (or JSON `null`), an empty list when the server really sent `[]`.
 *
 * Discovery members that RFC 8414 gives no default to need that distinction —
 * "the document said nothing" and "the document said none" are different
 * facts, and [strList]'s `emptyList()` fallback erases the difference.
 */
private fun JsonObject.strListOrNull(key: String): List<String>? =
    (this[key] as? JsonArray)?.map { it.jsonPrimitive.content }

private fun JsonObject.long(key: String): Long =
    strOrNull(key)?.toLongOrNull() ?: throw NetworkError("response is missing the required field \"$key\"")

private fun JsonObject.longOrNull(key: String): Long? = strOrNull(key)?.toLongOrNull()

private fun JsonObject.intOrNull(key: String): Int? = strOrNull(key)?.toIntOrNull()

private fun JsonObject.boolOrFalse(key: String): Boolean = strOrNull(key)?.toBoolean() ?: false
