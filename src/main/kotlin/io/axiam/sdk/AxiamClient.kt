package io.axiam.sdk

import io.axiam.sdk.internal.readText
import io.axiam.sdk.internal.OneShotBody
import okhttp3.CookieJar
import okhttp3.Cookie
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Deferred
import kotlinx.coroutines.CompletableDeferred
import io.axiam.sdk.internal.withTotalDeadline
import io.axiam.sdk.internal.totalTimeoutMillis
import io.axiam.sdk.internal.SignIn
import io.axiam.sdk.internal.SessionTag
import io.axiam.sdk.internal.Detached
import io.axiam.sdk.internal.Departure
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.AxiamException
import io.axiam.sdk.errors.AuthzError
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.internal.AuthHeaderInterceptor
import io.axiam.sdk.internal.GuardPolicy
import io.axiam.sdk.internal.JwksVerifier
import io.axiam.sdk.internal.PresentedProofs
import io.axiam.sdk.internal.NoRedirects
import io.axiam.sdk.internal.NoSessionCredentialsNetworkInterceptor
import io.axiam.sdk.internal.RefreshGuard
import io.axiam.sdk.internal.RevocationFeed
import io.axiam.sdk.internal.SessionState
import io.axiam.sdk.internal.UrlPolicy
import io.axiam.sdk.internal.Sessionless
import io.axiam.sdk.internal.TlsFactory
import io.axiam.sdk.oidc.AuthorizationRequest
import io.axiam.sdk.oidc.DeviceAuthorization
import io.axiam.sdk.oidc.RequestedPermission
import io.axiam.sdk.oidc.RequestingPartyToken
import io.axiam.sdk.oidc.ResourceSet
import io.axiam.sdk.oidc.UmaExchangeTicketParams
import io.axiam.sdk.oidc.DeviceAuthorizeParams
import io.axiam.sdk.oidc.DeviceLoginParams
import io.axiam.sdk.oidc.DevicePollParams
import io.axiam.sdk.oidc.ExchangedToken
import io.axiam.sdk.oidc.IntrospectParams
import io.axiam.sdk.oidc.LogoutUrlParams
import io.axiam.sdk.oidc.IntrospectionResult
import io.axiam.sdk.oidc.LoginClientCredentialsParams
import io.axiam.sdk.oidc.OidcBeginParams
import io.axiam.sdk.oidc.ProviderIdTokenLoginParams
import io.axiam.sdk.oidc.ProviderNonce
import io.axiam.sdk.oidc.OidcConfiguration
import io.axiam.sdk.oidc.OidcExchangeParams
import io.axiam.sdk.oidc.OidcRefreshParams
import io.axiam.sdk.oidc.TokenExchangeParams
import io.axiam.sdk.oidc.VerifiedLogoutToken
import io.axiam.sdk.oidc.OidcSupport
import io.axiam.sdk.oidc.OidcTokenSet
import io.axiam.sdk.oidc.RevokeParams
import io.axiam.sdk.oidc.FederationProviderList
import io.axiam.sdk.oidc.PROTOCOL_OAUTH2
import io.axiam.sdk.oidc.SsoCompleteHandoffParams
import io.axiam.sdk.oidc.SsoCompleteOauth2Params
import io.axiam.sdk.oidc.SsoCompleteParams
import io.axiam.sdk.oidc.SsoCompleteResult
import io.axiam.sdk.oidc.SsoProvidersParams
import io.axiam.sdk.oidc.SsoStartOauth2Params
import io.axiam.sdk.oidc.SsoStartParams
import io.axiam.sdk.oidc.SsoStartResult
import io.axiam.sdk.opaque.KsfParams
import io.axiam.sdk.opaque.Opaque
import io.axiam.sdk.opaque.OpaqueEnrollment
import io.axiam.sdk.account.LinkProof
import io.axiam.sdk.account.SecondFactorProof
import io.axiam.sdk.account.MfaEnrollment
import io.axiam.sdk.account.MyProviderLinks
import io.axiam.sdk.account.NativeProviderLinkStart
import io.axiam.sdk.account.ProviderLinkOffer
import io.axiam.sdk.account.ProviderLinkResult
import io.axiam.sdk.account.ProviderLinkStart
import io.axiam.sdk.account.ProviderLinkStepUp
import io.axiam.sdk.account.ProviderLinkSupport
import io.axiam.sdk.account.PasswordResetConfirmation
import io.axiam.sdk.account.PasswordResetContext
import io.axiam.sdk.account.PasswordResetRequest
import io.axiam.sdk.oidc.OidcParParams
import io.axiam.sdk.oidc.PushedAuthorizationRequest
import io.axiam.sdk.webauthn.WebauthnChallenge
import io.axiam.sdk.webauthn.WebauthnCredential
import io.axiam.sdk.webauthn.WebauthnLoginResult
import io.axiam.sdk.webauthn.WebauthnWorkspace
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonObjectBuilder
import kotlinx.serialization.json.add
import kotlinx.serialization.json.addJsonObject
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import io.axiam.sdk.internal.DecisionMemo
import io.axiam.sdk.internal.Retry
import io.axiam.sdk.internal.TelemetryDispatcher
import io.axiam.sdk.telemetry.TelemetryEvent
import io.axiam.sdk.telemetry.TelemetryHook
import java.io.IOException
import java.net.CookieManager
import java.net.CookiePolicy
import java.time.Duration
import java.util.UUID
import kotlin.time.toKotlinDuration

/**
 * The AXIAM Kotlin SDK's public REST entry point (CONTRACT.md §1–§7, §9).
 *
 * All auth/authz operations are `suspend` functions (coroutines) — the
 * canonical names ARE the suspend forms (§1); there are no `*Async` twins. A
 * caller needing a blocking form wraps a call in `runBlocking`.
 *
 * Construction is only via [builder]: `tenantId` (a tenant slug or UUID string)
 * is required (§5) — there is no default tenant. Owns exactly one
 * [RefreshGuard], one [SessionState], and one [JwksVerifier].
 *
 * Conforms to CONTRACT.md §1–§7, §9–§11 (including §6.1 mTLS).
 */
class AxiamClient private constructor(
    private val core: Core,
    /**
     * CONTRACT.md §5.2 rule 1 (contract 1.51) — the tenant THIS HANDLE acts on.
     *
     * `null` means no `X-Axiam-Tenant` is sent, and the principal acts on its
     * own tenant. Held on the handle rather than on [core]: [actingTenant] and
     * [clearActingTenant] each return a NEW `AxiamClient` sharing this same
     * [core] — session, cookie jar, `httpClient`, refresh guard, telemetry,
     * decision memo — so a provisioning task acting on tenant A and another
     * acting on tenant B can share one session without either rewriting the
     * other's header between the moment it decides and the moment it sends.
     */
    private val actingTenant: UUID?,
) : AutoCloseable {

    /** The only construction path from a [Builder]: builds a fresh [Core]. */
    internal constructor(b: Builder) : this(Core.build(b), b.actingTenant)

    private val baseUrl: String get() = core.baseUrl
    private val tenantId: String get() = core.tenantId

    /** CONTRACT.md §10.1 rule 5 — unset (the default) means "do not check". */
    private val expectedIssuer: String? get() = core.expectedIssuer
    private val revocationFeed: RevocationFeed? get() = core.revocationFeed

    /** CONTRACT.md §10.1 rule 6 — unset (the default) means "do not check". */
    internal val guardPolicy: GuardPolicy get() = core.guardPolicy

    private val httpClient: OkHttpClient get() = core.httpClient
    private val refreshGuard: RefreshGuard get() = core.refreshGuard
    private val jwksVerifier: JwksVerifier get() = core.jwksVerifier
    private val session: SessionState get() = core.session
    private val oidcSupport: OidcSupport get() = core.oidcSupport

    /** §38: per handle, because the acting tenant is ([actingTenant]); stateless otherwise. */
    private val providerLinks: ProviderLinkSupport by lazy {
        ProviderLinkSupport(httpClient, baseUrl, session, actingTenant, ::replayedOn401)
    }
    private val presentsClientCertificate: Boolean get() = core.presentsClientCertificate

    /**
     * §16.1 disable switch. There is deliberately no field for the attempt cap,
     * base delay or delay cap: §16.1 forbids raising them, and eleven SDKs
     * agreeing on one table is the point.
     */
    private val retryEnabled: Boolean get() = core.retryEnabled

    /** §17 decision memo. Disabled unless the builder was given a TTL. */
    private val decisionMemo: DecisionMemo get() = core.decisionMemo

    /** §19 telemetry dispatcher. Inert unless a hook was installed. */
    private val telemetry: TelemetryDispatcher get() = core.telemetry

    /** §16 jitter source, injectable for tests. */
    private val jitter: () -> Double get() = core.jitter

    /** §18 shutdown flag, read on every operation. */
    private val closed: java.util.concurrent.atomic.AtomicBoolean get() = core.closed

    /**
     * CONTRACT.md §5.2.2 — the tenant the signed-in principal's record *lives* in,
     * as reported by the login response.
     *
     * Distinct from [tenantId], which is the tenant being acted on: the two
     * diverge for an organization-level principal that has selected another one.
     * Read by [opaqueEnrollmentForSelf], which must seal a §23 record against the
     * account's own tenant rather than whichever one this client is currently
     * pointed at. `null` until a login completes. Backed by an `AtomicReference`
     * on [core] — shared by every handle over one session — because a client is
     * shared across coroutines and a stale read here would seal against the wrong
     * tenant — the whole failure this field exists to prevent.
     */
    private var principalTenantId: UUID?
        get() = session.principalTenant.get()
        set(value) { session.principalTenant.set(value) }

    /**
     * CONTRACT.md §5.2 rule 1 / §5.2.3 rule 4 (contract 1.51) — what the last
     * completed login on this SESSION reported about the principal's reach,
     * shared by every handle over it (an `AtomicReference` on [core], exactly
     * like [principalTenantId]).
     *
     * `null` until a password or MFA login (or OPAQUE, or the forced MFA-setup
     * completion — every path that reads a `user` object) reports one, and reset
     * to `null` by [logout] and by every session-establishing call that does
     * NOT report one (OPAQUE's `mode`-driven retry aside, WebAuthn's plain
     * login). `null` is "nothing known" — it gates nothing, and [acting_tenant]
     * sends the header and lets the server's `403` answer — never "not
     * organization-level", which absence must not be read as (CONTRACT.md
     * §5.2 rule 1: "a client holding no login result has nothing to gate on").
     */
    private var principalReachGate: PrincipalReachGate?
        get() = core.principalReachGate.get()
        set(value) { core.principalReachGate.set(value) }

    /**
     * What a completed login reported about the signed-in principal's reach
     * (CONTRACT.md §5.2 rule 1 / §5.2.3 rule 4) — the input to [acting_tenant]'s
     * client-side gate.
     *
     * A dedicated type rather than reusing [PrincipalScope]: that one already
     * means something else (§5.2.2's "where the principal lives", read off the
     * SAME login response) and does not carry `organization_level`, which lives
     * on [LoginResult] directly. Keeping the two separate is what lets each
     * evolve on its own section of the contract.
     */
    private data class PrincipalReachGate(
        val organizationLevel: Boolean,
        val reachableTenantIds: List<UUID>?,
    )

    /**
     * Everything a session needs that is expensive to build and MUST be shared
     * by every [AxiamClient] handle over it — the `httpClient` (its connection
     * pool, TLS context and cookie jar), the [SessionState], the single-flight
     * [RefreshGuard], the §17 [DecisionMemo], the §19 [TelemetryDispatcher] — so
     * that [acting_tenant] and [clear_acting_tenant] can hand back a new handle
     * that differs ONLY in [actingTenant] without rebuilding any of it, and so
     * that mutable session-wide state ([principalTenantId], [principalReachGate])
     * is visible to every handle rather than snapshotted per handle.
     *
     * Built exactly once per session, by [Core.build] from a [Builder] — never
     * from [acting_tenant]/[clear_acting_tenant], which pass the SAME instance
     * through.
     */
    private class Core(
        val baseUrl: String,
        val tenantId: String,
        val expectedIssuer: String?,
        val revocationFeed: RevocationFeed?,
        val epochSeconds: () -> Long,
        val guardPolicy: GuardPolicy,
        val httpClient: OkHttpClient,
        val refreshGuard: RefreshGuard,
        val jwksVerifier: JwksVerifier,
        val session: SessionState,
        val oidcSupport: OidcSupport,
        val retryEnabled: Boolean,
        val decisionMemo: DecisionMemo,
        val telemetry: TelemetryDispatcher,
        val jitter: () -> Double,
        val closed: java.util.concurrent.atomic.AtomicBoolean,
        val principalReachGate: java.util.concurrent.atomic.AtomicReference<PrincipalReachGate?>,
        /**
         * CONTRACT.md §6.1 rule 7 — whether this session was built with a
         * client identity certificate ([Builder.clientCertificate]). Gates
         * [AxiamClient.authenticateDevice] client-side, with zero wire calls,
         * on a client that has none.
         */
        val presentsClientCertificate: Boolean,
        /**
         * CONTRACT.md §6.2 rule 4 (contract 1.70) — whether the SDK-built TLS
         * context offers `X25519MLKEM768` first in this runtime. The REST answer
         * additionally depends on [httpClient]'s connection specs.
         */
        val tlsOffersPostQuantum: Boolean,
    ) {
        companion object {
            private fun readOnly(store: CookieManager): java.net.CookieHandler = object : java.net.CookieHandler() {
                override fun get(
                    uri: java.net.URI,
                    requestHeaders: Map<String, List<String>>,
                ): Map<String, List<String>> = store.get(uri, requestHeaders)

                override fun put(uri: java.net.URI, responseHeaders: Map<String, List<String>>) = Unit
            }

            /** The former `init {}` body: every one-time, session-wide construction step. */
            fun build(b: Builder): Core {
                val baseUrl = b.baseUrl.trimEnd('/')
                val tenantId = b.tenantId
                val cookieManager = CookieManager(null, CookiePolicy.ACCEPT_ALL)
                val session = SessionState(cookieManager, baseUrl, tenantId, b.orgSlug, b.orgId)
                session.presentsClientCertificate = b.clientCertPem != null

                val tls = TlsFactory.build(b.customCaPem, b.clientCertPem, b.clientKeyPem)
                // §6 / §6.1: the JWKS fetch trusts the same CAs; the client identity goes only to the base URL's origin.
                val jwksTls = io.axiam.sdk.internal.JwksTls(
                    withIdentity = tls.sslContext.socketFactory,
                    trustOnly = TlsFactory.build(b.customCaPem, null, null).sslContext.socketFactory,
                )

                val base = b.overrideHttpClient?.newBuilder() ?: OkHttpClient.Builder()
                val httpClient = base
                    // §4: per-client cookie jar. §6/§6.1: strict TLS (+ optional customCa,
                    // + optional client identity) is ALWAYS re-applied — an override can
                    // never drop the jar or weaken verification.
                    // Read-only: SessionState.guardSessionCookies is the only writer (§9 rule 8).
                    .cookieJar(okhttp3.JavaNetCookieJar(readOnly(cookieManager)))
                    .sslSocketFactory(tls.sslContext.socketFactory, tls.trustManager)
                    // §6 (contract 1.77): a redirect from https to http would leave the encrypted channel.
                    .followSslRedirects(false)
                    // §6.3: TLS 1.3 only, whatever the base client's specs said; a
                    // base that refused cleartext (loopback dev only) keeps refusing it.
                    .connectionSpecs(
                        listOf(TLS_1_3_ONLY) +
                            (b.overrideHttpClient?.connectionSpecs ?: listOf(okhttp3.ConnectionSpec.CLEARTEXT))
                                .filterNot { it.isTls },
                    )
                    .connectTimeout(b.connectTimeout)
                    .readTimeout(b.readTimeout)
                    .writeTimeout(b.writeTimeout)
                    .addInterceptor(AuthHeaderInterceptor(session))
                    // §24.1 (contract 1.45): the `Cookie` half of the setup/register/*
                    // credential suppression has to run after BridgeInterceptor has
                    // applied the jar, so it is a network interceptor rather than
                    // living beside the rest of AuthHeaderInterceptor's logic.
                    .addNetworkInterceptor(NoSessionCredentialsNetworkInterceptor(session))
                    .addNetworkInterceptor(session::guardSessionCookies)
                    .addNetworkInterceptor(NoRedirects)
                    .build()
                session.attachHttpClient(httpClient)

                val telemetry = TelemetryDispatcher(b.telemetryHook)
                val closed = java.util.concurrent.atomic.AtomicBoolean(false)
                val decisionMemo = DecisionMemo(b.decisionMemoTtl.toKotlinDuration())
                // §17.1 rule 9: whatever stores new credentials clears the memo with it.
                session.onCredentialsChanged { decisionMemo.clear() }
                // §19.2 rule 6: a setting we lowered is reported, not swallowed. The
                // memo TTL is the only clamped setting here — §16.1's table is not
                // configurable, only switchable — so it is the only emitter.
                decisionMemo.reportClamp(b.decisionMemoTtl.toKotlinDuration(), telemetry)
                // Built before `oidcSupport` so its session-established callback can
                // close over the SAME reference `Core` ends up holding, rather than a
                // separate one `oidcSupport` could reset without effect.
                val principalReachGateRef =
                    java.util.concurrent.atomic.AtomicReference<PrincipalReachGate?>(null)

                // CONTRACT.md §12 — built on this SAME httpClient (§4 cookie jar, §6
                // TLS, §5 tenant header via AuthHeaderInterceptor already installed
                // above) and this SAME session (for org defaults / tenant_id
                // resolution), never a forked transport.
                val oidcSupport = OidcSupport(
                    httpClient = httpClient,
                    baseUrl = baseUrl,
                    configuredTenantId = tenantId,
                    session = session,
                    oidcClientId = b.oidcClientId,
                    oidcClientSecret = b.oidcClientSecret,
                    discoveryTtlMs = b.oidcDiscoveryTtlMs,
                    clockSkewSecInput = b.oidcClockSkewSec,
                    // §6.1 is all-or-nothing: TlsFactory.build above has already
                    // refused a half-configured pair, so either half implies both.
                    presentsClientCertificate = b.clientCertPem != null,
                    // §6: the JWKS fetch (an ID or logout token's key set) uses the same TLS stack.
                    jwksTls = jwksTls,
                    expectedIssuer = b.expectedIssuer,
                    epochSeconds = b.epochSeconds,
                    // §5.2 rule 1 / "For C-12" answer 5: every SSO/federation
                    // completion establishes a session with no LoginUserInfo to
                    // read a reach from — reset the gate exactly as
                    // webauthnFinish and authenticateDevice do, and drop
                    // whatever the PREVIOUS principal had memoized (§17.1
                    // rule 9's reasoning, applied here too).
                    onSessionEstablishedWithUnknownScope = { principalReachGateRef.set(null) },
                    // §33.7 rule 5: cibaPoll follows §16 like any read.
                    retryEnabled = b.retryEnabled,
                    telemetry = telemetry,
                    jitter = b.jitterSource,
                    ensureOpen = {
                        if (closed.get()) {
                            throw NetworkError("client is closed: this AxiamClient was shut down with close()")
                        }
                    },
                )

                return Core(
                    baseUrl = baseUrl,
                    tenantId = tenantId,
                    expectedIssuer = b.expectedIssuer,
                    revocationFeed = b.revocationFeed
                        ?: b.revocationFeedInterval?.let { RevocationFeed(Sessionless.of(httpClient), baseUrl, it) },
                    epochSeconds = b.epochSeconds,
                    guardPolicy = GuardPolicy(
                        b.expectedAudience,
                        b.expectedAudiences,
                        b.acceptAnyTenantAudience,
                        b.acceptPermissionTokens,
                    ),
                    httpClient = httpClient,
                    refreshGuard = RefreshGuard(session::sessionGeneration),
                    jwksVerifier = JwksVerifier(baseUrl, jwksTls.withIdentity),
                    session = session,
                    oidcSupport = oidcSupport,
                    retryEnabled = b.retryEnabled,
                    decisionMemo = decisionMemo,
                    telemetry = telemetry,
                    jitter = b.jitterSource,
                    closed = closed,
                    principalReachGate = principalReachGateRef,
                    presentsClientCertificate = b.clientCertPem != null,
                    tlsOffersPostQuantum = tls.offersPostQuantum,
                )
            }
        }
    }

    // ---- SDK-internal accessors (middleware/§10 seam) --------------------

    /** This client's configured tenant identifier (§5). */
    fun tenantId(): String = tenantId

    /**
     * The tenant this handle acts on, if any — CONTRACT.md §5.2 rule 1.
     *
     * `null` means no `X-Axiam-Tenant` is sent, and the principal acts on its
     * own tenant.
     */
    fun actingTenantId(): UUID? = actingTenant

    /**
     * A handle to this client that acts on [tenantId] — CONTRACT.md §5.2 rule 1
     * (contract 1.51).
     *
     * The returned handle shares everything with `this` — session, cookie jar,
     * refresh guard, telemetry, decision memo — and differs only in the
     * `X-Axiam-Tenant` it sends. `this` is unchanged, so two tasks can act on
     * two tenants at once over one session. Call [clearActingTenant] (or simply
     * keep using `this`) to act on the principal's own tenant again.
     *
     * Meaningful only for an **organization-level** principal; see
     * [Builder.withActingTenant] for what the header does and does not reach
     * (not `X-Tenant-ID`, not gRPC — this SDK ships none).
     *
     * @throws AuthzError, with **no** wire call, when this client holds a login
     *   result that reported the principal's reach and that result says the
     *   header would be refused: `organizationLevel: false` (an ordinary tenant
     *   principal is a principal of one tenant, and the server answers `403` to
     *   anything else), or [tenantId] outside a reported `reachableTenantIds`
     *   (§5.2.3 rule 4). A client holding no such result — a service account
     *   from client credentials or an injected token, or a session completed
     *   without reporting the flag (an SSO/federation completion, or a plain
     *   WebAuthn authentication; see the CHANGELOG) — has nothing to gate on,
     *   so the handle is returned and the server's `403` is the answer. OPAQUE
     *   and the MFA-setup completion DO report the flag, exactly as `login`
     *   and `verifyMfa` do — they read the same `user` object through
     *   `loginScopeOf` and gate on it like any other login.
     */
    fun actingTenant(tenantId: UUID): AxiamClient {
        principalReachGate?.let { gate ->
            if (!gate.organizationLevel) {
                throw AuthzError(
                    "acting_tenant: the signed-in principal is not organization-level, so it " +
                        "cannot act on another tenant — the server would answer 403 " +
                        "(CONTRACT.md §5.2 rule 1)",
                    resourceId = tenantId.toString(),
                )
            }
            val reachable = gate.reachableTenantIds
            if (reachable != null && tenantId !in reachable) {
                throw AuthzError(
                    "acting_tenant: the signed-in principal's roles do not reach this tenant — " +
                        "it is not in reachableTenantIds, and the server refuses the header " +
                        "with 403 (CONTRACT.md §5.2.3 rule 4)",
                    resourceId = tenantId.toString(),
                )
            }
        }
        return AxiamClient(core, tenantId)
    }

    /**
     * A handle to this client that sends **no** `X-Axiam-Tenant` — the clear
     * form CONTRACT.md §5.2 rule 1 requires. The principal then acts on its own
     * tenant. Everything else is shared with `this`, as for [actingTenant].
     */
    fun clearActingTenant(): AxiamClient = AxiamClient(core, null)

    /**
     * `X-Axiam-Tenant` when this handle acts on a tenant, nothing otherwise —
     * CONTRACT.md §5.2 rule 1.
     */
    private fun Request.Builder.actingTenantHeader(): Request.Builder =
        actingTenant?.let { header(ACTING_TENANT_HEADER, it.toString()) } ?: this

    /**
     * This client's configured §10.1 row 6 expected audience ([Builder.expectedAudience]),
     * or `null` when unset.
     *
     * Exposed so a §28 guard can read the client's own already-configured
     * value rather than needing a second audience option — CONTRACT.md §28.5
     * rule 2 forbids adding one, since "expected audience" is this exact
     * setting under whatever name the SDK already gives it.
     */
    fun expectedAudience(): String? = guardPolicy.audiences.singleOrNull()

    /**
     * The CONTRACT.md §27 management API, acting as this client's session.
     *
     * A view over the client, not a connection: building one performs no I/O
     * (§27.2 rule 1), so there is nothing to cache and nothing to close.
     * Everything it issues goes through this client's own request path, so §3
     * CSRF, the §4 cookie jar, the §5 tenant header, §6 TLS, §16 retry and §19
     * telemetry all apply unchanged.
     */
    fun management(): io.axiam.sdk.management.ManagementApi =
        io.axiam.sdk.management.ManagementApi(managementTransport())

    /** [openCheck] runs before every request, after the ids of its path are resolved; tests replace it. */
    internal fun managementTransport(openCheck: () -> Unit = ::ensureOpen) =
        io.axiam.sdk.internal.ManagementTransport(
            http = httpClient,
            baseUrl = baseUrl,
            sessionState = session,
            telemetry = telemetry,
            retryEnabled = retryEnabled,
            ensureOpen = openCheck,
            actingTenant = actingTenant,
            refreshGuard = refreshGuard,
        )

    // ---- CONTRACT.md §27.2/§27.3: the namespace handles, on the client ----
    //
    // `client.serviceAccounts.rotateSecret(id)` -- the form §27.3's Kotlin row shows,
    // a PROPERTY rather than a function. `management()` above reaches the same handles
    // behind one accessor, which §27.2 rule 4 makes the ADDITIONAL one ("SHOULD
    // additionally be reachable behind one accessor"); shipping only that had the two
    // the wrong way round, with the optional form present and the one the naming map
    // specifies absent.
    //
    // Each delegates to management(), so rule 4's "where an SDK offers both, the two
    // MUST return equivalent handles" holds structurally rather than by two code paths
    // agreeing to stay in step. A `get()` rather than a stored `val`: §27.2 rule 1 says
    // acquiring a handle performs no I/O, and a stored property would build all 28 of
    // them -- and a ManagementTransport apiece -- when a client is constructed.

    /**
     * The organizations operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().organizations()` (§27.2 rule 4).
     */
    val organizations: io.axiam.sdk.management.OrganizationsApi
        get() = management().organizations()

    /**
     * The tenants operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().tenants()` (§27.2 rule 4).
     */
    val tenants: io.axiam.sdk.management.TenantsApi
        get() = management().tenants()

    /**
     * The users operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().users()` (§27.2 rule 4).
     */
    val users: io.axiam.sdk.management.UsersApi
        get() = management().users()

    /**
     * The groups operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().groups()` (§27.2 rule 4).
     */
    val groups: io.axiam.sdk.management.GroupsApi
        get() = management().groups()

    /**
     * The roles operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().roles()` (§27.2 rule 4).
     */
    val roles: io.axiam.sdk.management.RolesApi
        get() = management().roles()

    /**
     * The permissions operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().permissions()` (§27.2 rule 4).
     */
    val permissions: io.axiam.sdk.management.PermissionsApi
        get() = management().permissions()

    /**
     * The resources operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().resources()` (§27.2 rule 4).
     */
    val resources: io.axiam.sdk.management.ResourcesApi
        get() = management().resources()

    /**
     * The scopes operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().scopes()` (§27.2 rule 4).
     */
    val scopes: io.axiam.sdk.management.ScopesApi
        get() = management().scopes()

    /**
     * The service_accounts operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().serviceAccounts()` (§27.2 rule 4).
     */
    val serviceAccounts: io.axiam.sdk.management.ServiceAccountsApi
        get() = management().serviceAccounts()

    /**
     * The certificates operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().certificates()` (§27.2 rule 4).
     */
    val certificates: io.axiam.sdk.management.CertificatesApi
        get() = management().certificates()

    /**
     * The ca_certificates operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().caCertificates()` (§27.2 rule 4).
     */
    val caCertificates: io.axiam.sdk.management.CaCertificatesApi
        get() = management().caCertificates()

    /**
     * The pgp_keys operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().pgpKeys()` (§27.2 rule 4).
     */
    val pgpKeys: io.axiam.sdk.management.PgpKeysApi
        get() = management().pgpKeys()

    /**
     * The webhooks operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().webhooks()` (§27.2 rule 4).
     */
    val webhooks: io.axiam.sdk.management.WebhooksApi
        get() = management().webhooks()

    /**
     * The oauth2_clients operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().oauth2Clients()` (§27.2 rule 4).
     */
    val oauth2Clients: io.axiam.sdk.management.Oauth2ClientsApi
        get() = management().oauth2Clients()

    /**
     * The federation operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().federation()` (§27.2 rule 4).
     */
    val federation: io.axiam.sdk.management.FederationApi
        get() = management().federation()

    /**
     * The notification_rules operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().notificationRules()` (§27.2 rule 4).
     */
    val notificationRules: io.axiam.sdk.management.NotificationRulesApi
        get() = management().notificationRules()

    /**
     * The email_config operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().emailConfig()` (§27.2 rule 4).
     */
    val emailConfig: io.axiam.sdk.management.EmailConfigApi
        get() = management().emailConfig()

    /**
     * The email_templates operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().emailTemplates()` (§27.2 rule 4).
     */
    val emailTemplates: io.axiam.sdk.management.EmailTemplatesApi
        get() = management().emailTemplates()

    /**
     * The settings operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().settings()` (§27.2 rule 4).
     */
    val settings: io.axiam.sdk.management.SettingsApi
        get() = management().settings()

    /**
     * The scim_tokens operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().scimTokens()` (§27.2 rule 4).
     */
    val scimTokens: io.axiam.sdk.management.ScimTokensApi
        get() = management().scimTokens()

    /**
     * The reactors operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().reactors()` (§27.2 rule 4).
     */
    val reactors: io.axiam.sdk.management.ReactorsApi
        get() = management().reactors()

    /**
     * The webauthn_policy operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().webauthnPolicy()` (§27.2 rule 4).
     */
    val webauthnPolicy: io.axiam.sdk.management.WebauthnPolicyApi
        get() = management().webauthnPolicy()

    /**
     * The audit operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().audit()` (§27.2 rule 4).
     */
    val audit: io.axiam.sdk.management.AuditApi
        get() = management().audit()

    /**
     * The privacy operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().privacy()` (§27.2 rule 4).
     */
    val privacy: io.axiam.sdk.management.PrivacyApi
        get() = management().privacy()

    /**
     * The platform operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().platform()` (§27.2 rule 4).
     */
    val platform: io.axiam.sdk.management.PlatformApi
        get() = management().platform()

    /**
     * The directory operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().directory()` (§27.2 rule 4).
     */
    val directory: io.axiam.sdk.management.DirectoryApi
        get() = management().directory()

    /**
     * The saml operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().saml()` (§27.2 rule 4).
     */
    val saml: io.axiam.sdk.management.SamlApi
        get() = management().saml()

    /**
     * The ssf operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().ssf()` (§27.2 rule 4).
     */
    val ssf: io.axiam.sdk.management.SsfApi
        get() = management().ssf()

    /**
     * The scim_targets operations.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().scimTargets()` (§27.2 rule 4).
     */
    val scimTargets: io.axiam.sdk.management.ScimTargetsApi
        get() = management().scimTargets()

    /**
     * The network operations (CONTRACT.md §36, contract 1.62): the tenant's
     * segments, reply profiles and `Session-Timeout` cap.
     *
     * Acquiring the handle performs no I/O (§27.2 rule 1). The same handle as
     * `management().network()` (§27.2 rule 4). The namespace is human-only: a
     * service-account token meets `401`. There is no method for the placement
     * decision `POST /api/v1/network/decide`: its caller is a FreeRADIUS server,
     * not an SDK client (§36.11).
     */
    val network: io.axiam.sdk.management.NetworkApi
        get() = management().network()

    /**
     * The organization UUID this client can address, if one has resolved.
     *
     * The value §27.4 rule 3 interpolates into every `{org_id}` path: the
     * `orgId(...)` the client was built with, else the `org_id` claim of the
     * live access token. `null` until one of those exists — notably, before
     * [login] on a client built with an organization *slug*, since resolving a
     * slug would cost a wire call the caller did not ask for.
     *
     * Public because §27 has routes where `{org_id}` names the organization
     * being administered rather than the calling context, and those take it as
     * an ordinary argument. Without this, a caller would have no way to pass
     * the same organization the implicit routes are using.
     */
    fun resolvedOrgId(): java.util.UUID? = session.resolvedOrgId()

    /**
     * The tenant UUID this client can address, if one has resolved.
     *
     * Read from the live access token's `tenant_id` claim, so it is `null`
     * until [login] (or an OAuth2 flow) has established a session. Distinct
     * from [tenantId], which is the identifier the client was built with and is
     * a slug as often as a UUID.
     *
     * Public for the same reason as [resolvedOrgId]: on `tenants` and on the
     * signing CAs under `caCertificates`, `{tenant_id}` names the tenant being
     * administered and is an argument rather than an implicit.
     */
    fun resolvedTenantId(): java.util.UUID? = session.resolvedTenantId()

    /** This client's trailing-slash-stripped base URL. */
    fun baseUrl(): String = baseUrl

    /** The shared, fully-configured OkHttpClient (cookie jar, strict TLS, header interceptor). */
    fun okHttpClient(): OkHttpClient = httpClient

    /**
     * CONTRACT.md §6.2 rule 4 (contract 1.70) — whether each TLS transport this SDK ships
     * offers the hybrid post-quantum group `X25519MLKEM768`, in this runtime, as configured.
     *
     * Derived from the stack in use, with no network I/O: the running JDK must implement the
     * group in JSSE and expose `SSLParameters.setNamedGroups` (JDK 20+), neither
     * `jdk.tls.namedGroups` nor `jdk.tls.disabledAlgorithms` may exclude it, and — for `rest` —
     * this client's OkHttp connection specs must allow TLS 1.3. Where the answer is `false` the
     * transport negotiates classical key exchange and nothing fails. The JSSE API cannot report
     * which group a connection negotiated, so this SDK exposes no
     * `negotiatedKeyExchangeGroup` (§6.2 rule 5 is a SHOULD).
     */
    fun postQuantumKexAvailable(): PostQuantumKexAvailability = PostQuantumKexAvailability(
        rest = core.tlsOffersPostQuantum && allowsTls13(httpClient.connectionSpecs),
        amqp = core.tlsOffersPostQuantum,
    )

    /** The single [JwksVerifier] used by the §10 middleware to verify sessions. */
    fun jwksVerifier(): JwksVerifier = jwksVerifier

    /**
     * Visible-for-testing seam onto `oidcRefresh`'s §9 coalescer; see
     * [io.axiam.sdk.internal.SingleFlight.afterPublishHook]. Lets a CONTRACT.md
     * §9 rule 6a test pin the "outcome published, slot not yet vacated" window
     * open deterministically. **Never set in production** (always `null`).
     */
    internal var oidcRefreshAfterPublishHook: (() -> Unit)?
        get() = oidcSupport.afterRefreshPublishHook
        set(value) {
            oidcSupport.afterRefreshPublishHook = value
        }

    /** Visible-for-testing: keys occupying `oidcRefresh`'s single-flight (digests, never tokens). */
    internal suspend fun oidcRefreshOccupiedKeys(): Set<Any> = oidcSupport.refreshOccupiedKeys()

    // ---- Auth methods (§1): login / verifyMfa / refresh / logout --------

    /**
     * `POST /api/v1/auth/login`. Returns a typed [LoginResult]; an MFA challenge
     * (HTTP 202) is an expected outcome, not an exception — check
     * [LoginResult.mfaRequired].
     */
    suspend fun login(email: String, password: String): LoginResult {
        ensureOpen()
        return login(email, password, session.beginSignIn())
    }

    private suspend fun login(email: String, password: String, signIn: SignIn): LoginResult {
        onCredentialChange()
        val body = buildJsonObject {
            putConfiguredTenant()
            session.configuredOrgId()?.let { put("org_id", it.toString()) }
                ?: session.configuredOrgSlug()?.let { put("org_slug", it) }
            put("username_or_email", email)
            put("password", password)
        }
        postSignIn(LOGIN_PATH, body, signIn).use { response ->
            when (response.code) {
                200 -> return adoptLogin(signIn, response)
                202 -> {
                    session.requireNotOvertaken(signIn)
                    val wire = readJson(response)
                    val challenge = wire["challenge_token"]?.jsonPrimitive?.content ?: ""
                    return LoginResult(mfaRequired = true, challengeToken = Sensitive.of(challenge))
                }
                403 -> {
                    // CONTRACT.md §25.2 rule 1: a 403 carrying
                    // mfa_setup_required is an OUTCOME, not a refusal. The
                    // tenant requires MFA, this account has none, and the
                    // server handed back the token to finish with.
                    //
                    // Matched on the body's own discriminant rather than the
                    // status alone: a genuine authorization refusal is also a
                    // 403, and only one of the two carries a setup_token. Read
                    // with peekBody so a non-matching 403 still reaches
                    // ErrorMapper with its body intact, both for the §2 authz
                    // mapping and so a non-JSON body stays an AuthzError rather
                    // than becoming a parse failure.
                    val setupToken = readSetupToken(response)
                    if (setupToken != null) {
                        session.requireNotOvertaken(signIn)
                        return LoginResult(
                            mfaRequired = false,
                            mfaSetupRequired = true,
                            setupToken = setupToken,
                        )
                    }
                    throw ErrorMapper.fromHttpStatus(403, "login failed", response)
                }
                else -> throw ErrorMapper.fromHttpStatus(response.code, "login failed", response)
            }
        }
    }

    /**
     * The `setup_token` from a §25.2 rule 1 `403`, or `null` when this 403 is an
     * ordinary authorization refusal.
     *
     * Non-destructive: the response body is left exactly as received.
     */
    private fun readSetupToken(response: Response): Sensitive<String>? = runCatching {
        val wire = Json.parseToJsonElement(
            response.peekBody(MAX_POLICY_PEEK_BYTES).string(),
        ).jsonObject
        val token = wire["setup_token"]?.jsonPrimitive?.contentOrNull
        val flagged = wire["mfa_setup_required"]?.jsonPrimitive?.content?.toBoolean() ?: false
        if (flagged && !token.isNullOrEmpty()) Sensitive.of(token) else null
    }.getOrNull()

    /**
     * `POST /api/v1/auth/mfa/verify` (§1), completing the two-phase flow started
     * by [login] when `mfaRequired` was `true`.
     */
    suspend fun verifyMfa(mfaToken: Sensitive<String>, totpCode: String): LoginResult {
        ensureOpen()
        val signIn = session.beginSignIn()
        onCredentialChange()
        val body = buildJsonObject {
            put("challenge_token", mfaToken.expose())
            put("totp_code", totpCode)
        }
        postSignIn(MFA_VERIFY_PATH, body, signIn).use { response ->
            if (response.code != 200) {
                throw ErrorMapper.fromHttpStatus(response.code, "MFA verification failed", response)
            }
            return adoptLogin(signIn, response)
        }
    }

    /**
     * `POST /api/v1/auth/refresh` (§1), routed through the single-flight
     * [RefreshGuard] (§9). A 401 on the refresh call itself is an [AuthError]
     * with no retry (§9.3).
     */
    suspend fun refresh() {
        ensureOpen()
        val askedUnder = session.sessionGeneration()
        decisionMemo.clear() // not onCredentialChange(): a refresh renews the same session
        val observed = session.refreshableAccessToken()
            ?: throw AuthError("no access token to refresh — call login() first")
        refreshGuard.refreshIfNeeded(observed, askedUnder) { session.doHttpRefresh(actingTenant, askedUnder) }
    }

    /**
     * `POST /api/v1/auth/logout` (§1, §9 rule 9). This client forgets the session first, whatever
     * follows; the call succeeds only when the server answers `204`. After an exception the session
     * may still be live at the server: do not tell the person that they are signed out.
     */
    suspend fun logout() {
        ensureOpen()
        // §9 rule 9: the client is cleared first, whatever the server then answers, so that
        // neither a slow answer nor a late one can touch what signs in next.
        val departure = session.depart()
        // §17.1 rule 9: after departing, so that a check answered until then leaves nothing behind.
        onCredentialChange()
        // §5.2 rule 1: forgets the previous principal's reach, so the next principal to sign in
        // on this session is not refused (or wrongly allowed) on someone else's login.
        principalReachGate = null
        // A logout the caller cancels half way would leave the session alive at the server.
        withContext(NonCancellable) { if (departure != null) endAtServer(departure) }
    }

    /**
     * Ends the departed session at the server. `POST /auth/logout` needs a valid access token:
     * without one, or on a `401`, the session is refreshed once for this purpose alone. A refused
     * refresh is reported too: it does not prove that the session is over.
     */
    private suspend fun endAtServer(departure: Departure) {
        var current = departure
        var refreshed = false
        val running = departure.inFlight
        if (running != null) {
            // never spend the same single-use refresh token twice
            refreshed = true
            current = renewedBy(departure, running, needed = departure.access == null)
        } else if (!departure.usable && departure.canRefresh) {
            refreshed = true
            current = renewedBy(departure, refreshDetached(departure), needed = true)
        }
        var response = sendLogout(current)
        try {
            if (response.code == 401 && !refreshed && current.canRefresh) {
                response.close()
                current = renewedBy(current, refreshDetached(current), needed = true)
                response = sendLogout(current)
            }
            if (response.code != 204) {
                throw ErrorMapper.fromHttpStatus(response.code, "logout failed", response)
            }
        } finally {
            response.close()
        }
    }

    /**
     * The credentials to log out with after [refresh]. A refresh that failed, a `401` included, is
     * reported when it is [needed]; else the access token held is used, an expired one included.
     */
    private suspend fun renewedBy(
        departure: Departure,
        refresh: Deferred<Departure.Answer>,
        needed: Boolean,
    ): Departure {
        val deadline = totalTimeoutMillis(httpClient)
        val outcome = runCatching {
            if (deadline == 0L) refresh.await() else withTimeout(deadline) { refresh.await() }
        }
        val answer = outcome.getOrElse {
            if (needed) throw NetworkError("logout failed: the refresh it needs did not answer", it)
            return departure
        }
        val renewed = if (answer.status < 300) departure.renewedBy(answer) else null
        if (renewed != null) return renewed
        if (!needed) return departure
        if (answer.status >= 300) {
            throw ErrorMapper.fromHttpStatus(answer.status, "logout failed: refresh refused", null)
        }
        throw AuthError("logout failed: the refresh set no access token")
    }

    private suspend fun refreshDetached(departure: Departure): Deferred<Departure.Answer> {
        val body = buildJsonObject {
            put("tenant_id", departure.tenantId)
            put("org_id", departure.orgId)
        }
        val request = detachedPost(SessionState.REFRESH_PATH, body, departure, departure.refreshCookies, null)
        val answer = CompletableDeferred<Departure.Answer>()
        try {
            executeDetached(request).use {
                answer.complete(
                    Departure.Answer(
                        it.code,
                        Cookie.parseAll(it.request.url, it.headers),
                        it.header("X-CSRF-Token"),
                    ),
                )
            }
        } catch (e: NetworkError) {
            answer.completeExceptionally(e)
        }
        return answer
    }

    private suspend fun sendLogout(departure: Departure): Response {
        val access = departure.access ?: throw AuthError("no active session to log out")
        val jti = SessionState.decodeUnverifiedClaims(access)?.jti
            ?: throw AuthError("access token has no session id (jti) to log out")
        val body = buildJsonObject { put("session_id", jti) }
        return executeDetached(detachedPost(LOGOUT_PATH, body, departure, departure.logoutCookies, access))
    }

    /** A logout's own request: every credential on it comes from [departure], none from the client. */
    private fun detachedPost(
        path: String,
        body: JsonObject,
        departure: Departure,
        cookies: List<Cookie>,
        bearer: String?,
    ): Request {
        val payload = Json.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA)
        val builder = Request.Builder()
            .url(baseUrl + path)
            .tag(Detached::class.java, Detached)
            .header("X-Tenant-ID", session.tenantId())
            .actingTenantHeader()
            .post(OneShotBody(payload))
        bearer?.let { builder.header("Authorization", "Bearer $it") }
        departure.csrfToken?.let { builder.header("X-CSRF-Token", it) }
        if (cookies.isNotEmpty()) builder.header("Cookie", cookies.joinToString("; ") { "${it.name}=${it.value}" })
        return builder.build()
    }

    private suspend fun executeDetached(request: Request): Response = withContext(Dispatchers.IO) {
        val client = httpClient.newBuilder().cookieJar(CookieJar.NO_COOKIES).build()
        try {
            client.newCall(request).withTotalDeadline(client).execute()
        } catch (e: IOException) {
            throw NetworkError("request failed: ${e.message}", e)
        }
    }

    // ---- §6.1 mTLS device login ------------------------------------------

    /**
     * `POST /api/v1/auth/device` (CONTRACT.md §6.1 rules 6-10, contract 1.51)
     * — authenticate this device via the client certificate it was built
     * with, adopting the result as this client's credential.
     *
     * One call, no request body. On success the returned [DeviceAuthResult]
     * is ALSO adopted: every subsequent REST call on this client (and on any
     * handle [actingTenant] derives from it, since they share [core]) sends
     * `Authorization: Bearer <accessToken>` automatically, exactly as a
     * successful [login] makes [checkAccess] and the §27 management surface
     * carry a session automatically.
     *
     * **Unlike [login], this is not a cookie.** The response carries no
     * `Set-Cookie` — there is no refresh token, by server design (§6.1 rule
     * 6) — so the adopted credential rides as a bearer token, never in the
     * cookie jar, and this client withholds any cookie a PRIOR session left
     * behind rather than send both: a device token next to a stale cookie is
     * the exact theft scenario RFC 8705 binding exists to close, and an SDK
     * that sent both would leave the server to guess which principal is
     * acting. There is also no reactive refresh: a later `401` on this
     * credential is surfaced as [io.axiam.sdk.errors.AuthError] as-is (§6.1
     * rule 8) — recovery is calling [authenticateDevice] again, which costs
     * one TLS handshake rather than spending a stored secret.
     *
     * @throws AuthError, with **zero wire calls**, when this client was built
     *   without [Builder.clientCertificate] (§6.1 rule 7): going to the wire
     *   without a certificate can only be refused with `401`, and a
     *   configuration mistake is not worth turning into a network round trip.
     * @throws AuthError when the server refuses the certificate: unknown,
     *   untrusted, expired, revoked, unbound to a service account, or bound
     *   to a `Server`-type certificate — all `401 authentication_failed`
     *   (§6.1 rule 8). The server's message is surfaced verbatim.
     */
    suspend fun authenticateDevice(): DeviceAuthResult {
        ensureOpen()
        // §6.1 rule 7: reachable only on a client configured with a
        // certificate. Kotlin's type system cannot express "this overload
        // requires §6.1 identity" without splitting AxiamClient in two, so
        // this is the client-side refusal rule 7 asks for instead — before
        // any request is built, let alone sent.
        if (!presentsClientCertificate) {
            throw AuthError(
                "authenticateDevice: this client was built without a client certificate " +
                    "(Builder.clientCertificate) — the server would refuse with 401 regardless, " +
                    "so this is refused locally with no wire call (CONTRACT.md §6.1 rule 7)",
            )
        }
        val signIn = session.beginSignIn()
        onCredentialChange()
        // Credential-free (rule 9's concern reaches this call too): a client
        // that held a prior cookie session must present the certificate
        // ALONE here, never the old session beside it.
        postEmptyCredentialFree(DEVICE_AUTH_PATH, signIn).use { response ->
            if (response.code != 200) {
                if (response.code == 401) {
                    // §6.1 rule 8: every refusal is a 401 -> AuthError, and
                    // "the message differs by case" is surfaced verbatim —
                    // unlike the shared ErrorMapper's fixed 401 message,
                    // which has no response to read from at every OTHER call
                    // site (a 403/409 body is the one case it already peeks).
                    // A refusal whose text broke off is still a refusal.
                    val detail = runCatching { response.body?.string() }.getOrNull()?.takeIf { it.isNotBlank() }
                    throw AuthError("authenticateDevice failed" + (detail?.let { ": $it" } ?: ""))
                }
                // A 429 (the route's own per-IP rate limit) falls through to
                // ErrorMapper's ordinary §16 handling and is never an auth
                // failure.
                throw ErrorMapper.fromHttpStatus(response.code, "authenticateDevice failed", response)
            }
            val wire = readJson(response)
            val accessToken = wire.str("access_token")
            val result = DeviceAuthResult(
                accessToken = Sensitive.of(accessToken),
                tokenType = wire["token_type"]?.jsonPrimitive?.contentOrNull ?: "Bearer",
                expiresIn = wire["expires_in"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L,
            )
            // §6.1's device login completes a session without reporting the
            // principal's reach (it IS a service-account token, aud axiam:m2m,
            // and no `user` object comes back to read one from) — reset
            // rather than carry a PREVIOUS login's gate into it, matching
            // every other session-establishing call that reports no scope
            // (§5.2 rule 1, "For C-12" answer 5).
            session.adopt(signIn, accessToken) { principalReachGate = null }
            return result
        }
    }

    // ---- OPAQUE, RFC 9807 (§23) -----------------------------------------

    /**
     * `POST /api/v1/auth/opaque/login/start` followed by `/finish` — OPAQUE
     * login, RFC 9807 (CONTRACT.md §23).
     *
     * A sibling of [login], not a replacement. It takes the same arguments and
     * returns the same [LoginResult], MFA branch included, so an application
     * can switch a tenant to OPAQUE without touching its own code.
     *
     * **What this does that [login] does not.** The password never leaves this
     * process. What crosses the wire is a blinded group element and a MAC,
     * neither useful without the account's registration record *and* the
     * tenant's OPRF seed — so a TLS-terminating proxy, an accidentally verbose
     * request log, or a heap dump on the server cannot capture a plaintext
     * password, because the server never has one. It also means a stolen record
     * database is not offline-crackable on its own, which is the
     * pre-computation resistance SRP could not offer. It does **not** protect
     * against a compromised AXIAM server.
     *
     * **One round trip, and no server-proof step.** SRP had to guess a group
     * before the server named one and restart the exchange if it guessed wrong;
     * `KE1` does not depend on the key-stretching function. And where the old
     * §23.3 rule 6 had to mandate an `M2` check in capitals — because skipping
     * it kept only half the protocol — RFC 9807's AKE authenticates the server
     * during the handshake, so opening `KE2` *is* the proof that it holds the
     * record. There is nothing left to skip.
     *
     * **Cost.** Runs the tenant's key-stretching function: Argon2id at 19 MiB
     * and t=2 by default, tens to hundreds of milliseconds of CPU plus that
     * memory, per attempt. That cost is the point — it is what makes a stolen
     * record expensive to attack even by someone holding the OPRF seed. It runs
     * on [Dispatchers.Default] rather than the caller's thread.
     *
     * **When `KE2` does not open** — a wrong password, an account that does not
     * exist, an account with no registration record, or a hostile endpoint, all
     * indistinguishable by design — nothing is sent to `login/finish`, and what
     * happens next is decided by the `mode` field of the `login/start`
     * response and by nothing else (§23.4 rule 7):
     *
     * - `optional`: this call retries over [login] with the same credentials
     *   before reporting anything, and returns that call's outcome — its
     *   [LoginResult] on success, its exception on failure. Under `optional` an
     *   account with no record is the ordinary case rather than an error: every
     *   account has none the moment an operator enables OPAQUE and acquires one
     *   only when its password is next set, so treating the failed exchange as
     *   final would lock out every user of a tenant mid-migration.
     * - `required`, an unrecognised value, or **no `mode` field at all** (a
     *   server older than the field): an [AuthError], the exchange is over, and
     *   nothing is retried over [login]. `required` answers `403
     *   opaque_required` for every principal, so the retry would put a
     *   plaintext password on the wire for nothing.
     *
     * `mode` is **not** downgrade protection and must not be presented as such:
     * a hostile server that wanted the plaintext could answer `404` and get the
     * fallback whatever it put here. What closes that is server-side —
     * `required` refusing `/auth/login` before examining any credential.
     *
     * @param password the account password, as a [CharArray] so the caller can
     *   clear it; this SDK clears every copy it makes but cannot clear the
     *   caller's.
     * @throws NetworkError if the tenant has OPAQUE disabled (the endpoint
     *   answers `404` — a property of the tenant, not of any user), if
     *   `libaxiam_opaque_ffi` is not installed, or if the server names a
     *   key-stretching function this SDK cannot ask for. Deliberately not
     *   [AuthError]: reporting a configuration gap as a credential failure
     *   would send a user off to reset a password that works, and would stop a
     *   caller falling back to [login].
     * @throws AuthError for a wrong password, an account that does not exist,
     *   and a server that does not hold the record — indistinguishable by
     *   design — under `required` or a `mode`-less response; under `optional`,
     *   only if the [login] retry also fails.
     */
    suspend fun loginOpaque(usernameOrEmail: String, password: CharArray): LoginResult {
        ensureOpen()
        val signIn = session.beginSignIn()
        onCredentialChange()

        Opaque.startLogin(password).use { exchange ->
            val started = opaqueStart(
                OPAQUE_LOGIN_START_PATH,
                opaqueWorkspaceBody {
                    put("username_or_email", usernameOrEmail)
                    put("ke1", exchange.ke1)
                },
                "login/start",
                signIn = signIn,
            )

            val ke2 = started["ke2"]?.jsonPrimitive?.contentOrNull
                ?: throw NetworkError("OPAQUE: login/start returned no `ke2`")

            // The key-stretching function is deliberately CPU- and memory-bound;
            // keeping it off the caller's dispatcher is the difference between a
            // slow login and a stalled event loop.
            val ke3 = try {
                withContext(Dispatchers.Default) {
                    exchange.finish(password, ke2, KsfParams.fromWire(started))
                }
            } catch (failed: AuthError) {
                // §23.4 rule 7. KE2 did not open: KE3 is never sent, and what
                // happens next depends on `mode` and on nothing else. Only
                // AuthError is caught -- a NetworkError here is a KSF this
                // build cannot perform, which no password endpoint can fix.
                if (opaqueModeIsOptional(started)) {
                    return login(usernameOrEmail, String(password), signIn)
                }
                throw failed
            }

            val body = buildJsonObject {
                put("opaque_session", started["opaque_session"]?.jsonPrimitive?.content ?: "")
                put("ke3", ke3)
            }
            postSignIn(OPAQUE_LOGIN_FINISH_PATH, body, signIn).use { response ->
                // §25.2 rule 1: the same outcome as in login, not a refusal.
                val setupToken = if (response.code == 403) readSetupToken(response) else null
                if (setupToken != null) {
                    session.requireNotOvertaken(signIn)
                    return LoginResult(mfaRequired = false, mfaSetupRequired = true, setupToken = setupToken)
                }
                if (response.code != 200 && response.code != 202) {
                    throw ErrorMapper.fromHttpStatus(
                        response.code,
                        "OPAQUE login/finish failed",
                        response,
                    )
                }
                if (response.code == 202) {
                    session.requireNotOvertaken(signIn)
                    val token = readJson(response)["challenge_token"]?.jsonPrimitive?.content ?: ""
                    return LoginResult(mfaRequired = true, challengeToken = Sensitive.of(token))
                }
                return adoptLogin(signIn, response)
            }
        }
    }

    /**
     * Builds a registration record for [password], to send with any request
     * that sets one: `POST /api/v1/users`, `/auth/password/change`,
     * `/auth/reset/confirm` and `/admin/bootstrap`.
     *
     * The server cannot build this — it never sees the plaintext — so it has to
     * arrive with the request or not at all.
     *
     * Unlike the `srpEnrollment` it replaces this performs network I/O: one
     * `register/start` round trip. OPAQUE's envelope is sealed under the
     * server's oblivious PRF, so there is no offline computation that produces
     * a valid record.
     *
     * Note the parameters that are gone. There is no `identity`: the SRP
     * version required the account's canonical **username**, and an email there
     * produced a verifier no login could ever satisfy, whereas a record binds
     * to a credential identifier the server chooses. And there is no group or
     * KDF, because those come from the `register/start` response — a caller
     * cannot pick a cost the server will not honour.
     *
     * @throws NetworkError if the tenant has OPAQUE disabled, if
     *   `libaxiam_opaque_ffi` is not installed, or if the server names a
     *   key-stretching function this SDK cannot ask for.
     */
    suspend fun opaqueEnrollment(password: CharArray): OpaqueEnrollment =
        enroll(password, principalTenant = null)

    /**
     * Builds a registration record for the **caller's own** new password, sealed
     * against the tenant the caller's account lives in.
     *
     * CONTRACT.md §5.2.2 rule 2. `POST /auth/password/change` and the record that
     * accompanies it are about the account, not about whatever tenant the client
     * is currently pointed at, and a record sealed against the acting tenant is
     * refused with *"the OPAQUE session was issued for a different tenant"*.
     *
     * The distinction only bites for an organization-level principal that has
     * selected another tenant to act on; for everyone else the two tenants are the
     * same value and this behaves identically to [opaqueEnrollment]. It is still
     * the method to call for a self-service password change, because which
     * principal is signed in is not something the call site usually knows.
     *
     * @throws NetworkError when no login has completed on this client yet — the
     *   principal tenant is reported by the login response, so there is nothing to
     *   seal against before then — and on the same terms as [opaqueEnrollment]
     *   otherwise.
     */
    suspend fun opaqueEnrollmentForSelf(password: CharArray): OpaqueEnrollment {
        val principal = session.principalTenantScope()
            ?: throw NetworkError(
                "OPAQUE: no principal tenant is known yet — sign in before building " +
                    "a registration record for your own password",
            )
        return enroll(password, principalTenant = principal)
    }

    /**
     * The shared body of the two enrolment methods; they differ only in the tenant
     * the record is sealed against.
     */
    private suspend fun enroll(password: CharArray, principalTenant: io.axiam.sdk.internal.ScopeId?): OpaqueEnrollment {
        ensureOpen()

        Opaque.startRegistration(password).use { exchange ->
            val started = opaqueStart(
                OPAQUE_REGISTER_START_PATH,
                opaqueWorkspaceBody(principalTenant?.id) { put("registration_request", exchange.request) },
                "register/start",
                // the body names a tenant of this session: it goes out under no other (§27.4 rule 3)
                madeUnder = principalTenant?.generation ?: session.sessionGeneration(),
            )
            val record = withContext(Dispatchers.Default) {
                exchange.finish(
                    password,
                    started["registration_response"]?.jsonPrimitive?.content ?: "",
                    KsfParams.fromWire(started),
                )
            }
            return OpaqueEnrollment(
                opaqueSession = started["opaque_session"]?.jsonPrimitive?.content ?: "",
                registrationRecord = record,
            )
        }
    }

    /**
     * Whether this installation can perform OPAQUE (§23.2).
     *
     * Genuinely able to answer `false`, unlike the `srpAvailable()` it replaces
     * — which was hard-coded `true` on the JVM because `BigInteger` and
     * BouncyCastle are always there. The protocol now comes from
     * `libaxiam_opaque_ffi` via JNA, and both are optional: `net.java.dev.jna:jna`
     * is `compileOnly` here, and the shared library is a per-platform release
     * asset rather than a Maven artifact. Ask before a login rather than
     * discovering the gap mid-exchange.
     */
    fun opaqueAvailable(): Boolean = Opaque.available()

    /**
     * Whether a `login/start` response says the tenant's `opaque_mode` is
     * `optional` — the only question §23.4 rule 7 asks of the `mode` field.
     *
     * `mode` is optional on the wire and is read as a nullable string: a server
     * older than the field sends none, and absence is treated exactly as
     * `"required"`. Any value this SDK does not recognise is treated the same
     * way, so a newer or a garbled mode fails closed rather than putting a
     * plaintext password on the wire.
     */
    private fun opaqueModeIsOptional(started: JsonObject): Boolean =
        started["mode"]?.jsonPrimitive?.contentOrNull == OPAQUE_MODE_OPTIONAL

    /**
     * Sends one of the two `/start` requests and returns the parsed response.
     *
     * Shared by both OPAQUE paths so the meaning of a failure cannot drift
     * between them. A `404` is a property of the tenant ("OPAQUE is off here"),
     * not of the user and not of the credentials — so it is a [NetworkError] a
     * caller can fall back on, never an [AuthError] that would be shown as
     * "invalid password".
     */
    private suspend fun opaqueStart(
        path: String,
        body: JsonObject,
        what: String,
        madeUnder: Long? = null,
        signIn: SignIn? = null,
    ): JsonObject {
        val sent = when {
            signIn != null -> postSignIn(path, body, signIn)
            madeUnder != null -> replayedOn401(madeUnder) { postJson(path, body, it) }
            else -> postJson(path, body)
        }
        sent.use { response ->
            if (response.code == 404) {
                throw NetworkError(
                    "OPAQUE: this tenant does not offer OPAQUE " +
                        "(opaque_mode is disabled); use login() instead",
                )
            }
            if (response.code != 200) {
                throw ErrorMapper.fromHttpStatus(response.code, "OPAQUE $what failed", response)
            }
            return readJson(response)
        }
    }

    /** The configured tenant: a UUID goes as `tenant_id`, anything else as `tenant_slug`. */
    private fun JsonObjectBuilder.putConfiguredTenant() {
        put(if (UUID_FORM.matches(tenantId)) "tenant_id" else "tenant_slug", tenantId)
    }

    /**
     * The tenant/org fields every OPAQUE request carries, plus whatever the
     * caller adds.
     *
     * Same workspace resolution as the password login, so the two paths cannot
     * drift — and no `password` field anywhere, which is the entire point of
     * the exchange. `register/start` adds no username either: enrolment binds
     * to a credential identifier the server chooses, which is why a later
     * rename cannot invalidate a credential.
     */
    private fun opaqueWorkspaceBody(
        principalTenant: UUID? = null,
        extra: JsonObjectBuilder.() -> Unit,
    ): JsonObject =
        buildJsonObject {
            if (principalTenant == null) {
                putConfiguredTenant()
            } else {
                // §5.2.2 rule 2: name the principal tenant by id, and do NOT also
                // send the slug. A slug naming the acting tenant would out-vote
                // the id server-side, which is the exact confusion this override
                // exists to avoid.
                put("tenant_id", principalTenant.toString())
            }
            session.configuredOrgId()?.let { put("org_id", it.toString()) }
                ?: session.configuredOrgSlug()?.let { put("org_slug", it) }
            extra()
        }

    // ---- Authz methods (§1): checkAccess / can / batchCheck -------------

    /**
     * `POST /api/v1/authz/check` — a single authorization check for the client's
     * own session. Argument order is always `(action, resource[, scope])`.
     */
    suspend fun checkAccess(action: String, resourceId: String, scope: String? = null): AccessResult =
        memoizedCheck(null, action, resourceId, scope)

    /**
     * `POST /api/v1/authz/check` for an explicit [subjectId] (§11.2 subject
     * propagation) — used by the §11 helpers to check the request's
     * authenticated end user rather than the app's own service-account session.
     */
    suspend fun checkAccess(
        subjectId: String,
        action: String,
        resourceId: String,
        scope: String?,
    ): AccessResult = memoizedCheck(subjectId, action, resourceId, scope)

    /**
     * The shared body of both [checkAccess] overloads: §18 guard, §17 memo,
     * §16 retry, §19 telemetry.
     *
     * The call is a `POST` but changes no server state, so it is retry-eligible:
     * §16.2's test is "changes no server state", **not** "is a GET". Gating on
     * the verb would exclude the single most important operation this policy
     * covers.
     */
    private suspend fun memoizedCheck(
        subjectId: String?,
        action: String,
        resourceId: String,
        scope: String?,
    ): AccessResult {
        ensureOpen()
        requireWithinLimits(action, scope)

        // §17: consult the memo first. Disabled by default, in which case this
        // is one map lookup that always misses.
        val key = DecisionMemo.key(subjectId, resourceId, action, scope, actingTenant)
        decisionMemo.get(key)?.let { return it }
        // §9 rule 8: the session this check belongs to, its retries included.
        val askedUnder = session.sessionGeneration()

        val body = buildJsonObject {
            subjectId?.let { put("subject_id", it) }
            put("action", action)
            put("resource_id", resourceId)
            scope?.let { put("scope", it) }
        }

        val result = Retry.withRetry(
            operation = "checkAccess",
            enabled = retryEnabled,
            telemetry = telemetry,
            random = jitter,
        ) { attempt -> sendCheck(body, "checkAccess", attempt, SessionTag(askedUnder, true)) }

        // Only a decision the server actually returned is memoized: reaching
        // here means success, so §17.1 rule 7's ban on caching a failure is
        // structural rather than a check that could be forgotten.
        session.ifCurrent(askedUnder) { decisionMemo.put(key, result) }
        return result
    }

    /** Browser/UI alias for [checkAccess] (§1) returning the boolean decision. */
    suspend fun can(action: String, resourceId: String, scope: String? = null): Boolean =
        checkAccess(action, resourceId, scope).allowed

    /**
     * `POST /api/v1/authz/check/batch` — evaluates an ordered list of checks;
     * results are returned in the same order as [checks].
     */
    suspend fun batchCheck(checks: List<AccessCheck>): List<AccessResult> {
        checks.forEach { requireWithinLimits(it.action, it.scope) }
        // §11.2 rule 15: the server evaluates at most 100 items a request. A failure of one fails the call.
        if (checks.size <= MAX_BATCH_ITEMS) return batchCheckRequest(checks)
        return checks.chunked(MAX_BATCH_ITEMS).flatMap { batchCheckRequest(it) }
    }

    /** §11.2 rule 15: a name over 256 bytes of UTF-8 is refused here, never cut. */
    private fun requireWithinLimits(action: String, scope: String?) {
        for ((name, value) in listOf("action" to action, "scope" to scope)) {
            if (value != null && value.toByteArray(Charsets.UTF_8).size > MAX_NAME_BYTES) {
                throw ValidationError("$name is longer than $MAX_NAME_BYTES bytes of UTF-8 (CONTRACT.md §11.2 rule 15)")
            }
        }
    }

    private suspend fun batchCheckRequest(checks: List<AccessCheck>): List<AccessResult> {
        val body = buildJsonObject {
            put(
                "checks",
                buildJsonArray {
                    for (check in checks) {
                        addJsonObject {
                            put("action", check.action)
                            put("resource_id", check.resourceId)
                            check.scope?.let { put("scope", it) }
                        }
                    }
                },
            )
        }
        val response = postWithRefresh(BATCH_CHECK_PATH, body)
        response.use {
            if (!it.isSuccessful) {
                throw ErrorMapper.fromHttpStatus(it.code, "batchCheck failed", it)
            }
            val wire = readJson(it)
            val results = wire["results"]?.jsonArray?.map { element ->
                val obj = element.jsonObject
                AccessResult(
                    allowed = obj["allowed"]?.jsonPrimitive?.boolean ?: false,
                    reason = obj["reason"]?.jsonPrimitive?.contentOrNull(),
                    reasonCode = obj["reason_code"]?.jsonPrimitive?.contentOrNull(),
                )
            } ?: emptyList()
            // Results are read by position, so a short or long list answers the wrong checks.
            if (results.size != checks.size) {
                throw NetworkError("batchCheck: the server answered ${results.size} results for ${checks.size} checks")
            }
            return results
        }
    }

    /**
     * The §10 guard entry point: verifies a bearer/cookie session token and
     * returns the [AxiamUser] to inject.
     *
     * Applies the CONTRACT.md §10.1 **minimum local-verification set** in
     * full — EdDSA or ES384 signature against the org JWKS with `alg` checked before
     * key lookup, REQUIRED `exp`, `nbf` when present, REQUIRED `tenant_id`
     * asserted against the configured tenant, `iss`/`aud` when this client
     * was configured with an expected value (see [Builder.expectedIssuer] /
     * [Builder.expectedAudience]), **rules 10-12** (contract 1.68: the token
     * is an ACCESS token — a header `typ` other than `at+jwt` is refused, a
     * payload with a `purpose` member is refused whatever its value, and a
     * missing `kid` is refused, with no "only key in the set" fallback), and
     * **rule 9**: a token carrying `cnf`
     * MUST NOT be accepted without proof the caller holds the named key — see
     * [presentedProofs] — with a single bounded
     * [JwksVerifier.CLOCK_SKEW_SECONDS] leeway on the time claims. Every
     * failure, including a required claim that is simply absent, surfaces as
     * [AuthError].
     *
     * **Rule 9 at this default entry point (contract 1.51).** [presentedProofs]
     * defaults to [PresentedProofs.none], so a caller that does not thread its
     * transport's proofs through gets the SAFE reading of rule 9: a
     * certificate- or DPoP-bound token — a device login's token, notably (§6.1
     * rules 6/9) — is REFUSED here rather than silently accepted as an
     * ordinary bearer token, which is what this method did before contract
     * 1.51 and is a defect the Rust, TypeScript, Go and Python ports all had
     * too. An UNBOUND token is unaffected either way — rule 9's first row is
     * "absent `cnf` -> returns", so this fix breaks nothing for a deployment
     * that never mints bound tokens. A caller whose transport DOES have
     * something to prove with — this SDK ships no HTTP server framework of its
     * own, but an integrator embedding it in one that does terminate mTLS or
     * verify DPoP — passes [presentedProofs] explicitly; see
     * [JwksVerifier.verifyTokenBinding] for the full ten-row table.
     *
     * The returned [AxiamUser] takes `roles` from the token's `roles` claim
     * only and `scopes` from its space-separated `scope` claim (§11.2 rule 11):
     * the two never stand in for each other.
     *
     * The signature-only primitive
     * ([JwksVerifier.verifySignatureOnlyUnchecked]) is NOT a substitute for
     * this method.
     *
     * The audience decision is required: see [Builder.expectedAudience] and
     * [Builder.acceptAnyTenantAudience]. A permission token (RPT) is refused
     * unless [Builder.acceptPermissionTokens] was set.
     *
     * @throws io.axiam.sdk.errors.ValidationError before the token is read,
     *   when the client was built with no audience decision or with two
     * @throws AuthError when the token does not verify
     * @param presentedProofs what the caller proved on THIS connection —
     *   [PresentedProofs.none] (the default) if the transport has no evidence
     *   to offer, which is the correct answer for every caller that has not
     *   itself terminated an mTLS handshake or verified a DPoP proof.
     */
    fun verifySession(
        token: String,
        presentedProofs: PresentedProofs = PresentedProofs.none(),
    ): AxiamUser {
        // Rules 1 and 10-12: signature, and the token is an access token (a
        // `typ` other than `at+jwt`, a `purpose` claim and a missing `kid` are
        // all refused — the MFA-challenge and WebAuthn-state tokens share the
        // key). The signature-only primitive is deliberately not used here.
        val policy = guardPolicy
        // A configuration error, reported before the token is read: not a 401.
        policy.requireAudienceDecision("verifySession")
        val claims = jwksVerifier.verifyAccessTokenSignature(token, policy.acceptPermissionTokens)
        JwksVerifier.assertLocalClaims(
            claims = claims,
            configuredTenantId = tenantId,
            expectedIssuer = expectedIssuer,
            nowEpochSec = core.epochSeconds(),
        )
        // Rule 6 — at least one of the expected audiences, unless the application opted out.
        if (!policy.acceptAnyTenantAudience && claims.audience.orEmpty().none { it in policy.audiences }) {
            throw AuthError("token aud does not contain the configured expected audience")
        }
        // §10.1 rule 9 (contract 1.51): a bound token needs evidence this
        // entry point either received or does not have. Placed after the
        // claim checks (an expired-but-bound token should say "expired", not
        // "unverifiable constraint") and before revocation, which is a
        // narrower rejection layered on top of an otherwise-valid token.
        JwksVerifier.verifyTokenBinding(claims, presentedProofs)
        // §10.4 (contract 1.44) — last, and only ever a rejection. Every rule
        // above has already decided the token is valid; a feed that is unset or
        // cannot be read, and a token with no session behind it, all change
        // nothing here.
        //
        // The message names the session rather than the credential: "the
        // session is gone" is not "this token was never valid", and a guard
        // that conflated them would report an expired credential for a logout.
        revocationFeed?.let { feed ->
            val sid = try {
                claims.getStringClaim("sid")
            } catch (_: Exception) {
                null
            }
            if (feed.isRevoked(sid)) {
                throw AuthError("the session behind this token has been revoked")
            }
        }

        val sub = claims.subject ?: throw AuthError("token has no subject (sub) claim")
        // §11.2 rule 11 (contract 1.68; N15): `roles` and `scope` are different
        // claims. Roles come from the `roles` claim ALONE — never split,
        // prefixed or derived from `scope`, and no fallback when it is absent —
        // so a scope named like a role can never satisfy a role guard.
        val rolesClaim = claims.getClaim("roles")
        val roles: List<String>? = (rolesClaim as? List<*>)
            ?.takeIf { list -> list.all { it is String } }
            ?.map { it as String }
        val scope = try {
            claims.getStringClaim("scope")
        } catch (_: Exception) {
            null
        }
        val scopes = scope?.split(' ')?.filter { it.isNotEmpty() } ?: emptyList()
        return AxiamUser(
            sub,
            tenantId,
            roles ?: emptyList(),
            scopes,
            rolesClaimPresent = roles != null,
            permissions = JwksVerifier.unexpiredPermissions(claims, core.epochSeconds()),
        )
    }

    // ---- OIDC / SSO relying-party helpers (CONTRACT.md §12) --------------
    //
    // The nine canonical §12 operations, under the exact §12.2 Kotlin names.
    // Networking/orchestration lives in [io.axiam.sdk.oidc.OidcSupport]
    // (file-size hygiene only) — every method below is a thin delegation, so
    // these ARE "operations on the existing client" per §12's requirement.
    //
    // `oidcBegin` is deliberately NOT `suspend`: CONTRACT.md §12.1 fixes it as
    // pure local computation with no network I/O, and §12.2's C# carve-out
    // ("the single deliberate exception... performs no network I/O... no
    // Async suffix") makes the same call for a TAP-style language. The
    // TypeScript reference makes the identical choice. A `suspend` wrapper
    // that never suspends would be a needless coroutine-context hop for
    // every caller.

    /**
     * `GET /.well-known/openid-configuration` (§12.1) — fetch and cache the
     * OIDC discovery document (≥5-minute TTL, single-flight de-duplication,
     * per-origin cache key; §12.3 rule 6).
     */
    suspend fun oidcDiscover(): OidcConfiguration = oidcSupport.oidcDiscover()

    /**
     * Builds an [AuthorizationRequest] (§12.1) — PURE LOCAL COMPUTATION, no
     * network I/O. See [OidcBeginParams] for the CSPRNG/PKCE construction
     * rules. The caller owns [AuthorizationRequest.state],
     * [AuthorizationRequest.nonce], and [AuthorizationRequest.codeVerifier]
     * (§12.3 rule 1) — this SDK stores none of them.
     */
    fun oidcBegin(params: OidcBeginParams): AuthorizationRequest = oidcSupport.oidcBegin(params)

    /**
     * `POST /oauth2/token` with `grant_type=authorization_code` (§12.1) —
     * exchange an authorization code for a validated [OidcTokenSet]. See the
     * CONTRACT.md §12.4 ID-token validation checklist: on any failure the
     * whole token set is discarded and [io.axiam.sdk.errors.AuthError] is
     * raised with the matching `reason`.
     */
    suspend fun oidcExchange(params: OidcExchangeParams): OidcTokenSet = oidcSupport.oidcExchange(params)

    /**
     * `POST /oauth2/token` with `grant_type=refresh_token` (§12.1), under its
     * own single-flight guard (§9). Distinct from [refresh] — the two are
     * never merged or aliased.
     */
    suspend fun oidcRefresh(params: OidcRefreshParams): OidcTokenSet = oidcSupport.oidcRefresh(params)

    /**
     * `POST /oauth2/token` with `grant_type=client_credentials` (§12.1) —
     * service-account machine-to-machine login.
     */
    suspend fun loginClientCredentials(params: LoginClientCredentialsParams = LoginClientCredentialsParams()): OidcTokenSet =
        oidcSupport.loginClientCredentials(params)

    /**
     * Native sign-in with a provider ID token (CONTRACT.md §37, contract 1.65): one
     * `POST /oauth2/token` with `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`.
     *
     * For an app that holds the ID token a Google, Apple or Facebook (Limited Login) SDK
     * produced. A public client (no `oidcClientSecret`) is the normal caller and is not
     * refused. **Never retried** — the provider token is single-use across the whole
     * deployment — and `invalid_grant` is one generic answer that is surfaced as received,
     * never refined: obtain a fresh provider token with a fresh nonce ([nativeNonce]) and
     * try again. Neither the provider token nor the raw nonce is logged or kept. The result
     * is not adopted as this client's own credential. See [ProviderIdTokenLoginParams].
     */
    suspend fun loginWithProviderIdToken(params: ProviderIdTokenLoginParams): OidcTokenSet =
        oidcSupport.loginWithProviderIdToken(params)

    /**
     * A fresh `{raw, hashed}` nonce pair for [loginWithProviderIdToken] (CONTRACT.md §37.4):
     * give the provider's SDK `hashed`, keep `raw` (only for the length of the attempt) and pass
     * it as the `nonce`. PURE LOCAL COMPUTATION — no network I/O, hence not `suspend` — and
     * stores nothing.
     */
    fun nativeNonce(): ProviderNonce = ProviderNonce.generate()

    /** `POST /oauth2/introspect` (RFC 7662, §12.1). Requires confidential-client credentials. */
    suspend fun introspect(params: IntrospectParams): IntrospectionResult = oidcSupport.introspect(params)

    /** `POST /oauth2/revoke` (RFC 7009, §12.1). Idempotent: any `200` (including for an unknown token) is success. */
    suspend fun revoke(params: RevokeParams) = oidcSupport.revoke(params)

    /**
     * `POST /oauth2/device_authorization` (§14.1) — start the device grant.
     *
     * **Client authentication (contract 1.62, §14.1):** a **public** client — the
     * usual device, built with no `oidcClientSecret` and no client certificate —
     * sends `client_id` and no credential, and is never refused for having none. A
     * client built with a secret sends it as `client_secret` in the form body
     * (never `Authorization: Basic`, whichever of `client_secret_post` and
     * `client_secret_basic` it is registered for); a client built with a §6.1
     * client certificate presents it on the connection. A `401 invalid_client`
     * is an [io.axiam.sdk.errors.OAuthProtocolError], never retried.
     */
    suspend fun deviceAuthorize(params: DeviceAuthorizeParams = DeviceAuthorizeParams()): DeviceAuthorization =
        oidcSupport.deviceAuthorize(params)

    /**
     * `POST /oauth2/token` with the device-code grant (§14.1) — **one** poll
     * attempt, for an application driving its own loop. Most callers want
     * [deviceLogin]. Sends `client_id` on every poll and the client's configured
     * credential by the same rules as [deviceAuthorize] (contract 1.62, §14.1);
     * this SDK generates no DPoP proof, so it cannot drive a DPoP-bound client
     * (that client's poll is a `401 invalid_client`, surfaced as given).
     */
    suspend fun devicePoll(params: DevicePollParams): OidcTokenSet = oidcSupport.devicePoll(params)

    /**
     * The composed §14.3 helper: start the grant, hand the caller the user
     * code (before the first poll), poll to completion.
     *
     * Returns the token set; this SDK does not adopt it, matching its
     * [loginClientCredentials] posture (§14.3 rule 4, contract 1.7).
     */
    suspend fun deviceLogin(params: DeviceLoginParams): OidcTokenSet = oidcSupport.deviceLogin(params)

    /**
     * `POST /oauth2/token` with the RFC 8693 grant (§15.1) — exchange a token
     * for a **narrower** one.
     *
     * Requires confidential-client credentials. Never defaults `actorToken` (a
     * delegation's actor token is this same client's `client_credentials` token,
     * [loginClientCredentials]; one issued to another client is refused
     * `invalid_request`, §15.2 rule 9), never auto-narrows after `invalid_scope`, never adopts the result.
     */
    suspend fun tokenExchange(params: TokenExchangeParams): ExchangedToken =
        oidcSupport.tokenExchange(params)

    // -- §28.12 RFC 7592 client configuration --------------------------------

    private val clientRegistrations: io.axiam.sdk.oidc.ClientRegistrationSupport by lazy {
        io.axiam.sdk.oidc.ClientRegistrationSupport(httpClient, baseUrl, retryEnabled, telemetry, jitter)
    }

    /**
     * `GET registration_client_uri` (RFC 7592 §2.1, CONTRACT.md §28.12) — read
     * this client's own registration.
     *
     * The result carries neither the token nor the client secret (the server
     * never returns them on a read), but it does carry every member an update
     * needs: the usual update is "read, `copy()` with a change, update".
     *
     * [registrationClientUri] is used verbatim, query included, and only at
     * this client's configured AXIAM origin. The token travels as
     * `Authorization: Bearer` on a request that carries none of this client's
     * session — no access token, no cookie, no CSRF header, no redirect — and
     * a `401` never refreshes the session (§28.12.2 rules 1–3).
     *
     * Retried per §16 on a transport failure, `408`, `429` or `5xx`; never on
     * another `4xx`.
     *
     * @param registrationClientUri the URI `POST /oauth2/register` returned
     * @param registrationAccessToken the registration's bearer token
     * @return the registration
     * @throws io.axiam.sdk.errors.ValidationError locally, before any request,
     *   when the URI is not at the configured origin (or is `http` against a
     *   non-loopback base URL); the message names no part of the URI
     * @throws io.axiam.sdk.errors.OAuthProtocolError when the server answers
     *   with an RFC 6749 error object — `invalid_token` (a `401`: an unknown
     *   client, a wrong or rotated-away token, another tenant's client — the
     *   server never says which) at any status
     */
    suspend fun readClientRegistration(
        registrationClientUri: String,
        registrationAccessToken: Sensitive<String>,
    ): io.axiam.sdk.oidc.ClientRegistration {
        ensureOpen()
        return clientRegistrations.read(registrationClientUri, registrationAccessToken)
    }

    /**
     * `PUT registration_client_uri` (RFC 7592 §2.2, CONTRACT.md §28.12) —
     * **replace** this client's registration, and receive a **rotated** token.
     *
     * [metadata] is the **whole** registration: a member it omits is a member
     * the server deletes. Start from [readClientRegistration]'s result (it
     * keeps unknown members, `jwks` / `jwks_uri` included, in
     * `ClientRegistration.extra`) and `copy()` in what you mean to change. The
     * SDK sets `client_id` to `metadata.clientId` and never sends
     * `registration_access_token`, `registration_client_uri`,
     * `client_secret_expires_at`, `client_id_issued_at` or `client_secret`.
     *
     * **Persist the returned `registrationAccessToken` before doing anything
     * else.** From the moment the server answers it is the only valid token:
     * the one you presented is dead for every operation.
     *
     * **Never retried** — not on a transport error, not on a `5xx`. An update
     * that reached the server and lost its response has already rotated the
     * token; repeating it with the old one is a `401` that locks you out of
     * your own registration. On a lost answer, read the registration with the
     * token you hold: a `401` means the update landed.
     *
     * @param registrationClientUri the registration's URI
     * @param registrationAccessToken the registration's current bearer token
     * @param metadata the complete registration to store
     * @return the stored registration, carrying the rotated token
     * @throws io.axiam.sdk.errors.ValidationError locally, for an off-origin URI
     * @throws io.axiam.sdk.errors.OAuthProtocolError for the server's refusals
     *   (`invalid_client_metadata`, `invalid_redirect_uri`, `invalid_token`)
     */
    suspend fun updateClientRegistration(
        registrationClientUri: String,
        registrationAccessToken: Sensitive<String>,
        metadata: io.axiam.sdk.oidc.ClientRegistration,
    ): io.axiam.sdk.oidc.ClientRegistration {
        ensureOpen()
        return clientRegistrations.update(registrationClientUri, registrationAccessToken, metadata)
    }

    /**
     * `DELETE registration_client_uri` (RFC 7592 §2.3, CONTRACT.md §28.12) —
     * delete this client's registration. A `204` returns normally.
     *
     * **Never retried**: a retry after a lost `204` would read `401` and report
     * a successful deletion as a failure.
     *
     * @param registrationClientUri the registration's URI
     * @param registrationAccessToken the registration's bearer token
     * @throws io.axiam.sdk.errors.ValidationError locally, for an off-origin URI
     * @throws io.axiam.sdk.errors.OAuthProtocolError for the server's refusals
     */
    suspend fun deleteClientRegistration(
        registrationClientUri: String,
        registrationAccessToken: Sensitive<String>,
    ) {
        ensureOpen()
        clientRegistrations.delete(registrationClientUri, registrationAccessToken)
    }

    // -- §33 CIBA — client-initiated backchannel authentication --------------

    /**
     * `POST /oauth2/bc-authorize` (CIBA Core §7, CONTRACT.md §33.1) — ask AXIAM
     * to authenticate a user **on another device**.
     *
     * The client always authenticates, by the credential this SDK was built
     * with: `client_secret_post`, or the §6.1 client certificate for a
     * `tls_client_auth` client (which sends `client_id` only, and prefers the
     * `mtls_endpoint_aliases` entry). `tenant_id` goes in the query, never the
     * body. With [io.axiam.sdk.oidc.CibaInitiateParams.signer] set, the form carries only the
     * client authentication and one signed `request` (§33.2).
     *
     * **Never retried** — not on a transport error, a `5xx` or a `429`
     * (§33.7 rule 1): every accepted call stores a request and may notify a
     * person. On a lost answer, let it expire and ask again deliberately.
     *
     * **A success proves nothing about the user** (§33.3 rule 4): AXIAM answers
     * a hint that names nobody, a locked user and a real one identically. The
     * only signal that a user did not answer is `expired_token`.
     *
     * @param params the request
     * @return the `auth_req_id` (Sensitive), its lifetime and the poll interval
     * @throws AuthError locally, without a request, when the client has neither
     *   a secret nor a client certificate, or when discovery advertises no
     *   `backchannel_authentication_endpoint`
     * @throws io.axiam.sdk.errors.ValidationError locally, for a ping-mode
     *   request without a `client_notification_token`
     * @throws io.axiam.sdk.errors.OAuthProtocolError for the server's refusals
     *   at any status — `invalid_binding_message` with its description, a `429
     *   rate_limit_exceeded` too
     */
    suspend fun cibaInitiate(params: io.axiam.sdk.oidc.CibaInitiateParams): io.axiam.sdk.oidc.CibaInitiateResponse {
        ensureOpen()
        return oidcSupport.cibaInitiate(params)
    }

    /**
     * `POST /oauth2/token` with `grant_type=urn:openid:params:grant-type:ciba`
     * (CIBA Core §10.1, CONTRACT.md §33.1) — **one** token request.
     *
     * The answers of §33.3 rule 6 surface as
     * [io.axiam.sdk.errors.OAuthProtocolError]: `authorization_pending` and
     * `slow_down` (non-terminal), `access_denied` and `expired_token` (terminal,
     * and told apart by `isAccessDenied` / `isExpiredToken`), `invalid_grant`.
     * A `200` is validated like every other grant's token response (§12.4; no
     * nonce).
     *
     * Retried per §16 within the call on a transport failure, `5xx`, `408` or a
     * bodiless `429`; never on a protocol answer or another `4xx`. A `5xx` is
     * transient **whatever its body** — AXIAM's own `500 {"error":"server_error"}`
     * included — and surfaces as a `NetworkError`, never an `OAuthProtocolError`
     * (§33.4, §34.2 P8). **Store the
     * returned tokens before anything else**: a request is redeemed once, and a
     * second `cibaPoll` for it is `invalid_grant` (§33.7 rule 7).
     *
     * @param params the `auth_req_id` and routing
     * @return the token set; not adopted as this client's credential
     */
    suspend fun cibaPoll(params: io.axiam.sdk.oidc.CibaPollParams): OidcTokenSet {
        ensureOpen()
        return oidcSupport.cibaPoll(params)
    }

    /**
     * Polls for [initiated]'s outcome until it is decided or expires
     * (CONTRACT.md §33.1, §33.7). Surfaces nothing to the user — AXIAM
     * notified them.
     *
     *  - The first poll waits one `interval` (5 s when the response had none);
     *    polling earlier only earns `slow_down` and a longer wait.
     *  - `slow_down` adds 5 s to the interval, cumulatively and permanently;
     *    `authorization_pending` never lowers it.
     *  - A transport failure, `5xx` (with or without an `error` body) or `429`
     *    that outlived §16 is not terminal: the loop waits the interval and
     *    polls again.
     *  - Polling stops at `receivedAt + expiresIn`, even if the server has not
     *    said `expired_token`; the same `expired_token` is then raised locally,
     *    without a request.
     *
     * Returns the token set without adopting it as this client's credential —
     * the posture of [deviceLogin] and [loginClientCredentials].
     *
     * **Ping mode:** do not loop. From the handler that received the ping,
     * answer it ([cibaHandlePing], then `204`), call [cibaPoll] once — once
     * more after `interval` if that said `authorization_pending` or
     * `slow_down` — and fall back to this loop only once half of `expiresIn`
     * has passed without a ping (§33.7 rule 6).
     *
     * @param initiated what [cibaInitiate] returned
     * @param params routing and the injectable clock
     * @return the token set
     * @throws io.axiam.sdk.errors.OAuthProtocolError for every terminal
     *   outcome — `access_denied`, `expired_token`, `invalid_grant`, …
     */
    suspend fun cibaAwait(
        initiated: io.axiam.sdk.oidc.CibaInitiateResponse,
        params: io.axiam.sdk.oidc.CibaAwaitParams = io.axiam.sdk.oidc.CibaAwaitParams(),
    ): OidcTokenSet {
        ensureOpen()
        return oidcSupport.cibaAwait(initiated, params)
    }

    /**
     * Checks a ping AXIAM delivered to your notification endpoint and returns
     * the `auth_req_id` it names (CIBA Core §10.2, CONTRACT.md §33.1). **No
     * I/O**, and synchronous.
     *
     *  1. Exactly one `Authorization` header: `Bearer` (any case), one space,
     *     and [expectedToken] — compared in constant time. Anything else is an
     *     [AuthError] whose message names no value.
     *  2. A JSON object with a non-empty string `auth_req_id`; other members
     *     are ignored. Anything else is a [io.axiam.sdk.errors.ValidationError].
     *
     * It neither answers the HTTP request nor calls the token endpoint: answer
     * `204` as soon as this returns, **then** call [cibaPoll] — AXIAM retries a
     * ping that is not answered quickly. Nor does it check that the
     * `auth_req_id` is one you issued: the token endpoint answers
     * `invalid_grant` for any other.
     *
     * @param headers the request's headers as (name, value) pairs, one pair per
     *   header line — duplicates included
     * @param body the raw request body
     * @param expectedToken the `client_notification_token` sent with the request
     * @return the `auth_req_id`, Sensitive
     */
    fun cibaHandlePing(
        headers: Iterable<Pair<String, String>>,
        body: String,
        expectedToken: Sensitive<String>,
    ): Sensitive<String> = io.axiam.sdk.oidc.CibaPing.handle(headers, body, expectedToken)

    /**
     * [cibaHandlePing] over a multi-valued header map (the shape most HTTP
     * frameworks expose): every value of every `Authorization` entry counts,
     * so two values are refused like two header lines.
     *
     * @param headers the request's headers, name to values
     * @param body the raw request body
     * @param expectedToken the `client_notification_token` sent with the request
     * @return the `auth_req_id`, Sensitive
     */
    fun cibaHandlePing(
        headers: Map<String, List<String>>,
        body: String,
        expectedToken: Sensitive<String>,
    ): Sensitive<String> = cibaHandlePing(
        headers.flatMap { (name, values) -> values.map { name to it } },
        body,
        expectedToken,
    )

    /** §16 switch, for the module's helpers outside this class (the §32.7 receiver). */
    internal fun retryEnabledForHelpers(): Boolean = retryEnabled

    /** §19 dispatcher, for the module's helpers outside this class. */
    internal fun telemetryForHelpers(): TelemetryDispatcher = telemetry

    /** §16 jitter draw, for the module's helpers outside this class. */
    internal fun jitterForHelpers(): () -> Double = jitter

    // -- §20 UMA 2.0 — Protection API and ticket grant ----------------------

    /**
     * `POST /uma2/rreg/resource_set` — register a resource set (§20.1).
     *
     * The [pat] is an explicit parameter, not this client's session: a
     * Protection API Token must be a **client-credentials** token, because a
     * ticket binds to the `client_id` that minted it (§20.2 rule 1).
     */
    suspend fun umaRegisterResource(pat: Sensitive<String>, resource: ResourceSet): ResourceSet =
        oidcSupport.umaRegisterResource(pat, resource)

    /** `GET /uma2/rreg/resource_set/{id}` — read a resource set (§20.1). */
    suspend fun umaReadResource(pat: Sensitive<String>, resourceId: String): ResourceSet =
        oidcSupport.umaReadResource(pat, resourceId)

    /**
     * `PUT /uma2/rreg/resource_set/{id}` — replace a resource set (§20.1).
     *
     * **The scope list is replaced, not merged** (§20.2 rule 8); this performs
     * no read-before-write.
     */
    suspend fun umaUpdateResource(
        pat: Sensitive<String>,
        resourceId: String,
        resource: ResourceSet,
    ): ResourceSet = oidcSupport.umaUpdateResource(pat, resourceId, resource)

    /** `DELETE /uma2/rreg/resource_set/{id}` — deregister (§20.1). */
    suspend fun umaDeleteResource(pat: Sensitive<String>, resourceId: String): Unit =
        oidcSupport.umaDeleteResource(pat, resourceId)

    /**
     * `GET /uma2/rreg/resource_set` — list the ids **this client** registered
     * (§20.1). Not the tenant's whole resource tree.
     */
    suspend fun umaListResources(pat: Sensitive<String>): List<String> =
        oidcSupport.umaListResources(pat)

    /** `POST /uma2/perm` — mint a permission ticket (§20.1). */
    suspend fun umaRequestTicket(
        pat: Sensitive<String>,
        permissions: List<RequestedPermission>,
    ): Sensitive<String> = oidcSupport.umaRequestTicket(pat, permissions)

    /**
     * `POST /oauth2/token` with the uma-ticket grant (§20.1).
     *
     * **Never retries** (§20.2 rule 6): the ticket is consumed before the
     * request is evaluated, so a failed exchange has already spent it — and
     * under concurrency a retry is the concurrent redemption a server whose
     * storage engine this SDK cannot attest may admit twice
     * (ilpanich/axiam#302). Request a new ticket instead.
     */
    suspend fun umaExchangeTicket(params: UmaExchangeTicketParams): RequestingPartyToken =
        oidcSupport.umaExchangeTicket(params)

    /**
     * Build the RP-initiated logout URL to redirect the user agent to
     * (§12.7.2). Does **not** clear this client's own session.
     */
    suspend fun logoutUrl(params: LogoutUrlParams): String = oidcSupport.logoutUrl(params)

    /**
     * Verify a back-channel logout token the OP pushed to this application's
     * `backchannel_logout_uri` (§12.7.3).
     *
     * Returns the `sid`/`sub`/`jti` the token names — never a bare `Boolean`,
     * because the RP has to know *which* session to end. **Dedup on `jti`
     * yourself**: delivery is at-least-once.
     */
    suspend fun verifyLogoutToken(
        logoutToken: String,
        configuration: OidcConfiguration? = null,
    ): VerifiedLogoutToken = oidcSupport.verifyLogoutToken(logoutToken, configuration)

    /** `POST /api/v1/auth/federation/oidc/start` (§12.1) — step 1 of upstream-IdP SSO. */
    suspend fun ssoStart(params: SsoStartParams): SsoStartResult = oidcSupport.ssoStart(params)

    /**
     * `POST /api/v1/auth/federation/oidc/callback` (§12.1) — step 2 of
     * upstream-IdP SSO. The session arrives as `Set-Cookie`; this client's §4
     * cookie jar captures it automatically.
     */
    suspend fun ssoComplete(params: SsoCompleteParams): SsoCompleteResult = oidcSupport.ssoComplete(params)

    /**
     * `GET /api/v1/auth/federation/providers` (§12.1, contract 1.38) — which
     * "Sign in with X" buttons to render.
     *
     * An **empty list is a success**: an unknown organization, a known one
     * with nothing configured, and a request naming no workspace at all all
     * answer that way (§12.1 note 9), so the endpoint cannot be used to
     * enumerate organization or tenant slugs.
     */
    suspend fun ssoProviders(params: SsoProvidersParams = SsoProvidersParams()): FederationProviderList =
        oidcSupport.ssoProviders(params)

    /**
     * `POST /api/v1/auth/federation/oauth2/start` (§12.1, contract 1.38) —
     * step 1 through a plain-OAuth2 upstream. Call this, rather than
     * [ssoStart], exactly when the provider's `protocol` is [PROTOCOL_OAUTH2]
     * (§12.1 note 10). PKCE here is server-side (§12.1 note 11).
     */
    suspend fun ssoStartOauth2(params: SsoStartOauth2Params): SsoStartResult =
        oidcSupport.ssoStartOauth2(params)

    /**
     * `POST /api/v1/auth/federation/oauth2/callback` (§12.1, contract 1.38) —
     * step 2 of a plain-OAuth2 login; the session arrives as `Set-Cookie`.
     */
    suspend fun ssoCompleteOauth2(params: SsoCompleteOauth2Params): SsoCompleteResult =
        oidcSupport.ssoCompleteOauth2(params)

    /**
     * `POST /api/v1/auth/federation/handoff` (§12.1, contract 1.38) — redeem
     * the single-use `axiam_handoff` code the SAML and Apple flows deliver.
     * Valid 60 s, redeemable once; a `401` is terminal and is never retried.
     */
    suspend fun ssoCompleteHandoff(params: SsoCompleteHandoffParams): SsoCompleteResult =
        oidcSupport.ssoCompleteHandoff(params)

    /**
     * Releases this client's local resources (CONTRACT.md §18).
     *
     * Idempotent — `compareAndSet` means even a concurrent double-close does
     * the work once rather than racing the executor shutdown. Cleanup runs from
     * error paths, and an error path that itself throws hides the original
     * failure.
     *
     * **This does not log out.** §18.1 rule 5: shutting down a client releases
     * *local* resources and never reaches the network. The server-side session
     * deliberately outlives the client object, which is what lets a process
     * restart and resume; a `close()` that logged out would silently end every
     * user's session on each deploy. Call [logout] first if ending the session
     * is what you want.
     *
     * After this returns, every operation on this client throws [NetworkError]
     * rather than silently reconnecting.
     */
    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        session.signOut() // §9 rules 8 and 9: nothing is kept, and nothing in flight restores it
        decisionMemo.clear()
        httpClient.dispatcher.executorService.shutdown()
        httpClient.connectionPool.evictAll()
        httpClient.cache?.close()
    }

    /**
     * Throws if [close] has been called (§18.1 rule 4).
     *
     * Use-after-close is an error, not a silent reconnect: a client that
     * quietly rebuilt its transport would make [close] meaningless and hide the
     * lifecycle bug that caused the call.
     */
    private fun ensureOpen() {
        if (closed.get()) {
            throw NetworkError("client is closed: this AxiamClient was shut down with close()")
        }
    }

    /**
     * Drops memoized decisions (§17.1 rule 9).
     *
     * Entries are keyed by subject rather than session, so a re-authentication
     * as a *different* principal would otherwise inherit the previous one's
     * decisions.
     */
    private fun onCredentialChange() {
        decisionMemo.clear()
    }

    // ---- §24 WebAuthn / passkeys — the relying-party layer ---------------
    //
    // The JVM has no authenticator, so §24.6b's linked-API helper is
    // deliberately absent: rule 2 forbids emulating one in software, and a
    // "credential" held in process memory is not a second factor. What is here
    // is the half that talks to AXIAM, plus §24.6a's JSON bridge — which is
    // exactly what lets an Android app pass requestJson straight into
    // CreatePublicKeyCredentialRequest and the response straight back, without
    // this artifact linking a single Android class.

    /**
     * `POST /api/v1/auth/webauthn/register/start` (CONTRACT.md §24.1) — begin
     * enrolling a passkey for the signed-in user.
     *
     * Requires a session, and refuses **client-side with no wire call** when
     * there is none — the shape §1.1 rule 3 requires of `getUserInfo`.
     *
     * The returned options are the server's, untouched (§24.0). A `503` here
     * means the tenant's attestation policy needs FIDO metadata the server
     * cannot reach: a configuration state, not a transient one, and §24.4
     * rule 2 deliberately does not retry it.
     *
     * Takes a console sign-in only: a token minted for an OAuth2 client is `403` (§34.11 (a)).
     */
    suspend fun webauthnRegisterStart(): WebauthnChallenge {
        ensureOpen()
        requireWebauthnSession("webauthnRegisterStart")
        return webauthnStart(WEBAUTHN_REGISTER_START_PATH, JsonObject(emptyMap()), replayable = true)
    }

    /**
     * `POST /api/v1/auth/webauthn/register/finish` (CONTRACT.md §24.1) — hand
     * the authenticator's answer back and store the credential.
     * Takes a console sign-in only: a token minted for an OAuth2 client is `403` (§34.11 (a)).
     *
     * [response] is the platform's own response JSON, **verbatim** (§24.6a
     * rule 2): `registrationResponseJson` from Android's Credential Manager, or
     * `credential.toJSON()` from a browser. It reaches the wire byte for byte,
     * because re-encoding a signed buffer is three chances to corrupt it in
     * service of nothing.
     */
    suspend fun webauthnRegisterFinish(
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String,
    ): WebauthnCredential = webauthnRegisterFinish(stateToken, credentialName, response, null)

    /**
     * [webauthnRegisterFinish] with the own-account step-up (CONTRACT.md §24.1, §5.2 rule 4,
     * contract 1.74): the server requires the caller's current password for **every** factor
     * once the account has a confirmed one — a passkey signs in on its own, so a session
     * alone must not plant one.
     *
     * [currentPassword] is sent as `current_password` when given and omitted when `null`
     * (the first factor of an account whose password AXIAM holds). An account whose password a
     * directory holds sends that password for every factor, the first included. Never logged, cached or
     * replayed; a wrong one is `401` ([AuthError]) and counts toward the tenant's lockout,
     * so the request is not re-sent after it.
     */
    suspend fun webauthnRegisterFinish(
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String,
        currentPassword: Sensitive<String>?,
    ): WebauthnCredential = webauthnRegisterFinish(
        stateToken, credentialName, response, currentPassword?.let { LinkProof.password(it) }, null,
    )

    /**
     * [webauthnRegisterFinish] with the proofs of contract 1.77 (§5.2 rule 4): [proof] is the
     * password or the token of a step-up at a linked provider, [factorProof] the factor the account
     * already has.
     *
     * @throws io.axiam.sdk.errors.SecondFactorRequired when [factorProof] is needed and missing
     */
    suspend fun webauthnRegisterFinish(
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String,
        proof: LinkProof?,
        factorProof: SecondFactorProof?,
    ): WebauthnCredential {
        ensureOpen()
        requireWebauthnSession("webauthnRegisterFinish")

        val extra = LinkedHashMap<String, JsonElement>()
        extra["credential_name"] = JsonPrimitive(credentialName)
        proof?.member()?.let { (name, value) -> extra[name] = value }
        factorProof?.member()?.let { (name, value) -> extra[name] = value }
        val body = webauthnFinishBody(
            stateToken,
            response,
            "webauthnRegisterFinish",
            extraFields = extra,
        )
        postRawJson(WEBAUTHN_REGISTER_FINISH_PATH, body).use { http ->
            if (http.code != 200 && http.code != 201) {
                throw registerFinishError(http)
            }
            val wire = readJson(http)
            return WebauthnCredential(
                id = UUID.fromString(wire.str("id")),
                credentialId = wire.str("credential_id"),
                name = wire.str("name"),
                credentialType = wire.str("credential_type"),
                createdAt = wire.str("created_at"),
                lastUsedAt = wire["last_used_at"]?.jsonPrimitive?.contentOrNull,
                algorithm = wire["algorithm"]?.jsonPrimitive?.contentOrNull,
            )
        }
    }

    /**
     * `POST /api/v1/auth/webauthn/step-up/start` (CONTRACT.md §24.1, contract 1.77): the challenge
     * for a passkey or security key of the signed-in account. It signs nobody in and changes neither
     * session nor tokens. Run the ceremony, then give the state token and the authenticator's answer
     * to [io.axiam.sdk.account.SecondFactorProof.webauthn].
     *
     * @throws AuthError with no session, or when the account has no passkey or security key
     */
    suspend fun webauthnStepUpStart(): WebauthnChallenge {
        ensureOpen()
        requireWebauthnSession("webauthnStepUpStart")
        return webauthnStart(WEBAUTHN_STEP_UP_START_PATH, JsonObject(emptyMap()), replayable = true)
    }

    /**
     * `POST /api/v1/auth/webauthn/setup/register/start` (CONTRACT.md §24.1,
     * contract 1.45) — begin enrolling a passkey or security key as the
     * **first** factor, during a forced first-login enrolment.
     *
     * The WebAuthn twin of [mfaSetupEnroll]: reached when [login] answers
     * [LoginResult.mfaSetupRequired] and this runtime can perform a ceremony.
     * There is no session — [setupToken] is the only credential — so, unlike
     * [webauthnRegisterStart], this raises no client-side session guard and
     * attaches **none** of this client's own session credentials, even when
     * one is configured (§24.1: "an SDK MUST NOT attach its session
     * credential to these two"). What may register does not differ from the
     * profile-page ceremony: the tenant's attestation and user-verification
     * policies are read from the token's own tenant, so a `403` here is that
     * policy speaking, exactly as it does from `register/finish` (§24.4
     * rule 1) — surfaced verbatim for the same reason.
     */
    suspend fun webauthnSetupRegisterStart(setupToken: Sensitive<String>): WebauthnChallenge {
        ensureOpen()
        val body = buildJsonObject { put("setup_token", setupToken.expose()) }
        postJsonCredentialFree(WEBAUTHN_SETUP_REGISTER_START_PATH, body).use { http ->
            if (http.code != 200) {
                throw setupRegisterError(http, "webauthnSetupRegisterStart")
            }
            val wire = readJson(http)
            return WebauthnChallenge(
                challenge = wire["challenge"]?.jsonObject ?: JsonObject(emptyMap()),
                stateToken = Sensitive.of(wire.str("state_token")),
            )
        }
    }

    /**
     * `POST /api/v1/auth/webauthn/setup/register/finish` (CONTRACT.md §24.1,
     * §25.2 rule 2, contract 1.45) — complete the registration and, with it,
     * the login the forced enrolment interrupted.
     *
     * Adopts credentials **exactly as [mfaSetupConfirm] does** — both are the
     * completion of the same interrupted login, and both answer the same
     * `LoginSuccessResponse` (§24.3's five adoption rules, applied verbatim;
     * §17 decision memo cleared). [response] reaches the wire byte for byte,
     * as [webauthnRegisterFinish]'s does (§24.6a rule 2, §24.0).
     */
    suspend fun webauthnSetupRegisterFinish(
        setupToken: Sensitive<String>,
        stateToken: Sensitive<String>,
        credentialName: String,
        response: String,
    ): LoginResult {
        ensureOpen()
        val signIn = session.beginSignIn()
        onCredentialChange()
        val body = webauthnFinishBody(
            stateToken,
            response,
            "webauthnSetupRegisterFinish",
            extraFields = mapOf(
                "setup_token" to JsonPrimitive(setupToken.expose()),
                "credential_name" to JsonPrimitive(credentialName),
            ),
        )
        postRawJsonCredentialFree(WEBAUTHN_SETUP_REGISTER_FINISH_PATH, body, signIn).use { http ->
            if (http.code != 200) {
                throw setupRegisterError(http, "webauthnSetupRegisterFinish")
            }
            return adoptLogin(signIn, http)
        }
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/start` (CONTRACT.md §24.1) —
     * begin the **second-factor** ceremony.
     *
     * Continues a [login] that answered `mfaRequired` with `"webauthn"` among
     * its available methods; [challengeToken] is that login's token. A
     * different flow from [webauthnDiscoverableStart], not the same one with a
     * flag (§24.2) — which is why the token is required here and absent there.
     */
    suspend fun webauthnAuthenticateStart(challengeToken: Sensitive<String>): WebauthnChallenge {
        ensureOpen()
        val body = buildJsonObject { put("challenge_token", challengeToken.expose()) }
        return webauthnStart(WEBAUTHN_AUTH_START_PATH, body)
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/finish` (CONTRACT.md §24.1).
     *
     * On success the client is signed in: the server sets the same cookie
     * triple `POST /api/v1/auth/login` sets, and the §17 decision memo is
     * cleared because the subject changed (§24.3).
     */
    suspend fun webauthnAuthenticateFinish(
        stateToken: Sensitive<String>,
        response: String,
    ): WebauthnLoginResult =
        webauthnFinish(WEBAUTHN_AUTH_FINISH_PATH, stateToken, response, "webauthnAuthenticateFinish")

    /**
     * `POST /api/v1/auth/webauthn/authenticate/discoverable/start`
     * (CONTRACT.md §24.1) — begin the usernameless ceremony.
     *
     * A **primary factor**: nothing precedes it, `allowCredentials` comes back
     * empty, and the assertion itself identifies the user. Pass `null` for
     * [workspace] to have it filled from this client's own configured identity.
     *
     * Unlike `authenticate/finish`, `discoverable/finish` fires the
     * `login.post_auth` reactor hook (§22.5) — the latter continues a login
     * already gated at its password step, and this one has no such step.
     */
    suspend fun webauthnDiscoverableStart(workspace: WebauthnWorkspace? = null): WebauthnChallenge {
        ensureOpen()
        return webauthnStart(WEBAUTHN_DISCOVERABLE_START_PATH, webauthnWorkspaceBody(workspace))
    }

    /**
     * `POST /api/v1/auth/webauthn/authenticate/discoverable/finish`
     * (CONTRACT.md §24.1). Adopts credentials exactly as
     * [webauthnAuthenticateFinish] does.
     */
    suspend fun webauthnDiscoverableFinish(
        stateToken: Sensitive<String>,
        response: String,
    ): WebauthnLoginResult =
        webauthnFinish(WEBAUTHN_DISCOVERABLE_FINISH_PATH, stateToken, response, "webauthnDiscoverableFinish")

    /** Run either `*_start` call and return the options untouched. */
    private suspend fun webauthnStart(path: String, body: JsonObject, replayable: Boolean = false): WebauthnChallenge {
        (if (replayable) postReplayable(path, body) else postJson(path, body)).use { http ->
            if (http.code != 200) {
                throw ErrorMapper.fromHttpStatus(http.code, "webauthn start failed", http)
            }
            val wire = readJson(http)
            return WebauthnChallenge(
                challenge = wire["challenge"]?.jsonObject ?: JsonObject(emptyMap()),
                stateToken = Sensitive.of(wire.str("state_token")),
            )
        }
    }

    /** The shared tail of both authentication ceremonies. */
    private suspend fun webauthnFinish(
        path: String,
        stateToken: Sensitive<String>,
        response: String,
        operation: String,
    ): WebauthnLoginResult {
        ensureOpen()
        // §17.1 rule 9 / §24.3 rule 4: memo entries are keyed by subject, and
        // this call changes the subject.
        val signIn = session.beginSignIn()
        onCredentialChange()

        val body = webauthnFinishBody(stateToken, response, operation)
        postRawJson(path, body, signIn).use { http ->
            if (http.code != 200) {
                throw ErrorMapper.fromHttpStatus(http.code, "$operation failed", http)
            }
            val wire = readJson(http)
            val result = WebauthnLoginResult(
                accessToken = Sensitive.of(wire.str("access_token")),
                refreshToken = Sensitive.of(wire.str("refresh_token")),
                sessionId = UUID.fromString(wire.str("session_id")),
                expiresIn = wire["expires_in"]?.jsonPrimitive?.content?.toLongOrNull() ?: 0L,
            )
            // §5.2 rule 1's "For C-12" answer 5: a plain WebAuthn login
            // completes a session without reporting `organization_level`
            // (unlike `login`/`verifyMfa`/OPAQUE/the MFA-setup completion,
            // which all read a `user` object through `loginScopeOf`) — reset
            // to "nothing known" rather than carry the PREVIOUS principal's
            // gate into a session that may not be the same principal.
            session.adopt(signIn) { principalReachGate = null }
            return result
        }
    }

    /**
     * Build a `*_finish` body **as text**, splicing the caller's response JSON
     * in verbatim (§24.0, §24.6a rule 2).
     *
     * Parsing the string into a [JsonObject] and re-serializing would round
     * every number, drop nothing but reorder nothing predictably, and generally
     * hand the server a byte sequence the authenticator never signed. The one
     * thing this does check is that the string IS a JSON object — the SDK will
     * not POST a body it already knows the server cannot verify.
     */
    private fun webauthnFinishBody(
        stateToken: Sensitive<String>,
        response: String,
        operation: String,
        extraFields: Map<String, JsonElement> = emptyMap(),
    ): String {
        val trimmed = response.trim()
        val parsed = try {
            Json.parseToJsonElement(trimmed)
        } catch (e: Exception) {
            throw AuthError(
                "$operation: the authenticator response string is not valid JSON. Pass the " +
                    "platform's response JSON verbatim (CONTRACT.md §24.6a).",
            )
        }
        if (parsed !is JsonObject) {
            throw AuthError(
                "$operation: the authenticator response must be a JSON object " +
                    "(CONTRACT.md §24.6a).",
            )
        }
        return buildString {
            append('{')
            appendJsonString(this, "state_token", stateToken.expose())
            for ((key, value) in extraFields) {
                append(',')
                append(JsonPrimitive(key)).append(':').append(value)
            }
            append(",\"response\":")
            append(trimmed)
            append('}')
        }
    }

    /**
     * §24.1: `register/...` needs a session, and the refusal is raised
     * client-side with **no wire call**.
     *
     * The signal is the cached access token rather than a separate flag: this
     * SDK has never kept one, and a second source of truth for "am I signed in"
     * is a second thing to get out of step with the jar.
     */
    private fun requireWebauthnSession(operation: String) {
        if (session.cachedAccessToken() == null) {
            throw AuthError(
                "$operation requires an authenticated session: enrol a passkey while signed in " +
                    "(CONTRACT.md §24.1).",
            )
        }
    }

    /**
     * §24.4 rule 1: the `403` from `register/finish` is the one whose *body*
     * matters.
     *
     * The generic §2 mapping would raise an authorization error reading
     * "webauthnRegisterFinish failed", which tells the person holding the key
     * nothing they can act on. The tenant's attestation policy rejected *this*
     * authenticator, and the server's message is the only place that says which
     * one would be accepted.
     */
    private fun registerFinishError(http: Response): Throwable {
        var message = "webauthnRegisterFinish failed"
        if (http.code == 403) {
            val policy = runCatching {
                Json.parseToJsonElement(http.peekBody(MAX_POLICY_PEEK_BYTES).string())
                    .jsonObject["message"]?.jsonPrimitive?.contentOrNull
            }.getOrNull()
            if (!policy.isNullOrEmpty()) message = "$message: $policy"
        }
        return ErrorMapper.fromHttpStatus(http.code, message, http)
    }

    /**
     * §24.4 rule 1, extended by contract 1.45 to the `setup/register/{start,finish}` pair:
     * a `403` from either is the tenant's attestation policy speaking (`start`
     * can refuse outright when the policy excludes every kind this runtime
     * offers; `finish` refuses the ceremony just completed), and the server's
     * message is the only thing whoever holds the key can act on. Shares
     * [registerFinishError]'s peek-only redaction discipline rather than its
     * hardcoded operation name, since two operations call this one.
     */
    private fun setupRegisterError(http: Response, operation: String): Throwable {
        var message = "$operation failed"
        if (http.code == 403) {
            val policy = runCatching {
                Json.parseToJsonElement(http.peekBody(MAX_POLICY_PEEK_BYTES).string())
                    .jsonObject["message"]?.jsonPrimitive?.contentOrNull
            }.getOrNull()
            if (!policy.isNullOrEmpty()) message = "$message: $policy"
        }
        return ErrorMapper.fromHttpStatus(http.code, message, http)
    }

    /**
     * Fill the discoverable ceremony's workspace from this client's own
     * configuration when the caller passed none.
     *
     * Only fields that actually have a value are emitted: the server takes
     * either form at either level, and sending `null` for the ones it does not
     * have is indistinguishable from asking it to resolve nothing.
     */
    private fun webauthnWorkspaceBody(workspace: WebauthnWorkspace?): JsonObject = buildJsonObject {
        var orgId = workspace?.orgId
        var orgSlug = workspace?.orgSlug
        if (orgId == null && orgSlug == null) {
            orgId = session.configuredOrgId()
            orgSlug = session.configuredOrgSlug()
        }
        when {
            orgId != null -> put("org_id", orgId.toString())
            orgSlug != null -> put("org_slug", orgSlug)
            else -> throw AuthError(
                "webauthnDiscoverableStart needs an organization: construct the client with one, " +
                    "or pass it in the workspace argument (CONTRACT.md §24.1).",
            )
        }
        val tenantUuid = workspace?.tenantId
        val tenantSlug = workspace?.tenantSlug
        when {
            tenantUuid != null -> put("tenant_id", tenantUuid.toString())
            tenantSlug != null -> put("tenant_slug", tenantSlug)
            else -> putConfiguredTenant()
        }
    }

    // ---- §25 Account lifecycle and MFA enrolment -------------------------

    /**
     * `POST /api/v1/auth/mfa/enroll` (CONTRACT.md §25.1) — start voluntary TOTP
     * enrolment for the signed-in user.
     *
     * Changes nothing about the current session. In particular it does **not**
     * clear the §17 decision memo: the subject has not changed, and discarding
     * a warm memo on an unrelated profile action costs a round trip on every
     * check that follows (§25.2 rule 3).
     *
     * Takes a console sign-in only: a token minted for an OAuth2 client is `403` (§34.11 (a)).
     */
    suspend fun mfaEnroll(): MfaEnrollment {
        ensureOpen()
        postReplayable(MFA_ENROLL_PATH, JsonObject(emptyMap())).use { http ->
            return readMfaEnrollment(http, "mfaEnroll")
        }
    }

    /**
     * `POST /api/v1/auth/mfa/confirm` (CONTRACT.md §25.1) — activate the factor
     * [mfaEnroll] offered. Returns whether MFA is now enabled.
     * Takes a console sign-in only: a token minted for an OAuth2 client is `403` (§34.11 (a)).
     *
     * Sends no `current_password`: right only for the **first** factor of an account whose password
     * AXIAM holds (a directory account sends its directory password, always). Once the account has a confirmed factor
     * the server answers `400 validation_error` without one (contract 1.74, §5.2 rule 4) —
     * use the two-argument overload.
     */
    suspend fun mfaConfirm(totpCode: String): Boolean = mfaConfirm(totpCode, null)

    /**
     * `POST /api/v1/auth/mfa/confirm` with the own-account step-up (CONTRACT.md §25.1,
     * §5.2 rule 4, contract 1.74).
     *
     * [currentPassword] is sent as `current_password` when given and omitted from the body
     * when `null`. It is never logged, cached or replayed: a wrong one is `401` ([AuthError])
     * and counts toward the tenant's lockout, so this request is never re-sent after it —
     * not even by a refresh-and-retry.
     */
    suspend fun mfaConfirm(totpCode: String, currentPassword: Sensitive<String>?): Boolean =
        mfaConfirm(totpCode, currentPassword?.let { LinkProof.password(it) }, null)

    /**
     * [mfaConfirm] with the proofs of contract 1.77 (§5.2 rule 4): [proof] is the password or the
     * token of a step-up at a linked provider, [factorProof] the factor the account already has.
     * [totpCode] is the code of the **new** app.
     *
     * @throws io.axiam.sdk.errors.SecondFactorRequired when [factorProof] is needed and missing
     */
    suspend fun mfaConfirm(totpCode: String, proof: LinkProof?, factorProof: SecondFactorProof?): Boolean {
        ensureOpen()
        val body = JsonObject(
            listOfNotNull("totp_code" to JsonPrimitive(totpCode), proof?.member(), factorProof?.member()).toMap(),
        )
        postJson(MFA_CONFIRM_PATH, body).use { http ->
            if (http.code != 200) {
                throw ErrorMapper.fromHttpStatus(http.code, "mfaConfirm failed", http)
            }
            return readJson(http)["mfa_enabled"]?.jsonPrimitive?.content?.toBoolean() ?: false
        }
    }

    /**
     * `POST /api/v1/auth/mfa/setup/enroll` (CONTRACT.md §25.1) — start the
     * enrolment a [login] demanded.
     *
     * Reached when `login()` returns [LoginResult.mfaSetupRequired]: the tenant
     * requires MFA and this account has none. There is no session yet — the
     * setup token *is* the credential.
     */
    suspend fun mfaSetupEnroll(setupToken: Sensitive<String>): MfaEnrollment {
        ensureOpen()
        val body = buildJsonObject { put("setup_token", setupToken.expose()) }
        postJson(MFA_SETUP_ENROLL_PATH, body).use { http ->
            return readMfaEnrollment(http, "mfaSetupEnroll")
        }
    }

    /**
     * `POST /api/v1/auth/mfa/setup/confirm` (CONTRACT.md §25.1) — finish forced
     * enrolment and, with it, the login that was interrupted.
     *
     * Adopts credentials exactly as [login] does, because it *is* the
     * completion of a login (§25.2 rule 2).
     */
    suspend fun mfaSetupConfirm(setupToken: Sensitive<String>, totpCode: String): LoginResult {
        ensureOpen()
        val signIn = session.beginSignIn()
        onCredentialChange()
        val body = buildJsonObject {
            put("setup_token", setupToken.expose())
            put("totp_code", totpCode)
        }
        postSignIn(MFA_SETUP_CONFIRM_PATH, body, signIn).use { http ->
            if (http.code != 200) {
                throw ErrorMapper.fromHttpStatus(http.code, "mfaSetupConfirm failed", http)
            }
            return adoptLogin(signIn, http)
        }
    }

    /**
     * `POST /api/v1/auth/verify-email` (CONTRACT.md §25.1).
     *
     * Unauthenticated: a user whose address is unverified may have no session
     * at all. [tenantId] is a **body** field here — this is not an `/oauth2/...`
     * endpoint, so §12.1 rule 2's query-parameter convention does not reach it.
     */
    suspend fun verifyEmail(token: Sensitive<String>, tenantId: UUID) {
        ensureOpen()
        val body = buildJsonObject {
            put("token", token.expose())
            put("tenant_id", tenantId.toString())
        }
        postExpectingNoContent(VERIFY_EMAIL_PATH, body, "verifyEmail")
    }

    /**
     * `POST /api/v1/auth/resend-verification` (CONTRACT.md §25.1) — the
     * **unauthenticated** resend, for a caller with no session.
     *
     * **Returns normally whatever the outcome.** The address may not exist, may
     * already be verified, or may be over the daily limit, and this answers
     * identically in all of them, because it takes an address from an anonymous
     * caller and anything else is an oracle for which addresses have accounts
     * (§25.7).
     *
     * A caller that *is* signed in wants [resendOwnVerification], which says
     * which of those happened. Do not reach for this one because it is the name
     * you already knew.
     */
    suspend fun resendVerification(email: String, tenantId: UUID) {
        ensureOpen()
        val body = buildJsonObject {
            put("email", email)
            put("tenant_id", tenantId.toString())
        }
        postExpectingNoContent(RESEND_VERIFICATION_PATH, body, "resendVerification", replayable = true)
    }

    /**
     * `POST /api/v1/users/me/resend-verification` (CONTRACT.md §25.1, §25.7) —
     * resends the **signed-in caller's own** verification mail, and says what
     * happened.
     *
     * Takes no address. The server reads it off the caller's own record, and
     * this signature deliberately offers no way to name a different one: a
     * parameter here would let an authenticated session mail an arbitrary
     * address.
     *
     * Unlike [resendVerification] this reports the outcome, because the caller
     * is signed in to the account it is asking about and none of the outcomes
     * tells it anything it did not already know:
     *
     * - returns — a token was minted and the mail **enqueued**. Delivery is
     *   asynchronous and can still fail at the provider; a queue that accepts
     *   everything in front of one that rejects it looks exactly like this
     *   succeeding.
     * - [io.axiam.sdk.errors.AuthzError] (from `409`) — already verified, or the
     *   account is in a state that must not be sent a live token.
     * - [io.axiam.sdk.errors.NetworkError] (from `429`) — the daily resend limit.
     *
     * §25.7 rule 2 forbids falling back to the unauthenticated endpoint on
     * either of those, and this SDK does not: the fallback would turn both
     * failures back into a normal return and restore the bug this operation
     * exists to fix, with an extra round-trip.
     */
    suspend fun resendOwnVerification() {
        ensureOpen()
        postExpectingNoContent(
            RESEND_OWN_VERIFICATION_PATH,
            buildJsonObject { },
            "resendOwnVerification",
            replayable = true,
        )
    }

    /**
     * `POST /api/v1/auth/reset` (CONTRACT.md §25.1) — ask for a reset mail.
     *
     * **Returns normally whether or not the address exists**, and this SDK
     * exposes no way to tell the two apart. That is not an omission to improve
     * on: a client that surfaced a "no such user" state — even one inferred
     * from timing — would turn the endpoint into the account-enumeration oracle
     * its uniform response exists to prevent (§25.4).
     */
    suspend fun requestPasswordReset(request: PasswordResetRequest) {
        ensureOpen()
        val body = buildJsonObject {
            put("email", request.email)
            (request.orgSlug ?: session.configuredOrgSlug())?.let { put("org_slug", it) }
            if (request.tenantId != null) {
                put("tenant_id", request.tenantId.toString())
            } else if (request.tenantSlug != null) {
                put("tenant_slug", request.tenantSlug)
            } else {
                putConfiguredTenant()
            }
        }
        postExpectingNoContent(RESET_PATH, body, "requestPasswordReset", replayable = true)
    }

    /**
     * `GET /api/v1/auth/reset/context` (CONTRACT.md §25.1) — the OPAQUE policy
     * for the account a reset token belongs to.
     *
     * Call this before [confirmPasswordReset] on any tenant that might have §23
     * enabled: the client has to build a registration record, and building one
     * needs parameters it cannot know before it has a token to ask with.
     * Sending a plaintext password to a tenant in `opaque_mode: required` is
     * refused, and refused late (§25.4 rule 1).
     *
     * A `404` means unknown, expired **or** already-consumed, deliberately
     * without distinguishing them; this SDK does not distinguish them either
     * (§25.4 rule 3).
     */
    suspend fun passwordResetContext(token: Sensitive<String>): PasswordResetContext {
        ensureOpen()
        val url = (baseUrl + RESET_CONTEXT_PATH).toHttpUrlOrNull()
            ?.newBuilder()
            // Through the URL builder, never string concatenation: a token
            // spliced onto "?token=" is percent-escaped into the PATH, which
            // 404s in a way that reads exactly like an expired token.
            ?.addQueryParameter("token", token.expose())
            ?.build()
            ?: throw NetworkError("invalid base URL for the password-reset context call")

        val request = Request.Builder().url(url).get().build()
        val http = withContext(Dispatchers.IO) {
            try {
                httpClient.newCall(request).execute()
            } catch (e: IOException) {
                throw NetworkError("passwordResetContext request failed: ${e.message}", e)
            }
        }
        http.use {
            if (it.code != 200) {
                throw ErrorMapper.fromHttpStatus(it.code, "passwordResetContext failed", it)
            }
            return PasswordResetContext(opaque = readJson(it)["opaque"] as? JsonObject)
        }
    }

    /**
     * `POST /api/v1/auth/reset/confirm` (CONTRACT.md §25.1) — set the new
     * password.
     */
    suspend fun confirmPasswordReset(confirmation: PasswordResetConfirmation) {
        ensureOpen()
        val body = buildJsonObject {
            put("token", confirmation.token.expose())
            put("new_password", confirmation.newPassword.expose())
            put("tenant_id", confirmation.tenantId.toString())
            confirmation.opaque?.let { put("opaque", it) }
        }
        postExpectingNoContent(RESET_CONFIRM_PATH, body, "confirmPasswordReset")
    }

    private fun readMfaEnrollment(http: Response, operation: String): MfaEnrollment {
        if (http.code != 200) {
            throw ErrorMapper.fromHttpStatus(http.code, "$operation failed", http)
        }
        val wire = readJson(http)
        return MfaEnrollment(
            secretBase32 = Sensitive.of(wire.str("secret_base32")),
            totpUri = Sensitive.of(wire.str("totp_uri")),
        )
    }

    private suspend fun postExpectingNoContent(
        path: String,
        body: JsonObject,
        operation: String,
        replayable: Boolean = false,
    ) {
        (if (replayable) postReplayable(path, body) else postJson(path, body)).use { http ->
            if (http.code != 200 && http.code != 202 && http.code != 204) {
                throw ErrorMapper.fromHttpStatus(http.code, "$operation failed", http)
            }
        }
    }

    // ---- §38 Linking a sign-in provider to the signed-in account ----------
    //
    // Who may call these: the person signed in to THIS client through a console
    // sign-in — login() or another first-party sign-in (§38.1 rule 9). A token
    // minted for an OAuth2 client is refused 403, and that includes every token
    // loginWithProviderIdToken (§37) returns: an Android app that signed its user
    // in natively cannot link a second provider here. It either signs the person
    // in with login() first (then links, natively or in a browser), or sends them
    // to the AXIAM console. On a 403 nothing else is tried.

    /**
     * `GET /api/v1/users/me/federation-links` (CONTRACT.md §38, contract 1.74) — the
     * providers linked to the signed-in account, and the providers the tenant offers for
     * linking, each saying whether it links in a browser, with a native ID token, or both.
     *
     * Requires a console sign-in on this client (§38.1 rule 9): refused locally with
     * [AuthError] and no wire call otherwise. Read once; not retried (rule 12).
     */
    suspend fun listMyProviderLinks(): MyProviderLinks {
        ensureOpen()
        return providerLinks.list()
    }

    /**
     * `POST /api/v1/users/me/federation-links/start` (CONTRACT.md §38) — begin linking
     * [federationConfigId] to the signed-in account in a browser.
     *
     * The SDK does not run the browser leg (§38.1 rule 11): send the browser to the returned
     * [ProviderLinkStart.authorizeUrl]; at [redirectUri] read the provider's `code`, and pass
     * it with [ProviderLinkStart.state] to [completeProviderLink] **on this same client** — the
     * response set a browser-binding cookie in this client's jar and the completion is refused
     * `401` without it (rule 10). [redirectUri] is sent verbatim; it must be on the deployment's
     * console origin list, which the server checks.
     *
     * Step-up (rule 2): [currentPassword] is required, verified before any provider round
     * trip; `401` if wrong (and it counts toward the tenant's lockout), `403` for an account
     * with no password of its own. [invitationToken] is the token from an administrator's
     * link-invitation mail (`users.invite_provider_link`), or `null`; it is omitted from the
     * body when `null`. Both are [Sensitive] and never logged. Not retried on any status
     * (rule 12). Errors per §38.2: `400` [NetworkError], `401` [AuthError], `403`
     * [io.axiam.sdk.errors.AuthzError], `404` [io.axiam.sdk.errors.NotFoundError].
     */
    suspend fun startProviderLink(
        federationConfigId: UUID,
        redirectUri: String,
        currentPassword: Sensitive<String>,
        invitationToken: Sensitive<String>? = null,
    ): ProviderLinkStart {
        ensureOpen()
        return providerLinks.start(
            "startProviderLink", federationConfigId, redirectUri, LinkProof.password(currentPassword), invitationToken,
        )
    }

    /**
     * `POST /api/v1/users/me/federation-links/complete` (CONTRACT.md §38) — finish the link
     * [startProviderLink] began, with the `state` it returned and the `code` the provider
     * sent to the `redirect_uri`.
     *
     * Must run on the client that started the link (§38.1 rule 10). A success with
     * [ProviderLinkResult.alreadyLinked] `true` is a success: the identity was already linked
     * to this account. Show the person [io.axiam.sdk.account.LinkedProvider.externalAccount]
     * either way (rule 13). `401` for an unknown, spent, foreign or expired state or a missing
     * binding cookie; `409` ([io.axiam.sdk.errors.ConflictError]) when the identity is linked
     * to another account — never turned into an unlink and re-link (rule 12). [code] is
     * [Sensitive]. Not retried.
     */
    suspend fun completeProviderLink(state: String, code: Sensitive<String>): ProviderLinkResult {
        ensureOpen()
        return providerLinks.complete(state, code)
    }

    /**
     * `DELETE /api/v1/users/me/federation-links/{linkId}` (CONTRACT.md §38) — remove one of
     * the signed-in account's links. The step-up [currentPassword] travels as the DELETE's
     * JSON body `{"current_password": …}`.
     *
     * `409` ([io.axiam.sdk.errors.ConflictError]) when the link is the account's last way in
     * (§38.1 rule 4); `404` when the link is not the caller's. Not retried.
     */
    suspend fun unlinkProvider(linkId: UUID, currentPassword: Sensitive<String>) {
        ensureOpen()
        providerLinks.unlink("unlinkProvider", linkId, LinkProof.password(currentPassword))
    }

    /**
     * `POST /api/v1/users/me/federation-links/native` (CONTRACT.md §38 row 3) — link the
     * provider identity an Android app's Google, Apple or Facebook (Limited Login) SDK just
     * vouched for to the account signed in to this client.
     *
     * The ID token is verified exactly as §37's native sign-in verifies it (rule 6), so obtain
     * it the same way: take [nativeNonce], give the provider's SDK its `hashed` half, and pass
     * the `raw` half here as [nonce] (or use the [ProviderNonce] overload). [provider] is the
     * provider's UUID or its `provider_slug`, sent exactly as given. A provider whose
     * [io.axiam.sdk.account.LinkableProvider.linkableWithNativeToken] is `false` is refused.
     *
     * **Console sign-in only** (rule 9): the account is the one signed in with [login] (or
     * another first-party sign-in) on this client — not one signed in with
     * [loginWithProviderIdToken], whose tokens are refused `403`. [idToken], [nonce] and
     * [currentPassword] are [Sensitive], sent once and never logged or kept; the provider
     * token is single-use, so this is never retried. Every refusal of the ID token is one
     * generic `400` ([NetworkError]); `401` a wrong password; `409` an identity linked to
     * another account.
     */
    suspend fun linkProviderIdToken(
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        currentPassword: Sensitive<String>,
    ): ProviderLinkResult {
        ensureOpen()
        return providerLinks.native(
            "linkProviderIdToken", provider, idToken, nonce, LinkProof.password(currentPassword), null,
        )
    }

    /**
     * [linkProviderIdToken] with the pair [nativeNonce] produced: sends its `raw` half
     * (CONTRACT.md §38.4), never `hashed`.
     */
    suspend fun linkProviderIdToken(
        provider: String,
        idToken: Sensitive<String>,
        nonce: ProviderNonce,
        currentPassword: Sensitive<String>,
    ): ProviderLinkResult = linkProviderIdToken(provider, idToken, nonce.raw, currentPassword)

    // Contract 1.75, §38.1 rules 14 to 19. Each of these is sent once: no refresh, no replay, no
    // redirect. The SDK chooses no proof and starts no step-up, sign-in or accept of its own.

    /**
     * `POST /api/v1/users/me/federation-links/step-up/start` (§38.1 rule 14) — begin the sign-in
     * at a linked provider that confirms a change, for an account without a password.
     *
     * [linkId] is a link whose [io.axiam.sdk.account.LinkedProvider.canStepUp] is `true`. As with
     * [startProviderLink], send the browser to the returned URL, and compare `state` at the
     * callback before you call [completeProviderLinkStepUp] on this same client. The callback can
     * carry `error` instead of `code`, an open set (`another_identity`, `sign_in_time_missing`,
     * `sign_in_too_old`, `provider_error`, the provider's own codes).
     */
    suspend fun startProviderLinkStepUp(linkId: UUID, redirectUri: String): ProviderLinkStart {
        ensureOpen()
        return providerLinks.startStepUp(linkId, redirectUri)
    }

    /**
     * `POST /api/v1/users/me/federation-links/step-up/complete` (§38.1 rule 14) — the token for
     * [LinkProof.stepUpToken]. `403` with [io.axiam.sdk.errors.AuthzError.error]
     * `step_up_unavailable` and a `reasonCode` when the provider does not show a new sign-in. For
     * `sign_in_too_old`, sign out at the provider and try again; for `sign_in_time_missing`, use
     * another linked provider or a password.
     */
    suspend fun completeProviderLinkStepUp(state: String, code: Sensitive<String>): ProviderLinkStepUp {
        ensureOpen()
        return providerLinks.completeStepUp(state, code)
    }

    /**
     * [startProviderLink] with a [proof] of either kind (§38.1 rule 15). `403` with `reasonCode`
     * `managed_by_provider`: a provider manages the account, and only an administrator can change its
     * links or invite the person ([invitationToken]). Not to be sent again.
     */
    suspend fun startProviderLinkWithProof(
        federationConfigId: UUID,
        redirectUri: String,
        proof: LinkProof,
        invitationToken: Sensitive<String>? = null,
    ): ProviderLinkStart {
        ensureOpen()
        return providerLinks.start("startProviderLinkWithProof", federationConfigId, redirectUri, proof, invitationToken)
    }

    /** [unlinkProvider] with a [proof] of either kind (§38.1 rule 15). */
    suspend fun unlinkProviderWithProof(linkId: UUID, proof: LinkProof) {
        ensureOpen()
        providerLinks.unlink("unlinkProviderWithProof", linkId, proof)
    }

    /**
     * `POST /api/v1/users/me/federation-links/native/start` (§38.1 rule 16) — begin a native link.
     * Give [NativeProviderLinkStart.nonceSha256] to the provider's SDK, ask it for a new sign-in,
     * and pass the ID token with `nonce` and `state` to [linkProviderIdTokenWithProof].
     * [provider] is the provider's UUID or its `provider_slug`.
     */
    suspend fun startNativeProviderLink(provider: String): NativeProviderLinkStart {
        ensureOpen()
        return providerLinks.startNative(provider)
    }

    /**
     * [linkProviderIdToken] with a [proof] of either kind and the [nonce] and [state] of
     * [startNativeProviderLink] (§38.1 rules 15 and 16). [state] is left out when `null`.
     */
    suspend fun linkProviderIdTokenWithProof(
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        proof: LinkProof,
        state: String? = null,
    ): ProviderLinkResult {
        ensureOpen()
        return providerLinks.native("linkProviderIdTokenWithProof", provider, idToken, nonce, proof, state)
    }

    /**
     * `POST /api/v1/auth/federation/link-offer` (§38.1 rule 17) — who the link offer of a refused
     * provider sign-in ([io.axiam.sdk.errors.AuthzError.linkOffer]) would link. Needs no session,
     * but the client that made the sign-in: its cookie jar holds the binding.
     *
     * Show [ProviderLinkOffer.externalAccount] and [ProviderLinkOffer.externalName] before you ask
     * for a password. `401` with `reasonCode` `link_offer_invalid` when the offer is gone.
     */
    suspend fun getProviderLinkOffer(offer: Sensitive<String>): ProviderLinkOffer {
        ensureOpen()
        return providerLinks.offer(offer)
    }

    /** `POST /api/v1/auth/federation/link-offer/decline` (§38.1 rule 17) — needs no session. */
    suspend fun declineProviderLinkOffer(offer: Sensitive<String>) {
        ensureOpen()
        providerLinks.declineOffer(offer)
    }

    /**
     * `POST /api/v1/users/me/federation-links/offer/complete` (§38.1 rule 17) — link the offered
     * provider to the account now signed in to this client.
     *
     * After an ordinary [login] made since the offer, [proof] is not needed. `403`
     * `step_up_required` asks for one: with `reasonCode` `current_password` the password, without
     * it a step-up token. `401` without a `reasonCode` is a wrong proof, and the offer can still be
     * used; so it can after `409` `signed_in_to_another_account`. `401` `link_offer_invalid` ends it.
     */
    suspend fun acceptProviderLinkOffer(offer: Sensitive<String>, proof: LinkProof? = null): ProviderLinkResult {
        ensureOpen()
        return providerLinks.acceptOffer(offer, proof)
    }

    // ---- §38.1 rule 20 (contract 1.77): the same operations with the second factor ----

    /** [acceptProviderLinkOffer] for an account that has a second factor ([SecondFactorRequired]). */
    suspend fun acceptProviderLinkOffer(
        offer: Sensitive<String>,
        proof: LinkProof?,
        factorProof: SecondFactorProof?,
    ): ProviderLinkResult {
        ensureOpen()
        return providerLinks.acceptOffer(offer, proof, factorProof)
    }

    /** [startProviderLinkWithProof] for an account that has a second factor. */
    suspend fun startProviderLinkWithProof(
        federationConfigId: UUID,
        redirectUri: String,
        proof: LinkProof,
        invitationToken: Sensitive<String>?,
        factorProof: SecondFactorProof?,
    ): ProviderLinkStart {
        ensureOpen()
        return providerLinks.start(
            "startProviderLinkWithProof", federationConfigId, redirectUri, proof, invitationToken, factorProof,
        )
    }

    /** [unlinkProviderWithProof] for an account that has a second factor. */
    suspend fun unlinkProviderWithProof(linkId: UUID, proof: LinkProof, factorProof: SecondFactorProof?) {
        ensureOpen()
        providerLinks.unlink("unlinkProviderWithProof", linkId, proof, factorProof)
    }

    /** [linkProviderIdTokenWithProof] for an account that has a second factor. */
    suspend fun linkProviderIdTokenWithProof(
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        proof: LinkProof,
        state: String?,
        factorProof: SecondFactorProof?,
    ): ProviderLinkResult {
        ensureOpen()
        return providerLinks.native("linkProviderIdTokenWithProof", provider, idToken, nonce, proof, state, factorProof)
    }

    /** [completeProviderLink] for an application with its own callback page (§12.1 rule 12e). */
    suspend fun completeProviderLink(
        state: String,
        code: Sensitive<String>,
        callbackConfigId: UUID?,
        iss: String?,
    ): ProviderLinkResult {
        ensureOpen()
        return providerLinks.complete(state, code, callbackConfigId, iss)
    }

    /** [completeProviderLinkStepUp] for an application with its own callback page (§12.1 rule 12e). */
    suspend fun completeProviderLinkStepUp(
        state: String,
        code: Sensitive<String>,
        callbackConfigId: UUID?,
        iss: String?,
    ): ProviderLinkStepUp {
        ensureOpen()
        return providerLinks.completeStepUp(state, code, callbackConfigId, iss)
    }

    // ---- §26 Pushed Authorization Requests (RFC 9126) --------------------

    /**
     * `POST /oauth2/par` (CONTRACT.md §26.1) — push the authorization request
     * over the back channel and get an opaque handle to redirect with.
     *
     * PAR moves the authorization request off the browser. Instead of putting
     * `scope`, `redirect_uri`, `state` and the PKCE challenge into a URL the
     * user agent carries, the client POSTs them straight to AXIAM over an
     * authenticated channel and puts an opaque `request_uri` in the redirect.
     * What travels through the browser is then a random string that cannot be
     * edited into meaning something else.
     *
     * **Required for a FAPI 2.0 client**: `profile: "fapi2"` refuses a
     * registration that does not set `require_par`, so such a client cannot
     * authorize any other way (§21.1).
     */
    suspend fun oidcPar(params: OidcParParams): PushedAuthorizationRequest = oidcSupport.oidcPar(params)

    // ---- shared HTTP mechanics ------------------------------------------

    private suspend fun sendCheck(
        body: JsonObject,
        operation: String,
        attempt: Int,
        sent: SessionTag,
    ): AccessResult {
        val span = telemetry.startRequest(operation, "POST", CHECK_PATH, attempt)
        val response = try {
            postWithRefresh(CHECK_PATH, body, sent)
        } catch (e: Throwable) {
            span.end(null, TelemetryEvent.Outcome.FAILURE)
            throw e
        }
        response.use {
            if (!it.isSuccessful) {
                span.end(it.code, TelemetryEvent.Outcome.FAILURE)
                throw ErrorMapper.fromHttpStatus(it.code, "checkAccess failed", it)
            }
            span.end(it.code, TelemetryEvent.Outcome.SUCCESS)
            val wire = readJson(it)
            return AccessResult(
                allowed = wire["allowed"]?.jsonPrimitive?.boolean ?: false,
                reason = wire["reason"]?.jsonPrimitive?.contentOrNull(),
                // §11 rule 9: surfaced verbatim, including a code this SDK has
                // never heard of — the outcome is carried by `allowed` alone,
                // so an unknown code can never change it.
                reasonCode = wire["reason_code"]?.jsonPrimitive?.contentOrNull(),
            )
        }
    }

    /**
     * Executes a POST; on a 401 with an existing session it runs a single-flight
     * refresh (§9) and retries exactly once. The refresh path is never retried
     * (§9.3).
     */
    private suspend fun postWithRefresh(
        path: String,
        body: JsonObject,
        // §9 rule 8: the session this request belongs to, read before it is sent.
        sent: SessionTag = SessionTag(session.sessionGeneration(), true),
    ): Response {
        val sentUnder = sent.generation
        val first = postJson(path, body, sent)
        // §6.1 rule 8: a device token has no refresh token, so a 401 on it is
        // surfaced as-is (AuthError, via the caller's own error mapping) —
        // never a refresh attempt, even if a stale cookie session happens to
        // still be sitting in the jar underneath.
        if (first.code == 401 && !SessionState.isRefreshPath(path) && session.deviceToken() == null) {
            val observed = session.refreshableAccessToken()
            // A login, logout or close since the send: no refresh, no replay.
            if (observed != null && session.sessionGeneration() == sentUnder) {
                // §9 rule 6(d): a token changed since the send is not refreshed again.
                val rotated = session.rotatedSince(first.request)
                first.close()
                if (!rotated) {
                    refreshGuard.refreshIfNeeded(observed, sentUnder) {
                        session.doHttpRefresh(actingTenant, sentUnder)
                    }
                }
                // Compared again after any wait for the refresh, immediately before the replay.
                if (session.sessionGeneration() != sentUnder) {
                    throw AuthError("the session changed while the call was in flight; it is not repeated")
                }
                return postJson(path, body, SessionTag(sentUnder, true))
            }
        }
        return first
    }

    /**
     * §9 rule 1 for the account operations: a `401` is refreshed once and [attempt] made once
     * more, for the session of the first send. Only requests that carry neither a password
     * (`current_password`) nor a one-time token, code or proof go through here: those are never
     * sent twice. As with a management call, the `401` itself reaches the caller when the refresh
     * fails.
     */
    private suspend fun replayedOn401(attempt: suspend (SessionTag) -> Response): Response =
        replayedOn401(session.sessionGeneration(), attempt)

    private suspend fun replayedOn401(sentUnder: Long, attempt: suspend (SessionTag) -> Response): Response {
        val first = attempt(SessionTag(sentUnder, true))
        if (first.code != 401 || session.deviceToken() != null) return first
        val observed = session.refreshableAccessToken() ?: return first
        if (session.sessionGeneration() != sentUnder) return first
        try {
            // §9 rule 6(d): a token changed since the send is not refreshed again.
            if (!session.rotatedSince(first.request)) {
                refreshGuard.refreshIfNeeded(observed, sentUnder) { session.doHttpRefresh(actingTenant, sentUnder) }
            }
        } catch (_: AxiamException) {
            return first
        }
        first.close()
        if (session.sessionGeneration() != sentUnder) {
            throw AuthError("the session changed while the call was in flight; it is not repeated")
        }
        return attempt(SessionTag(sentUnder, true))
    }

    private suspend fun postReplayable(path: String, body: JsonObject): Response =
        replayedOn401 { postJson(path, body, it) }

    /**
     * Every REST request this client sends carries `X-Axiam-Tenant` when this
     * handle acts on a tenant, nothing otherwise — CONTRACT.md §5.2 rule 1
     * (contract 1.51). One central point rather than the login/refresh/
     * logout/authz/management/account/webauthn call sites choosing separately,
     * which is what [ACTING_TENANT_HEADER]'s own header-mechanics twin,
     * `X-Tenant-ID` ([AuthHeaderInterceptor]), already does for every same-host
     * request. §5.2.2 rule 4 requires this for the self-service endpoints
     * ("send the header as normal; the server decides") and does not forbid it
     * for login/refresh/logout, which have nothing to gate on before a session
     * exists anyway.
     */
    private suspend fun postJson(path: String, body: JsonObject, sent: SessionTag? = null): Response {
        val json = Json.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA)
        // An authorization check changes nothing and is retried by §16; every other body is sent once.
        val payload = if (path == CHECK_PATH || path == BATCH_CHECK_PATH) json else OneShotBody(json)
        val request = Request.Builder().url(baseUrl + path).actingTenantHeader().post(payload)
        sent?.let { request.tag(SessionTag::class.java, it) }
        return send(request.build())
    }

    /** A sign-in: its cookies are held in [signIn], and a total deadline bounds it. */
    private suspend fun postSignIn(path: String, body: JsonObject, signIn: SignIn): Response {
        val payload = Json.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA)
        val request = Request.Builder().url(baseUrl + path).actingTenantHeader().post(OneShotBody(payload))
            .tag(SignIn::class.java, signIn)
        return send(request.build())
    }

    private suspend fun send(request: Request): Response = withContext(Dispatchers.IO) {
        try {
            val call = httpClient.newCall(request)
            if (request.tag(SignIn::class.java) != null) call.withTotalDeadline(httpClient)
            call.execute()
        } catch (e: IOException) {
            throw NetworkError("request failed: ${e.message}", e)
        }
    }

    /**
     * As [postJson], but marks the request so [AuthHeaderInterceptor] attaches
     * neither the bearer token nor the shared cookie jar's cookies, even when
     * this client has a session — CONTRACT.md §24.1's `setup/register/{start,finish}` pair
     * (contract 1.45), whose only credential is the setup token in the body.
     */
    private suspend fun postJsonCredentialFree(path: String, body: JsonObject): Response =
        withContext(Dispatchers.IO) {
            val payload = Json.encodeToString(JsonObject.serializer(), body).toRequestBody(JSON_MEDIA)
            val request = Request.Builder()
                .url(baseUrl + path)
                .header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER, "1")
                .actingTenantHeader()
                .post(OneShotBody(payload))
                .build()
            try {
                httpClient.newCall(request).execute()
            } catch (e: IOException) {
                throw NetworkError("request failed: ${e.message}", e)
            }
        }

    /**
     * A genuinely bodyless POST, withholding this client's session credentials
     * exactly as [postJsonCredentialFree] does — CONTRACT.md §6.1 rule 6:
     * `authenticateDevice()` sends no request body at all (the certificate,
     * presented at the TLS layer, is the credential), and rule 9's stale-cookie
     * concern applies to this call too — a client that had a prior cookie
     * session must present the certificate alone, not the old session beside it.
     */
    private suspend fun postEmptyCredentialFree(path: String, signIn: SignIn): Response {
        val request = Request.Builder()
            .url(baseUrl + path)
            .header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER, "1")
            .actingTenantHeader()
            .post(OneShotBody(ByteArray(0).toRequestBody(null)))
            .tag(SignIn::class.java, signIn)
            .build()
        return send(request)
    }

    /**
     * The §5.2 flag and the §5.2.2/§5.2.3 scope, read off a completed login
     * response in one pass.
     *
     * One method rather than two because [readJson] consumes the response body:
     * a second `...Of(response)` pass would find an empty stream and answer
     * `false` for every login.
     *
     * @property organizationLevel absent means `false`, which is what a server
     *   older than contract 1.31 answers and the safe direction in both cases:
     *   the client then offers no cross-tenant action rather than one that would
     *   `403`. Derived server-side and response-only — this SDK never sends it.
     * @property scope `null` when the server reports none of §5.2.2/§5.2.3, which
     *   is what a server older than contract 1.34 does.
     */
    private data class LoginScope(
        val organizationLevel: Boolean,
        val scope: PrincipalScope?,
        val gate: PrincipalReachGate,
        val principalTenantId: UUID? = null,
    )

    /**
     * Completes a sign-in that reports a `user`: the response is read in full first, and only then
     * does it replace the session, in one step (§9 rule 8).
     */
    private fun adoptLogin(signIn: SignIn, response: Response): LoginResult {
        val login = loginScopeOf(response)
        val user = buildUser(signIn.accessToken)
        session.adopt(signIn) {
            principalReachGate = login.gate
            login.principalTenantId?.let { principalTenantId = it }
        }
        return LoginResult(
            mfaRequired = false,
            user = user,
            organizationLevel = login.organizationLevel,
            scope = login.scope,
        )
    }

    /**
     * Reads [LoginScope] off a completed login response and caches the principal
     * tenant for [opaqueEnrollmentForSelf].
     *
     * §5.2.2 rule 1's fallback is applied here rather than left to the caller: an
     * absent `principal_tenant_id` means **equal** to the acting tenant, not
     * unknown, and that is the whole point of the field.
     */
    private fun loginScopeOf(response: Response): LoginScope {
        val user = readJson(response)["user"]?.jsonObject
            // §5.2 rule 1: `organizationLevel` is always answered (`false`
            // against a server too old to report it), so the acting-tenant
            // gate can always be set here too — it is not the "session
            // completed with no user object" case rule 5 means (that is
            // [webauthnFinish]'s plain login, which never reaches
            // `loginScopeOf` at all).
            ?: return LoginScope(false, null, PrincipalReachGate(organizationLevel = false, reachableTenantIds = null))

        val organizationLevel =
            user["organization_level"]?.jsonPrimitive?.booleanOrNull ?: false

        val acting = user.uuidOrNull("tenant_id")
        val principal = user.uuidOrNull("principal_tenant_id") ?: acting
        val principalSlug = user["principal_tenant_slug"]?.jsonPrimitive?.contentOrNull
        val orgId = user.uuidOrNull("org_id")
        val tenantName = user["tenant_name"]?.jsonPrimitive?.contentOrNull
        // A present-but-empty list stays null: it would read as "reaches nothing",
        // the opposite of what an omitted field means here (§5.2.3).
        val reachable = (user["reachable_tenant_ids"] as? JsonArray)
            ?.mapNotNull { runCatching { UUID.fromString(it.jsonPrimitive.content) }.getOrNull() }
            ?.takeIf { it.isNotEmpty() }

        // §5.2 rule 1: this client now holds a login result, so [actingTenant]
        // gates on what it reported — set on every success, not only the
        // branch below that also fills [PrincipalScope].
        val gate = PrincipalReachGate(organizationLevel, reachable)

        if (acting == null && principal == null && principalSlug == null &&
            orgId == null && reachable == null
        ) {
            return LoginScope(organizationLevel, null, gate)
        }

        return LoginScope(
            organizationLevel,
            PrincipalScope(acting, principal, principalSlug, orgId, reachable, tenantName),
            gate,
            principal,
        )
    }

    /** A [UUID] from a JSON property, or `null` when absent or unparseable. */
    private fun JsonObject.uuidOrNull(name: String): UUID? =
        this[name]?.jsonPrimitive?.contentOrNull
            ?.let { runCatching { UUID.fromString(it) }.getOrNull() }

    private fun buildUser(token: String?): AxiamUser {
        val access = token
            ?: throw AuthError("login succeeded but no access token was set")
        val claims = SessionState.decodeUnverifiedClaims(access)
        if (claims?.sub == null || claims.tenantId == null) {
            throw AuthError("failed to decode access token claims after login")
        }
        return AxiamUser(claims.sub, claims.tenantId, claims.roles, claims.scopes, claims.rolesClaimPresent)
    }

    /**
     * POST a body that is already JSON **text**, so the caller's bytes reach
     * the wire unmodified (§24.0).
     */
    private suspend fun postRawJson(path: String, body: String, signIn: SignIn? = null): Response {
        val request = Request.Builder().url(baseUrl + path).actingTenantHeader()
            .post(OneShotBody(body.toRequestBody(JSON_MEDIA)))
        signIn?.let { request.tag(SignIn::class.java, it) }
        return send(request.build())
    }

    /** As [postRawJson], with the same credential suppression as [postJsonCredentialFree]. */
    private suspend fun postRawJsonCredentialFree(path: String, body: String, signIn: SignIn? = null): Response =
        withContext(Dispatchers.IO) {
            val request = Request.Builder()
                .url(baseUrl + path)
                .header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER, "1")
                .actingTenantHeader()
                .post(OneShotBody(body.toRequestBody(JSON_MEDIA)))
                .apply { signIn?.let { tag(SignIn::class.java, it) } }
                .build()
            try {
                val call = httpClient.newCall(request)
                if (signIn != null) call.withTotalDeadline(httpClient)
                call.execute()
            } catch (e: IOException) {
                throw NetworkError("request failed: ${e.message}", e)
            }
        }

    private fun readJson(response: Response): JsonObject {
        val text = response.readText()
        if (text.isBlank()) return JsonObject(emptyMap())
        return try {
            Json.parseToJsonElement(text).jsonObject
        } catch (e: Exception) {
            // The parser's own message quotes the answer, which may hold a token.
            throw NetworkError("failed to parse response body", IOException(e.javaClass.simpleName))
        }
    }

    /** Fluent builder — the ONLY construction path. Obtain via [AxiamClient.builder]. */
    class Builder internal constructor(baseUrl: String, internal val tenantId: String) {
        internal val baseUrl: String = baseUrl
        internal var retryEnabled: Boolean = true
        internal var decisionMemoTtl: Duration = Duration.ZERO
        internal var telemetryHook: TelemetryHook? = null
        internal var jitterSource: () -> Double = { kotlin.random.Random.Default.nextDouble() }
        internal var orgSlug: String? = null
        internal var orgId: UUID? = null
        internal var customCaPem: ByteArray? = null
        internal var clientCertPem: ByteArray? = null
        internal var clientKeyPem: Sensitive<ByteArray>? = null
        internal var overrideHttpClient: OkHttpClient? = null
        internal var connectTimeout: Duration = Duration.ofSeconds(10)
        internal var readTimeout: Duration = Duration.ofSeconds(30)
        internal var writeTimeout: Duration = Duration.ofSeconds(30)
        internal var oidcClientId: String? = null
        internal var oidcClientSecret: Sensitive<String>? = null
        internal var oidcDiscoveryTtlMs: Long = OidcSupport.MIN_DISCOVERY_TTL_MS
        internal var oidcClockSkewSec: Int? = null
        internal var expectedIssuer: String? = null
        internal var expectedAudience: String? = null
        internal var expectedAudiences: List<String>? = null
        internal var acceptAnyTenantAudience: Boolean = false
        internal var acceptPermissionTokens: Boolean = false
        internal var revocationFeed: RevocationFeed? = null

        /** Test seam: the wall clock token times are judged against, in epoch seconds. */
        internal var epochSeconds: () -> Long = { System.currentTimeMillis() / 1000 }
        internal var actingTenant: UUID? = null

        /**
         * Act on another tenant of the caller's organization — CONTRACT.md §5.2
         * rule 1 (contract 1.51).
         *
         * Every `/api/v1` request this client sends then carries
         * `X-Axiam-Tenant: <id>`, which is how an **organization-level**
         * principal (one whose record lives in its organization's reserved
         * tenant) chooses the tenant it acts on without signing in again. It is
         * meaningful for such a principal only: for an ordinary tenant principal
         * the server answers `403`, and this is not a general "switch tenant"
         * capability.
         *
         * **What it does not do.** It does not change [Builder]'s `tenantId`
         * (§5 rule 2, sent as `X-Tenant-ID`) — the server does not read that
         * header; routers and gateways do, and the two are different headers
         * read by different mechanisms this SDK never couples. It does not reach
         * gRPC — this SDK ships no gRPC transport, and REST is where §5.2 rule 1
         * lives regardless.
         *
         * **Why a [UUID] and not a `String`.** The server silently ignores a
         * value that does not parse as a UUID and answers for the caller's own
         * tenant instead — succeeding, but about the wrong tenant. Taking a
         * [UUID] makes that request impossible to express, which is the
         * strongest form of the client-side refusal §5.2 rule 1 asks for.
         *
         * **No gating here.** A builder precedes the login that would reveal
         * whether the principal is organization-level, and a service account
         * never receives a login result at all — the server's `403` is the
         * answer. The on-client form, [AxiamClient.actingTenant], DOES gate once
         * a login result is held; see it for what.
         */
        fun withActingTenant(tenantId: UUID) = apply { actingTenant = tenantId }

        /**
         * CONTRACT.md §10.1 rule 5 — the `iss` the §10 guard
         * ([AxiamClient.verifySession]) requires an inbound access token to
         * carry. OPTIONAL and unset by default: leaving it unset means the
         * issuer is not checked. When set, a token whose `iss` is absent or
         * different is rejected.
         */
        fun expectedIssuer(issuer: String) = apply { expectedIssuer = issuer }

        /**
         * CONTRACT.md §10.4 (contract 1.44) — the optional session-revocation
         * feed the §10 guard ([AxiamClient.verifySession]) consults after every
         * §10.1 rule has passed.
         *
         * **Unset by default**, and left unset this client behaves exactly as
         * it did before 1.44: a revoked session's access token verifies locally
         * until it expires, which is the §10.2 posture the feed narrows rather
         * than replaces.
         *
         * It is never a control — it can only ever turn an accept into a
         * reject, it is never consulted for a token that names no session, and
         * a feed that cannot be read denies nothing. Share one instance across
         * the guards that should poll once between them rather than once each.
         */
        fun revocationFeed(feed: RevocationFeed) = apply { revocationFeed = feed }

        /**
         * As the other `revocationFeed`, with a feed of this deployment's base URL built on the
         * client's own HTTP stack (its `customCa`, client identity and TLS floor) and carrying
         * nothing of its session (CONTRACT.md §10.4 rule 2).
         */
        @JvmOverloads
        fun revocationFeed(pollIntervalSeconds: Long = RevocationFeed.DEFAULT_POLL_INTERVAL_SECONDS) =
            apply { revocationFeedInterval = pollIntervalSeconds }

        internal var revocationFeedInterval: Long? = null

        /**
         * The audience the §10 guard ([AxiamClient.verifySession] and the Ktor
         * plugin) requires in an inbound token's `aud` (CONTRACT.md §10.1
         * rule 6). A guard refuses to start unless an audience is named or
         * [acceptAnyTenantAudience] is set; a client without a guard needs
         * neither. A resource server for people expects `axiam:user`, one for
         * machines `axiam:m2m`.
         */
        fun expectedAudience(audience: String) = apply { expectedAudience = audience }

        /**
         * As [expectedAudience], for a resource server that answers to several:
         * a token passes when its `aud` contains at least one of them, compared
         * exactly. Given together with [expectedAudience], both must name the
         * same set.
         */
        fun expectedAudiences(vararg audiences: String) = apply { expectedAudiences = audiences.toList() }

        /**
         * Lets the guard admit an access token issued for any service of this
         * tenant, another resource server's or a machine's included; every
         * other rule still applies. It cannot be combined with an expected
         * audience.
         */
        @JvmOverloads
        fun acceptAnyTenantAudience(accept: Boolean = true) = apply { acceptAnyTenantAudience = accept }

        /**
         * For a UMA resource server: lets the guard admit a permission token
         * (RPT) with a well-formed `permissions` claim (CONTRACT.md §10.1
         * rule 14), which it otherwise refuses. The identity then carries
         * [AxiamUser.permissions], and a handler behind the bare guard must look
         * at them: reaching it proves only that the token is genuine.
         */
        @JvmOverloads
        fun acceptPermissionTokens(accept: Boolean = true) = apply { acceptPermissionTokens = accept }

        /** Organization slug (mutually exclusive with [orgId]; last call wins). */
        fun orgSlug(slug: String) = apply {
            // §5.2.1 rule 2: an SDK MUST NOT send an empty-string slug. Nothing
            // can carry one, so it resolves nothing and the server answers a
            // generic refusal that says nothing about which half was wrong.
            // `tenantId` is already checked in `builder(baseUrl, tenantId)`;
            // this closes the other slug.
            if (slug.isBlank()) {
                throw AuthError(
                    "orgSlug must not be blank — omit it entirely, or name the organization (§5.1, §5.2.1)",
                )
            }
            orgSlug = slug
            orgId = null
        }

        /** Organization UUID (mutually exclusive with [orgSlug]; last call wins). */
        fun orgId(id: UUID) = apply { orgId = id; orgSlug = null }

        /**
         * The ONLY TLS escape hatch (§6): add a PEM CA to the verification chain,
         * alongside (never instead of) the system trust store.
         */
        fun customCa(pem: ByteArray) = apply { customCaPem = pem }

        /**
         * Configure a client identity certificate for mutual TLS (§6.1). Both a
         * PEM cert chain and a PEM PKCS#8 private key are required; the key is
         * wrapped [Sensitive] and never logged or exposed.
         */
        fun clientCertificate(certPem: ByteArray, keyPem: ByteArray) = apply {
            clientCertPem = certPem
            clientKeyPem = Sensitive.of(keyPem)
        }

        /**
         * Adopt a base OkHttpClient's configuration. The SDK sets its own trust manager, TLS socket
         * factory, connection specs (TLS 1.3) and cookie jar. The base client's **host name
         * verifier**, interceptors, DNS and proxy stay: whoever supplies the client answers for host
         * name verification and for what these do (CONTRACT.md §6). A verifier that accepts any name
         * removes the check of the server's identity.
         */
        fun httpClient(client: OkHttpClient) = apply { overrideHttpClient = client }

        fun connectTimeout(d: Duration) = apply { connectTimeout = d }
        fun readTimeout(d: Duration) = apply { readTimeout = d }
        fun writeTimeout(d: Duration) = apply { writeTimeout = d }

        /**
         * The relying party's OAuth2 `client_id` (CONTRACT.md §12.1), required
         * before calling any §12 operation other than [oidcDiscover]. Matched
         * against the ID token's `aud`/`azp` (§12.4 rule 4) — it comes from
         * client configuration, never a per-call argument, since §12.4 rule 4
         * needs the SAME value the caller used to build the authorization
         * request.
         */
        fun oidcClientId(clientId: String) = apply { oidcClientId = clientId }

        /**
         * A confidential client's `client_secret` (CONTRACT.md §12.1), held
         * behind [Sensitive] (§12.5). Omit for a public client:
         * [loginClientCredentials], [introspect], and [revoke] then throw
         * [io.axiam.sdk.errors.AuthError] client-side, without a wire call
         * (§12.1 note 4 — a public client cannot call them).
         */
        fun oidcClientSecret(clientSecret: String) = apply { oidcClientSecret = Sensitive.of(clientSecret) }

        /**
         * Overrides the OIDC discovery-document cache TTL, in milliseconds.
         * Floored at [OidcSupport.MIN_DISCOVERY_TTL_MS] (5 minutes) per
         * CONTRACT.md §12.3 rule 6 — a smaller configured value is silently
         * raised to the floor.
         */
        fun oidcDiscoveryTtlMillis(ttlMs: Long) = apply { oidcDiscoveryTtlMs = ttlMs }

        /**
         * Overrides the permitted ID-token clock skew, in seconds. Clamped to
         * `[0, 60]` per CONTRACT.md §12.4 rule 5 — the contract forbids
         * configuring it above that bound.
         */
        fun oidcClockSkewSeconds(seconds: Int) = apply { oidcClockSkewSec = seconds }

        /**
         * Disables the CONTRACT.md §16 bounded read-only retry policy, making
         * every operation exactly one attempt.
         *
         * That is the right choice for a caller who owns their own retry layer
         * — they know their deadline and this SDK does not — but it is not a
         * way to make failures quieter: a transient [NetworkError] simply
         * surfaces immediately.
         *
         * §16.1 permits this switch but forbids raising the attempt cap, base
         * delay or delay cap above the contract's values, so there is no
         * builder method for those.
         */
        fun retryDisabled(): Builder = apply { retryEnabled = false }

        /**
         * Enables the CONTRACT.md §17 client-side decision memo.
         *
         * **Disabled by default** — §11.2 rule 6's ban on caching authorization
         * decisions is still the default behaviour, and this is the single
         * opt-in exception.
         *
         * **What you are accepting:** the staleness bound is [ttl] in *both*
         * directions. A grant revoked on the server can still read as allowed
         * for up to the TTL, and a grant just added can still read as denied
         * for up to the TTL.
         *
         * **Reads-your-own-writes is not guaranteed.** An admin UI that grants
         * a role and immediately re-checks is the case that breaks, and it
         * breaks silently. If that is your workload, do not set this.
         *
         * [ttl] is clamped to 5 seconds rather than rejected. Allows and denies
         * are memoized identically (asymmetric caching leaks the outcome
         * through latency), failures are never memoized, and the memo is
         * cleared on any credential change.
         */
        fun decisionMemoTtl(ttl: Duration): Builder = apply { decisionMemoTtl = ttl }

        /**
         * Installs a CONTRACT.md §19 telemetry sink.
         *
         * It receives request start/end, §16 retry and §9 refresh events, so
         * metrics can be wired without this module depending on any metrics
         * library.
         *
         * A hook that throws cannot fail the operation that fired it (§19.2
         * rule 2), and no event payload can carry a token — `TelemetryEvent` is
         * a sealed hierarchy with fixed property lists (§19.2 rule 3). It is
         * invoked on the calling coroutine, so it must not block.
         */
        fun telemetryHook(hook: TelemetryHook): Builder = apply { telemetryHook = hook }

        /** Injects the §16 jitter draw. Test seam — not part of the public contract. */
        internal fun jitterSource(source: () -> Double): Builder = apply { jitterSource = source }

        fun build(): AxiamClient = AxiamClient(this)
    }

    companion object {
        private val UUID_FORM = Regex("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
        /**
         * The header an organization-level principal names its acting tenant in
         * — CONTRACT.md §5.2 rule 1. Distinct from `X-Tenant-ID` (§5 rule 2,
         * sent by [io.axiam.sdk.internal.AuthHeaderInterceptor] on every
         * same-host request), which the server does not read.
         */
        const val ACTING_TENANT_HEADER: String = "X-Axiam-Tenant"

        /** §6.3 (contract 1.73): the one TLS connection spec the REST client uses — TLS 1.3, no opt-out. */
        internal val TLS_1_3_ONLY: okhttp3.ConnectionSpec =
            okhttp3.ConnectionSpec.Builder(okhttp3.ConnectionSpec.MODERN_TLS)
                .tlsVersions(okhttp3.TlsVersion.TLS_1_3)
                .build()

        /**
         * §6.2: whether any TLS connection spec in [specs] can negotiate TLS 1.3 — the only
         * version in which `X25519MLKEM768` exists. A spec with no version list allows all.
         */
        internal fun allowsTls13(specs: List<okhttp3.ConnectionSpec>): Boolean = specs.any {
            it.isTls && it.tlsVersions?.contains(okhttp3.TlsVersion.TLS_1_3) ?: true
        }

        private const val LOGIN_PATH = "/api/v1/auth/login"
        private const val MFA_VERIFY_PATH = "/api/v1/auth/mfa/verify"
        private const val OPAQUE_REGISTER_START_PATH = "/api/v1/auth/opaque/register/start"
        private const val OPAQUE_LOGIN_START_PATH = "/api/v1/auth/opaque/login/start"
        private const val OPAQUE_LOGIN_FINISH_PATH = "/api/v1/auth/opaque/login/finish"

        /**
         * The one `mode` value in a `login/start` response that changes what
         * this SDK does after a failed `KE2` (§23.4 rule 7). Never `"disabled"`
         * — that tenant answers `404`.
         */
        private const val OPAQUE_MODE_OPTIONAL = "optional"

        private const val LOGOUT_PATH = "/api/v1/auth/logout"
        private const val DEVICE_AUTH_PATH = "/api/v1/auth/device"
        private const val WEBAUTHN_REGISTER_START_PATH = "/api/v1/auth/webauthn/register/start"
        private const val MAX_BATCH_ITEMS = 100
        private const val MAX_NAME_BYTES = 256
        private const val WEBAUTHN_STEP_UP_START_PATH = "/api/v1/auth/webauthn/step-up/start"
        private const val WEBAUTHN_REGISTER_FINISH_PATH = "/api/v1/auth/webauthn/register/finish"
        private const val WEBAUTHN_AUTH_START_PATH = "/api/v1/auth/webauthn/authenticate/start"
        private const val WEBAUTHN_AUTH_FINISH_PATH = "/api/v1/auth/webauthn/authenticate/finish"
        private const val WEBAUTHN_DISCOVERABLE_START_PATH =
            "/api/v1/auth/webauthn/authenticate/discoverable/start"
        private const val WEBAUTHN_DISCOVERABLE_FINISH_PATH =
            "/api/v1/auth/webauthn/authenticate/discoverable/finish"
        private const val WEBAUTHN_SETUP_REGISTER_START_PATH =
            "/api/v1/auth/webauthn/setup/register/start"
        private const val WEBAUTHN_SETUP_REGISTER_FINISH_PATH =
            "/api/v1/auth/webauthn/setup/register/finish"

        private const val MFA_ENROLL_PATH = "/api/v1/auth/mfa/enroll"
        private const val MFA_CONFIRM_PATH = "/api/v1/auth/mfa/confirm"
        private const val MFA_SETUP_ENROLL_PATH = "/api/v1/auth/mfa/setup/enroll"
        private const val MFA_SETUP_CONFIRM_PATH = "/api/v1/auth/mfa/setup/confirm"
        private const val VERIFY_EMAIL_PATH = "/api/v1/auth/verify-email"
        private const val RESEND_VERIFICATION_PATH = "/api/v1/auth/resend-verification"
        private const val RESEND_OWN_VERIFICATION_PATH = "/api/v1/users/me/resend-verification"
        private const val RESET_PATH = "/api/v1/auth/reset"
        private const val RESET_CONTEXT_PATH = "/api/v1/auth/reset/context"
        private const val RESET_CONFIRM_PATH = "/api/v1/auth/reset/confirm"

        private const val CHECK_PATH = "/api/v1/authz/check"
        private const val BATCH_CHECK_PATH = "/api/v1/authz/check/batch"

        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

        /** Only the first few KB of a §24.4 rule 1 attestation-policy body are read. */
        private const val MAX_POLICY_PEEK_BYTES = 8192L

        /** Reads a required string field, or `""` when the server omitted it. */
        private fun JsonObject.str(key: String): String =
            this[key]?.jsonPrimitive?.contentOrNull ?: ""

        /** Appends `"key":"value"` with both halves properly JSON-escaped. */
        private fun appendJsonString(sink: StringBuilder, key: String, value: String) {
            sink.append(JsonPrimitive(key).toString())
            sink.append(':')
            sink.append(JsonPrimitive(value).toString())
        }

        /**
         * The ONLY construction path (§5). Requires a base URL and a tenant
         * identifier (slug or UUID string) — AXIAM is multi-tenant with no
         * default tenant.
         *
         * @throws AuthError if [baseUrl] or [tenantId] is blank, or if
         *   [baseUrl] does not use `https://` (SEC-073; see [ensureSecureBaseUrl]).
         */
        fun builder(baseUrl: String, tenantId: String?): Builder {
            if (baseUrl.isBlank()) {
                throw AuthError("baseUrl is required")
            }
            if (tenantId.isNullOrBlank()) {
                throw AuthError(
                    "tenantId is required — AXIAM is multi-tenant and there is no default tenant (§5)",
                )
            }
            ensureSecureBaseUrl(baseUrl)
            return Builder(baseUrl, tenantId)
        }

        /**
         * SEC-073 / CONTRACT.md §6: refuse at construction a [baseUrl] that is
         * not `https` (see [UrlPolicy] for the loopback exception), so that a
         * misconfigured `http://` endpoint never carries login credentials, the
         * session cookie, the CSRF token or the tenant header in cleartext.
         *
         * @throws AuthError if [baseUrl] does not parse as an `http(s)` URL with
         *   a host, or is `http` on a host that is not loopback.
         */
        private fun ensureSecureBaseUrl(baseUrl: String) {
            if (UrlPolicy.parse(baseUrl) != null) return
            throw AuthError(
                "baseUrl must be a URL with the \"https://\" scheme; plaintext transport is refused " +
                    "because it would expose tenant identifiers, CSRF tokens and session cookies — the " +
                    "only exception is a loopback host (localhost, 127.0.0.0/8, [::1]) for local " +
                    "development (SEC-073, CONTRACT.md §6).",
            )
        }

        private fun kotlinx.serialization.json.JsonPrimitive.contentOrNull(): String? =
            if (this is kotlinx.serialization.json.JsonNull) null else content
    }
}
