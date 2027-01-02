package io.axiam.sdk.oidc

import io.axiam.sdk.Sensitive

// Public types for the OIDC / SSO relying-party helpers (CONTRACT.md §12.1).
//
// Naming convention used throughout — deliberate, and kept identical to the
// TypeScript/Go/Python reference ports so the family of implementations stays
// legible as one:
//
//   * Types that ARE a protocol document keep their wire spelling in
//     snake_case: [OidcConfiguration] (the OIDC Discovery 1.0 metadata
//     document) and `IdTokenClaims` (JWT claims, in OidcIdToken.kt). A caller
//     cross-references these field names against OIDC Core / RFC 8414, so
//     renaming them would be a lossy translation.
//   * Types that are an SDK-shaped RESULT use this SDK's normal camelCase
//     public-API convention: [OidcTokenSet], [IntrospectionResult],
//     [AuthorizationRequest], [SsoStartResult], [SsoCompleteResult]. These are
//     not verbatim wire objects — they carry [Sensitive]-wrapped fields and
//     derived data (`idClaims`) the wire body does not have.
//
// The five §12.5 secret fields — `access_token`, `refresh_token`, `id_token`,
// `client_secret`, `code_verifier` — are `Sensitive<String>` wherever they
// appear below. `state` and `nonce` are NOT secrets (§12.3 rule 2) and are
// plain strings.

/**
 * RFC 8705 §5 `mtls_endpoint_aliases` — the six endpoints re-based on the host
 * that performs the mutual-TLS handshake (wire schema `MtlsEndpointAliases`,
 * contract 1.40).
 *
 * A TLS listener decides whether to request a client certificate during the
 * handshake, before it has seen any HTTP, so "ask for a certificate on
 * `/oauth2/token` but not on `/oauth2/authorize`" is not something one listener
 * can do. A deployment wanting both runs two, and this object names the second.
 *
 * Only these seven are ever aliased (the seventh,
 * `backchannel_authentication_endpoint`, arrived with CIBA in contract 1.58 —
 * the §21.3.1 in-place amendment). `authorization_endpoint` and
 * `end_session_endpoint` are front-channel and `jwks_uri` is public key
 * material, so CONTRACT.md §21.3 rule 2 forbids synthesising an alias for any
 * of them — sending a browser to an mTLS host raises a native
 * certificate-chooser dialog most users cannot answer. `issuer` is not an
 * endpoint and does not move either: §12.4 rule 3 still compares `iss` against
 * it by exact string.
 *
 * **Every property is nullable**, though the server's schema marks all
 * seven required. AXIAM builds them from one path through a shared macro and so
 * always publishes the complete set, but RFC 8705 §5 permits an OP to alias
 * fewer, and the shape of this member must never be why a client stops
 * working — the same principle rule 2 point 1 states for the object as a
 * whole, one level in. A `null` entry falls back to the top-level endpoint of
 * the same name, exactly as an absent object does.
 */
data class MtlsEndpointAliases(
    /** RFC 8705 §2 client authentication, and §3 the mint of a certificate-bound token. */
    val token_endpoint: String? = null,
    /** OIDC Core §5.3, reached with an access token that may carry `cnf`. */
    val userinfo_endpoint: String? = null,
    /** RFC 7009 §2.1 — authenticates the client. */
    val revocation_endpoint: String? = null,
    /** RFC 7662 §2.1 — authenticates the caller. */
    val introspection_endpoint: String? = null,
    /** RFC 8628 §3.1 — authenticates the client. */
    val device_authorization_endpoint: String? = null,
    /** RFC 9126 §2 — authenticates the client. */
    val pushed_authorization_request_endpoint: String? = null,
    /**
     * CIBA Core §7 — authenticates the client (contract 1.58, CONTRACT.md §33.1):
     * a `tls_client_auth` CIBA client has no other way to present its
     * certificate at `bc-authorize` on a two-listener deployment.
     */
    val backchannel_authentication_endpoint: String? = null,
)

/**
 * The OIDC Discovery 1.0 metadata document served by
 * `GET /.well-known/openid-configuration` (wire schema `OidcDiscoveryDocument`).
 * Every field is required by the server's schema.
 *
 * `issuer` is the AUTHORITATIVE issuer for ID-token validation (CONTRACT.md
 * §12.4 rule 3). It may legitimately differ from the client's own base URL
 * when AXIAM runs behind a proxy, so this SDK never rejects a document on an
 * issuer/base-URL mismatch (§12.3 rule 6). Likewise `jwks_uri` is read from
 * here rather than hardcoded.
 */
data class OidcConfiguration(
    /** The authorization server's issuer identifier — the value an ID token's `iss` claim must equal exactly. */
    val issuer: String,
    /** The authorization endpoint `oidcBegin` builds its redirect URL from. */
    val authorization_endpoint: String,
    /** The token endpoint used by `oidcExchange`, `oidcRefresh`, and `loginClientCredentials`. */
    val token_endpoint: String,
    /** The userinfo endpoint. Advertised by the server but deliberately NEVER called by this SDK (§12.3 rule 5). */
    val userinfo_endpoint: String,
    /** URI of the JWKS document whose keys verify ID-token signatures (§12.4 rule 2). */
    val jwks_uri: String,
    /** The RFC 7009 revocation endpoint used by `revoke`. */
    val revocation_endpoint: String,
    /** The RFC 7662 introspection endpoint used by `introspect`. */
    val introspection_endpoint: String,
    /** OAuth2 `response_type` values the server supports. */
    val response_types_supported: List<String>,
    /** Subject identifier types the server supports. */
    val subject_types_supported: List<String>,
    /** ID-token signing algorithms the server advertises. Informational only: §12.4 rule 1 accepts `EdDSA` and `ES384`, whatever appears here. */
    val id_token_signing_alg_values_supported: List<String>,
    /** Scopes the server supports. */
    val scopes_supported: List<String>,
    /** Client-authentication methods the token endpoint supports (`client_secret_post`, §12.1 note 3). */
    val token_endpoint_auth_methods_supported: List<String>,
    /** Claims the server may include in an ID token. */
    val claims_supported: List<String>,
    /** Grant types the token endpoint supports. */
    val grant_types_supported: List<String>,
    /**
     * RFC 8628 device authorization endpoint, used by `deviceAuthorize` (§14.1).
     *
     * `null` when the server does not implement the device grant, or when the
     * document came from a non-AXIAM OP. Its absence is an error at call time,
     * never a cue to build the URL by concatenation.
     */
    val device_authorization_endpoint: String? = null,
    /**
     * RFC 9126 pushed authorization request endpoint, used by `oidcPar`
     * (§26.1).
     *
     * `null` when the server does not implement PAR. Its absence is an error at
     * call time, never a cue to build the URL by concatenation — and for a FAPI
     * 2.0 client it is fatal rather than a fallback, since §21.1 refuses a
     * `fapi2` registration that does not set `require_par`.
     */
    val pushed_authorization_request_endpoint: String? = null,
    /**
     * OIDC RP-Initiated Logout 1.0 `end_session_endpoint`, used by `logoutUrl`
     * (§12.7.2 rule 1).
     *
     * `null` for the same reason, and the rule is stricter here: §12.7.2 rule 1
     * forbids synthesising this URL from the issuer. Code that concatenates
     * works against AXIAM and breaks against every other OP the same
     * application is pointed at.
     */
    val end_session_endpoint: String? = null,
    /** Whether the OP sends back-channel logout tokens. */
    val backchannel_logout_supported: Boolean = false,
    /** Whether those logout tokens carry `sid`. AXIAM always sends it. */
    val backchannel_logout_session_supported: Boolean = false,
    /**
     * RFC 8705 §5 endpoint aliases for a deployment that terminates mutual TLS
     * on a host other than the issuer's own (contract 1.40, §21.3 rule 2).
     *
     * `null` means **"no separate host", not "mTLS unsupported"**: a deployment
     * running `client_auth = optional` on one listener serves both populations
     * at the conventional endpoints and correctly publishes nothing here. A
     * client treating absence as an error would refuse the most common mTLS
     * topology AXIAM ships. The server omits the key rather than serialising
     * `null`.
     */
    val mtls_endpoint_aliases: MtlsEndpointAliases? = null,
    /**
     * RFC 7636 §4.2 PKCE transformations the authorization server supports
     * (contract 1.42, CONTRACT.md §21.5).
     *
     * **Modelled optional even though `openapi.json` marks it required**, and
     * that is deliberate: RFC 8414 §2 defines no default for this member, so
     * its absence does not mean `S256` — it means the document said nothing.
     * This struct has to keep parsing a discovery document from a non-AXIAM
     * OP, and every neighbouring member here is `null`-able for the same
     * reason. Making it required would reject documents this SDK accepts
     * today.
     *
     * Informational only. §12.1 rule 5 pins `oidcBegin` to `S256`
     * unconditionally, so nothing in this SDK branches on what appears here —
     * an SDK that downgraded to `plain` because a server advertised it would
     * be taking instructions from the party PKCE protects it against.
     */
    val code_challenge_methods_supported: List<String>? = null,
    /**
     * JWS algorithms the token endpoint accepts for `private_key_jwt` /
     * `client_secret_jwt` client assertions (contract 1.42, §21.5).
     *
     * Optional for exactly the reason above. Informational only: §21.5's
     * standing rule is that an advertised capability is a statement about the
     * deployment, not an instruction to the client.
     */
    val token_endpoint_auth_signing_alg_values_supported: List<String>? = null,
    /**
     * The CIBA Core §4 backchannel authentication endpoint `cibaInitiate`
     * posts to (contract 1.58, CONTRACT.md §33.1); `null` when the server does
     * not implement CIBA — never synthesised from the issuer.
     */
    val backchannel_authentication_endpoint: String? = null,
    /**
     * The CIBA delivery modes the server supports (`poll`, `ping`). A
     * statement about the server, never about a given client's registration
     * (CONTRACT.md §21.5).
     */
    val backchannel_token_delivery_modes_supported: List<String>? = null,
    /**
     * Whether the server accepts a CIBA `user_code` (`false` at AXIAM). This
     * SDK never sends one either way (§33.3 rule 3).
     */
    val backchannel_user_code_parameter_supported: Boolean? = null,
    /** The algorithms a signed CIBA request may use (`PS256`, `ES256`, `EdDSA`). */
    val backchannel_authentication_request_signing_alg_values_supported: List<String>? = null,
)

/**
 * The result of `oidcBegin` — everything the caller needs to start an
 * authorization-code + PKCE login (CONTRACT.md §12.1).
 *
 * **The caller owns this state** (§12.3 rule 1). The SDK stores nothing: it
 * keeps no copy of [state], [nonce], or [codeVerifier] in process-global state
 * or any implicit cache. Persist all three in your own HTTP session — or use
 * [MemoryOidcStateStore] together with [io.axiam.sdk.ktor.axiamOidcLogin] —
 * redirect the browser to [url], and pass [nonce] + [codeVerifier] back into
 * `oidcExchange` when the code arrives.
 *
 * @property url the fully-built authorization URL to redirect the browser to
 * @property state CSPRNG CSRF value (≥128 bits, base64url unpadded) to compare against the `state` the IdP returns. Not a secret (§12.3 rule 2)
 * @property nonce CSPRNG replay-protection value (≥128 bits) that must equal the ID token's `nonce` claim. Not a secret (§12.3 rule 2)
 * @property codeVerifier the PKCE verifier, secret for its whole lifetime (§12.5). Pass it back into `oidcExchange`
 */
data class AuthorizationRequest(
    val url: String,
    val state: String,
    val nonce: String,
    val codeVerifier: Sensitive<String>,
)

/** Arguments to `oidcBegin` (pure local computation — no network I/O). */
data class OidcBeginParams(
    /** The discovery document, as returned by `oidcDiscover`. `authorization_endpoint` is taken from it and never hardcoded (§12.1 rule 5). */
    val configuration: OidcConfiguration,
    /** The relying party's redirect URI, echoed back into `oidcExchange` unchanged. */
    val redirectUri: String,
    /** Requested scope, space-separated. `openid` is added automatically when absent (§12.1 rule 4). Defaults to `null` (→ `openid` only). */
    val scope: String? = null,
    /**
     * Extra authorization-request parameters (e.g. `prompt`, `login_hint`,
     * `ui_locales`). §12.1 rule 5 allows caller-supplied additions but forbids
     * the SDK from adding any of its own beyond the mandated eight, so
     * attempting to override one of those eight throws.
     */
    val extraParams: Map<String, String> = emptyMap(),
    /**
     * Contract 1.65 (§12.1 `idp_hint`): the provider to send the browser to
     * directly, emitted as the query parameter `axiam_idp_hint` exactly once.
     * A provider UUID, a `provider_slug` or a branded kind name; passed on
     * untouched — never trimmed, case-folded or looked up. Only emptiness and
     * length (256 UTF-8 bytes) are checked, and a failure throws
     * [io.axiam.sdk.errors.ValidationError] with no URL built. When set it is
     * the single source: an `axiam_idp_hint` entry in [extraParams] is dropped.
     * Unset (the default) emits nothing. There is no `kc_idp_hint` alias.
     */
    val idpHint: String? = null,
)

/**
 * A token set returned by the OAuth2 token endpoint (wire schema
 * `TokenResponse`), returned by `oidcExchange`, `oidcRefresh`, and
 * `loginClientCredentials`.
 *
 * [accessToken], [refreshToken], and [idToken] are [Sensitive] (§12.5): their
 * `toString()` always redacts to `"[SENSITIVE]"`.
 *
 * [idClaims] is present exactly when [idToken] is, and holds the
 * ALREADY-VALIDATED claim set (§12.4) — validation happens before this object
 * is ever constructed, so an [OidcTokenSet] in your hands is never partially
 * trusted (§12.4 rule 7).
 *
 * @property accessToken the OAuth2 access token (§12.5 secret)
 * @property tokenType the token type the server issued (`Bearer`)
 * @property expiresIn access-token lifetime in seconds from the time of the response
 * @property scope granted scope, when the server narrowed or echoed it
 * @property refreshToken the refresh token, when the grant issued one (§12.5 secret)
 * @property idToken the raw ID token, when the grant issued one (§12.5 secret)
 * @property idClaims the validated ID-token claims — present exactly when [idToken] is
 */
data class OidcTokenSet(
    val accessToken: Sensitive<String>,
    val tokenType: String,
    val expiresIn: Long,
    val scope: String? = null,
    val refreshToken: Sensitive<String>? = null,
    val idToken: Sensitive<String>? = null,
    val idClaims: IdTokenClaims? = null,
) {
    /** Redacts every §12.5 secret field; [idClaims], if present, is printed in full (it is not secret). */
    override fun toString(): String =
        "OidcTokenSet(accessToken=$accessToken, tokenType=$tokenType, expiresIn=$expiresIn, " +
            "scope=$scope, refreshToken=$refreshToken, idToken=$idToken, idClaims=$idClaims)"
}

/** Arguments to `oidcExchange` (`grant_type=authorization_code`). */
data class OidcExchangeParams(
    /** The authorization code the IdP redirected back with. */
    val code: String,
    /** The verifier from the matching [AuthorizationRequest]. Accepts the [Sensitive] wrapper or a bare string (e.g. rehydrated from a caller's own session store). */
    val codeVerifier: Sensitive<String>,
    /** The same `redirect_uri` that was sent on the authorization request. */
    val redirectUri: String,
    /** The `nonce` from the matching [AuthorizationRequest]. MANDATORY — §12.4 rule 6 is not optional for this grant. */
    val nonce: String,
    /** Tenant UUID for the token endpoint's required `tenant_id` query parameter. Defaults to the client's configured tenant when it resolves to a UUID (§12.3 rule 4). */
    val tenantId: String? = null,
    /** A pre-fetched discovery document, to avoid re-reading the (cached) one. Fetched via `oidcDiscover` when omitted. */
    val configuration: OidcConfiguration? = null,
) {
    companion object {
        /** Convenience overload accepting a bare (unwrapped) `codeVerifier`, e.g. rehydrated from a caller's own session store. */
        fun of(
            code: String,
            codeVerifier: String,
            redirectUri: String,
            nonce: String,
            tenantId: String? = null,
            configuration: OidcConfiguration? = null,
        ): OidcExchangeParams = OidcExchangeParams(code, Sensitive.of(codeVerifier), redirectUri, nonce, tenantId, configuration)
    }
}

/** Arguments to `oidcRefresh` (`grant_type=refresh_token`). */
data class OidcRefreshParams(
    /** The refresh token to redeem. */
    val refreshToken: Sensitive<String>,
    /** Optional narrowed scope to request. Omitted from the form body when absent. */
    val scope: String? = null,
    /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
    val tenantId: String? = null,
    /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
    val configuration: OidcConfiguration? = null,
) {
    companion object {
        /** Convenience overload accepting a bare (unwrapped) `refreshToken`. */
        fun of(
            refreshToken: String,
            scope: String? = null,
            tenantId: String? = null,
            configuration: OidcConfiguration? = null,
        ): OidcRefreshParams = OidcRefreshParams(Sensitive.of(refreshToken), scope, tenantId, configuration)
    }
}

/** Arguments to `loginClientCredentials` (`grant_type=client_credentials`). */
data class LoginClientCredentialsParams(
    /** Optional scope to request. This grant requests no `openid` scope and the response carries no `id_token` (§12.1). */
    val scope: String? = null,
    /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
    val tenantId: String? = null,
    /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
    val configuration: OidcConfiguration? = null,
)

/** Arguments to `introspect` (RFC 7662). Requires confidential-client credentials (§12.1 note 4). */
data class IntrospectParams(
    /** The token to introspect. */
    val token: Sensitive<String>,
    /** Optional RFC 7662 `token_type_hint` (`access_token` / `refresh_token`). */
    val tokenTypeHint: String? = null,
    /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
    val tenantId: String? = null,
    /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
    val configuration: OidcConfiguration? = null,
) {
    companion object {
        /** Convenience overload accepting a bare (unwrapped) `token`. */
        fun of(
            token: String,
            tokenTypeHint: String? = null,
            tenantId: String? = null,
            configuration: OidcConfiguration? = null,
        ): IntrospectParams = IntrospectParams(Sensitive.of(token), tokenTypeHint, tenantId, configuration)
    }
}

/** Arguments to `revoke` (RFC 7009). Requires confidential-client credentials (§12.1 note 4). */
data class RevokeParams(
    /** The token to revoke. */
    val token: Sensitive<String>,
    /** Optional RFC 7009 `token_type_hint`. */
    val tokenTypeHint: String? = null,
    /** Tenant UUID for the `tenant_id` query parameter (§12.3 rule 4). */
    val tenantId: String? = null,
    /** A pre-fetched discovery document. Fetched via `oidcDiscover` when omitted. */
    val configuration: OidcConfiguration? = null,
) {
    companion object {
        /** Convenience overload accepting a bare (unwrapped) `token`. */
        fun of(
            token: String,
            tokenTypeHint: String? = null,
            tenantId: String? = null,
            configuration: OidcConfiguration? = null,
        ): RevokeParams = RevokeParams(Sensitive.of(token), tokenTypeHint, tenantId, configuration)
    }
}

/**
 * The RFC 7662 introspection result (wire schema `IntrospectionResponse`).
 * Only [active] is guaranteed; the server omits the metadata fields for an
 * inactive token.
 */
data class IntrospectionResult(
    /** Whether the token is currently active. */
    val active: Boolean,
    /** Subject the token was issued to. */
    val sub: String? = null,
    /** Client the token was issued to. */
    val clientId: String? = null,
    /** Scope granted to the token. */
    val scope: String? = null,
    /** Token type (`Bearer`). */
    val tokenType: String? = null,
    /** Expiry time, epoch seconds. */
    val exp: Long? = null,
    /** Issued-at time, epoch seconds. */
    val iat: Long? = null,
    /**
     * Set when the token is sender-constrained (contract 1.77): §10.1 rule 9 applies to it. An empty
     * confirmation is not `null`: such a token is not a bearer token.
     */
    val cnf: TokenConfirmation? = null,
    /** Who the token is for; a resource server compares it with its own audience. */
    val aud: String? = null,
    /** The entries of a permission token (§20); an empty list is not `null`. */
    val permissions: List<RptPermission>? = null,
) {
    /** The constructor of 1.9.0, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(
        active: Boolean,
        sub: String? = null,
        clientId: String? = null,
        scope: String? = null,
        tokenType: String? = null,
        exp: Long? = null,
        iat: Long? = null,
    ) : this(active, sub, clientId, scope, tokenType, exp, iat, null)

    /** The `copy` of 1.9.0, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(
        active: Boolean = this.active,
        sub: String? = this.sub,
        clientId: String? = this.clientId,
        scope: String? = this.scope,
        tokenType: String? = this.tokenType,
        exp: Long? = this.exp,
        iat: Long? = this.iat,
    ): IntrospectionResult =
        IntrospectionResult(active, sub, clientId, scope, tokenType, exp, iat, cnf, aud, permissions)
}

/**
 * The `cnf` claim of a sender-constrained token (RFC 7800).
 *
 * @property x5tS256 `x5t#S256`, the thumbprint of the client certificate the token is bound to (RFC 8705)
 * @property jkt the thumbprint of the DPoP key the token is bound to (RFC 9449)
 */
data class TokenConfirmation(val x5tS256: String? = null, val jkt: String? = null)

/** Arguments to `ssoStart` (`POST /api/v1/auth/federation/oidc/start`). */
data class SsoStartParams(
    /** UUID of the server-side federation configuration identifying the upstream IdP. */
    val federationConfigId: String,
    /** Post-login destination, stored server-side and echoed back by `ssoComplete`. */
    val redirectUri: String,
    /** Tenant UUID. One tenant form ([tenantId] or [tenantSlug]) is required; defaults to the client's configuration (§5.1). */
    val tenantId: String? = null,
    /** Tenant slug. Alternative to [tenantId]. */
    val tenantSlug: String? = null,
    /** Organization UUID. One org form ([orgId] or [orgSlug]) is required; defaults to the client's configuration (§5.1). */
    val orgId: String? = null,
    /** Organization slug. Alternative to [orgId]. */
    val orgSlug: String? = null,
)

/**
 * The result of `ssoStart` (wire schema `OidcStartResponse`).
 *
 * There is deliberately NO nonce: on the federation path the nonce never
 * leaves the server (§12.1 note 7). Round-trip [state] into `ssoComplete`
 * unmodified — the server stores it single-use with a 10-minute TTL and
 * recovers the whole login context from it.
 *
 * @property authorizeUrl the upstream IdP authorization URL to redirect the browser to
 * @property state single-use CSRF state to round-trip back into `ssoComplete` unmodified
 * @property expiresInSecs remaining TTL of the server-side state row, in seconds (600 = 10 min)
 */
data class SsoStartResult(
    val authorizeUrl: String,
    val state: String,
    val expiresInSecs: Long,
)

/** Arguments to `ssoComplete` (`POST /api/v1/auth/federation/oidc/callback`). */
data class SsoCompleteParams(
    /** The `state` value the IdP redirected back with — must be the one `ssoStart` returned. */
    val state: String,
    /** The authorization code the IdP redirected back with. */
    val code: String,
    /** The provider whose callback address the browser came back to; for an application's own page. */
    val callbackConfigId: java.util.UUID? = null,
    /** The `iss` of the authorization response, as received. */
    val iss: String? = null,
) {
    /** The constructor of 1.9.0, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(state: String, code: String) : this(state, code, null, null)

    /** The `copy` of 1.9.0, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(state: String = this.state, code: String = this.code): SsoCompleteParams =
        SsoCompleteParams(state, code, callbackConfigId, iss)
}

/**
 * The result of `ssoComplete` (wire schema `SsoLoginSuccessResponse`).
 *
 * Carries NO token material — the session arrives as `Set-Cookie`, so the §4
 * cookie jar (already wired into [io.axiam.sdk.AxiamClient]'s shared
 * `OkHttpClient`) is what actually captures it (§12.1 note 6).
 *
 * @property userId the provisioned/linked user's UUID
 * @property sessionId the established session's UUID
 * @property expiresIn session/access-token lifetime in seconds
 * @property redirectUri the post-login destination that was stored during `ssoStart`
 */
data class SsoCompleteResult(
    val userId: String,
    val sessionId: String,
    val expiresIn: Long,
    val redirectUri: String,
)


// ---------------------------------------------------------------------------
// Public "Sign in with X" login providers (contract 1.38)
// ---------------------------------------------------------------------------

/** `protocol` value selecting `ssoStart` (CONTRACT.md §12.1 note 10). */
public const val PROTOCOL_OIDC_CONNECT: String = "OidcConnect"

/** `protocol` value selecting `ssoStartOauth2` (§12.1 note 10). */
public const val PROTOCOL_OAUTH2: String = "OAuth2"

/**
 * `protocol` value selecting the SAML login endpoint, which is NOT a §12
 * vocabulary operation (§12.1 note 10).
 */
public const val PROTOCOL_SAML: String = "Saml"

/**
 * The query parameter the server delivers a handoff code in, on the SPA's own
 * callback URL (CONTRACT.md §12.1 note 12).
 */
public const val HANDOFF_QUERY_PARAM: String = "axiam_handoff"

/**
 * How long a handoff code is valid, in seconds (§12.1 note 12). It exists to
 * survive one redirect. Redeem it immediately, once.
 */
public const val HANDOFF_CODE_TTL_SECONDS: Long = 60L

/**
 * One sign-in button (wire schema `PublicFederationProvider`, §12.1).
 *
 * This is an UNAUTHENTICATED response and carries only what a button needs.
 * There is no `client_id`, no `metadata_url`, no endpoint URL and no secret —
 * absent by construction rather than filtered out — and §12.1 note 9 forbids
 * an SDK from expecting one.
 *
 * @property id config id, echoed back to the matching start operation. Pass it
 *   through unmodified: inheritance is resolved server-side (§12.1 note 13)
 *   and this id is how the server is told what resolution produced.
 * @property providerKind which provider this is, for the button's branding —
 *   `google`, `github`, `generic_oidc`, … NOT what selects the start
 *   operation; see [protocol].
 * @property displayName the operator's display name for the provider.
 * @property protocol [PROTOCOL_OIDC_CONNECT], [PROTOCOL_SAML] or
 *   [PROTOCOL_OAUTH2] — the value that selects which start operation to call
 *   (§12.1 note 10). Kept as the wire string rather than narrowed to an enum:
 *   the server owns this vocabulary, and a value added server-side must not
 *   become a parse failure for the whole list. An `OAuth2` provider issues NO
 *   ID token (§12.1 note 11), which a surface rendering these buttons SHOULD
 *   make visible rather than presenting the two as equivalent.
 * @property hasBundledMark whether AXIAM ships this provider's own sign-in
 *   mark, which its button must then use. `false` for the generic kinds, whose
 *   buttons read "Sign in with [displayName]" and use [buttonIcon] where the
 *   operator uploaded one.
 * @property inherited `true` when the provider is inherited from the
 *   organization rather than configured on this tenant (§12.1 note 13).
 *   Informational — it is not needed to sign in, and nothing here computes it.
 * @property buttonIcon the operator's uploaded button icon as a bounded raster
 *   `data:` URL, or `null` — which is the case for most providers.
 */
public data class FederationProvider(
    val id: String,
    val providerKind: String,
    val displayName: String,
    val protocol: String,
    val hasBundledMark: Boolean,
    val inherited: Boolean,
    val buttonIcon: String? = null,
)

/**
 * The result of `ssoProviders` (wire schema
 * `PublicFederationProvidersResponse`, §12.1).
 *
 * An EMPTY [providers] is a normal success, never an error (§12.1 note 9).
 *
 * @property providers the providers to offer, in a stable server-defined order
 */
public data class FederationProviderList(
    val providers: List<FederationProvider>,
)

/**
 * Arguments to `ssoProviders` (`GET /api/v1/auth/federation/providers`).
 *
 * Every field is optional and all four travel as QUERY parameters — this is a
 * `GET` and sends no body (§12.1). Unset forms fall back to the client's own
 * configuration (§5.1); when neither these nor the client supply a workspace
 * the request is still sent, and still answers `200` with an empty list.
 *
 * @property orgId organization UUID. Alternative to [orgSlug].
 * @property orgSlug organization slug, as typed on a login page.
 * @property tenantId tenant UUID. Alternative to [tenantSlug].
 * @property tenantSlug tenant slug. Omitted or blank means the organization's own scope.
 */
public data class SsoProvidersParams(
    val orgId: String? = null,
    val orgSlug: String? = null,
    val tenantId: String? = null,
    val tenantSlug: String? = null,
)

/**
 * Arguments to `ssoStartOauth2`
 * (`POST /api/v1/auth/federation/oauth2/start`).
 *
 * Deliberately identical in shape to [SsoStartParams], because the wire
 * schemas are: `OAuth2StartRequest` and `OidcStartRequest` differ in name
 * only. There is NO PKCE field, and there must not be — the verifier is
 * generated and held server-side (§12.1 note 11).
 *
 * @property federationConfigId UUID of the federation configuration, from [FederationProvider.id].
 * @property redirectUri the SPA callback route, sent to the provider verbatim.
 * @property tenantId tenant UUID; defaults to the client's configuration (§5.1).
 * @property tenantSlug tenant slug. Alternative to [tenantId].
 * @property orgId organization UUID; defaults to the client's configuration (§5.1).
 * @property orgSlug organization slug. Alternative to [orgId].
 */
public data class SsoStartOauth2Params(
    val federationConfigId: String,
    val redirectUri: String,
    val tenantId: String? = null,
    val tenantSlug: String? = null,
    val orgId: String? = null,
    val orgSlug: String? = null,
)

/**
 * Arguments to `ssoCompleteOauth2`
 * (`POST /api/v1/auth/federation/oauth2/callback`).
 *
 * @property state the `state` the provider redirected back with — the one `ssoStartOauth2` returned.
 * @property code the authorization code the provider redirected back with.
 */
public data class SsoCompleteOauth2Params(
    val state: String,
    val code: String,
    /** The provider whose callback address the browser came back to; for an application's own page. */
    val callbackConfigId: java.util.UUID? = null,
    /** The `iss` of the authorization response, as received. */
    val iss: String? = null,
) {
    /** The constructor of 1.9.0, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(state: String, code: String) : this(state, code, null, null)

    /** The `copy` of 1.9.0, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(state: String = this.state, code: String = this.code): SsoCompleteOauth2Params =
        SsoCompleteOauth2Params(state, code, callbackConfigId, iss)
}

/**
 * Arguments to `ssoCompleteHandoff` (`POST /api/v1/auth/federation/handoff`).
 *
 * @property code the single-use code read from the [HANDOFF_QUERY_PARAM] query
 *   parameter on the SPA's callback URL. Valid for [HANDOFF_CODE_TTL_SECONDS]
 *   seconds and redeemable ONCE.
 */
public data class SsoCompleteHandoffParams(
    val code: String,
)


// ---------------------------------------------------------------------------
// §14 Device Authorization Grant (RFC 8628)
// ---------------------------------------------------------------------------

/**
 * The `actor_token_type` this SDK sends, and the `subject_token_type` a caller
 * names for the same-domain exchange of §15.1 — an AXIAM-issued access token.
 *
 * There is no default: [TokenExchangeParams.subjectTokenType] is required.
 *
 * Public because a caller must be able to name it. `OidcSupport` is `internal`,
 * so the constants that lived only there were unreachable from outside the
 * module — which was survivable while the type was optional and defaulted, and
 * is not now that naming it is mandatory.
 */
public const val ACCESS_TOKEN_TYPE: String = "urn:ietf:params:oauth:token-type:access_token"

/**
 * A JWT from a trusted external issuer — the cross-domain exchange of §15.7.
 *
 * Pass it as [TokenExchangeParams.subjectTokenType] to exchange a partner IdP's
 * token. AXIAM also accepts [ACCESS_TOKEN_TYPE] for an external issuer, and
 * refuses refresh and ID token types **by name**.
 */
public const val JWT_TOKEN_TYPE: String = "urn:ietf:params:oauth:token-type:jwt"

/**
 * Arguments to `deviceAuthorize` (CONTRACT.md §14.1).
 *
 * @property scope space-separated scope to request; omitted when `null`
 * @property tenantId tenant UUID for the mandatory `tenant_id` query parameter
 * @property configuration a pre-fetched discovery document, or `null` to fetch
 */
data class DeviceAuthorizeParams(
    val scope: String? = null,
    val tenantId: String? = null,
    val configuration: OidcConfiguration? = null,
)

/**
 * The `DeviceAuthorizationResponse` — what the device shows its user, plus the
 * `device_code` it polls with (§14.1).
 *
 * [deviceCode] is [Sensitive] (§14.5): a bearer credential for the lifetime of
 * the grant. [userCode] deliberately is **not** — it exists to be read aloud
 * and typed by a human, and wrapping it would defeat the one thing it is for.
 * Neither may be logged; displaying [userCode] is the caller's job.
 *
 * @property deviceCode the device's polling credential (§14.5 secret)
 * @property userCode the short code the human types into the verification page
 * @property verificationUri where the human goes to enter [userCode]
 * @property verificationUriComplete the verification URI with the user code
 *   already embedded, when the server sent one — prefer it when the device can
 *   render a QR code. Never synthesised by concatenation when absent (§14.3):
 *   its format is the server's to choose
 * @property expiresIn seconds until the grant expires; polling stops here
 *   (§14.2 rule 4)
 * @property interval seconds between polls, from the response, defaulted to 5
 *   when the server omitted it (§14.2 rule 2)
 */
data class DeviceAuthorization(
    val deviceCode: Sensitive<String>,
    val userCode: String,
    val verificationUri: String,
    val verificationUriComplete: String? = null,
    val expiresIn: Int,
    val interval: Int,
)

/**
 * Arguments to `devicePoll` (§14.1).
 *
 * @property deviceCode the `deviceCode` from [DeviceAuthorization]
 * @property tenantId tenant UUID for the `tenant_id` query parameter
 * @property configuration a pre-fetched discovery document, or `null`
 */
data class DevicePollParams(
    val deviceCode: Sensitive<String>,
    val tenantId: String? = null,
    val configuration: OidcConfiguration? = null,
)

/**
 * Arguments to `deviceLogin` (§14.3).
 *
 * @property scope space-separated scope to request
 * @property tenantId tenant UUID for the `tenant_id` query parameter
 * @property configuration a pre-fetched discovery document, or `null`
 * @property onUserCode called with the [DeviceAuthorization] **before the
 *   first poll** (§14.3 rule 2), so the caller can display the code. A
 *   `suspend` function, so a device that must await a paint or a redraw can —
 *   polling does not begin until it returns. The SDK never prints the code:
 *   what the device does with it is the application's decision
 */
data class DeviceLoginParams(
    val scope: String? = null,
    val tenantId: String? = null,
    val configuration: OidcConfiguration? = null,
    val onUserCode: suspend (DeviceAuthorization) -> Unit,
) {
    /**
     * The clock the polling loop waits on. A test seam, not API: internal, outside the
     * constructor, so the public shape of this class is unchanged (§14.6, contract 1.64).
     */
    internal var clock: CibaClock = CibaClock.SYSTEM
}

// ---------------------------------------------------------------------------
// §15 Token Exchange (RFC 8693)
// ---------------------------------------------------------------------------

/**
 * Arguments to `tokenExchange` (CONTRACT.md §15.1).
 *
 * A parameter object rather than positional arguments, because four optional
 * strings in positional order is a bug waiting to be written (§15.1).
 *
 * @property subjectToken the token being exchanged (§15.5 secret)
 * @property subjectTokenType what kind of token [subjectToken] is.
 *   **Required** (§15.1), with no default and deliberately no nullability: a
 *   property that can hold "no answer" forces the SDK to have one ready, and
 *   any answer it picks is the guess §15.7 forbids. Pass
 *   [ACCESS_TOKEN_TYPE] for the same-domain exchange, or [JWT_TOKEN_TYPE] for
 *   a trusted external issuer's JWT (§15.7).
 *   The SDK never reads [subjectToken] to decide it: which kind of token you
 *   hold is something only you know, AXIAM refuses refresh and ID token types
 *   by name, and the SDK will not retry a refusal as a different type
 * @property actorToken the acting party, when this is a **delegation** (§15.2
 *   rule 1). Its absence selects **impersonation** — a different operation with
 *   different risk. The SDK never fills this in for you. The server accepts
 *   only an actor token **issued to the exchanging client** (§15.2 rule 9,
 *   contract 1.60): obtain it with the same client's `client_credentials` grant
 *   — `client.loginClientCredentials().accessToken` — whose `sub`, and so the
 *   issued token's `act.sub`, is that client's `client_id`. Any other actor token
 *   (another client's, a console sign-in, a service account's) is refused
 *   `400 invalid_request` (`actor_token was not issued to the exchanging
 *   client`), which surfaces unchanged
 * @property scopes scopes to request; omitted from the body when `null` or empty
 * @property audience the service the issued token is for
 * @property resource RFC 8707 synonym of [audience]; the server refuses the
 *   pair when they disagree
 * @property tenantId tenant UUID for the `tenant_id` query parameter
 * @property configuration a pre-fetched discovery document, or `null`
 * @property clientIp the end user's address as your backend saw it: one IPv4 or IPv6 address,
 *   without a port (§15.2 rule 11, contract 1.75). Sent as `axiam_client_ip`, exactly as given;
 *   the SDK never takes it from a request header. The server records it, marked as unverified, and
 *   decides nothing on it. A malformed one is `invalid_request`; AXIAM before 1.8.0 ignores it
 */
data class TokenExchangeParams(
    val subjectToken: Sensitive<String>,
    val subjectTokenType: String,
    val actorToken: Sensitive<String>? = null,
    val scopes: List<String>? = null,
    val audience: String? = null,
    val resource: String? = null,
    val tenantId: String? = null,
    val configuration: OidcConfiguration? = null,
    val clientIp: String? = null,
) {
    /** The constructor of 1.7.1, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(
        subjectToken: Sensitive<String>,
        subjectTokenType: String,
        actorToken: Sensitive<String>? = null,
        scopes: List<String>? = null,
        audience: String? = null,
        resource: String? = null,
        tenantId: String? = null,
        configuration: OidcConfiguration? = null,
    ) : this(
        subjectToken, subjectTokenType, actorToken, scopes, audience, resource, tenantId, configuration, null,
    )

    /** The `copy` of 1.7.1, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(
        subjectToken: Sensitive<String> = this.subjectToken,
        subjectTokenType: String = this.subjectTokenType,
        actorToken: Sensitive<String>? = this.actorToken,
        scopes: List<String>? = this.scopes,
        audience: String? = this.audience,
        resource: String? = this.resource,
        tenantId: String? = this.tenantId,
        configuration: OidcConfiguration? = this.configuration,
    ): TokenExchangeParams = TokenExchangeParams(
        subjectToken, subjectTokenType, actorToken, scopes, audience, resource, tenantId, configuration, clientIp,
    )
}

/**
 * The result of an exchange (wire schema `TokenExchangeResponse`, §15.1).
 *
 * **There is no `refreshToken` property, and that is deliberate** (§15.2
 * rule 4). RFC 8693 issues none, so the type cannot represent one: an
 * application that wants a fresh exchanged token re-runs the exchange. This
 * result also never enters the §9 single-flight refresh guard — there is
 * nothing to refresh.
 *
 * @property accessToken the issued token (§15.5 secret)
 * @property issuedTokenType what the server actually issued. Mandatory in
 *   RFC 8693 §2.2.1 and surfaced rather than dropped (§15.2 rule 6), so a
 *   client that asked for one type and got another can tell
 * @property tokenType the token type (`Bearer`)
 * @property expiresIn lifetime in seconds — never longer than the subject
 *   token's remaining life
 * @property scope **the granted scope, which may be narrower than requested**
 *   even on success (§15.2 rule 7); read it rather than assuming the request
 *   was honoured verbatim
 */
data class ExchangedToken(
    val accessToken: Sensitive<String>,
    val issuedTokenType: String,
    val tokenType: String,
    val expiresIn: Long,
    val scope: String? = null,
)

// ---------------------------------------------------------------------------
// §12.7 Logout helpers
// ---------------------------------------------------------------------------

/**
 * Arguments to `logoutUrl` (CONTRACT.md §12.7.2).
 *
 * @property idToken a previously-issued ID token, placed in `id_token_hint` —
 *   the only *authenticated* statement of which session is being ended
 * @property postLogoutRedirectUri where the OP should send the browser
 *   afterwards. Honoured only on exact match against the client's registered
 *   allow-list — a server-side check the SDK deliberately does not duplicate
 *   (§12.7.2 rule 3)
 * @property state an opaque value echoed back on the redirect. Generated and
 *   checked by the caller (§12.7.2 rule 2), never by the SDK
 * @property configuration a pre-fetched discovery document, or `null`
 */
data class LogoutUrlParams(
    val idToken: Sensitive<String>,
    val postLogoutRedirectUri: String? = null,
    val state: String? = null,
    val configuration: OidcConfiguration? = null,
)

/**
 * What a verified back-channel logout token names (§12.7.3).
 *
 * Deliberately **not** a bare `Boolean`: the RP has to know *which* session to
 * end, and a verifier that only says "valid" would force the caller to
 * re-parse the token themselves, with none of the checks this type is proof of.
 *
 * @property sid the session that ended. **When non-`null`, end only this
 *   session** — falling back to "every session for [sub]" is over-reach the
 *   AXIAM server itself refuses to make
 * @property sub the subject whose session ended
 * @property jti replay identifier. **The RP dedups on this, not the SDK.**
 *   Back-channel delivery is at-least-once with retry, so a valid token
 *   legitimately arrives twice; the SDK has no durable store and an in-memory
 *   guard would silently drop a real second logout after a restart. Surfaced,
 *   never consumed
 */
data class VerifiedLogoutToken(
    val sid: String? = null,
    val sub: String? = null,
    val jti: String,
)

// ---------------------------------------------------------------------------
// §20 UMA 2.0 — Protection API and ticket grant
// ---------------------------------------------------------------------------

/**
 * A UMA resource set — an AXIAM resource seen through the Protection API
 * (CONTRACT.md §20.1).
 *
 * [id] is **the AXIAM resource id**, not a parallel identifier: the same UUID
 * is directly usable as the [RequestedPermission.resourceId] of a later ticket
 * request, and as the resource id anywhere else in this SDK.
 *
 * @property id assigned by the server on registration; `null` on the way in
 * @property name human-readable name, shown in the admin UI
 * @property type free-form resource type; defaults server-side to
 *   `uma_resource` when `null`, so a resource server that omits it does not
 *   produce a row that sorts oddly next to hand-made ones
 * @property resourceScopes the scope names a resource server may ask for on
 *   this resource. **Replaced wholesale by an update, never merged**
 *   (§20.2 rule 8) — this SDK does not read the current scopes and fold them
 *   into an update payload as a convenience, because that would make removing
 *   a scope impossible through it
 */
data class ResourceSet(
    val name: String,
    val id: String? = null,
    val type: String? = null,
    val resourceScopes: List<String> = emptyList(),
)

/**
 * One `(resource, scopes)` pair a resource server requires (§20.1).
 *
 * @property resourceId the AXIAM resource id — the same UUID the Protection
 *   API returned as `_id`
 * @property resourceScopes scope names, each of which the resource must
 *   already declare; matched exactly, with no prefix or wildcard semantics in
 *   either direction
 */
data class RequestedPermission(
    val resourceId: String,
    val resourceScopes: List<String>,
)

/**
 * One entry of an RPT's `permissions` claim (§20.1).
 *
 * **A record of a decision already made, not a live authorization answer**
 * (§20.2 rule 7). These are the pairs the engine allowed when the RPT was
 * minted; a grant revoked afterwards does not empty a live RPT. Do not cache
 * them beyond the token's own expiry — which is why that expiry is short.
 *
 * @property resourceId the resource the engine allowed
 * @property resourceScopes the scopes it allowed on that resource
 * @property exp absolute expiry, seconds since the epoch
 */
data class RptPermission(
    val resourceId: String,
    val resourceScopes: List<String>,
    val exp: Long,
)

/**
 * The result of the UMA ticket grant (§20.1).
 *
 * **There is no `refreshToken` property, and that is deliberate**
 * (§20.2 rule 5). The grant issues none, so an RPT cannot outlive the ticket
 * that authorised it; an application that wants a fresh one re-runs the grant.
 * This result never enters the §9 single-flight refresh guard — there is
 * nothing to refresh.
 *
 * @property accessToken the RPT itself (§20.6 secret)
 * @property tokenType always `Bearer`
 * @property expiresIn `min(claimToken remaining, server ceiling, 300 s)`
 */
data class RequestingPartyToken(
    val accessToken: Sensitive<String>,
    val tokenType: String,
    val expiresIn: Long,
)

/**
 * Arguments to `umaExchangeTicket` (§20.1).
 *
 * @property ticket the permission ticket, from `umaRequestTicket` or a parsed
 *   challenge
 * @property claimToken the requesting party's access token. **Required**,
 *   though UMA 2.0 §3.3.1 marks it optional: v1 implements neither incremental
 *   authorization nor claims-gathering, so this is the only channel that names
 *   a requesting party (§20.2 rule 2)
 * @property tenantId tenant UUID for the `tenant_id` query parameter
 * @property configuration a pre-fetched discovery document
 */
data class UmaExchangeTicketParams(
    val ticket: Sensitive<String>,
    val claimToken: Sensitive<String>,
    val tenantId: String? = null,
    val configuration: OidcConfiguration? = null,
)

/**
 * A parsed `WWW-Authenticate: UMA` challenge (UMA 2.0 §3.2, §20.3).
 *
 * @property realm the protection realm the resource server named
 * @property asUri the authorization server the resource server nominates.
 *   **Not automatically trusted** — see [umaParseChallenge]
 * @property ticket the ticket to exchange — a bearer credential for its
 *   60-second life
 */
data class UmaChallenge(
    val realm: String? = null,
    val asUri: String? = null,
    val ticket: Sensitive<String>? = null,
)

/**
 * Parse a `WWW-Authenticate: UMA …` header value (CONTRACT.md §20.3).
 *
 * **This deliberately does not exchange the ticket.** Parsing a challenge and
 * acting on it are separate decisions: the `as_uri` names an authorization
 * server the caller has not necessarily chosen to trust, and auto-exchanging
 * would send the requesting party's `claimToken` to whatever host answered the
 * 403. The caller decides.
 *
 * @return the parsed challenge, or `null` when the header is not a UMA
 *   challenge
 */
public fun umaParseChallenge(header: String): UmaChallenge? {
    val trimmed = header.trim()
    if (!trimmed.startsWith("UMA")) return null
    val rest = trimmed.substring(3)
    // "UMA" alone is a valid, if useless, challenge; anything else must be
    // separated by whitespace so `UMAX realm="…"` is not read as UMA.
    if (rest.isNotEmpty() && !rest[0].isWhitespace()) return null

    var realm: String? = null
    var asUri: String? = null
    var ticket: Sensitive<String>? = null
    for (part in rest.split(",")) {
        val eq = part.indexOf('=')
        if (eq < 0) continue
        val key = part.substring(0, eq).trim()
        val value = part.substring(eq + 1).trim().removeSurrounding("\"")
        when (key) {
            "realm" -> realm = value
            "as_uri" -> asUri = value
            "ticket" -> ticket = Sensitive.of(value)
            // Unknown parameters are ignored rather than rejected: UMA 2.0
            // permits a server to add its own, and refusing the whole
            // challenge over one would lose the ticket with it.
            else -> Unit
        }
    }
    return UmaChallenge(realm, asUri, ticket)
}

/**
 * Format a `WWW-Authenticate: UMA` header value (§20.3, emit half).
 *
 * The resource-server side: having obtained a ticket from `umaRequestTicket`,
 * tell the caller where to redeem it.
 */
public fun umaChallengeHeader(realm: String, asUri: String, ticket: Sensitive<String>): String =
    """UMA realm="$realm", as_uri="$asUri", ticket="${ticket.expose()}""""

/** Arguments to `oidcPar` (CONTRACT.md §26.1). */
data class OidcParParams(
    /** The `AuthorizationRequest` `oidcBegin` returned. Its `state`, `nonce` and PKCE verifier are pushed as-is (§26.2 rule 1). */
    val request: AuthorizationRequest,
    /** The redirect URI that will also be sent at exchange time. */
    val redirectUri: String,
    /** The discovery document, or `null` to discover (and reuse the per-origin cache). */
    val configuration: OidcConfiguration? = null,
    /** Requested scope, space-separated. `openid` is added automatically when absent. */
    val scope: String? = null,
    /** A tenant override for the `?tenant_id=` query parameter. */
    val tenantId: String? = null,
    /**
     * RFC 9449 §10.1 `dpop_jkt` — the base64url SHA-256 JWK thumbprint of the
     * public key this client will prove possession of at the token endpoint
     * (contract 1.42).
     *
     * Pushing it binds the eventual authorization code to that key at push
     * time rather than at redemption time, which closes RFC 9449 §10's
     * authorization-code-injection window: a stolen code cannot be redeemed
     * by a client holding a different key.
     *
     * **Caller-supplied.** This SDK implements the resource-server half of
     * §21.7.2 — it VERIFIES proofs and does not generate them — so it never
     * holds the client key whose thumbprint this is, and cannot compute the
     * value for you. Compute the RFC 7638 base64url SHA-256 JWK thumbprint of
     * your own DPoP public key and pass it in; leave it `null` and the
     * parameter is not sent at all.
     */
    val dpopJkt: String? = null,
    /**
     * Contract 1.65 (§26.2 rule 8): the `idp_hint` of `oidcBegin`, pushed in the
     * form body as `axiam_idp_hint` exactly once and never placed on the
     * redirect URL, which stays `client_id` + `request_uri`. Same validation as
     * [OidcBeginParams.idpHint]: emptiness and 256 bytes only.
     *
     * When `null`, the `axiam_idp_hint` that [request]'s URL already carries (set
     * through [OidcBeginParams.idpHint]) is pushed instead; when both are set,
     * this argument wins and exactly one value is pushed (§26.2 rule 8, D-N36).
     */
    val idpHint: String? = null,
)

/**
 * The result of `oidcPar` (CONTRACT.md §26.1).
 *
 * The server answered **201** — RFC 9126 §2.2 specifies Created, and a success
 * predicate written `== 200` would treat every successful push as a failure.
 *
 * [state], [nonce] and [codeVerifier] are carried straight through from the
 * [AuthorizationRequest] that was pushed: §26.2 rule 1 forbids a second
 * generator, and rule 6 wants exactly one verifier so there is no second place
 * for the two to disagree.
 *
 * @property url where to redirect the user agent. Carries **exactly**
 *   `client_id` and `request_uri` — the server refuses a request that mixes a
 *   `request_uri` with inline authorization parameters rather than merging
 *   them, because merging is where parameter confusion lives (§26.2 rule 2).
 * @property requestUri the opaque, single-use handle. [Sensitive] per §26.5:
 *   between the push and the redirect it is a bearer handle to a fully-formed
 *   authorization request, and a log line is the wrong place for it to sit for
 *   the length of that window.
 * @property expiresIn the handle's lifetime in seconds; not advisory (§26.2 rule 3)
 * @property state the value to compare against the `state` the IdP returns
 * @property nonce the value that must equal the ID token's `nonce` claim
 * @property codeVerifier the PKCE verifier to pass into `oidcExchange`
 */
data class PushedAuthorizationRequest(
    val url: String,
    val requestUri: Sensitive<String>,
    val expiresIn: Long,
    val state: String,
    val nonce: String,
    val codeVerifier: Sensitive<String>,
)

/**
 * Arguments to `loginWithProviderIdToken` (CONTRACT.md §37, contract 1.65): native
 * sign-in with the ID token a Google, Apple or Facebook (Limited Login) SDK
 * produced on the device.
 *
 * [idToken] and [nonce] are credentials (§37.6, §37.2 rule 12): wrapped in
 * [Sensitive], never logged, never kept after the call returns. Hold the raw
 * nonce only for the length of the attempt.
 */
data class ProviderIdTokenLoginParams(
    /**
     * The provider's UUID or its `provider_slug` — nothing else. A provider *kind* name
     * (`google`, `apple`, …) is not accepted here unless the operator also chose it as the
     * slug. Sent exactly as given: not trimmed, not case-folded, not resolved (§37.2 rule 2).
     */
    val provider: String,
    /** The provider's ID token, as the provider's SDK returned it. Single-use across the deployment. */
    val idToken: Sensitive<String>,
    /**
     * The RAW nonce — the preimage whose lower-case hex SHA-256 the provider's SDK was given
     * (see [ProviderNonce]). Sent byte for byte: never hashed, never replaced by the token's claim.
     */
    val nonce: Sensitive<String>,
    /**
     * Scopes to request, space-joined onto the wire. `null` or empty sends no `scope` at all
     * and the SDK adds none — in particular not `openid`, so the response carries no ID token
     * unless the caller asks for `openid` (§37.2 rule 7).
     */
    val scopes: List<String>? = null,
    /** An RFC 8707 `resource` indicator, or `null` to send none. */
    val resource: String? = null,
    /** Tenant UUID for the token endpoint's `tenant_id` query parameter (§12.3 rule 4). */
    val tenantId: String? = null,
    /** A pre-fetched discovery document; fetched (and cached) via `oidcDiscover` when omitted. */
    val configuration: OidcConfiguration? = null,
) {
    companion object {
        /** Convenience overload accepting a bare [idToken] and [nonce], wrapped on entry (§15.5 posture). */
        fun of(
            provider: String,
            idToken: String,
            nonce: String,
            scopes: List<String>? = null,
            resource: String? = null,
            tenantId: String? = null,
            configuration: OidcConfiguration? = null,
        ): ProviderIdTokenLoginParams = ProviderIdTokenLoginParams(
            provider, Sensitive.of(idToken), Sensitive.of(nonce), scopes, resource, tenantId, configuration,
        )
    }
}

/**
 * The pair `nativeNonce` returns (CONTRACT.md §37.4): [raw] is what the app keeps and later
 * hands to `loginWithProviderIdToken`; [hashed] is what it gives the provider's SDK as *its*
 * nonce. [raw] is [Sensitive] (it is the preimage that makes holding the provider's token
 * insufficient to spend it); [hashed] is not a secret.
 *
 * @property raw at least 32 CSPRNG bytes, base64url without padding
 * @property hashed lower-case hexadecimal SHA-256 of [raw]'s UTF-8 bytes (64 characters)
 */
data class ProviderNonce(
    val raw: Sensitive<String>,
    val hashed: String,
) {
    companion object {
        /** `SHA-256(value)` over its UTF-8 bytes as 64 lower-case hex characters (§37.4 rule 2). */
        internal fun hashOf(value: String): String =
            java.security.MessageDigest.getInstance("SHA-256").digest(value.toByteArray(Charsets.UTF_8))
                .joinToString("") { String.format("%02x", it.toInt() and 0xFF) }

        /** A fresh pair; stores nothing (§37.4 rule 4). */
        internal fun generate(): ProviderNonce {
            val raw = OidcPkce.randomUrlSafeToken()
            return ProviderNonce(Sensitive.of(raw), hashOf(raw))
        }
    }
}
