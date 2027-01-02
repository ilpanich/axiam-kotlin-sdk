package io.axiam.sdk.internal

import io.axiam.sdk.errors.AuthError
import okhttp3.Interceptor
import okhttp3.Response
import java.io.IOException

/**
 * Synchronous per-request header injection + CSRF capture (CONTRACT.md
 * §3/§5), registered as an OkHttp application interceptor.
 *
 * On every request to the base URL's origin (scheme, host and port) it adds `X-Tenant-ID` (§5); a bearer token when
 * one is cached in the cookie jar; and echoes the stored CSRF token as
 * `X-CSRF-Token` on state-changing methods (§3). It captures a fresh
 * `X-CSRF-Token` response header for the next request. Host-isolation: a
 * request to any other host is left undecorated so these values never leak
 * off-origin.
 *
 * A request carrying [NO_SESSION_CREDENTIALS_HEADER] gets neither the bearer
 * token nor the shared jar's cookies — CONTRACT.md §24.1's
 * `setup/register/{start,finish}` pair (contract 1.45), whose only credential
 * is a setup token in the body, and which "MUST NOT attach its session
 * credential to". This interceptor only skips the `Authorization` half: it
 * runs as an **application** interceptor, which is too early to touch
 * `Cookie` — OkHttp's `BridgeInterceptor` sets `Cookie` from the shared
 * `CookieJar` *unconditionally* whenever the jar holds any for the URL,
 * overwriting anything set here, including an explicit empty value. Stripping
 * `Cookie` therefore has to happen downstream, in
 * [NoSessionCredentialsNetworkInterceptor], which runs as a **network**
 * interceptor — after `BridgeInterceptor`, immediately before the request is
 * written to the wire — and which is also where the marker header itself is
 * finally removed, so it never reaches the wire either. The **response** side
 * is untouched here — a successful `setup/register/finish` still has its
 * `Set-Cookie` triple and its `X-CSRF-Token` captured exactly as any other
 * call's would, which is what lets it adopt credentials afterward.
 *
 * The reactive 401 → single-flight refresh path lives in the coroutine layer
 * ([io.axiam.sdk.AxiamClient]), not here — an OkHttp interceptor cannot call a
 * `suspend` refresh — so this interceptor performs no refresh itself.
 */
class AuthHeaderInterceptor(private val session: SessionState) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        var original = chain.request()
        // A logout's own requests: their headers are complete.
        if (original.tag(Detached::class.java) != null) return chain.proceed(original)
        // §9 rule 8: the session this request belongs to, read before anything is attached.
        if (original.tag(SessionTag::class.java) == null) {
            original = original.newBuilder()
                .tag(SessionTag::class.java, SessionTag(session.sessionGeneration(), false))
                .build()
        }
        val sameOrigin = session.isBaseOrigin(original.url)
        // CONTRACT.md §12.1 rule 3 / §6.1 rule 11 / §14.6 (contract 1.62, C162-05):
        // a request to `/oauth2/*` never carries a session's or an adopted
        // (device) credential — it authenticates itself (client credentials in
        // the form body). A credential the caller put on THIS request (RFC 7591
        // / 7592 registration tokens) is left exactly as set: this interceptor
        // adds nothing and removes nothing there.
        val oauth2 = session.isOauth2Request(original.url)
        val credentialFree = oauth2 || original.header(NO_SESSION_CREDENTIALS_HEADER) != null

        // §9 rule 9: after logout or close an authenticated call fails here, with no wire call.
        if (sameOrigin && !credentialFree && original.header("Authorization") == null &&
            needsSession(original.url.encodedPath) && session.isSignedOut()
        ) {
            throw AuthError("no active session: logged out or closed — call login() again")
        }

        val builder = original.newBuilder()
        // Mark so the network interceptor also drops the jar's cookies.
        if (oauth2) builder.header(NO_SESSION_CREDENTIALS_HEADER, "1")

        if (sameOrigin) {
            builder.header("X-Tenant-ID", session.tenantId())
            // §9 rule 10: a sign-in carries nothing of the session before it
            // and a discovery request carries no bearer (§12.1)
            if (!credentialFree && original.tag(SignIn::class.java) == null &&
                "/.well-known/" !in original.url.encodedPath
            ) {
                // CONTRACT.md §6.1 rule 6: an adopted device token is a BEARER
                // credential, never a cookie, and rides ALONE — no CSRF
                // forwarding (there is no fresh one to forward; the response
                // that minted this token set no cookie to protect), and
                // STRIP_COOKIE_HEADER marks the request so
                // [NoSessionCredentialsNetworkInterceptor] removes whatever
                // the shared jar would otherwise attach downstream, after
                // OkHttp's own BridgeInterceptor has run.
                val device = session.deviceToken()
                if (device != null) {
                    builder.header("Authorization", "Bearer $device")
                    builder.header(STRIP_COOKIE_HEADER, "1")
                } else {
                    session.cachedAccessToken()?.let { builder.header("Authorization", "Bearer $it") }
                    val csrf = session.csrfToken()
                    if (csrf != null && STATE_CHANGING.contains(original.method)) {
                        builder.header("X-CSRF-Token", csrf)
                    }
                }
            }
        }

        // Only SessionState.guardSessionCookies stores what a response sets.
        return chain.proceed(builder.build())
    }

    /** Whether [path] is an operation that acts for the signed-in caller. */
    private fun needsSession(path: String): Boolean {
        val at = path.indexOf("/api/v1/")
        if (at < 0) return false
        val operation = path.substring(at + "/api/v1/".length)
        if (!operation.startsWith("auth/")) return true
        return operation in SESSION_AUTH_OPERATIONS ||
            operation.startsWith("auth/webauthn/register/") ||
            operation.startsWith("auth/webauthn/step-up/") ||
            operation.startsWith("auth/webauthn/credentials")
    }

    companion object {
        private val SESSION_AUTH_OPERATIONS =
            setOf("auth/logout", "auth/me", "auth/mfa/enroll", "auth/mfa/confirm")

        private val STATE_CHANGING = setOf("POST", "PUT", "PATCH", "DELETE")

        /**
         * Internal request marker: tells [AuthHeaderInterceptor] to withhold
         * the bearer token and tells [NoSessionCredentialsNetworkInterceptor]
         * to strip `Cookie` — never sent on the wire itself, since the latter
         * removes it before the request is written. CONTRACT.md §24.1's
         * `setup/register/{start,finish}` pair is the only caller.
         */
        internal const val NO_SESSION_CREDENTIALS_HEADER = "X-Axiam-Internal-No-Session-Credentials"

        /**
         * Internal request marker: tells [NoSessionCredentialsNetworkInterceptor]
         * to strip `Cookie` while leaving `Authorization` (the device bearer
         * token, already set above) untouched — CONTRACT.md §6.1 rule 6.
         * Distinct from [NO_SESSION_CREDENTIALS_HEADER], which strips both.
         */
        internal const val STRIP_COOKIE_HEADER = "X-Axiam-Internal-Strip-Cookie"
    }
}

/**
 * The [NO_SESSION_CREDENTIALS_HEADER][AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER]
 * half that [AuthHeaderInterceptor] cannot do itself.
 *
 * Registered as an OkHttp **network** interceptor
 * (`OkHttpClient.Builder.addNetworkInterceptor`), which runs after
 * `BridgeInterceptor` has already applied the shared `CookieJar` — the one
 * point downstream of the jar and upstream of the wire, so this is where a
 * cookie the jar attached can still be removed before the request is
 * serialized. Every other request is untouched: `chain.proceed(original)`,
 * with nothing rebuilt, so no header ordering or casing changes for the
 * common case.
 */
internal class NoSessionCredentialsNetworkInterceptor(private val session: SessionState) : Interceptor {

    override fun intercept(chain: Interceptor.Chain): Response {
        var original = chain.request()
        // §6 (contract 1.77): the last gate before the wire, redirects included.
        if (!UrlPolicy.allows(original.url)) {
            throw IOException("refusing to send over http to a host that is not loopback (CONTRACT.md §6)")
        }
        // The cookie jar knows hosts, not ports or schemes: another origin of the base host gets
        // nothing of the session.
        if (session.isBaseHost(original.url.host) && !session.isBaseOrigin(original.url)) {
            original = original.newBuilder().removeHeader("Cookie").removeHeader("X-CSRF-Token").build()
        }
        val noSessionCredentials = original.header(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER) != null
        val stripCookieOnly = original.header(AuthHeaderInterceptor.STRIP_COOKIE_HEADER) != null
        if (!noSessionCredentials && !stripCookieOnly) {
            return chain.proceed(original)
        }
        val stripped = original.newBuilder()
            .removeHeader(AuthHeaderInterceptor.NO_SESSION_CREDENTIALS_HEADER)
            .removeHeader(AuthHeaderInterceptor.STRIP_COOKIE_HEADER)
            .removeHeader("Cookie")
            .build()
        return chain.proceed(stripped)
    }
}
