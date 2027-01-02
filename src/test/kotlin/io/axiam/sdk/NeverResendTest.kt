package io.axiam.sdk

import io.axiam.sdk.account.PasswordResetConfirmation
import io.axiam.sdk.account.PasswordResetRequest
import io.axiam.sdk.management.models.CreateGroupRequest
import io.axiam.sdk.management.models.UpdateGroup
import io.axiam.sdk.oidc.CibaInitiateParams
import io.axiam.sdk.oidc.CibaPollParams
import io.axiam.sdk.oidc.CibaUserHint
import io.axiam.sdk.oidc.DeviceAuthorizeParams
import io.axiam.sdk.oidc.DevicePollParams
import io.axiam.sdk.oidc.LoginClientCredentialsParams
import io.axiam.sdk.oidc.OidcBeginParams
import io.axiam.sdk.oidc.OidcExchangeParams
import io.axiam.sdk.oidc.OidcParParams
import io.axiam.sdk.oidc.OidcRefreshParams
import io.axiam.sdk.oidc.OidcTestKit
import io.axiam.sdk.oidc.ProviderIdTokenLoginParams
import io.axiam.sdk.oidc.RequestedPermission
import io.axiam.sdk.oidc.ResourceSet
import io.axiam.sdk.oidc.RevokeParams
import io.axiam.sdk.oidc.SsoCompleteHandoffParams
import io.axiam.sdk.oidc.SsoCompleteOauth2Params
import io.axiam.sdk.oidc.SsoCompleteParams
import io.axiam.sdk.oidc.SsoStartParams
import io.axiam.sdk.oidc.SsoStartOauth2Params
import io.axiam.sdk.oidc.TokenExchangeParams
import io.axiam.sdk.oidc.UmaExchangeTicketParams
import io.axiam.sdk.opaque.installFakeOpaque
import io.axiam.sdk.opaque.resetOpaque
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicReference

/**
 * CONTRACT.md §34.2 P11: a request that changes state or spends a single-use credential is written
 * to the server at most once. The server here reads it and closes the pooled connection without an
 * answer; the client must not put it on a second connection.
 */
@Timeout(value = 120, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class NeverResendTest {

    private companion object {
        const val TENANT = "33333333-3333-3333-3333-333333333333"
        const val ID = "22222222-2222-2222-2222-222222222222"
    }

    /** Reads the request whose path ends with the armed suffix and then drops the connection. */
    private class Server : Dispatcher() {
        val armed = AtomicReference<String?>()
        /** What the armed path answers instead of dropping the connection, when set. */
        @Volatile var status: Int? = null
        val requests = CopyOnWriteArrayList<RecordedRequest>()
        @Volatile var base = ""

        private val access: String = run {
            val enc = Base64.getUrlEncoder().withoutPadding()
            val claims = "{\"sub\":\"u\",\"tenant_id\":\"$TENANT\",\"org_id\":\"$ID\",\"jti\":\"j\"," +
                "\"exp\":${System.currentTimeMillis() / 1000 + 900}}"
            enc.encodeToString("{}".toByteArray()) + "." + enc.encodeToString(claims.toByteArray()) + ".cw"
        }

        override fun dispatch(request: RecordedRequest): MockResponse {
            val path = request.requestUrl!!.encodedPath
            requests.add(request)
            val suffix = armed.get()
            if (suffix != null && path.endsWith(suffix)) {
                val code = status
                    ?: return MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST)
                val refusal = MockResponse().setResponseCode(code)
                if (code == 503) refusal.addHeader("Retry-After", "0")
                if (code < 400) refusal.addHeader("Location", request.requestUrl.toString())
                return refusal
            }
            return when {
                path == "/.well-known/openid-configuration" -> MockResponse().setBody(
                    OidcTestKit.discoveryJson(base).replaceFirst(
                        "{",
                        "{\"backchannel_authentication_endpoint\": \"${base.trimEnd('/')}/oauth2/bc-authorize\",",
                    ),
                )
                path == "/api/v1/auth/login" -> MockResponse()
                    .addHeader("Set-Cookie", "axiam_access=$access; Path=/")
                    .addHeader("Set-Cookie", "axiam_refresh=r; Path=/api/v1/auth/refresh")
                    .addHeader("X-CSRF-Token", "c")
                    .setBody(
                        "{\"session_id\":\"$ID\",\"expires_in\":900,\"user\":{\"id\":\"$ID\"," +
                            "\"username\":\"u\",\"email\":\"u@example.com\",\"tenant_id\":\"$TENANT\"}}",
                    )
                path == "/api/v1/auth/opaque/login/start" -> MockResponse().setBody(
                    "{\"opaque_session\":\"o\",\"ke2\":\"6b6532\",\"ksf\":\"argon2id\"," +
                        "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}",
                )
                else -> MockResponse().setBody("{\"allowed\":true}")
            }
        }
    }

    private lateinit var http: MockWebServer
    private lateinit var server: Server
    private val identity by lazy { HeldCertificate.Builder().commonName("device-001").build() }

    @BeforeEach
    fun start() {
        installFakeOpaque()
        server = Server()
        http = MockWebServer()
        http.dispatcher = server
        http.start()
        server.base = http.url("/").toString()
    }

    @AfterEach
    fun stop() {
        http.shutdown()
        resetOpaque()
    }

    private fun client() = AxiamClient.builder(http.url("/").toString(), TENANT)
        .orgSlug("acme")
        .acceptAnyTenantAudience()
        .retryDisabled()
        .oidcClientId(OidcTestKit.CLIENT_ID)
        .oidcClientSecret(OidcTestKit.CLIENT_SECRET)
        .clientCertificate(identity.certificatePem().toByteArray(), identity.privateKeyPkcs8Pem().toByteArray())
        .build()

    private class Operation(val path: String, val call: suspend (AxiamClient) -> Unit)

    private fun on(path: String, call: suspend (AxiamClient) -> Unit) = Operation(path, call)

    private val secret = Sensitive.of("s")
    private val registration get() = http.url("/oauth2/register/abc").toString()

    private fun operations(): List<Operation> {
        val id = UUID.fromString(ID)
        return listOf(
            // sign-ins
            on("/auth/login") { it.login("u@example.com", "pw") },
            on("/auth/mfa/verify") { it.verifyMfa(secret, "000000") },
            on("/auth/opaque/login/start") { it.loginOpaque("u@example.com", "pw".toCharArray()) },
            on("/auth/opaque/login/finish") { it.loginOpaque("u@example.com", "pw".toCharArray()) },
            on("/auth/mfa/setup/confirm") { it.mfaSetupConfirm(secret, "000000") },
            on("/auth/webauthn/setup/register/start") { it.webauthnSetupRegisterStart(secret) },
            on("/auth/webauthn/setup/register/finish") { it.webauthnSetupRegisterFinish(secret, secret, "key", "{}") },
            on("/auth/webauthn/authenticate/start") { it.webauthnAuthenticateStart(secret) },
            on("/auth/webauthn/authenticate/finish") { it.webauthnAuthenticateFinish(secret, "{}") },
            on("/auth/webauthn/authenticate/discoverable/finish") { it.webauthnDiscoverableFinish(secret, "{}") },
            on("/auth/federation/oidc/start") {
                it.ssoStart(SsoStartParams(federationConfigId = ID, redirectUri = "https://app.example/cb", orgSlug = "acme", tenantSlug = "t"))
            },
            on("/auth/federation/oidc/callback") { it.ssoComplete(SsoCompleteParams("state", "code")) },
            on("/auth/federation/oauth2/start") {
                it.ssoStartOauth2(SsoStartOauth2Params(federationConfigId = ID, redirectUri = "https://app.example/cb", orgSlug = "acme", tenantSlug = "t"))
            },
            on("/auth/federation/oauth2/callback") { it.ssoCompleteOauth2(SsoCompleteOauth2Params("state", "code")) },
            on("/auth/federation/handoff") { it.ssoCompleteHandoff(SsoCompleteHandoffParams("code")) },
            on("/auth/device") { it.authenticateDevice() },
            // single-use codes and grants, polls
            on("/oauth2/token") { it.oidcExchange(OidcExchangeParams("code", secret, "https://app.example/cb", "n")) },
            on("/oauth2/token") { it.oidcRefresh(OidcRefreshParams(secret)) },
            on("/oauth2/token") { it.loginClientCredentials(LoginClientCredentialsParams()) },
            on("/oauth2/token") { it.loginWithProviderIdToken(ProviderIdTokenLoginParams(provider = "google", idToken = secret, nonce = secret)) },
            on("/oauth2/token") { it.tokenExchange(TokenExchangeParams(secret, "urn:ietf:params:oauth:token-type:access_token")) },
            on("/oauth2/token") { it.devicePoll(DevicePollParams(secret)) },
            on("/oauth2/token") { it.cibaPoll(CibaPollParams(secret)) },
            on("/oauth2/token") { it.umaExchangeTicket(UmaExchangeTicketParams(secret, secret)) },
            on("/oauth2/revoke") { it.revoke(RevokeParams(secret)) },
            on("/oauth2/device_authorization") { it.deviceAuthorize(DeviceAuthorizeParams()) },
            on("/oauth2/bc-authorize") {
                it.cibaInitiate(CibaInitiateParams(scope = "openid", hint = CibaUserHint.LoginHint("u")))
            },
            on("/oauth2/par") {
                val request = it.oidcBegin(OidcBeginParams(it.oidcDiscover(), "https://app.example/cb"))
                it.oidcPar(OidcParParams(request, "https://app.example/cb"))
            },
            // the client registration and the Protection API
            on("/oauth2/register/abc") { it.deleteClientRegistration(registration, secret) },
            on("/uma2/rreg/resource_set") { it.umaRegisterResource(secret, ResourceSet("r")) },
            on("/uma2/rreg/resource_set/$ID") { it.umaUpdateResource(secret, ID, ResourceSet("r")) },
            on("/uma2/rreg/resource_set/$ID") { it.umaDeleteResource(secret, ID) },
            on("/uma2/perm") { it.umaRequestTicket(secret, listOf(RequestedPermission(ID, listOf("read")))) },
            // account operations
            on("/auth/logout") { it.logout() },
            on("/auth/refresh") { it.refresh() },
            on("/auth/mfa/enroll") { it.mfaEnroll() },
            on("/auth/mfa/confirm") { it.mfaConfirm("000000") },
            on("/auth/mfa/setup/enroll") { it.mfaSetupEnroll(secret) },
            on("/auth/webauthn/register/start") { it.webauthnRegisterStart() },
            on("/auth/verify-email") { it.verifyEmail(secret, id) },
            on("/auth/resend-verification") { it.resendVerification("u@example.com", id) },
            on("/users/me/resend-verification") { it.resendOwnVerification() },
            on("/auth/reset") { it.requestPasswordReset(PasswordResetRequest("u@example.com", orgSlug = "acme", tenantId = id)) },
            on("/auth/reset/confirm") { it.confirmPasswordReset(PasswordResetConfirmation(secret, secret, id)) },
            on("/federation-links/start") { it.startProviderLink(id, "https://app.example/cb", secret) },
            on("/federation-links/complete") { it.completeProviderLink("state", secret) },
            on("/federation-links/native") { it.linkProviderIdToken("google", secret, secret, secret) },
            on("/federation-links/$ID") { it.unlinkProvider(id, secret) },
            // management writes: POST, PUT, DELETE
            on("/api/v1/groups") { it.management().groups().create(CreateGroupRequest("d", null, "n")) },
            on("/api/v1/groups/$ID") { it.management().groups().update(id, UpdateGroup(name = "n")) },
            on("/api/v1/groups/$ID") { it.management().groups().delete(id) },
        )
    }

    @Test
    fun aRequestTheServerReadAndDroppedIsNotSentAgain() = assertEachIsReceivedOnce(null)

    @Test
    fun anAnswerTheTransportWouldFollowDoesNotSendTheRequestAgain() {
        for (status in listOf(301, 302, 303, 307, 308, 408, 503)) assertEachIsReceivedOnce(status)
    }

    @Test
    fun aPostedCheckFollowsNoRedirectEither() {
        for (status in listOf(302, 307)) {
            val client = client()
            runBlocking { client.login("u@example.com", "pw") }
            server.requests.clear()
            server.status = status
            server.armed.set("/authz/check")
            runCatching { runBlocking { client.can("read", ID) } }
            server.armed.set(null)
            assertEquals(1, server.requests.size, "status $status")
            client.close()
        }
    }

    private fun assertEachIsReceivedOnce(status: Int?) {
        val received = mutableListOf<String>()
        val expected = mutableListOf<String>()
        operations().forEachIndexed { n, operation ->
            val client = client()
            runBlocking {
                client.login("u@example.com", "pw")
                client.can("read", ID) // leaves a pooled connection
            }
            server.requests.clear()
            server.status = status
            server.armed.set(operation.path)
            val failure = runCatching { runBlocking { operation.call(client) } }.exceptionOrNull()
            server.armed.set(null)
            val count = server.requests.count { it.requestUrl!!.encodedPath.endsWith(operation.path) }
            expected.add("#$n ${operation.path} x1")
            received.add("#$n ${operation.path} x$count" + if (count == 0) " ($failure)" else "")
            client.close()
        }
        server.status = null
        assertEquals(expected.joinToString("\n"), received.joinToString("\n"), "status $status")
    }

    @Test
    fun aReadIsStillRecoveredByTheTransport() {
        val client = client()
        runBlocking {
            client.login("u@example.com", "pw")
            client.can("read", ID)
        }
        server.requests.clear()
        http.enqueueDisconnectOnce()
        runBlocking { client.can("read", ID) }
        assertEquals(2, server.requests.size)
        client.close()
    }

    private fun MockWebServer.enqueueDisconnectOnce() {
        val once = java.util.concurrent.atomic.AtomicBoolean(true)
        val inner = server
        dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val answer = inner.dispatch(request)
                return if (once.getAndSet(false)) MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST) else answer
            }
        }
    }
}
