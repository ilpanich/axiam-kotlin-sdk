package io.axiam.sdk

import io.axiam.sdk.account.PasswordResetConfirmation
import io.axiam.sdk.account.PasswordResetRequest
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.internal.DecisionMemo
import io.axiam.sdk.management.ManagementManifest
import io.axiam.sdk.oidc.CibaAwaitParams
import io.axiam.sdk.oidc.CibaClock
import io.axiam.sdk.oidc.CibaInitiateResponse
import io.axiam.sdk.oidc.CibaPollParams
import io.axiam.sdk.oidc.DeviceLoginParams
import io.axiam.sdk.oidc.DevicePollParams
import io.axiam.sdk.oidc.RevokeParams
import io.axiam.sdk.oidc.IntrospectParams
import io.axiam.sdk.oidc.SsoCompleteParams
import io.axiam.sdk.oidc.SsoCompleteOauth2Params
import io.axiam.sdk.oidc.SsoCompleteHandoffParams
import io.axiam.sdk.oidc.OidcExchangeParams
import io.axiam.sdk.oidc.OidcRefreshParams
import io.axiam.sdk.oidc.OidcTestKit
import io.axiam.sdk.opaque.installFakeOpaque
import io.axiam.sdk.opaque.resetOpaque
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.CompletableFuture
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Session rules of contract 9 and 17 that the matrix did not yet cover: the late 401, sign-ins
 * ordered by start, polls bound to their session, the principal tenant, a device token's logout
 * and the code exchange's ID token.
 */
@Timeout(value = 90, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SessionRulesTest {

    private companion object {
        const val TENANT = "33333333-3333-3333-3333-333333333333"
        const val ORG = "44444444-4444-4444-4444-444444444444"
        const val LOGIN = "/api/v1/auth/login"
        const val REFRESH = "/api/v1/auth/refresh"
        const val LOGOUT = "/api/v1/auth/logout"
        const val USERS = "/api/v1/users"
        const val CHECK = "/api/v1/authz/check"
        const val TOKEN = "/oauth2/token"
        const val OPAQUE_START = "{\"opaque_session\":\"o\",\"ke2\":\"6b6532\",\"ksf\":\"argon2id\"," +
            "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}"

        fun token(who: String, ttl: Long = 900): String {
            val enc = Base64.getUrlEncoder().withoutPadding()
            val claims = "{\"sub\":\"$who\",\"tenant_id\":\"$TENANT\",\"org_id\":\"$ORG\"," +
                "\"jti\":\"j-$who\",\"exp\":${System.currentTimeMillis() / 1000 + ttl}}"
            return enc.encodeToString("{}".toByteArray()) + "." + enc.encodeToString(claims.toByteArray()) + ".cw"
        }

        fun session(who: String, access: String) = MockResponse()
            .addHeader("Set-Cookie", "axiam_access=$access; Path=/")
            .addHeader("Set-Cookie", "axiam_refresh=r-$who; Path=$REFRESH")
            .addHeader("X-CSRF-Token", "c-$who")
            .setBody(
                "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900," +
                    "\"user\":{\"id\":\"$ORG\",\"username\":\"$who\",\"email\":\"$who@example.com\"," +
                    "\"tenant_id\":\"$TENANT\",\"principal_tenant_id\":\"$TENANT\"}}",
            )

        fun pending() = MockResponse().setResponseCode(400).setBody("{\"error\":\"authorization_pending\"}")

        fun tokens(scope: String) = MockResponse()
            .setBody("{\"access_token\":\"x\",\"token_type\":\"Bearer\",\"expires_in\":900,\"scope\":\"$scope\"}")
    }

    private class Gate {
        val arrived = CountDownLatch(1)
        val released = CountDownLatch(1)

        @Volatile var answer: MockResponse? = null

        fun await() = assertTrue(arrived.await(10, TimeUnit.SECONDS), "the held request never arrived")
    }

    private class Server : Dispatcher() {
        val requests = CopyOnWriteArrayList<RecordedRequest>()
        val gates = ConcurrentHashMap<String, ConcurrentLinkedQueue<Gate>>()
        private val next = ConcurrentHashMap<String, ConcurrentLinkedQueue<MockResponse>>()

        @Volatile var base = ""

        fun hold(path: String) = Gate().also { gates.computeIfAbsent(path) { ConcurrentLinkedQueue() }.add(it) }

        fun answerOnce(path: String, response: MockResponse) {
            next.computeIfAbsent(path) { ConcurrentLinkedQueue() }.add(response)
        }

        override fun dispatch(request: RecordedRequest): MockResponse {
            val path = request.requestUrl!!.encodedPath
            requests.add(request)
            val who = if (request.body.clone().readUtf8().contains("b@example.com")) "b" else "a"
            val gate = gates[path]?.poll()
            if (gate != null) {
                gate.arrived.countDown()
                gate.released.await(20, TimeUnit.SECONDS)
                gate.answer?.let { return it }
            }
            next[path]?.poll()?.let { return it }
            return when (path) {
                LOGIN -> session(who, token(who))
                "/api/v1/auth/device" -> MockResponse().setBody(
                    "{\"access_token\":\"${token("d")}\",\"token_type\":\"Bearer\",\"expires_in\":900}",
                )
                "/.well-known/openid-configuration" -> MockResponse().setBody(OidcTestKit.discoveryJson(base))
                "/oauth2/device_authorization" -> MockResponse().setBody(
                    "{\"device_code\":\"d\",\"user_code\":\"U\",\"verification_uri\":\"https://v.example\"," +
                        "\"expires_in\":600,\"interval\":5}",
                )
                TOKEN -> pending()
                USERS -> MockResponse().setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}")
                CHECK -> MockResponse().setBody("{\"allowed\":true}")
                else -> if (path.endsWith("/discoverable/finish")) {
                    // a sign-in whose answer names no user
                    MockResponse().addHeader("Set-Cookie", "axiam_access=${token("p")}; Path=/")
                        .setBody("{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900}")
                } else {
                    MockResponse().setResponseCode(204)
                }
            }
        }

        fun forgetQueued() = next.clear()

        fun count(path: String) = requests.count { it.requestUrl!!.encodedPath == path }

        fun last(path: String) = requests.last { it.requestUrl!!.encodedPath == path }
    }

    private lateinit var http: MockWebServer
    private lateinit var server: Server
    private lateinit var client: AxiamClient
    private val identity by lazy { HeldCertificate.Builder().commonName("device-001").build() }

    @BeforeEach
    fun start() {
        installFakeOpaque()
        server = Server()
        http = MockWebServer()
        http.dispatcher = server
        http.start()
        server.base = http.url("/").toString()
        client = builder().build()
    }

    private fun builder() = AxiamClient.builder(http.url("/").toString(), TENANT)
        .orgSlug("acme")
        .acceptAnyTenantAudience()
        .retryDisabled()
        .oidcClientId(OidcTestKit.CLIENT_ID)
        .oidcClientSecret(OidcTestKit.CLIENT_SECRET)

    @AfterEach
    fun stop() {
        server.gates.values.forEach { q -> q.forEach { it.released.countDown() } }
        client.close()
        http.shutdown()
        resetOpaque()
    }

    private fun <T> run(block: suspend () -> T): T = runBlocking { block() }

    private fun <T> bg(block: suspend () -> T): CompletableFuture<T> {
        val future = CompletableFuture<T>()
        Thread {
            try {
                future.complete(runBlocking { block() })
            } catch (e: Throwable) {
                future.completeExceptionally(e)
            }
        }.start()
        return future
    }

    private fun failureOf(future: CompletableFuture<*>): Throwable? = try {
        future.get(15, TimeUnit.SECONDS)
        null
    } catch (e: ExecutionException) {
        e.cause
    }

    private fun failure(block: suspend () -> Unit): Throwable? = runCatching { run(block) }.exceptionOrNull()

    private fun subjectSent(): String {
        val bearer = server.last(USERS).getHeader("Authorization")!!
        val claims = String(Base64.getUrlDecoder().decode(bearer.split(".")[1]))
        return claims.substringAfter("\"sub\":\"").substringBefore('"')
    }

    // ---- the late 401 (contract 9 rule 6(d), required test) ----

    @Test
    fun aLate401ForAnEarlierTokenIsReplayedWithoutASecondRefresh() {
        for (path in listOf(CHECK, USERS)) {
            run { client.login("a@example.com", "pw") }
            server.requests.clear()
            val rotated = token("a", 1200)
            val gate = server.hold(path)
            gate.answer = MockResponse().setResponseCode(401)
            val call = bg<Any?> {
                if (path == CHECK) client.can("read", ORG) else client.management().users().listAll()
            }
            gate.await()
            server.answerOnce(REFRESH, session("a", rotated))
            run { client.refresh() }

            gate.released.countDown()

            assertEquals(null, failureOf(call), path)
            assertEquals(1, server.count(REFRESH), path)
            assertEquals(2, server.count(path), path)
            assertEquals("Bearer $rotated", server.last(path).getHeader("Authorization"), path)
        }
    }

    // ---- sign-ins are ordered by start ----

    @Test
    fun aSignInThatCompletesAfterALaterOneWasAdoptedIsNotAdopted() {
        val gate = server.hold(LOGIN)
        val older = bg { client.login("a@example.com", "pw") }
        gate.await()
        run { client.login("b@example.com", "pw") }
        gate.released.countDown()

        assertTrue(failureOf(older) is AuthError, "${failureOf(older)}")
        run { client.management().users().listAll() }
        assertEquals("b", subjectSent())
    }

    @Test
    fun aLaterSignInThatFailsDoesNotStopTheEarlierOne() {
        val gate = server.hold(LOGIN)
        val older = bg { client.login("a@example.com", "pw") }
        gate.await()
        server.answerOnce(LOGIN, MockResponse().setResponseCode(401))
        assertTrue(failure { client.login("b@example.com", "pw") } is AuthError)
        gate.released.countDown()

        assertEquals(null, failureOf(older))
        run { client.management().users().listAll() }
        assertEquals("a", subjectSent())
    }

    @Test
    fun aChallengeThatArrivesAfterALaterSignInWasAdoptedIsNotReturned() {
        val challenges = listOf(
            MockResponse().setResponseCode(202).setBody("{\"mfa_required\":true,\"challenge_token\":\"late\"}"),
            MockResponse().setResponseCode(403).setBody("{\"mfa_setup_required\":true,\"setup_token\":\"late\"}"),
        )
        installFakeOpaque()
        try {
            val signIns = listOf<Pair<String, suspend () -> Any>>(
                LOGIN to { client.login("a@example.com", "pw") },
                "/api/v1/auth/opaque/login/finish" to { client.loginOpaque("a@example.com", "pw".toCharArray()) },
            )
            for ((path, signIn) in signIns) {
                for (challenge in challenges) {
                    server.answerOnce("/api/v1/auth/opaque/login/start", MockResponse().setBody(OPAQUE_START))
                    val gate = server.hold(path)
                    gate.answer = challenge
                    val older = bg { signIn() }
                    gate.await()
                    run { client.login("b@example.com", "pw") }
                    gate.released.countDown()

                    assertTrue(failureOf(older) is AuthError, "$path ${failureOf(older)}")
                    run { client.management().users().listAll() }
                    assertEquals("b", subjectSent(), path)
                    server.forgetQueued()
                }
            }
        } finally {
            resetOpaque()
        }
    }

    /** §25.2 rule 1 for the OPAQUE login. */
    @Test
    fun anOpaqueLoginThatNeedsMfaSetupIsAnOutcomeNotARefusal() {
        installFakeOpaque()
        try {
            server.answerOnce("/api/v1/auth/opaque/login/start", MockResponse().setBody(OPAQUE_START))
            server.answerOnce(
                "/api/v1/auth/opaque/login/finish",
                MockResponse().setResponseCode(403)
                    .setBody("{\"mfa_setup_required\":true,\"setup_token\":\"st\"}"),
            )
            val result = run { client.loginOpaque("a@example.com", "pw".toCharArray()) }
            assertTrue(result.mfaSetupRequired)
            assertEquals("st", result.setupToken?.expose())
        } finally {
            resetOpaque()
        }
    }

    // ---- rule a with a two-step sign-in ----

    @Test
    fun aSecondStepThatCompletesAfterALaterSignInWasAdoptedIsNotAdopted() {
        val steps = listOf<Pair<String, suspend () -> Any>>(
            "/api/v1/auth/mfa/verify" to { client.verifyMfa(Sensitive.of("m"), "000000") },
            "/api/v1/auth/webauthn/authenticate/finish" to
                { client.webauthnAuthenticateFinish(Sensitive.of("t"), "{}") },
        )
        for ((path, step) in steps) {
            val gate = server.hold(path)
            gate.answer = session("a", token("a"))
            val older = bg { step() }
            gate.await()
            run { client.login("b@example.com", "pw") }
            gate.released.countDown()

            assertTrue(failureOf(older) is AuthError, "$path ${failureOf(older)}")
            run { client.management().users().listAll() }
            assertEquals("b", subjectSent(), path)
        }
    }

    // ---- what a 401 replays (contract 9 rule 1) ----

    @Test
    fun a401IsReplayedOnceUnlessTheRequestCarriedAPasswordOrAOneTimeProof() {
        val secret = Sensitive.of("s")
        val id = UUID.fromString(ORG)
        val cb = "https://app.example/cb"
        val links = "/api/v1/users/me/federation-links"
        val calls = listOf<Triple<String, Boolean, suspend () -> Any?>>(
            Triple("/api/v1/auth/mfa/enroll", true, { client.mfaEnroll() }),
            Triple("/api/v1/auth/webauthn/register/start", true, { client.webauthnRegisterStart() }),
            Triple("/api/v1/auth/opaque/register/start", true, { client.opaqueEnrollmentForSelf("pw".toCharArray()) }),
            Triple("/api/v1/users/me/resend-verification", true, { client.resendOwnVerification() }),
            Triple("/api/v1/auth/resend-verification", true, { client.resendVerification("a@example.com", id) }),
            Triple("/api/v1/auth/reset", true, { client.requestPasswordReset(PasswordResetRequest("a@example.com")) }),
            Triple(links, true, { client.listMyProviderLinks() }),
            Triple("$links/start", false, { client.startProviderLink(id, cb, secret, null) }),
            Triple("$links/complete", false, { client.completeProviderLink("state", secret) }),
            Triple("$links/native", false, { client.linkProviderIdToken("google", secret, secret, secret) }),
            Triple("$links/$ORG", false, { client.unlinkProvider(id, secret) }),
            Triple("/api/v1/auth/mfa/confirm", false, { client.mfaConfirm("000000") }),
            Triple("/api/v1/auth/mfa/setup/enroll", false, { client.mfaSetupEnroll(secret) }),
            Triple("/api/v1/auth/webauthn/register/finish", false, { client.webauthnRegisterFinish(secret, "key", "{}") }),
            Triple("/api/v1/auth/webauthn/authenticate/start", false, { client.webauthnAuthenticateStart(secret) }),
            Triple("/api/v1/auth/verify-email", false, { client.verifyEmail(secret, id) }),
            Triple("/api/v1/auth/reset/context", false, { client.passwordResetContext(secret) }),
            Triple(
                "/api/v1/auth/reset/confirm",
                false,
                { client.confirmPasswordReset(PasswordResetConfirmation(secret, secret, id)) },
            ),
        )
        val expected = mutableListOf<String>()
        val received = mutableListOf<String>()
        for ((path, replayed, call) in calls) {
            run { client.login("a@example.com", "pw") }
            server.requests.clear()
            server.answerOnce(path, MockResponse().setResponseCode(401))
            server.answerOnce(REFRESH, session("a", token("a", 1200)))
            failure { call() } // the answers after the 401 are not the point here
            expected += path + if (replayed) " sent 2 refreshed 1" else " sent 1 refreshed 0"
            received += "$path sent ${server.count(path)} refreshed ${server.count(REFRESH)}"
            server.forgetQueued()
        }
        assertEquals(expected.joinToString("\n"), received.joinToString("\n"))
    }

    // ---- a poll belongs to the session it was started in ----

    /** A clock whose next wait runs [during] instead of sleeping. */
    private class ActingClock(private var during: (suspend () -> Unit)?) : CibaClock {
        private var now = Instant.now()

        override fun now(): Instant = now

        override suspend fun sleep(duration: Duration) {
            now = now.plus(duration)
            val then = during
            during = null
            then?.invoke()
        }
    }

    @Test
    fun aWaitingPollIsAbandonedBySignInAndLogout() {
        val loops = listOf<suspend (CibaClock) -> Unit>(
            { clock -> client.deviceLogin(DeviceLoginParams(onUserCode = { }).also { it.clock = clock }) },
            { clock ->
                client.cibaAwait(
                    CibaInitiateResponse(Sensitive.of("r"), 600, 5, Instant.now()),
                    CibaAwaitParams(clock = clock),
                )
            },
        )
        val changes = listOf<Pair<Boolean, suspend () -> Unit>>(
            true to { client.login("b@example.com", "pw") },
            true to { client.logout() },
            // a client that held no session is bound to that state
            false to { client.login("a@example.com", "pw") },
        )
        for (loop in loops) {
            for ((signedIn, change) in changes) {
                client.close()
                client = builder().build()
                if (signedIn) run { client.login("a@example.com", "pw") }
                server.requests.clear()

                val failed = failure { loop(ActingClock(change)) }

                assertTrue(failed is AuthError && failed.message!!.contains("session"), "$failed")
                assertEquals(0, server.count(TOKEN), "a poll was sent for the old session")
            }
        }
    }

    @Test
    fun theAnswerToAPollSentForTheOldSessionIsNotReturned() {
        val polls = listOf<suspend () -> Any>(
            { client.devicePoll(DevicePollParams(Sensitive.of("d"))) },
            { client.cibaPoll(CibaPollParams(Sensitive.of("r"))) },
        )
        for (poll in polls) {
            run { client.login("a@example.com", "pw") }
            val gate = server.hold(TOKEN)
            gate.answer = tokens("profile")
            val call = bg { poll() }
            gate.await()
            run { client.login("b@example.com", "pw") }
            gate.released.countDown()

            assertTrue(failureOf(call) is AuthError, "${failureOf(call)}")
        }
    }

    // ---- the principal tenant ----

    @Test
    fun thePrincipalTenantDoesNotOutliveItsSession() {
        val endings = listOf<suspend () -> Unit>(
            { client.logout() },
            { client.webauthnDiscoverableFinish(Sensitive.of("t"), "{}") },
        )
        for (ending in endings) {
            run { client.login("a@example.com", "pw") }
            run { ending() }
            server.requests.clear()

            val failed = failure { client.opaqueEnrollmentForSelf("pw".toCharArray()) }

            assertTrue(failed is NetworkError && failed.message!!.contains("principal tenant"), "$failed")
            assertEquals(0, server.requests.size)
        }
    }

    // ---- a device token's logout (contract 6.1 rule 11) ----

    @Test
    fun logoutOfADeviceTokenSendsNothingAndSucceeds() {
        client.close()
        client = builder()
            .clientCertificate(identity.certificatePem().toByteArray(), identity.privateKeyPkcs8Pem().toByteArray())
            .build()
        run { client.authenticateDevice() }
        server.requests.clear()

        run { client.logout() }

        assertEquals(0, server.requests.size)
        assertTrue(failure { client.management().users().listAll() } is AuthError)
        assertEquals(0, server.requests.size, "the token was not discarded")
    }

    // ---- a 200 without a session (contract 9, rule l) ----

    @Test
    fun aSignInAnsweredWithoutALiveAccessCookieFailsAndLeavesTheSession() {
        val body = "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900," +
            "\"user_id\":\"$ORG\",\"redirect_uri\":\"https://app.example/cb\"," +
            "\"access_token\":\"t\",\"refresh_token\":\"r\"}"
        val signIns = listOf<Pair<String, suspend () -> Any>>(
            "/api/v1/auth/federation/oidc/callback" to { client.ssoComplete(SsoCompleteParams("s", "c")) },
            "/api/v1/auth/federation/oauth2/callback" to
                { client.ssoCompleteOauth2(SsoCompleteOauth2Params("s", "c")) },
            "/api/v1/auth/federation/handoff" to { client.ssoCompleteHandoff(SsoCompleteHandoffParams("c")) },
            "/api/v1/auth/webauthn/authenticate/finish" to
                { client.webauthnAuthenticateFinish(Sensitive.of("t"), "{}") },
            "/api/v1/auth/webauthn/authenticate/discoverable/finish" to
                { client.webauthnDiscoverableFinish(Sensitive.of("t"), "{}") },
        )
        run { client.login("a@example.com", "pw") }
        val accepted = mutableListOf<String>()
        for ((path, signIn) in signIns) {
            for (answer in listOf(
                MockResponse().setBody(body),
                MockResponse().setBody(body).addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/"),
            )) {
                server.answerOnce(path, answer)
                val failed = failure { signIn() }
                if (failed !is AuthError) accepted += "$path $failed"
                run { client.management().users().listAll() }
                assertEquals("a", subjectSent(), path)
            }
        }
        assertEquals(emptyList<String>(), accepted)
    }

    // ---- revocation by a public client (contract 12.1 rule 4) ----

    @Test
    fun aPublicClientRevokesWithItsClientIdAlone() {
        client.close()
        client = AxiamClient.builder(http.url("/").toString(), TENANT).orgSlug("acme").retryDisabled()
            .oidcClientId(OidcTestKit.CLIENT_ID).build()

        run { client.revoke(RevokeParams(Sensitive.of("t"))) }

        assertEquals(1, server.count("/oauth2/revoke"))
        assertEquals("token=t&client_id=${OidcTestKit.CLIENT_ID}", server.last("/oauth2/revoke").body.clone().readUtf8())
        assertTrue(failure { client.introspect(IntrospectParams(Sensitive.of("t"))) } is AuthError)
        assertEquals(0, server.count("/oauth2/introspect"))
    }

    // ---- the code exchange's ID token ----

    @Test
    fun aCodeExchangeAnsweredWithoutAnIdTokenIsRefused() {
        for ((nonce, scope) in listOf("n" to "profile", "" to "openid profile")) {
            server.answerOnce(TOKEN, tokens(scope))
            val failed = failure {
                client.oidcExchange(OidcExchangeParams("code", Sensitive.of("v"), "https://app.example/cb", nonce))
            }
            assertEquals("id_token_missing", (failed as? AuthError)?.reason, "$failed")
        }
        server.answerOnce(TOKEN, tokens("openid"))
        run { client.oidcRefresh(OidcRefreshParams(Sensitive.of("r"))) } // not for a refresh
    }

    // ---- a first attempt belongs to the session it was asked in ----

    /** Holds the next request to [path] before it reaches the SDK's own interceptors. */
    private class HeldSend(private val path: String) : okhttp3.Interceptor {
        val created = CountDownLatch(1)
        val release = CountDownLatch(1)
        private val armed = AtomicBoolean(true)

        override fun intercept(chain: okhttp3.Interceptor.Chain): okhttp3.Response {
            if (chain.request().url.encodedPath == path && armed.compareAndSet(true, false)) {
                created.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
            return chain.proceed(chain.request())
        }
    }

    @Test
    fun aCallNotYetSentIsNotSentForTheNextSession() {
        for (path in listOf(CHECK, USERS)) {
            val held = HeldSend(path)
            client.close()
            client = builder().httpClient(okhttp3.OkHttpClient.Builder().addInterceptor(held).build()).build()
            run { client.login("a@example.com", "pw") }
            server.requests.clear()
            val call = bg<Any?> {
                if (path == CHECK) client.can("read", ORG) else client.management().users().listAll()
            }
            assertTrue(held.created.await(10, TimeUnit.SECONDS))
            run { client.login("b@example.com", "pw") }
            held.release.countDown()

            assertTrue(failureOf(call) is AuthError, "$path ${failureOf(call)}")
            assertEquals(0, server.count(path), "$path was sent with the next session's credentials")
        }
    }

    // ---- logout and the decision memo (contract 17.1 rule 9) ----

    @Test
    fun aDecisionStoredWhileLogoutBeginsDoesNotSurviveIt() {
        client.close()
        client = builder().decisionMemoTtl(Duration.ofSeconds(5)).build()
        run { client.login("a@example.com", "pw") }
        val session = field(client, "session")
        val lock = field(session, "commitLock")
        var logout: Thread? = null
        synchronized(lock) {
            // logout stops at the lock it needs, after whatever it does before departing
            logout = Thread { run { client.logout() } }.also { it.start() }
            val until = System.currentTimeMillis() + 10_000
            while (logout!!.state != Thread.State.BLOCKED && System.currentTimeMillis() < until) Thread.sleep(5)
            assertEquals(Thread.State.BLOCKED, logout!!.state)
            // what an answered check does while A's session is still current
            (field(client, "decisionMemo") as DecisionMemo)
                .put(DecisionMemo.key(null, ORG, "read", null, null), AccessResult(allowed = true))
        }
        logout!!.join(10_000)

        var answered: Boolean? = null
        failure { answered = client.can("read", ORG) }

        assertEquals(null, answered, "the check was answered from A's memo")
    }

    private fun field(owner: Any, name: String): Any {
        owner.javaClass.declaredMethods.firstOrNull { it.name == "get${name.replaceFirstChar(Char::uppercase)}" }
            ?.let {
                it.isAccessible = true
                return it.invoke(owner)!!
            }
        var type: Class<*>? = owner.javaClass
        while (type != null) {
            type.declaredFields.firstOrNull { it.name == name }?.let {
                it.isAccessible = true
                return it.get(owner)!!
            }
            type = type.superclass
        }
        error("no field $name")
    }

    // ---- a manifest naming one resource twice ----

    @Test
    fun twoEntriesOfOneNameUnderOneParentAreRefusedWithNoRequest() {
        val manifests = listOf(
            ManagementManifest.builder().resource("one", "docs", "folder").resource("two", "docs", "folder"),
            ManagementManifest.builder().resource("p", "projects", "folder")
                .childResource("one", "docs", "folder", "p")
                .childResource("two", "docs", "folder", "p"),
        )
        for (manifest in manifests) {
            val refused = failure { client.management().manifest().plan(manifest.build()) }
            assertTrue(refused is ValidationError && refused.message!!.contains("docs"), "$refused")
        }
        assertEquals(0, server.requests.size)
    }
}
