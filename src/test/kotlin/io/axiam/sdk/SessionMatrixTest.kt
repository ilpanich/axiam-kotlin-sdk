package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.internal.RefreshGuard
import io.axiam.sdk.internal.SessionState
import io.axiam.sdk.internal.TokenPair
import io.axiam.sdk.management.ManagementManifest
import io.axiam.sdk.oidc.CibaAwaitParams
import io.axiam.sdk.oidc.CibaClock
import io.axiam.sdk.oidc.CibaInitiateResponse
import io.axiam.sdk.oidc.DeviceLoginParams
import io.axiam.sdk.oidc.LoginClientCredentialsParams
import io.axiam.sdk.oidc.OidcTestKit
import io.axiam.sdk.oidc.ProviderIdTokenLoginParams
import io.axiam.sdk.oidc.SsoCompleteHandoffParams
import io.axiam.sdk.oidc.SsoCompleteOauth2Params
import io.axiam.sdk.oidc.SsoCompleteParams
import io.axiam.sdk.oidc.SsoStartParams
import io.axiam.sdk.opaque.installFakeOpaque
import io.axiam.sdk.opaque.resetOpaque
import io.axiam.sdk.telemetry.TelemetryEvent
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import okhttp3.Interceptor
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import okhttp3.mockwebserver.SocketPolicy
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertAll
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.Timeout
import org.junit.jupiter.api.function.Executable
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
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

private val pw = Redaction.randomHex()

/**
 * The session matrix (CONTRACT.md §9 rules 8 and 9, §17.1 rule 9, §18.1 rule 3): one client, users
 * A then B, a server that holds and releases its answers. "Old answer" is the answer to something
 * sent under A.
 */
@Timeout(value = 90, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class SessionMatrixTest {

    private companion object {
        const val TENANT = "33333333-3333-3333-3333-333333333333"
        const val ORG = "44444444-4444-4444-4444-444444444444"
        const val RESOURCE = "22222222-2222-2222-2222-222222222222"
        const val LOGIN = "/api/v1/auth/login"
        const val REFRESH = "/api/v1/auth/refresh"
        const val LOGOUT = "/api/v1/auth/logout"
        const val CHECK = "/api/v1/authz/check"
        const val BATCH = "/api/v1/authz/check/batch"
        const val OPAQUE_START = "/api/v1/auth/opaque/login/start"
        const val DISCOVERY = "/.well-known/openid-configuration"
        const val USERS = "/api/v1/users"
        const val SIGN_IN_BODY = "{\"session_id\":\"55555555-5555-5555-5555-555555555555\",\"expires_in\":900," +
            "\"access_token\":\"device-token\",\"refresh_token\":\"r\",\"token_type\":\"Bearer\"," +
            "\"user_id\":\"u\",\"redirect_uri\":\"https://app.example/\"}"

        fun token(who: String, exp: Long = System.currentTimeMillis() / 1000 + 900): String {
            val enc = Base64.getUrlEncoder().withoutPadding()
            val payload = "{\"sub\":\"$who\",\"tenant_id\":\"$TENANT\",\"org_id\":\"$ORG\"," +
                "\"jti\":\"j-$who\",\"exp\":$exp}"
            return enc.encodeToString("{}".toByteArray()) + "." + enc.encodeToString(payload.toByteArray()) + ".cw"
        }
    }

    /** Every sign-in kind that establishes a session or a credential. */
    private enum class Kind(val path: String, val signIn: suspend (AxiamClient) -> Unit) {
        PASSWORD(LOGIN, { it.login("u@example.com", pw) }),
        MFA_VERIFY("/api/v1/auth/mfa/verify", { it.verifyMfa(Sensitive.of("t"), "000000") }),
        OPAQUE("/api/v1/auth/opaque/login/finish", { it.loginOpaque("u@example.com", pw.toCharArray()) }),
        MFA_SETUP("/api/v1/auth/mfa/setup/confirm", { it.mfaSetupConfirm(Sensitive.of("t"), "000000") }),
        PASSKEY_SETUP(
            "/api/v1/auth/webauthn/setup/register/finish",
            { it.webauthnSetupRegisterFinish(Sensitive.of("s"), Sensitive.of("t"), "key", "{}") },
        ),
        PASSKEY_MFA("/api/v1/auth/webauthn/authenticate/finish", { it.webauthnAuthenticateFinish(Sensitive.of("t"), "{}") }),
        PASSKEY(
            "/api/v1/auth/webauthn/authenticate/discoverable/finish",
            { it.webauthnDiscoverableFinish(Sensitive.of("t"), "{}") },
        ),
        SSO("/api/v1/auth/federation/oidc/callback", { it.ssoComplete(SsoCompleteParams("state", "code")) }),
        SSO_OAUTH2("/api/v1/auth/federation/oauth2/callback", { it.ssoCompleteOauth2(SsoCompleteOauth2Params("state", "code")) }),
        SSO_HANDOFF("/api/v1/auth/federation/handoff", { it.ssoCompleteHandoff(SsoCompleteHandoffParams("code")) }),
        DEVICE("/api/v1/auth/device", { it.authenticateDevice() }),
    }

    /** One held exchange: the request has arrived; the answer waits for [release]. */
    private class Gate {
        val arrived = CountDownLatch(1)
        val released = CountDownLatch(1)

        @Volatile var answer: MockResponse? = null

        fun await() = assertTrue(arrived.await(10, TimeUnit.SECONDS), "the held request never arrived")

        fun release() = released.countDown()
    }

    private class Server : Dispatcher() {
        val a = token("a")
        val b = token("b")
        val gates = ConcurrentHashMap<String, ConcurrentLinkedQueue<Gate>>()
        private val next = ConcurrentHashMap<String, ConcurrentLinkedQueue<MockResponse>>()
        val requests = CopyOnWriteArrayList<RecordedRequest>()
        val bodies = ConcurrentHashMap<RecordedRequest, String>()

        /** Who the next sign-in signs in. */
        @Volatile var who = "a"
        @Volatile var accessMaxAge = ""

        fun hold(path: String) = Gate().also { gates.computeIfAbsent(path) { ConcurrentLinkedQueue() }.add(it) }

        fun answerOnce(path: String, response: MockResponse) {
            next.computeIfAbsent(path) { ConcurrentLinkedQueue() }.add(response)
        }

        /** The answer a successful sign-in (or refresh) of [user] gets. */
        fun session(user: String): MockResponse = MockResponse()
            .addHeader("Set-Cookie", "axiam_access=${if (user == "a") a else b}; Path=/$accessMaxAge")
            .addHeader("Set-Cookie", "axiam_refresh=r-$user; Path=$REFRESH")
            .addHeader("X-CSRF-Token", "c-$user")
            .setBody(SIGN_IN_BODY)

        override fun dispatch(request: RecordedRequest): MockResponse {
            val path = request.requestUrl!!.encodedPath
            requests.add(request)
            bodies[request] = request.body.clone().readUtf8()
            val user = who
            val gate = gates[path]?.poll()
            if (gate != null) {
                gate.arrived.countDown()
                gate.released.await(20, TimeUnit.SECONDS)
                gate.answer?.let { return it }
            }
            next[path]?.poll()?.let { return it }
            if (path == "/api/v1/auth/opaque/login/start") {
                return MockResponse().setBody(
                    "{\"opaque_session\":\"o\",\"ke2\":\"6b6532\",\"ksf\":\"argon2id\"," +
                        "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}",
                )
            }
            val kind = Kind.entries.firstOrNull { it.path == path }
            if (kind != null) return if (kind == Kind.DEVICE) MockResponse().setBody(SIGN_IN_BODY) else session(user)
            if (path == REFRESH) {
                return session(if (request.getHeader("Cookie").toString().contains("axiam_refresh=r-b")) "b" else "a")
            }
            if (path == LOGOUT) return MockResponse().setResponseCode(204)
            if (listOf(USERS, "/api/v1/roles", "/api/v1/resources", "/api/v1/groups", "/api/v1/permissions")
                    .any { path.startsWith(it) }
            ) {
                return MockResponse().setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}")
            }
            if (path == BATCH) return MockResponse().setBody("{\"results\":[{\"allowed\":true}]}")
            return MockResponse().setBody("{\"allowed\":true}")
        }

        fun count(path: String) = requests.count { it.requestUrl!!.encodedPath == path }

        fun last(path: String) = requests.last { it.requestUrl!!.encodedPath == path }
    }

    private lateinit var http: MockWebServer
    private lateinit var server: Server
    private val pool = Executors.newCachedThreadPool()
    private val identity by lazy { HeldCertificate.Builder().commonName("device-001").build() }

    @BeforeEach
    fun start() {
        installFakeOpaque()
        server = Server()
        http = MockWebServer()
        http.dispatcher = server
        http.start()
    }

    @AfterEach
    fun stop() {
        server.gates.values.forEach { q -> q.forEach { it.release() } }
        http.shutdown()
        pool.shutdownNow()
        resetOpaque()
    }

    private fun <T> run(block: suspend () -> T): T = runBlocking { block() }

    private fun <T> bg(block: suspend () -> T): CompletableFuture<T> =
        CompletableFuture.supplyAsync({ runBlocking { block() } }, pool)

    private fun failureOf(future: CompletableFuture<*>): Throwable? = try {
        future.get(15, TimeUnit.SECONDS)
        null
    } catch (e: ExecutionException) {
        e.cause
    }

    private inline fun <reified T : Throwable> assertFails(message: String = "", block: () -> Unit) {
        val thrown = try {
            block()
            null
        } catch (e: Throwable) {
            e
        }
        assertTrue(thrown is T, "$message: expected ${T::class.simpleName}, got $thrown")
    }

    private fun builder() = AxiamClient.builder(http.url("/").toString(), "acme").orgSlug("acme")
        .acceptAnyTenantAudience()

    /** Retries off, and a client certificate only where the sign-in needs one. */
    private fun builder(kind: Kind) = builder().retryDisabled().apply {
        if (kind == Kind.DEVICE) {
            clientCertificate(identity.certificatePem().toByteArray(), identity.privateKeyPkcs8Pem().toByteArray())
        }
    }

    /** Signed in as A with a password, able to sign in as B by [next]. */
    private fun signedInAsA(next: Kind = Kind.PASSWORD, held: HeldSend? = null, atNetwork: Boolean = false): AxiamClient {
        server.who = "a"
        val builder = builder(next)
        if (held != null) {
            val transport = OkHttpClient.Builder()
            if (atNetwork) transport.addNetworkInterceptor(held) else transport.addInterceptor(held)
            builder.httpClient(transport.build())
        }
        val client = builder.build()
        run { client.login("a@example.com", pw) }
        return client
    }

    private fun signInAsB(client: AxiamClient, kind: Kind = Kind.PASSWORD) {
        server.who = "b"
        run { kind.signIn(client) }
    }

    private fun session(client: AxiamClient): SessionState {
        val core = AxiamClient::class.java.getDeclaredField("core").apply { isAccessible = true }.get(client)
        return core.javaClass.getDeclaredField("session").apply { isAccessible = true }.get(core) as SessionState
    }

    private fun assertSignedInAs(client: AxiamClient, kind: Kind, user: String) {
        if (kind == Kind.DEVICE) {
            assertEquals("device-token", session(client).deviceToken())
            assertNull(session(client).csrfToken())
            return
        }
        assertEquals(if (user == "a") server.a else server.b, session(client).cachedAccessToken())
        assertEquals("c-$user", session(client).csrfToken())
    }

    private fun assertNoCredential(client: AxiamClient) {
        assertNull(session(client).cachedAccessToken())
        assertNull(session(client).refreshableAccessToken())
        assertNull(session(client).csrfToken())
        assertNull(session(client).deviceToken())
    }

    private fun assertRefusedLocally(client: AxiamClient) {
        val before = server.requests.size
        assertFails<AuthError>("check") { run { client.can("read", RESOURCE) } }
        assertFails<AuthError>("refresh") { run { client.refresh() } }
        assertFails<AuthError>("listAll") { run { client.management().users().listAll() } }
        assertEquals(before, server.requests.size, "an authenticated call went to the wire")
    }

    /** Holds a request the application's own interceptor sees: created, not yet sent. */
    private class HeldSend : Interceptor {
        val path = AtomicReference<String?>()
        @Volatile var skip = 0
        val created = CountDownLatch(1)
        val release = CountDownLatch(1)

        override fun intercept(chain: Interceptor.Chain): okhttp3.Response {
            val wanted = path.get()
            if (wanted != null && chain.request().url.encodedPath == wanted && skip-- <= 0 && path.compareAndSet(wanted, null)) {
                created.countDown()
                release.await(10, TimeUnit.SECONDS)
            }
            return chain.proceed(chain.request())
        }
    }

    // ---- row 1 ----

    @Test
    fun row1_refreshInFlightThenSignIn() {
        for (kind in Kind.entries) {
            val client = signedInAsA(kind)
            val gate = server.hold(REFRESH)
            val leader = bg { client.refresh() }
            gate.await()
            val waiter = bg { client.refresh() }
            signInAsB(client, kind)
            gate.release()

            assertTrue(failureOf(leader) is AuthError, "$kind leader ${failureOf(leader)}")
            // the waiter either joined A's refresh, or asked after B signed in
            val other = failureOf(waiter)
            assertTrue(other == null || other is AuthError, "$kind waiter $other")
            assertSignedInAs(client, kind, "b")
            client.close()
        }
    }

    @Test
    fun row1_anOldRefreshThatFailsGivesItsWaitersTheAuthenticationError() {
        for (old in listOf(MockResponse().setResponseCode(500), MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE))) {
            server.who = "a"
            val client = builder().readTimeout(Duration.ofSeconds(5)).retryDisabled().build()
            run { client.login("a@example.com", pw) }
            val gate = server.hold(REFRESH)
            gate.answer = old
            val refresh = bg { client.refresh() }
            gate.await()
            signInAsB(client)
            gate.release()

            assertTrue(failureOf(refresh) is AuthError, "${failureOf(refresh)}")
            assertSignedInAs(client, Kind.PASSWORD, "b")
            client.close()
        }
    }

    // ---- rows 2 and 3 ----

    @Test
    fun row2_aRefreshNotYetSentIsNeverSentWithTheNextLoginsCookie() {
        for (atNetwork in listOf(false, true)) {
            server.requests.clear()
            val held = HeldSend()
            val client = signedInAsA(held = held, atNetwork = atNetwork)
            held.path.set(REFRESH)
            val refresh = bg { client.refresh() }
            assertTrue(held.created.await(10, TimeUnit.SECONDS))
            signInAsB(client)
            held.release.countDown()

            assertTrue(failureOf(refresh) is AuthError, "${failureOf(refresh)}")
            assertEquals(0, server.count(REFRESH), "the refresh was sent after the next login")
            assertSignedInAs(client, Kind.PASSWORD, "b")
            client.close()
        }
    }

    @Test
    fun row3_aRefreshNotYetSentIsNeverSentAfterLogoutOrClose() {
        for (close in listOf(false, true)) {
            server.requests.clear()
            val held = HeldSend()
            val client = signedInAsA(held = held)
            held.path.set(REFRESH)
            val refresh = bg { client.refresh() }
            assertTrue(held.created.await(10, TimeUnit.SECONDS))
            if (close) client.close() else run { client.logout() }
            held.release.countDown()

            assertNotNull(failureOf(refresh))
            assertEquals(0, server.count(REFRESH), "a refresh was sent after logout or close")
            assertNoCredential(client)
            client.close()
        }
    }

    @Test
    fun row3_aRefreshInFlightRestoresNothingAfterLogoutOrClose() {
        for (close in listOf(false, true)) {
            server.requests.clear()
            val client = signedInAsA()
            val gate = server.hold(REFRESH)
            val refresh = bg { client.refresh() }
            gate.await()
            val ending = bg { if (close) client.close() else client.logout() }
            if (close) ending.get(10, TimeUnit.SECONDS)
            Thread.sleep(200) // a logout waits for the refresh in flight
            gate.release()
            ending.get(10, TimeUnit.SECONDS)

            assertNotNull(failureOf(refresh))
            assertNoCredential(client)
            if (!close) assertRefusedLocally(client)
            assertEquals(1, server.count(REFRESH))
            client.close()
        }
    }

    // ---- rows 4 and 5 ----

    @Test
    fun row4_aLate401IsNeitherRefreshedNorReplayed() {
        for (kind in Kind.entries) {
            for (path in listOf(CHECK, BATCH, USERS)) {
                server.requests.clear()
                val client = signedInAsA(kind)
                val gate = server.hold(path)
                gate.answer = MockResponse().setResponseCode(401)
                val call = bg {
                    when (path) {
                        CHECK -> client.can("read", RESOURCE)
                        BATCH -> client.batchCheck(listOf(AccessCheck("read", RESOURCE)))
                        else -> client.management().users().listAll()
                    }
                }
                gate.await()
                signInAsB(client, kind)
                gate.release()

                assertTrue(failureOf(call) is AuthError, "$kind $path ${failureOf(call)}")
                assertEquals(0, server.count(REFRESH), "$kind $path")
                assertEquals(1, server.count(path), "$kind $path")
                assertSignedInAs(client, kind, "b")
                client.close()
            }
        }
    }

    @Test
    fun row5_aSignInBetweenTheRefreshAndTheReplayStopsTheReplay() {
        for (path in listOf(CHECK, BATCH, USERS)) {
            server.requests.clear()
            val held = HeldSend()
            val client = signedInAsA(held = held)
            server.answerOnce(path, MockResponse().setResponseCode(401))
            held.skip = 1 // the replay
            held.path.set(path)
            val call = bg {
                when (path) {
                    CHECK -> client.can("read", RESOURCE)
                    BATCH -> client.batchCheck(listOf(AccessCheck("read", RESOURCE)))
                    else -> client.management().users().listAll()
                }
            }
            assertTrue(held.created.await(10, TimeUnit.SECONDS), "$path never replayed")
            signInAsB(client)
            held.release.countDown()

            assertTrue(failureOf(call) is AuthError, "$path ${failureOf(call)}")
            assertEquals(1, server.count(path), path)
            assertEquals(1, server.count(REFRESH), path)
            client.close()
        }
    }

    // ---- contract 9 rules 1 and 2 on the management surface ----

    /** A refresh whose answer carries a different access token than the login's. */
    private fun rotated(): Pair<String, MockResponse> {
        val next = token("a", System.currentTimeMillis() / 1000 + 901)
        return next to MockResponse()
            .addHeader("Set-Cookie", "axiam_access=$next; Path=/")
            .addHeader("Set-Cookie", "axiam_refresh=r-a; Path=$REFRESH")
            .addHeader("X-CSRF-Token", "c-next")
            .setBody(SIGN_IN_BODY)
    }

    @Test
    fun aManagementReadAnswered401IsRefreshedOnceAndReplayedOnce() {
        val client = signedInAsA()
        val (next, refreshed) = rotated()
        server.answerOnce(USERS, MockResponse().setResponseCode(401))
        server.answerOnce(REFRESH, refreshed)

        run { client.management().users().listAll() }

        assertEquals(1, server.count(REFRESH))
        assertEquals(2, server.count(USERS))
        assertEquals("Bearer $next", server.last(USERS).getHeader("Authorization"))
        client.close()
    }

    @Test
    fun aManagementWriteAnswered401IsRefreshedOnceAndReplayedOnceWithTheSameBody() {
        val client = signedInAsA()
        val (next, refreshed) = rotated()
        val path = "$USERS/$RESOURCE"
        server.answerOnce(path, MockResponse().setResponseCode(401))
        server.answerOnce(path, MockResponse().setResponseCode(204))
        server.answerOnce(REFRESH, refreshed)

        run { client.management().users().delete(UUID.fromString(RESOURCE)) }

        assertEquals(1, server.count(REFRESH))
        assertEquals(2, server.count(path))
        val sent = server.requests.filter { it.requestUrl!!.encodedPath == path }
        assertEquals(server.bodies[sent[0]], server.bodies[sent[1]])
        assertEquals("Bearer $next", sent[1].getHeader("Authorization"))
        assertEquals("c-next", sent[1].getHeader("X-CSRF-Token"))
        client.close()
    }

    @Test
    fun aSecondManagement401ReachesTheCaller() {
        val client = signedInAsA()
        repeat(2) { server.answerOnce(USERS, MockResponse().setResponseCode(401)) }

        assertFails<AuthError>("second 401") { run { client.management().users().listAll() } }

        assertEquals(1, server.count(REFRESH))
        assertEquals(2, server.count(USERS))
        client.close()
    }

    @Test
    fun aManagementCallWhoseRefreshFailsGetsTheAuthenticationError() {
        for (status in listOf(401, 500)) {
            server.requests.clear()
            val client = signedInAsA()
            server.answerOnce(USERS, MockResponse().setResponseCode(401))
            server.answerOnce(REFRESH, MockResponse().setResponseCode(status))

            assertFails<AuthError>("refresh $status") { run { client.management().users().listAll() } }

            assertEquals(1, server.count(REFRESH), "$status")
            assertEquals(1, server.count(USERS), "$status")
            client.close()
        }
    }

    @Test
    fun aManagementCallCarryingTheCurrentPasswordIsNotReplayed() {
        val client = signedInAsA()
        val path = "$USERS/$RESOURCE/reset-mfa"
        server.answerOnce(path, MockResponse().setResponseCode(401))

        assertFails<AuthError>("wrong password") {
            run { client.management().users().resetMfa(UUID.fromString(RESOURCE), Sensitive.of(pw)) }
        }

        assertEquals(0, server.count(REFRESH))
        assertEquals(1, server.count(path))
        client.close()
    }

    // ---- row 6 ----

    @Test
    fun row6_aLateLogoutAnswerDoesNotTouchTheNextSession() {
        val answers = listOf(
            MockResponse().setResponseCode(204),
            MockResponse().setResponseCode(204)
                .addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=; Max-Age=0; Path=$REFRESH"),
            MockResponse().setResponseCode(500)
                .addHeader("Set-Cookie", "axiam_access=; Max-Age=0; Path=/")
                .addHeader("X-CSRF-Token", "c-logout"),
            MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE),
        )
        for (answer in answers) {
            server.who = "a"
            val client = builder().retryDisabled().readTimeout(Duration.ofSeconds(5)).build()
            run { client.login("a@example.com", pw) }
            val gate = server.hold(LOGOUT)
            gate.answer = answer
            val logout = bg { client.logout() }
            gate.await()
            assertTrue(server.last(LOGOUT).getHeader("Cookie")!!.contains(server.a))
            assertEquals("c-a", server.last(LOGOUT).getHeader("X-CSRF-Token"))
            signInAsB(client)
            gate.release()

            failureOf(logout)
            assertSignedInAs(client, Kind.PASSWORD, "b")
            client.close()
        }
    }

    // ---- row 7 ----

    @Test
    fun row7_logoutClearsBeforeItSends() {
        val client = signedInAsA()
        val gate = server.hold(LOGOUT)
        val logout = bg { client.logout() }
        gate.await()

        assertNoCredential(client)
        assertRefusedLocally(client)
        gate.release()
        logout.get(10, TimeUnit.SECONDS)
        client.close()
    }

    // ---- row 8 ----

    @Test
    fun row8_aSignInOvertakenByLogoutOrCloseSignsNothingIn() {
        for (kind in Kind.entries) {
            // a logout of the earlier session, and a close of a client with none
            for (close in listOf(false, true)) {
                val which = "$kind close=$close"
                val client = if (close) builder(kind).build() else signedInAsA(kind)
                server.who = "b"
                val gate = server.hold(kind.path)
                val signIn = bg { kind.signIn(client) }
                gate.await()
                if (close) client.close() else run { client.logout() }
                gate.release()

                assertTrue(failureOf(signIn) is AuthError, "$which: ${failureOf(signIn)}")
                assertNoCredential(client)
                client.close()
            }
            // a logout with no session yet still overtakes the sign-in
            val fresh = builder(kind).build()
            val gate = server.hold(kind.path)
            val signIn = bg { kind.signIn(fresh) }
            gate.await()
            runCatching { run { fresh.logout() } }
            gate.release()
            assertTrue(failureOf(signIn) is AuthError, "$kind fresh: ${failureOf(signIn)}")
            assertNoCredential(fresh)
            fresh.close()
        }
    }

    @Test
    fun row8_logoutBetweenTheOpaqueExchangeAndItsPasswordFallback() {
        installFakeOpaque().fail("login_finish")
        val client = signedInAsA(Kind.OPAQUE)
        val logins = server.count(LOGIN)
        server.answerOnce(
            "/api/v1/auth/opaque/login/start",
            MockResponse().setBody(
                "{\"opaque_session\":\"o\",\"ke2\":\"6b6532\",\"ksf\":\"argon2id\",\"mode\":\"optional\"," +
                    "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}",
            ),
        )
        val gate = server.hold("/api/v1/auth/opaque/login/start")
        val signIn = bg { client.loginOpaque("u@example.com", pw.toCharArray()) }
        gate.await()
        run { client.logout() }
        gate.release()

        assertTrue(failureOf(signIn) is AuthError, "${failureOf(signIn)}")
        assertEquals(logins, server.count(LOGIN), "the password was sent after the logout")
        assertNoCredential(client)
        client.close()
    }

    // ---- row 9 ----

    @Test
    fun row9_aSignInAnswerThatCannotBeDecodedLeavesTheSessionWhole() {
        for (kind in Kind.entries) {
            val client = signedInAsA(kind)
            server.answerOnce(kind.path, server.session("b").setBody("<html>"))
            server.who = "b"
            val failed = runCatching { run { kind.signIn(client) } }.isFailure
            // kinds that read nothing from the body may succeed; either way nothing is mixed
            if (failed) assertSignedInAs(client, Kind.PASSWORD, "a") else assertSignedInAs(client, kind, "b")
            assertTrue(failed, "$kind accepted a body it cannot read")
            client.close()
        }
    }

    @Test
    fun row9_anMfaChallengeLeavesTheSessionWhole() {
        val client = signedInAsA()
        server.answerOnce(
            LOGIN,
            server.session("b").setResponseCode(202).setBody("{\"challenge_token\":\"t\",\"available_methods\":[\"totp\"]}"),
        )
        assertTrue(run { client.login("b@example.com", pw) }.mfaRequired)
        assertSignedInAs(client, Kind.PASSWORD, "a")
        client.close()
    }

    @Test
    fun row9_aRefusedSignInIsSentOnceAndRefreshesNothing() {
        val client = signedInAsA()
        val logins = server.count(LOGIN)
        server.answerOnce(LOGIN, MockResponse().setResponseCode(401))
        assertFails<AuthError> { run { client.login("b@example.com", pw) } }
        assertEquals(logins + 1, server.count(LOGIN))
        assertEquals(0, server.count(REFRESH))
        assertSignedInAs(client, Kind.PASSWORD, "a")
        client.close()
    }

    // ---- row 10 ----

    @Test
    fun row10_lateAnswersOfOtherCallsStoreNothing() {
        val calls = mapOf<String, suspend (AxiamClient) -> Any?>(
            USERS to { c -> c.management().users().listAll() },
            "/api/v1/auth/mfa/enroll" to { c -> c.mfaEnroll() },
            "/api/v1/auth/webauthn/register/start" to { c -> c.webauthnRegisterStart() },
            "/api/v1/users/me/federation-links" to { c -> c.listMyProviderLinks() },
            CHECK to { c -> c.can("read", RESOURCE) },
        )
        for ((path, call) in calls) {
            for (logout in listOf(false, true)) {
                val client = signedInAsA()
                val gate = server.hold(path)
                gate.answer = MockResponse()
                    .addHeader("Set-Cookie", "axiam_access=${server.a}; Path=/")
                    .addHeader("Set-Cookie", "axiam_refresh=r-a; Path=$REFRESH")
                    .addHeader("X-CSRF-Token", "c-late")
                    .setBody("{}")
                val old = bg { call(client) }
                // the path may differ from this table's; do not wait for ever
                assertTrue(gate.arrived.await(10, TimeUnit.SECONDS), "$path never arrived: ${server.requests.last().path}")
                if (logout) run { client.logout() } else signInAsB(client)
                gate.release()
                failureOf(old)

                if (logout) assertNoCredential(client) else assertSignedInAs(client, Kind.PASSWORD, "b")
                client.close()
            }
        }
    }

    // ---- a sign-in carries nothing of the session before it (contract 9 rule 10) ----

    @Test
    fun aSignInSendsNothingOfThePreviousSession() {
        val leaks = mutableListOf<String>()
        for (kind in Kind.entries) {
            val client = signedInAsA(kind)
            server.answerOnce(
                "/api/v1/auth/federation/oidc/start",
                MockResponse().addHeader("Set-Cookie", "axiam_fed_bind=bound; HttpOnly; SameSite=Strict; Path=/")
                    .setBody("{\"authorize_url\":\"https://idp.example/\",\"state\":\"s\",\"expires_in_secs\":600}"),
            )
            run { client.ssoStart(SsoStartParams(ORG, "https://app.example/cb")) }
            server.requests.clear()
            signInAsB(client, kind)

            assertEquals(1, server.count(kind.path))
            for (sent in server.requests) { // OPAQUE makes two
                val cookie = sent.getHeader("Cookie").orEmpty()
                if (sent.getHeader("Authorization") != null || sent.getHeader("X-CSRF-Token") != null ||
                    Regex("axiam_(access|refresh|csrf)=").containsMatchIn(cookie)
                ) {
                    leaks += "${kind.name} ${sent.path}"
                }
                if (kind.name.startsWith("SSO")) assertEquals("axiam_fed_bind=bound", cookie, kind.name)
            }
            client.close()
        }
        assertEquals(emptyList<String>(), leaks)
    }

    /** Tests 21 and 23 for the one bearer credential this SDK adopts, the device token. */
    @Test
    fun aDeviceTokenAdoptedAfterAPasswordLoginRidesAloneAndNeverAfterItsEnd() {
        val ends = listOf<suspend (AxiamClient) -> Unit>(
            { it.logout() },
            { it.close() },
            { server.who = "b"; it.login("b@example.com", pw) },
        )
        for (end in ends) {
            val client = signedInAsA(Kind.DEVICE)
            signInAsB(client, Kind.DEVICE)
            run { client.management().users().listAll() }
            val sent = server.last(USERS)
            assertEquals("Bearer device-token", sent.getHeader("Authorization"))
            assertNull(sent.getHeader("Cookie"))
            assertNull(sent.getHeader("X-CSRF-Token"))

            server.requests.clear()
            run { end(client) }
            runCatching { run { client.management().users().listAll() } }
            assertTrue(server.requests.none { it.getHeader("Authorization") == "Bearer device-token" })
            assertEquals(0, server.count(LOGOUT))
        }
    }

    // ---- row 11 ----

    private fun memoised(): AxiamClient {
        server.who = "a"
        val client = builder().retryDisabled().decisionMemoTtl(Duration.ofSeconds(5)).build()
        run { client.login("a@example.com", pw) }
        return client
    }

    @Test
    fun row11_aCheckOfAWhileBSignsInIsNeverBsDecision() {
        for (answerFirst in listOf(true, false)) {
            server.requests.clear()
            val client = memoised()
            val login = server.hold(LOGIN)
            val check = server.hold(CHECK)
            val old = bg { client.can("read", RESOURCE) }
            check.await()
            server.who = "b"
            val signIn = bg { client.login("b@example.com", pw) }
            login.await()
            if (answerFirst) {
                check.release(); failureOf(old); login.release(); signIn.get(10, TimeUnit.SECONDS)
            } else {
                login.release(); signIn.get(10, TimeUnit.SECONDS); check.release(); failureOf(old)
            }
            run { client.can("read", RESOURCE) }
            assertEquals(2, server.count(CHECK), "B was answered from A's decision (answerFirst=$answerFirst)")
            client.close()
        }
    }

    @Test
    fun row11_aRefreshClearsTheMemo() {
        val client = memoised()
        run {
            client.can("read", RESOURCE)
            server.answerOnce(CHECK, MockResponse().setResponseCode(401))
            client.can("write", RESOURCE)
            client.can("read", RESOURCE)
        }
        assertEquals(4, server.count(CHECK))
        client.close()
    }

    // ---- row 12 ----

    private fun page(id: String) = MockResponse().setBody(
        "{\"items\":[{\"id\":\"$id\",\"action\":\"x:$id\",\"description\":\"d\",\"tenant_id\":\"$TENANT\"," +
            "\"created_at\":\"2026-01-01T00:00:00Z\",\"updated_at\":\"2026-01-01T00:00:00Z\"}]," +
            "\"total\":3,\"offset\":0,\"limit\":1}",
    )

    private val manifest = ManagementManifest(
        permissions = listOf(
            ManagementManifest.PermissionSpec("p1", "things:read", "read"),
            ManagementManifest.PermissionSpec("p2", "things:write", "write"),
        ),
    )

    @Test
    fun row12_anOperationOfSeveralRequestsStopsAtASessionChange() {
        val permissions = "/api/v1/permissions"
        val operations = mapOf<String, suspend (AxiamClient) -> Any?>(
            "listAll" to { c -> c.management().permissions().listAll() },
            "plan" to { c -> c.management().manifest().plan(manifest) },
            "apply" to { c -> c.management().manifest().apply(manifest) },
        )
        for ((name, operation) in operations) {
            for (logout in listOf(false, true)) {
                server.requests.clear()
                val client = signedInAsA()
                val gate = server.hold(permissions)
                gate.answer = page(RESOURCE)
                val running = bg { operation(client) }
                gate.await()
                if (logout) run { client.logout() } else signInAsB(client)
                gate.release()

                assertTrue(failureOf(running) is AuthError, "$name logout=$logout ${failureOf(running)}")
                assertEquals(1, server.count(permissions), "$name logout=$logout")
                client.close()
            }
        }
    }

    @Test
    fun row12_anApplyStopsBeforeItsNextWrite() {
        val permissions = "/api/v1/permissions"
        val client = signedInAsA()
        val empty = MockResponse().setBody("{\"items\":[],\"total\":0,\"offset\":0,\"limit\":1}")
        server.answerOnce(permissions, empty)
        val read = server.hold(permissions) // the listing
        read.answer = empty
        val first = bg { client.management().manifest().apply(manifest) }
        read.await()
        val write = server.hold(permissions)
        write.answer = MockResponse().setResponseCode(201).setBody(
            "{\"id\":\"$RESOURCE\",\"action\":\"things:read\",\"description\":\"read\",\"tenant_id\":\"$TENANT\"," +
                "\"created_at\":\"2026-01-01T00:00:00Z\",\"updated_at\":\"2026-01-01T00:00:00Z\"}",
        )
        read.release()
        write.await()
        signInAsB(client)
        write.release()
        failureOf(first)

        assertEquals(1, server.requests.count { it.method == "POST" && it.requestUrl!!.encodedPath == permissions }, "the apply went on as B")
        client.close()
    }

    // ---- row 13 ----

    private fun awaitExpiry(vararg clients: AxiamClient) {
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10)
        for (client in clients) {
            while (session(client).cachedAccessToken() != null) {
                assertTrue(System.nanoTime() < deadline, "the access cookie never expired")
                Thread.sleep(100)
            }
        }
    }

    private fun signedInPerKind(): Map<Kind, AxiamClient> {
        server.accessMaxAge = "; Max-Age=3"
        val clients = Kind.entries.filter { it != Kind.DEVICE }.associateWith { kind ->
            server.who = "a"
            builder(kind).build().also { run { kind.signIn(it) } }
        }
        server.accessMaxAge = ""
        awaitExpiry(*clients.values.toTypedArray())
        return clients
    }

    @Test
    fun row13_everySignInKindCanRefreshOnceItsAccessCookieHasExpired() {
        // the builder names the organization by slug only; a device token holds no refresh credential
        for ((kind, client) in signedInPerKind()) {
            server.requests.clear()
            server.answerOnce(CHECK, MockResponse().setResponseCode(401))
            assertTrue(run { client.can("read", RESOURCE) }, "$kind")
            val body = server.bodies[server.last(REFRESH)]!!
            assertTrue(body.contains(TENANT) && body.contains(ORG), "$kind")
            client.close()
        }
    }

    @Test
    fun row13_aManagementCallIsStillSentOnceTheAccessCookieHasExpired() {
        server.accessMaxAge = "; Max-Age=2"
        val client = signedInAsA()
        server.accessMaxAge = ""
        awaitExpiry(client)
        // no refresh by hand: the call itself must get there (contract 9 rule 1)
        server.answerOnce(USERS, MockResponse().setResponseCode(401))
        run { client.management().users().listAll() }
        assertEquals(1, server.count(REFRESH))
        assertEquals(2, server.count(USERS))
        client.close()
    }

    // ---- row 14 ----

    @Test
    fun row14_aBodyThatNeverEndsIsCutOffByATotalDeadline() {
        // The timeouts cover the preparing sign-in too, so they are ones a loaded machine does not reach.
        fun impatient(kind: Kind) = builder(kind).connectTimeout(Duration.ofSeconds(2))
            .readTimeout(Duration.ofSeconds(2)).writeTimeout(Duration.ofSeconds(2)).build()
        fun trickle(response: MockResponse) = response.throttleBody(1, 200, TimeUnit.MILLISECONDS)

        for (kind in Kind.entries) {
            val client = impatient(kind)
            val body = if (kind == Kind.DEVICE) MockResponse().setBody(SIGN_IN_BODY) else server.session("a")
            server.answerOnce(kind.path, trickle(body))
            val failure = failureOf(bg { kind.signIn(client) })
            assertTrue(failure != null, "$kind read a body that never ends")
            client.close()
        }
        val client = impatient(Kind.PASSWORD)
        server.who = "a"
        run { client.login("a@example.com", pw) }
        server.answerOnce(REFRESH, trickle(server.session("a")))
        bg { client.refresh() }.handle { _, _ -> }.get(20, TimeUnit.SECONDS)
        server.answerOnce(LOGOUT, trickle(MockResponse().setBody("x".repeat(200))))
        bg { client.logout() }.handle { _, _ -> }.get(20, TimeUnit.SECONDS)
        assertNoCredential(client)
        client.close()
    }

    // ---- row 15 (and section 9 rule 8's cancelled caller) ----

    @Test
    fun row15_aCancelledRefreshCallerDoesNotDecideTheOutcomeForTheOthers() {
        for (variant in 0 until 4) {
            val cancelTheLeader = variant % 2 == 0
            val beforeSend = variant >= 2
            server.requests.clear()
            val held = HeldSend()
            val client = signedInAsA(held = held, atNetwork = true)
            val gate = if (beforeSend) null else server.hold(REFRESH)
            if (beforeSend) held.path.set(REFRESH)
            runBlocking {
                val leader = launch(Dispatchers.IO) { client.refresh() }
                if (beforeSend) assertTrue(held.created.await(10, TimeUnit.SECONDS)) else gate!!.await()
                var waiterFailure: Throwable? = null
                var waiterSucceeded = false
                val waiter = launch(Dispatchers.IO) {
                    try {
                        client.refresh()
                        waiterSucceeded = true
                    } catch (e: CancellationException) {
                        throw e
                    } catch (e: Throwable) {
                        waiterFailure = e
                    }
                }
                delay(200)
                (if (cancelTheLeader) leader else waiter).cancel()
                if (beforeSend) held.release.countDown() else gate!!.release()
                leader.join()
                waiter.join()
                assertNull(waiterFailure, "the others failed (variant $variant)")
                // a waiter handed the leader's CancellationException would end silently
                if (cancelTheLeader) assertTrue(waiterSucceeded, "the waiter got no outcome (variant $variant)")
                assertEquals(1, server.count(REFRESH), "variant $variant")
                client.refresh()
            }
            assertEquals(2, server.count(REFRESH), "variant $variant")
            client.close()
        }
    }

    @Test
    fun row15_aCancelledSignInOrLogoutLeavesOneSessionOrNone() {
        val client = signedInAsA()
        for (logout in listOf(false, true)) {
            server.who = "b"
            val gate = server.hold(if (logout) LOGOUT else LOGIN)
            runBlocking {
                val call = launch(Dispatchers.IO) { if (logout) client.logout() else client.login("b@example.com", pw) }
                gate.await()
                call.cancel()
                gate.release()
                call.join()
            }
            if (logout) assertNoCredential(client) else assertSignedInAs(client, Kind.PASSWORD, "a")
        }
        client.close()
    }

    // ---- row 16 ----

    @Test
    fun row16_aSettledResultIsNotReused() {
        val client = signedInAsA()
        server.answerOnce(REFRESH, MockResponse().setResponseCode(401))
        assertFails<AuthError> { run { client.refresh() } }
        run { client.refresh() }
        assertEquals(2, server.count(REFRESH), "a later call reused the refused refresh")

        val gate = server.hold(REFRESH)
        val old = bg { client.refresh() }
        gate.await()
        signInAsB(client)
        gate.release()
        assertTrue(failureOf(old) is AuthError)
        run { client.refresh() }
        assertEquals(4, server.count(REFRESH))
        assertTrue(server.last(REFRESH).getHeader("Cookie")!!.contains("axiam_refresh=r-b"))
        client.close()
    }

    @Test
    fun row16_aSettledRefreshStillAwaitingItsSlotIsNotJoined() {
        val guard = RefreshGuard()
        val calls = AtomicInteger()
        val refresh: suspend () -> TokenPair = { TokenPair("new-${calls.incrementAndGet()}", "r", 0) }
        guard.afterPublishHook = {
            guard.afterPublishHook = null
            runBlocking { guard.refreshIfNeeded("refused-token", refresh) }
        }
        run { guard.refreshIfNeeded("old", refresh) }
        val deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(5)
        while (calls.get() < 2 && System.nanoTime() < deadline) Thread.sleep(20)
        assertEquals(2, calls.get(), "an explicit refresh was answered with the settled result")
    }

    // ---- row 17 ----

    private fun renewed(access: String) = MockResponse()
        .addHeader("Set-Cookie", "axiam_access=$access; Path=/")
        .addHeader("Set-Cookie", "axiam_refresh=r-a2; Path=$REFRESH")
        .addHeader("X-CSRF-Token", "c-a2")

    private fun assertLoggedOutWith(access: String, csrf: String) {
        val logout = server.last(LOGOUT)
        assertEquals("Bearer $access", logout.getHeader("Authorization"))
        assertTrue(logout.getHeader("Cookie")!!.contains("axiam_access=$access"), logout.getHeader("Cookie"))
        assertEquals(csrf, logout.getHeader("X-CSRF-Token"))
    }

    private fun sessionCalls() = server.requests.map { it.requestUrl!!.encodedPath }.filter { it == REFRESH || it == LOGOUT }

    private fun signedInWithAnExpiredCookie(): AxiamClient {
        server.accessMaxAge = "; Max-Age=2"
        val client = signedInAsA()
        server.accessMaxAge = ""
        awaitExpiry(client)
        return client
    }

    private fun assertNothingHeld(client: AxiamClient) {
        assertNoCredential(client)
        assertRefusedLocally(client)
    }

    @Test
    fun row17_everySignInKindEndsTheServerSessionOnceItsAccessCookieHasExpired() {
        for ((kind, client) in signedInPerKind()) {
            server.requests.clear()
            val fresh = token("a2-$kind")
            server.answerOnce(REFRESH, renewed(fresh))
            run { client.logout() }

            assertEquals(listOf(REFRESH, LOGOUT), sessionCalls(), "$kind")
            val refresh = server.last(REFRESH)
            assertTrue(refresh.getHeader("Cookie")!!.contains("axiam_refresh=r-a"), refresh.getHeader("Cookie"))
            assertEquals("c-a", refresh.getHeader("X-CSRF-Token"))
            assertTrue(server.bodies[refresh]!!.let { it.contains(TENANT) && it.contains(ORG) })
            assertLoggedOutWith(fresh, "c-a2")
            assertNothingHeld(client)
            client.close()
        }
    }

    @Test
    fun row17_anExpiredTokenWhoseCookieRemainsIsRefreshedFirst() {
        val stale = token("a", exp = 1)
        server.answerOnce(
            LOGIN,
            server.session("a").setHeader("Set-Cookie", "axiam_access=$stale; Path=/")
                .addHeader("Set-Cookie", "axiam_refresh=r-a; Path=$REFRESH"),
        )
        val client = signedInAsA()
        val fresh = token("a2")
        server.answerOnce(REFRESH, renewed(fresh))
        run { client.logout() }
        assertEquals(listOf(REFRESH, LOGOUT), sessionCalls())
        assertLoggedOutWith(fresh, "c-a2")
        client.close()
    }

    /** A refused refresh does not prove that the session is over (contract 1.75). */
    @Test
    fun row17_aRefusedRefreshIsReportedAndNoLogoutIsSent() {
        val client = signedInWithAnExpiredCookie()
        server.answerOnce(REFRESH, MockResponse().setResponseCode(401))
        assertFails<AuthError> { run { client.logout() } }
        assertEquals(listOf(REFRESH), sessionCalls())
        assertNothingHeld(client)
        client.close()
    }

    @Test
    fun row17_onlyA204IsASuccess() {
        for (status in listOf(200, 202, 302)) {
            val client = signedInAsA()
            server.requests.clear()
            server.answerOnce(LOGOUT, MockResponse().setResponseCode(status))
            assertFails<NetworkError>("$status") { run { client.logout() } }
            assertEquals(listOf(LOGOUT), sessionCalls(), "$status")
            assertNothingHeld(client)
            client.close()
        }
    }

    @Test
    fun row17_aRunningRefreshThatFailsAndThenA401OfTheLogoutIsReported() {
        for (status in listOf(401, 500)) {
            val client = signedInAsA()
            server.requests.clear()
            server.answerOnce(LOGOUT, MockResponse().setResponseCode(401))
            val gate = server.hold(REFRESH)
            gate.answer = MockResponse().setResponseCode(status)
            val refresh = bg { client.refresh() }
            gate.await()
            val logout = bg { client.logout() }
            Thread.sleep(200)
            gate.release()

            assertTrue(failureOf(logout) is AuthError, "$status")
            failureOf(refresh)
            assertEquals(1, server.count(REFRESH), "$status")
            assertEquals(1, server.count(LOGOUT), "$status")
            assertNothingHeld(client)
            client.close()
        }
    }

    @Test
    fun row17_aRefreshThatFailsOtherwiseIsReported() {
        for (failure in listOf(MockResponse().setResponseCode(500), MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))) {
            val client = signedInWithAnExpiredCookie()
            server.requests.clear()
            server.answerOnce(REFRESH, failure)
            assertFails<RuntimeException> { run { client.logout() } }
            assertTrue(server.count(REFRESH) > 0, "the refresh was never attempted")
            assertEquals(0, server.count(LOGOUT))
            assertNothingHeld(client)
            client.close()
        }
    }

    @Test
    fun row17_aLogoutAnswered401IsRefreshedAndSentOnceMore() {
        val refused = MockResponse().setResponseCode(401)
        var client = signedInAsA()
        val fresh = token("a2")
        server.answerOnce(LOGOUT, refused)
        server.answerOnce(REFRESH, renewed(fresh))
        run { client.logout() }
        assertEquals(listOf(LOGOUT, REFRESH, LOGOUT), sessionCalls())
        assertLoggedOutWith(fresh, "c-a2")
        assertNothingHeld(client)
        client.close()

        client = signedInAsA()
        server.requests.clear()
        server.answerOnce(LOGOUT, refused)
        server.answerOnce(LOGOUT, refused)
        assertFails<AuthError> { run { client.logout() } }
        assertEquals(listOf(LOGOUT, REFRESH, LOGOUT), sessionCalls())
        client.close()

        client = signedInAsA()
        server.requests.clear()
        server.answerOnce(LOGOUT, refused)
        server.answerOnce(REFRESH, refused)
        assertFails<AuthError> { run { client.logout() } }
        assertEquals(listOf(LOGOUT, REFRESH), sessionCalls())
        assertNothingHeld(client)
        client.close()
    }

    @Test
    fun row17_logoutWaitsForARefreshInFlightAndUsesItsResult() {
        for (expired in listOf(false, true)) {
            for (status in listOf(200, 401, 500)) {
                val which = "expired=$expired refresh answered $status"
                val client = if (expired) signedInWithAnExpiredCookie() else signedInAsA()
                server.requests.clear()
                val gate = server.hold(REFRESH)
                val fresh = token("a2")
                gate.answer = if (status == 200) renewed(fresh) else MockResponse().setResponseCode(status)
                val refresh = bg { client.refresh() }
                gate.await()
                val logout = bg { client.logout() }
                Thread.sleep(200) // time in which a logout that does not wait would send
                gate.release()
                val failure = failureOf(logout)

                assertEquals(1, server.count(REFRESH), which)
                assertTrue(failureOf(refresh) is AuthError, "$which ${failureOf(refresh)}")
                when {
                    status == 200 -> {
                        assertNull(failure, which)
                        assertLoggedOutWith(fresh, "c-a2")
                    }
                    expired -> {
                        assertTrue(if (status == 401) failure is AuthError else failure is NetworkError, which)
                        assertEquals(0, server.count(LOGOUT), which)
                    }
                    else -> {
                        assertNull(failure, which)
                        assertLoggedOutWith(server.a, "c-a")
                    }
                }
                assertNothingHeld(client)
                client.close()
            }
        }
    }

    /** §9 rule 9: after a running refresh that fails, the logout goes once with the token held. */
    @Test
    fun row17_aRunningRefreshThatFailsLeavesTheHeldTokenToTheLogout() {
        for (status in listOf(401, 500)) {
            val stale = token("a", exp = 1)
            server.answerOnce(
                LOGIN,
                server.session("a").setHeader("Set-Cookie", "axiam_access=$stale; Path=/")
                    .addHeader("Set-Cookie", "axiam_refresh=r-a; Path=$REFRESH"),
            )
            val client = signedInAsA()
            server.requests.clear()
            val gate = server.hold(REFRESH)
            gate.answer = MockResponse().setResponseCode(status)
            val refresh = bg { client.refresh() }
            gate.await()
            val logout = bg { client.logout() }
            Thread.sleep(200)
            gate.release()

            assertNull(failureOf(logout), "$status")
            failureOf(refresh)
            assertEquals(listOf(REFRESH, LOGOUT), sessionCalls(), "$status")
            assertLoggedOutWith(stale, "c-a")
            client.close()
        }
    }

    @Test
    fun row17_theRefreshAheadOfALogoutCommitsNothing() {
        val client = signedInWithAnExpiredCookie()
        val gate = server.hold(REFRESH)
        val fresh = token("a2")
        gate.answer = renewed(fresh)
        val logout = bg { client.logout() }
        gate.await()
        signInAsB(client)
        gate.release()
        logout.get(10, TimeUnit.SECONDS)
        assertLoggedOutWith(fresh, "c-a2")
        assertSignedInAs(client, Kind.PASSWORD, "b")
        client.close()
    }

    @Test
    fun row17_theRefreshAndTheLogoutAreNeverResentByTheTransport() {
        // a single-use refresh token sent twice reads as theft at the server
        for (path in listOf(REFRESH, LOGOUT)) {
            val client = signedInAsA()
            run { client.can("read", RESOURCE) } // leaves a pooled connection
            server.requests.clear()
            server.answerOnce(path, MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST))
            assertFails<NetworkError>(path) { run { if (path == REFRESH) client.refresh() else client.logout() } }
            assertEquals(1, server.count(path), path)
            client.close()
        }
    }

    // ---- row 18 ----

    @Test
    fun row18_aClosedClientStopsItsPollingLoops() {
        val origin = http.url("/").toString().trimEnd('/')
        val discovery = OidcTestKit.discoveryJson(origin).trimEnd().removeSuffix("}").trimEnd() +
            ",\n  \"backchannel_authentication_endpoint\": \"$origin/oauth2/bc-authorize\"\n}"
        for (flow in listOf("device", "ciba")) {
            server.requests.clear()
            val client = builder().oidcClientId(OidcTestKit.CLIENT_ID).oidcClientSecret(Redaction.randomHex()).build()
            server.answerOnce("/.well-known/openid-configuration", MockResponse().setBody(discovery))
            server.answerOnce(
                "/oauth2/device_authorization",
                MockResponse().setBody(
                    "{\"device_code\":\"d\",\"user_code\":\"u\",\"verification_uri\":\"$origin/v\"," +
                        "\"expires_in\":600,\"interval\":1}",
                ),
            )
            server.answerOnce("/oauth2/token", MockResponse().setResponseCode(400).setBody("{\"error\":\"access_denied\"}"))
            val clock = object : CibaClock {
                override fun now(): Instant = Instant.now()

                override suspend fun sleep(duration: Duration) = client.close()
            }
            assertFails<NetworkError>(flow) {
                run {
                    val configuration = client.oidcDiscover()
                    if (flow == "device") {
                        val params = DeviceLoginParams(tenantId = TENANT, configuration = configuration, onUserCode = {})
                        params.clock = clock
                        client.deviceLogin(params)
                    } else {
                        client.cibaAwait(
                            CibaInitiateResponse(Sensitive.of("a"), 600, 1, Instant.now()),
                            CibaAwaitParams(tenantId = TENANT, configuration = configuration, clock = clock),
                        )
                    }
                }
            }
            assertEquals(0, server.count("/oauth2/token"), "$flow polled after close()")
        }
    }

    @Test
    fun row18_aWaitingRetryIsAbandonedOnceTheSessionChanges() {
        val failures = listOf(
            MockResponse().setResponseCode(429),
            MockResponse().setResponseCode(503),
            MockResponse().setSocketPolicy(SocketPolicy.DISCONNECT_AFTER_REQUEST),
        )
        for (path in listOf(CHECK, USERS)) {
            for ((index, failure) in failures.withIndex()) {
                for (change in listOf("login", "logout", "close")) {
                    val which = "$path failure $index then $change"
                    server.who = "a"
                    server.requests.clear()
                    val self = AtomicReference<AxiamClient>()
                    val armed = AtomicBoolean(true)
                    // the change runs from the hook, which fires after the failure, before the wait
                    val client = builder()
                        .httpClient(OkHttpClient.Builder().retryOnConnectionFailure(false).build())
                        .telemetryHook { event ->
                            if (event is TelemetryEvent.Retry && armed.getAndSet(false)) {
                                bg {
                                    when (change) {
                                        "login" -> {
                                            server.who = "b"
                                            self.get().login("b@example.com", pw)
                                        }
                                        "logout" -> self.get().logout()
                                        else -> self.get().close()
                                    }
                                }.get(10, TimeUnit.SECONDS)
                            }
                        }
                        .build()
                    self.set(client)
                    run { client.login("a@example.com", pw) }
                    server.answerOnce(path, failure)

                    assertFails<AuthError>(which) {
                        run { if (path == CHECK) client.can("read", RESOURCE) else client.management().users().listAll() }
                    }
                    assertFalse(armed.get(), "$which: no retry was waiting")
                    assertEquals(1, server.count(path), which)
                    client.close()
                }
            }
        }
    }

    // ---- row 24 (contract 1.77) ----

    @Test
    fun row24_logoutNamesTheSessionThatIsCurrentWhenItIsCalled() = eachOf(Kind.entries, listOf(true, false)) { kind, first ->
        val which = "$kind, A's refresh answered ${if (first) "first" else "after the logout"}"
        val client = signedInAsA(kind)
        server.requests.clear()
        val gate = server.hold(REFRESH)
        val refreshOfA = bg { client.refresh() }
        gate.await()
        signInAsB(client, kind)

        val logout = bg { client.logout() }
        if (first) {
            // until the logout has taken what it logs out with
            while (session(client).run { cachedAccessToken() ?: deviceToken() } != null) Thread.onSpinWait()
            gate.release()
        }
        logout.get(5, TimeUnit.SECONDS)
        gate.release()

        assertTrue(failureOf(refreshOfA) is AuthError, which)
        assertEquals(1, server.count(REFRESH), which)
        // a device token names no session to end
        assertEquals(if (kind == Kind.DEVICE) 0 else 1, server.count(LOGOUT), which)
        if (kind != Kind.DEVICE) {
            val sent = server.last(LOGOUT)
            assertEquals("Bearer ${server.b}", sent.getHeader("Authorization"), which)
            assertEquals("axiam_access=${server.b}", sent.getHeader("Cookie"), which)
            assertEquals("c-b", sent.getHeader("X-CSRF-Token"), which)
            assertEquals("{\"session_id\":\"j-b\"}", server.bodies[sent], which)
        }
        assertNoCredential(client)
        client.close()
    }

    /** Runs [case] for every pair, and reports every one that fails. */
    private fun <A, B> eachOf(first: Iterable<A>, second: Iterable<B>, case: (A, B) -> Unit) =
        assertAll(first.flatMap { a -> second.map { b -> Executable { case(a, b) } } })

    // ---- row 25 (contract 1.77) ----
    // The two halves of a WebAuthn or an SSO sign-in are calls of the application; each finish is a
    // sign-in of its own that starts when it is called (§9 rule 10).

    /** A `login/start` answer whose exchange goes on to the password when it does not open. */
    private fun optionalOpaqueStart() = MockResponse().setBody(
        "{\"opaque_session\":\"o\",\"ke2\":\"6b6532\",\"ksf\":\"argon2id\",\"mode\":\"optional\"," +
            "\"memory_kib\":19456,\"iterations\":2,\"parallelism\":1}",
    )

    @Test
    fun row25_anOvertakenSignInSendsNothingMore() = eachOf(
        listOf("opaque", "fallback", "device grant"),
        listOf("logout", "close", "login"),
    ) { signIn, change ->
        val which = "$signIn then $change"
        val library = installFakeOpaque()
        val client = builder().retryDisabled().oidcClientId("c").build()
        server.who = "a"
        run { client.login("a@example.com", pw) }
        val gate = server.hold(if (signIn == "device grant") DISCOVERY else OPAQUE_START)
        if (signIn == "device grant") {
            gate.answer = MockResponse().setBody(OidcTestKit.discoveryJson(http.url("/").toString().trimEnd('/')))
        } else if (signIn == "fallback") {
            library.fail("login_finish")
            gate.answer = optionalOpaqueStart()
        }
        val running = bg {
            if (signIn == "device grant") {
                client.deviceLogin(DeviceLoginParams(tenantId = TENANT, onUserCode = {}))
            } else {
                client.loginOpaque("a@example.com", pw.toCharArray())
            }
        }
        gate.await()
        when (change) {
            "logout" -> run { client.logout() }
            "close" -> client.close()
            else -> signInAsB(client)
        }
        server.requests.clear()
        gate.release()

        assertTrue(failureOf(running) is AuthError, "$which: ${failureOf(running)}")
        assertEquals(emptyList<String>(), server.requests.map { it.path }, which)
        if (change == "login") assertSignedInAs(client, Kind.PASSWORD, "b") else assertNoCredential(client)
        client.close()
    }

    /** The password fallback is the sign-in `loginOpaque` started, not a later one. */
    @Test
    fun row25_theOpaquePasswordFallbackKeepsItsPlaceInTheOrder() {
        installFakeOpaque().fail("login_finish")
        val client = signedInAsA()
        val start = server.hold(OPAQUE_START).apply { answer = optionalOpaqueStart() }
        val newerLogin = server.hold(LOGIN).apply { answer = server.session("b") }
        val fallback = server.hold(LOGIN).apply { answer = server.session("a") }
        val older = bg { client.loginOpaque("a@example.com", pw.toCharArray()) }
        start.await()
        val newer = bg { client.login("b@example.com", pw) }
        newerLogin.await()
        start.release()
        fallback.await()
        newerLogin.release()
        newer.get(10, TimeUnit.SECONDS)
        fallback.release()

        assertTrue(failureOf(older) is AuthError, "${failureOf(older)}")
        assertSignedInAs(client, Kind.PASSWORD, "b")
        client.close()
    }

    @Test
    fun row25_aClosedClientSendsNoSignIn() {
        val grants = listOf<Pair<String, suspend (AxiamClient) -> Unit>>(
            "client credentials" to { it.loginClientCredentials(LoginClientCredentialsParams(tenantId = TENANT)) },
            "native sign-in" to {
                it.loginWithProviderIdToken(
                    ProviderIdTokenLoginParams("google", Sensitive.of("t"), Sensitive.of("n"), tenantId = TENANT),
                )
            },
            "device grant" to { it.deviceLogin(DeviceLoginParams(tenantId = TENANT, onUserCode = {})) },
            "ciba" to { it.cibaAwait(CibaInitiateResponse(Sensitive.of("a"), 600, 1, Instant.now())) },
        )
        val kinds = Kind.entries.map { it.name to it.signIn }
        eachOf(kinds + grants, listOf(Unit)) { (name, signIn), _ ->
            val client = builder(Kind.entries.firstOrNull { it.name == name } ?: Kind.PASSWORD)
                .oidcClientId("c").oidcClientSecret(Redaction.randomHex()).build()
            client.close()
            server.requests.clear()

            val error = failureOf(bg { signIn(client) })

            assertEquals(emptyList<String>(), server.requests.map { it.path }, name)
            assertTrue(error is NetworkError, "$name: $error")
            assertNoCredential(client)
        }
    }

    /** §18.1 rule 4, for the OIDC, SSO and UMA calls that sign nobody in. */
    @Test
    fun row25_aClosedClientSendsNoOtherRequest() {
        val token = Sensitive.of("t")
        val calls = mapOf<String, suspend (AxiamClient) -> Unit>(
            "oidcDiscover" to { it.oidcDiscover() },
            "introspect" to { it.introspect(io.axiam.sdk.oidc.IntrospectParams(token, tenantId = TENANT)) },
            "revoke" to { it.revoke(io.axiam.sdk.oidc.RevokeParams(token, tenantId = TENANT)) },
            "ssoStart" to { it.ssoStart(io.axiam.sdk.oidc.SsoStartParams(TENANT, "https://app.example.com/cb")) },
            "ssoStartOauth2" to {
                it.ssoStartOauth2(io.axiam.sdk.oidc.SsoStartOauth2Params(TENANT, "https://app.example.com/cb"))
            },
            "ssoProviders" to { it.ssoProviders() },
            "deviceAuthorize" to { it.deviceAuthorize(io.axiam.sdk.oidc.DeviceAuthorizeParams(tenantId = TENANT)) },
            "tokenExchange" to {
                it.tokenExchange(
                    io.axiam.sdk.oidc.TokenExchangeParams(
                        token, "urn:ietf:params:oauth:token-type:access_token", tenantId = TENANT,
                    ),
                )
            },
            "umaListResources" to { it.umaListResources(token) },
            "umaReadResource" to { it.umaReadResource(token, TENANT) },
            "umaDeleteResource" to { it.umaDeleteResource(token, TENANT) },
            "umaRequestTicket" to { it.umaRequestTicket(token, emptyList()) },
            "logoutUrl" to { it.logoutUrl(io.axiam.sdk.oidc.LogoutUrlParams(token)) },
            "verifyLogoutToken" to { it.verifyLogoutToken("a.b.c") },
        )
        val client = builder().oidcClientId("c").oidcClientSecret(Redaction.randomHex()).build()
        client.close()
        for ((name, call) in calls) {
            server.requests.clear()
            val error = failureOf(bg { call(client) })

            assertEquals(emptyList<String>(), server.requests.map { it.path }, name)
            assertTrue(error is NetworkError && error.message!!.contains("client is closed"), "$name: $error")
        }
    }
}
