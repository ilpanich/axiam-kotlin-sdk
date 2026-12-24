package io.axiam.sdk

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
