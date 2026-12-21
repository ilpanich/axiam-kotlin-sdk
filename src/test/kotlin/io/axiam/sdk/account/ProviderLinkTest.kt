package io.axiam.sdk.account

import io.axiam.sdk.AxiamClient
import io.axiam.sdk.Redaction
import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.AuthzError
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.internal.SessionState
import io.axiam.sdk.management.ManagementTestBase
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.OkHttpClient
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.io.PrintStream
import java.io.PrintWriter
import java.io.StringWriter
import java.net.CookieManager
import java.util.UUID
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger

/**
 * CONTRACT.md §38 (contract 1.74) — linking a sign-in provider to the signed-in account:
 * the four browser operations (row 1) and the native ID-token link (row 3), with the five
 * tests §38.5 requires. Row 2 (`users.invite_provider_link`) is covered by the generated
 * §27.9 surface test.
 *
 * Every fixture secret — password, invitation token, ID token, nonce, code — is generated at
 * run time ([Redaction.randomHex]); none appears in this file as a literal.
 */
class ProviderLinkTest : ManagementTestBase() {

    private val base = "/api/v1/users/me/federation-links"
    private val configId: UUID = UUID.fromString("66666666-6666-4666-8666-666666666666")
    private val linkId: UUID = UUID.fromString("77777777-7777-4777-8777-777777777777")

    private val password = Redaction.randomHex()
    private val invitation = Redaction.randomHex()
    private val idToken = Redaction.randomHex()
    private val nonce = Redaction.randomHex()
    private val code = Redaction.randomHex()

    private fun link(external: String = "a…1234", email: String? = null) =
        """{"id":"$linkId","federation_config_id":"$configId","provider_name":"Google",""" +
            """"provider_kind":"google","external_account":"$external",""" +
            (if (email != null) """"external_email":"$email",""" else "") +
            """"created_at":"2026-12-21T00:00:00Z"}"""

    private fun result(alreadyLinked: Boolean) = """{"link":${link()},"already_linked":$alreadyLinked}"""

    private val startBody =
        """{"authorize_url":"https://accounts.example.test/auth?state=st-1","state":"st-1","expires_in_secs":600}"""

    // ---- §38.5 test 1: link_request_shapes -----------------------------

    @Test
    fun `link_request_shapes`() = runBlocking {
        val list = mount("GET", base, 200, """{"links":[],"providers":[]}""")
        val start = mount("POST", "$base/start", 200, startBody)
        val complete = mount("POST", "$base/complete", 200, result(false))
        val unlink = mount("DELETE", "$base/$linkId", 204, "")
        val native = mount("POST", "$base/native", 200, result(false))

        client.listMyProviderLinks()
        assertEquals("GET", list.last().method)
        assertEquals("", list.last().body)

        client.startProviderLink(configId, "https://console.example.test/link-cb", Sensitive.of(password))
        assertEquals(3, start.last().keys().size)
        assertTrue("current_password" in start.last().keys())
        assertTrue("federation_config_id" in start.last().keys())
        assertTrue("redirect_uri" in start.last().keys())
        assertEquals(configId.toString(), start.last().json()["federation_config_id"]!!.jsonPrimitive.content)
        assertEquals(
            "https://console.example.test/link-cb",
            start.last().json()["redirect_uri"]!!.jsonPrimitive.content,
            "redirect_uri is passed verbatim",
        )

        client.startProviderLink(configId, "https://console.example.test/x", Sensitive.of(password), Sensitive.of(invitation))
        assertEquals(4, start.last().keys().size)
        assertTrue("current_password" in start.last().keys())
        assertTrue("federation_config_id" in start.last().keys())
        assertTrue("invitation_token" in start.last().keys())
        assertTrue("redirect_uri" in start.last().keys())
        assertEquals(invitation, start.last().json()["invitation_token"]!!.jsonPrimitive.content)
        assertEquals(password, start.last().json()["current_password"]!!.jsonPrimitive.content)

        client.completeProviderLink("st-1", Sensitive.of(code))
        assertEquals(2, complete.last().keys().size)
        assertTrue("code" in complete.last().keys())
        assertTrue("state" in complete.last().keys())
        assertEquals(code, complete.last().json()["code"]!!.jsonPrimitive.content)

        client.unlinkProvider(linkId, Sensitive.of(password))
        assertEquals("DELETE", unlink.last().method)
        assertEquals(1, unlink.last().keys().size)
        assertTrue("current_password" in unlink.last().keys())
        assertTrue(unlink.last().headers["Content-Type"]!!.startsWith("application/json"))

        client.linkProviderIdToken("google-mobile", Sensitive.of(idToken), Sensitive.of(nonce), Sensitive.of(password))
        assertEquals(4, native.last().keys().size)
        assertTrue("current_password" in native.last().keys())
        assertTrue("id_token" in native.last().keys())
        assertTrue("nonce" in native.last().keys())
        assertTrue("provider" in native.last().keys())
        assertEquals("google-mobile", native.last().json()["provider"]!!.jsonPrimitive.content)
        assertEquals(idToken, native.last().json()["id_token"]!!.jsonPrimitive.content)
        assertEquals(nonce, native.last().json()["nonce"]!!.jsonPrimitive.content, "the RAW nonce is sent")

        // The §37.4 pair: its raw half is sent, never the hash.
        val pair = client.nativeNonce()
        client.linkProviderIdToken(configId.toString(), Sensitive.of(idToken), pair, Sensitive.of(password))
        assertEquals(pair.raw.expose(), native.last().json()["nonce"]!!.jsonPrimitive.content)
        assertEquals(configId.toString(), native.last().json()["provider"]!!.jsonPrimitive.content)

        // Every one carried the console session.
        for (r in listOf(list, start, complete, unlink, native)) {
            assertTrue(r.last().headers["Authorization"]!!.startsWith("Bearer "))
        }
        assertTrue(unmatched().isEmpty())
    }

    // ---- §38.5 test 2: link_start_and_complete_share_cookie_jar --------

    @Test
    fun `link_start_and_complete_share_cookie_jar`() = runBlocking {
        val binding = Redaction.randomHex()
        mount(
            "POST", "$base/start", 200, startBody,
            listOf("Set-Cookie" to "__Host-axiam_fed_bind=$binding; Path=/; HttpOnly; SameSite=Lax"),
        )
        val complete = mount("POST", "$base/complete", 200, result(false))

        val started = client.startProviderLink(configId, "https://console.example.test/cb", Sensitive.of(password))
        client.completeProviderLink(started.state, Sensitive.of(code))

        val cookie = complete.last().headers["Cookie"].orEmpty()
        assertTrue(cookie.contains("__Host-axiam_fed_bind=$binding"), "the start's binding cookie reaches the completion")
        assertEquals("st-1", complete.last().json()["state"]!!.jsonPrimitive.content)

        // A second client — a second jar — does not present it.
        AxiamClient.builder(server.url("/").toString(), TENANT_SLUG).build().use { other ->
            login(other)
            other.completeProviderLink("st-1", Sensitive.of(code))
        }
        assertFalse(complete.last().headers["Cookie"].orEmpty().contains("axiam_fed_bind"))
    }

    // ---- §38.5 test 3: link_result_decoded ------------------------------

    @Test
    fun `link_result_decoded`() = runBlocking {
        mount("POST", "$base/complete", 200, result(false))
        val fresh = client.completeProviderLink("st-1", Sensitive.of(code))
        assertFalse(fresh.alreadyLinked)
        assertEquals("a…1234", fresh.link.externalAccount)
        assertEquals(linkId, fresh.link.id)
        assertEquals(configId, fresh.link.federationConfigId)
        assertEquals("Google", fresh.link.providerName)
        assertEquals("google", fresh.link.providerKind)
        assertEquals("2026-12-21T00:00:00Z", fresh.link.createdAt)
        assertNull(fresh.link.externalEmail)

        mount("POST", "$base/native", 200, result(true))
        val again = client.linkProviderIdToken("apple", Sensitive.of(idToken), Sensitive.of(nonce), Sensitive.of(password))
        assertTrue(again.alreadyLinked, "already_linked is a success, not an error")
        assertEquals("a…1234", again.link.externalAccount)

        mount(
            "GET", base, 200,
            """{"links":[${link("someone@example.test", "someone@example.test")}],"providers":[""" +
                """{"id":"$configId","provider_name":"Google","provider_kind":"google","protocol":"oidc",""" +
                """"linkable_in_browser":true,"linkable_with_native_token":true},""" +
                """{"id":"$linkId","provider_name":"Next","provider_kind":"brand-new-kind","protocol":"quantum-sso",""" +
                """"linkable_in_browser":false,"linkable_with_native_token":false}]}""",
        )
        val mine = client.listMyProviderLinks()
        assertEquals("someone@example.test", mine.links.single().externalEmail)
        assertEquals(2, mine.providers.size)
        assertTrue(mine.providers[0].linkableInBrowser && mine.providers[0].linkableWithNativeToken)
        assertEquals("oidc", mine.providers[0].protocol)
        assertEquals("brand-new-kind", mine.providers[1].providerKind, "an unknown kind decodes openly")
        assertEquals("quantum-sso", mine.providers[1].protocol, "an unknown protocol decodes openly")
        assertFalse(mine.providers[1].linkableInBrowser)

        mount("POST", "$base/start", 200, startBody)
        val started = client.startProviderLink(configId, "https://console.example.test/cb", Sensitive.of(password))
        assertEquals("https://accounts.example.test/auth?state=st-1", started.authorizeUrl)
        assertEquals(600L, started.expiresInSecs)
    }

    @Test
    fun `a malformed success is a NetworkError, not a half-built result`() = runBlocking {
        val bodies = listOf(
            "not json",
            """{"link":${link()}}""",
            """{"already_linked":false}""",
            """{"link":"x","already_linked":false}""",
            """{"link":{"id":"not-a-uuid"},"already_linked":false}""",
            """{"link":{"id":7},"already_linked":false}""",
        )
        for (body in bodies) {
            mount("POST", "$base/complete", 200, body)
            assertThrows<NetworkError> { runBlocking { client.completeProviderLink("s", Sensitive.of(code)) } }
        }
        for (body in listOf("""{"links":[]}""", """{"links":[],"providers":[1]}""", """{"links":[],"providers":[{"id":"$configId"}]}""")) {
            mount("GET", base, 200, body)
            assertThrows<NetworkError> { runBlocking { client.listMyProviderLinks() } }
        }
        mount("POST", "$base/start", 200, """{"authorize_url":"u","state":"s"}""")
        assertThrows<NetworkError> {
            runBlocking { client.startProviderLink(configId, "https://x.test/cb", Sensitive.of(password)) }
        }
        Unit
    }

    // ---- §38.5 test 4: link_errors_mapped_once ---------------------------

    private fun op(key: String, call: suspend () -> Unit): Pair<String, suspend () -> Unit> = key to call

    private fun allOps(): List<Pair<String, suspend () -> Unit>> = listOf(
        op("GET $base") { client.listMyProviderLinks() },
        op("POST $base/start") {
            client.startProviderLink(configId, "https://console.example.test/cb", Sensitive.of(password), Sensitive.of(invitation))
        },
        op("POST $base/complete") { client.completeProviderLink("st-1", Sensitive.of(code)) },
        op("DELETE $base/$linkId") { client.unlinkProvider(linkId, Sensitive.of(password)) },
        op("POST $base/native") {
            client.linkProviderIdToken("google", Sensitive.of(idToken), Sensitive.of(nonce), Sensitive.of(password))
        },
    )

    private fun errorBody(status: Int) = when (status) {
        409 -> """{"error":"conflict","message":"linked to another account","reason_code":"linked_elsewhere"}"""
        else -> """{"error":"e$status","message":"refused"}"""
    }

    @Test
    fun `link_errors_mapped_once`() = runBlocking {
        val expected = mapOf(
            400 to NetworkError::class.java,
            401 to AuthError::class.java,
            403 to AuthzError::class.java,
            404 to NotFoundError::class.java,
            409 to ConflictError::class.java,
            429 to NetworkError::class.java,
        )
        for ((status, type) in expected) {
            for ((key, call) in allOps()) {
                val (method, path) = key.split(" ", limit = 2)
                val route = mount(method, path, status, errorBody(status), listOf("Retry-After" to "1"))
                val e = org.junit.jupiter.api.Assertions.assertThrows(Throwable::class.java) { runBlocking { call() } }
                assertTrue(type.isInstance(e), "$key $status mapped to ${e::class.simpleName}")
                assertEquals(1, route.calls(), "$key $status: exactly one request — no retry, no refresh")
                if (status == 409) assertEquals("linked_elsewhere", (e as ConflictError).reasonCode)
                if (status == 404 || status == 409) assertTrue(e is AuthzError)
            }
        }
    }

    @Test
    fun `a 409 body that is not JSON still maps to a conflict`() = runBlocking {
        mount("POST", "$base/complete", 409, "nope")
        val e = assertThrows<ConflictError> { runBlocking { client.completeProviderLink("s", Sensitive.of(code)) } }
        assertNull(e.reasonCode)
    }

    @Test
    fun `a dropped connection is a NetworkError`() = runBlocking {
        mountDropped("POST", "$base/native")
        assertThrows<NetworkError> {
            runBlocking {
                client.linkProviderIdToken("google", Sensitive.of(idToken), Sensitive.of(nonce), Sensitive.of(password))
            }
        }
        Unit
    }

    // ---- §38.1 rule 9: a console sign-in, and nothing else ---------------

    @Test
    fun `without a console sign-in every operation is refused locally`() = runBlocking {
        AxiamClient.builder(server.url("/").toString(), TENANT_SLUG).build().use { anonymous ->
            val before = totalCalls()
            assertThrows<AuthError> { runBlocking { anonymous.listMyProviderLinks() } }
            assertThrows<AuthError> {
                runBlocking { anonymous.startProviderLink(configId, "https://x.test/cb", Sensitive.of(password)) }
            }
            assertThrows<AuthError> { runBlocking { anonymous.completeProviderLink("s", Sensitive.of(code)) } }
            assertThrows<AuthError> { runBlocking { anonymous.unlinkProvider(linkId, Sensitive.of(password)) } }
            assertThrows<AuthError> {
                runBlocking {
                    anonymous.linkProviderIdToken("g", Sensitive.of(idToken), Sensitive.of(nonce), Sensitive.of(password))
                }
            }
            assertEquals(before, totalCalls(), "nothing reached the server")
        }
    }

    @Test
    fun `an adopted device token is not a console sign-in`() = runBlocking {
        val session = SessionState(CookieManager(), server.url("/").toString(), TENANT_SLUG, null, null)
        session.adoptDeviceToken(Redaction.randomHex())
        val support = ProviderLinkSupport(OkHttpClient(), server.url("/").toString().trimEnd('/'), session, null)
        val before = totalCalls()
        val e = assertThrows<AuthError> { runBlocking { support.list() } }
        assertTrue(e.message!!.contains("console sign-in"))
        assertEquals(before, totalCalls())
    }

    @Test
    fun `the acting tenant header rides a link request`() = runBlocking {
        val acting = UUID.fromString("88888888-8888-4888-8888-888888888888")
        val url = server.url("/").toString().trimEnd('/')
        val jar = CookieManager()
        jar.cookieStore.add(java.net.URI(url), java.net.HttpCookie("axiam_access", io.axiam.sdk.TestSupport.fakeJwt()))
        val session = SessionState(jar, url, TENANT_SLUG, null, null)
        val support = ProviderLinkSupport(OkHttpClient(), url, session, acting)
        val route = mount("GET", base, 200, """{"links":[],"providers":[]}""")
        support.list()
        assertEquals(acting.toString(), route.last().headers[AxiamClient.ACTING_TENANT_HEADER])
    }

    @Test
    fun `a closed client refuses`() = runBlocking {
        val other = AxiamClient.builder(server.url("/").toString(), TENANT_SLUG).build()
        login(other)
        other.close()
        assertThrows<Throwable> { runBlocking { other.listMyProviderLinks() } }
        Unit
    }

    // ---- §38.5 test 5: link_secrets_not_logged ---------------------------

    @Test
    fun `link_secrets_not_logged`() = runBlocking {
        val secrets = listOf(password, invitation, idToken, nonce, code)
        val logged = StringBuffer()
        val root = Logger.getLogger("")
        val previousLevel = root.level
        val handler = object : Handler() {
            override fun publish(record: LogRecord) {
                logged.append(record.loggerName).append(' ').append(record.message).append(' ')
                    .append(record.parameters?.joinToString { it.toString() }).append(' ')
                record.thrown?.let { logged.append(render(it)) }
            }
            override fun flush() = Unit
            override fun close() = Unit
        }
        handler.level = Level.ALL
        root.level = Level.ALL
        root.addHandler(handler)
        val out = ByteArrayOutputStream()
        val err = ByteArrayOutputStream()
        val realOut = System.out
        val realErr = System.err
        System.setOut(PrintStream(out, true))
        System.setErr(PrintStream(err, true))
        val renderings = mutableListOf<String>()
        try {
            // Successes.
            mount("GET", base, 200, """{"links":[${link()}],"providers":[]}""")
            mount("POST", "$base/start", 200, startBody)
            mount("POST", "$base/complete", 200, result(false))
            mount("DELETE", "$base/$linkId", 204, "")
            mount("POST", "$base/native", 200, result(true))
            renderings += client.listMyProviderLinks().toString()
            renderings += client.startProviderLink(
                configId, "https://console.example.test/cb", Sensitive.of(password), Sensitive.of(invitation),
            ).toString()
            renderings += client.completeProviderLink("st-1", Sensitive.of(code)).toString()
            client.unlinkProvider(linkId, Sensitive.of(password))
            renderings += client.linkProviderIdToken(
                "google", Sensitive.of(idToken), Sensitive.of(nonce), Sensitive.of(password),
            ).toString()
            renderings += Sensitive.of(password).toString()

            // Every failure of test 4.
            for (status in listOf(400, 401, 403, 404, 409, 429)) {
                for ((key, call) in allOps()) {
                    val (method, path) = key.split(" ", limit = 2)
                    mount(method, path, status, errorBody(status))
                    val e = org.junit.jupiter.api.Assertions.assertThrows(Throwable::class.java) { runBlocking { call() } }
                    renderings += render(e)
                }
            }
        } finally {
            System.setOut(realOut)
            System.setErr(realErr)
            root.removeHandler(handler)
            root.level = previousLevel
        }

        val haystacks = renderings + logged.toString() + out.toString() + err.toString()
        assertTrue(renderings.size > 30, "the scan covered every path")
        for (secret in secrets) {
            for ((i, h) in haystacks.withIndex()) Redaction.assertNoFragment(h, secret, "rendering #$i")
        }
    }

    private fun render(t: Throwable): String {
        val sw = StringWriter()
        t.printStackTrace(PrintWriter(sw))
        return "${t.message} $t ${t.cause} $sw"
    }
}
