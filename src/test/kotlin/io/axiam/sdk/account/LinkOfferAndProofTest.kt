package io.axiam.sdk.account

import io.axiam.sdk.AxiamClient
import io.axiam.sdk.Redaction
import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.AuthzError
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.management.ManagementTestBase
import io.axiam.sdk.oidc.SsoCompleteHandoffParams
import io.axiam.sdk.oidc.SsoCompleteOauth2Params
import io.axiam.sdk.oidc.SsoCompleteParams
import io.axiam.sdk.oidc.SsoStartParams
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.io.ByteArrayOutputStream
import java.io.ObjectOutputStream
import java.io.PrintWriter
import java.io.StringWriter
import java.util.UUID
import java.util.logging.Handler
import java.util.logging.Level
import java.util.logging.LogRecord
import java.util.logging.Logger

/**
 * CONTRACT.md §38 rules 14 to 19 (contract 1.75): step-up at a linked provider, native attempts
 * that start at the server, and the link offers of a refused provider sign-in.
 *
 * Every secret is generated at run time and no assertion prints one.
 */
class LinkOfferAndProofTest : ManagementTestBase() {

    private val links = "/api/v1/users/me/federation-links"
    private val offers = "/api/v1/auth/federation/link-offer"
    private val configId = UUID.fromString("66666666-6666-4666-8666-666666666666")
    private val linkId = UUID.fromString("77777777-7777-4777-8777-777777777777")
    private val callback = "https://console.example.test/cb?x=1#frag"

    private val password = Redaction.randomHex()
    private val stepUp = Redaction.randomHex()
    private val invitation = Redaction.randomHex()
    private val code = Redaction.randomHex()
    private val idToken = Redaction.randomHex()
    private val nonce = Redaction.randomHex()
    private val offer = Redaction.randomHex()

    private val byPassword = LinkProof.password(Sensitive.of(password))
    private val byStepUp = LinkProof.stepUpToken(Sensitive.of(stepUp))

    private fun link(extra: String = "") =
        """{"id":"$linkId","federation_config_id":"$configId","provider_name":"GitHub","provider_kind":"github",""" +
            """"external_account":"ada@example.test",$extra"created_at":"2026-12-21T10:00:00Z"}"""

    private val linked = """{"link":${link()},"already_linked":false}"""
    private val started = """{"authorize_url":"https://idp.example.test/a","state":"s1","expires_in_secs":600}"""
    private val bareOffer =
        """"provider_name":"GitHub","provider_kind":"github","federation_config_id":"$configId",""" +
            """"external_account":"ada@example.test","email":"ada@example.test","org_slug":"acme","expires_in_secs":899"""

    private class Op(
        val name: String,
        val method: String,
        val path: String,
        val ok: String,
        val body: Map<String, String>,
        val call: suspend (AxiamClient) -> Any?,
    ) {
        val status = if (ok.isEmpty()) 204 else 200
    }

    /** Every new operation, its answer and the body it must send. */
    private val operations = listOf(
        Op(
            "step-up start", "POST", "$links/step-up/start", started,
            mapOf("link_id" to "$linkId", "redirect_uri" to callback),
        ) { it.startProviderLinkStepUp(linkId, callback) },
        Op(
            "step-up complete", "POST", "$links/step-up/complete",
            """{"step_up_token":"$stepUp","expires_in_secs":300}""", mapOf("state" to "s1", "code" to code),
        ) { it.completeProviderLinkStepUp("s1", Sensitive.of(code)) },
        Op(
            "start with a token", "POST", "$links/start", started,
            mapOf("federation_config_id" to "$configId", "redirect_uri" to callback, "step_up_token" to stepUp),
        ) { it.startProviderLinkWithProof(configId, callback, byStepUp) },
        Op(
            "start with a password", "POST", "$links/start", started,
            mapOf(
                "federation_config_id" to "$configId", "redirect_uri" to callback,
                "current_password" to password, "invitation_token" to invitation,
            ),
        ) { it.startProviderLinkWithProof(configId, callback, byPassword, Sensitive.of(invitation)) },
        Op("unlink with a token", "DELETE", "$links/$linkId", "", mapOf("step_up_token" to stepUp)) {
            it.unlinkProviderWithProof(linkId, byStepUp)
        },
        Op("unlink with a password", "DELETE", "$links/$linkId", "", mapOf("current_password" to password)) {
            it.unlinkProviderWithProof(linkId, byPassword)
        },
        Op(
            "native start", "POST", "$links/native/start",
            """{"state":"n1","nonce":"$nonce","nonce_sha256":"${"ab".repeat(32)}","expires_in_secs":600}""",
            mapOf("provider" to "corp-google"),
        ) { it.startNativeProviderLink("corp-google") },
        Op(
            "native with a state", "POST", "$links/native", linked,
            mapOf(
                "provider" to "corp-google", "id_token" to idToken, "nonce" to nonce,
                "step_up_token" to stepUp, "state" to "n1",
            ),
        ) {
            it.linkProviderIdTokenWithProof("corp-google", Sensitive.of(idToken), Sensitive.of(nonce), byStepUp, "n1")
        },
        Op(
            "native without a state", "POST", "$links/native", linked,
            mapOf("provider" to "corp-google", "id_token" to idToken, "nonce" to nonce, "current_password" to password),
        ) { it.linkProviderIdTokenWithProof("corp-google", Sensitive.of(idToken), Sensitive.of(nonce), byPassword) },
        Op("offer", "POST", offers, "{$bareOffer}", mapOf("offer" to offer)) {
            it.getProviderLinkOffer(Sensitive.of(offer))
        },
        Op("offer decline", "POST", "$offers/decline", "", mapOf("offer" to offer)) {
            it.declineProviderLinkOffer(Sensitive.of(offer))
        },
        Op("offer accept", "POST", "$links/offer/complete", linked, mapOf("offer" to offer)) {
            it.acceptProviderLinkOffer(Sensitive.of(offer))
        },
        Op(
            "offer accept with a password", "POST", "$links/offer/complete", linked,
            mapOf("offer" to offer, "current_password" to password),
        ) { it.acceptProviderLinkOffer(Sensitive.of(offer), byPassword) },
        Op(
            "offer accept with a token", "POST", "$links/offer/complete", linked,
            mapOf("offer" to offer, "step_up_token" to stepUp),
        ) { it.acceptProviderLinkOffer(Sensitive.of(offer), byStepUp) },
    )

    private fun failure(call: suspend () -> Unit): Throwable =
        org.junit.jupiter.api.Assertions.assertThrows(Throwable::class.java) { runBlocking { call() } }

    @Test
    fun `each operation sends exactly its members, one proof at most`() = runBlocking {
        for (op in operations) {
            val route = mount(op.method, op.path, op.status, op.ok)
            op.call(client)
            assertEquals(1, route.calls(), op.name)
            val sent = route.last().json().mapValues { it.value.jsonPrimitive.content }
            assertEquals(op.body.keys, sent.keys, op.name)
            assertTrue(op.body == sent, "${op.name}: a member has another value")
        }
        assertTrue(unmatched().isEmpty())
    }

    @Test
    fun `step-up and native start decode`() = runBlocking {
        mount("POST", "$links/step-up/start", 200, started)
        assertEquals(
            ProviderLinkStart("https://idp.example.test/a", "s1", 600),
            client.startProviderLinkStepUp(linkId, callback),
        )
        mount("POST", "$links/step-up/complete", 200, """{"step_up_token":"$stepUp","expires_in_secs":300}""")
        val token = client.completeProviderLinkStepUp("s1", Sensitive.of(code))
        assertTrue(token.stepUpToken.expose() == stepUp)
        assertEquals(300, token.expiresInSecs)
        mount(
            "POST", "$links/native/start", 200,
            """{"state":"n1","nonce":"$nonce","nonce_sha256":"${"cd".repeat(32)}","expires_in_secs":600}""",
        )
        val native = client.startNativeProviderLink("google")
        assertTrue(native.nonce.expose() == nonce)
        assertEquals(listOf("n1", "cd".repeat(32), 600L), listOf(native.state, native.nonceSha256, native.expiresInSecs))
    }

    @Test
    fun `an offer decodes with and without its optional members`() = runBlocking {
        val bare = ProviderLinkOffer(
            "GitHub", "github", configId, "ada@example.test", null, "ada@example.test", "acme", null, 899,
        )
        mount("POST", offers, 200, "{$bareOffer}")
        assertEquals(bare, client.getProviderLinkOffer(Sensitive.of(offer)))
        mount("POST", offers, 200, """{$bareOffer,"external_name":"octo-ada","tenant_slug":"main"}""")
        assertEquals(
            bare.copy(externalName = "octo-ada", tenantSlug = "main"),
            client.getProviderLinkOffer(Sensitive.of(offer)),
        )
    }

    @Test
    fun `an answer that cannot be read names no part of it`() = runBlocking {
        val broken = listOf(
            "$links/step-up/complete" to """{"step_up_token":"$stepUp","expires_in_secs":"soon"}""",
            "$links/step-up/complete" to """{"step_up_token":"$stepUp",""",
            "$links/step-up/complete" to """["$stepUp"]""",
            "$links/native/start" to """{"nonce":"$nonce","state":"n1","expires_in_secs":600}""",
            "$links/native/start" to """{"nonce":"$nonce" x""",
        )
        for ((path, body) in broken) {
            mount("POST", path, 200, body)
            val e = failure {
                if (path.endsWith("complete")) client.completeProviderLinkStepUp("s1", Sensitive.of(code))
                else client.startNativeProviderLink("google")
            }
            assertTrue(e is NetworkError, path)
            for (secret in listOf(stepUp, nonce)) Redaction.assertNoFragment(render(e), secret, path)
        }
    }

    @Test
    fun `the list says how changes are confirmed`() = runBlocking {
        mount(
            "GET", links, 200,
            """{"links":[${link(""""can_step_up":false,""")}],"providers":[],""" +
                """"step_up":"unavailable","first_password":"verify_email_first"}""",
        )
        val known = client.listMyProviderLinks()
        assertEquals(listOf("unavailable", "verify_email_first"), listOf(known.stepUp, known.firstPassword))
        assertEquals(false, known.links.single().canStepUp)

        mount(
            "GET", links, 200,
            """{"links":[${link(""""can_step_up":true,""")}],"providers":[],"step_up":"pigeon","first_password":"by_post"}""",
        )
        val unknown = client.listMyProviderLinks()
        assertEquals(listOf("pigeon", "by_post"), listOf(unknown.stepUp, unknown.firstPassword))
        assertEquals(true, unknown.links.single().canStepUp)

        // AXIAM 1.7.1 and earlier say none of it.
        mount("GET", links, 200, """{"links":[${link()}],"providers":[],"first_password":null}""")
        val old = client.listMyProviderLinks()
        assertEquals(listOf(null, null, null), listOf(old.stepUp, old.firstPassword, old.links.single().canStepUp))
    }

    @Test
    fun `managed is read, and false for a server that does not send it`() = runBlocking {
        for ((member, expected) in listOf(
            ""","managed":true""" to true,
            ""","managed":false""" to false,
            ""","managed":null""" to false,
            "" to false,
        )) {
            mount("GET", links, 200, """{"links":[${link()}],"providers":[],"step_up":"password"$member}""")
            assertEquals(expected, client.listMyProviderLinks().managed, member)
        }
    }

    @Test
    fun `managed refuses nothing here, a start with an invitation is still sent`() = runBlocking {
        mount("GET", links, 200, """{"links":[${link()}],"providers":[],"step_up":"password","managed":true}""")
        val start = mount("POST", "$links/start", 200, started)
        assertTrue(client.listMyProviderLinks().managed)
        client.startProviderLink(configId, callback, Sensitive.of(password), Sensitive.of(invitation))
        assertEquals(1, start.calls())
        assertTrue("invitation_token" in start.last().json().keys)
    }

    private class Refusal(val status: Int, val type: Class<*>, val error: String, val reasonCode: String? = null) {
        val body = """{"error":"$error","message":"the server's words"""" +
            (if (reasonCode != null) ""","reason_code":"$reasonCode"}""" else "}")
    }

    private val refusals = listOf(
        Refusal(400, NetworkError::class.java, "validation_error"),
        Refusal(401, AuthError::class.java, "authentication_failed"),
        Refusal(401, AuthError::class.java, "authentication_failed", "link_offer_invalid"),
        Refusal(403, AuthzError::class.java, "step_up_required"),
        Refusal(403, AuthzError::class.java, "step_up_required", "current_password"),
        Refusal(403, AuthzError::class.java, "step_up_unavailable", "provider_cannot_prove_sign_in"),
        Refusal(403, AuthzError::class.java, "step_up_unavailable", "sign_in_time_missing"),
        Refusal(403, AuthzError::class.java, "step_up_unavailable", "sign_in_too_old"),
        Refusal(403, AuthzError::class.java, "step_up_unavailable", "managed_by_provider"),
        Refusal(404, NotFoundError::class.java, "not_found"),
        Refusal(409, ConflictError::class.java, "conflict", "signed_in_to_another_account"),
        Refusal(409, ConflictError::class.java, "conflict"),
        Refusal(429, NetworkError::class.java, "rate_limit_exceeded"),
        Refusal(503, NetworkError::class.java, "unavailable"),
    )

    @Test
    fun `every refusal is one request, and its codes are exposed`() = runBlocking {
        val refresh = mount("POST", "/api/v1/auth/refresh", 200, "{}")
        for (op in operations) {
            for (row in refusals) {
                val label = "${op.name} ${row.status} ${row.reasonCode}"
                val route = mount(op.method, op.path, row.status, row.body)
                val e = failure { op.call(client) }
                assertTrue(row.type.isInstance(e), "$label: ${e::class.simpleName}")
                assertEquals(1, route.calls(), label)
                if (e is AuthError) assertEquals(row.reasonCode, e.reasonCode, label)
                if (e is AuthzError) {
                    assertEquals(
                        listOf(row.error, row.reasonCode, "the server's words"),
                        listOf(e.error, e.reasonCode, e.serverMessage),
                        label,
                    )
                    assertNull(e.linkOffer, label)
                }
            }
            // No redirect is followed and nothing is sent again over a dropped connection.
            val moved = mount(op.method, op.path, 307, "", listOf("Location" to "/elsewhere"))
            assertTrue(failure { op.call(client) } is NetworkError, op.name)
            assertEquals(1, moved.calls(), op.name)
            assertSentOnceOverDroppedConnection(op.name, mountDropped(op.method, op.path)) { op.call(client) }
        }
        assertEquals(0, refresh.calls(), "no refresh")
        assertTrue(unmatched().isEmpty())
    }

    @Test
    fun `a body with other types leaves the members unset`() = runBlocking {
        for (body in listOf("", "<html>", "[]", """{"error":7,"reason_code":null,"message":{},"link_offer":5}""")) {
            mount("POST", "$links/start", 403, body)
            val e = assertThrows<AuthzError> { runBlocking { client.startProviderLinkWithProof(configId, callback, byPassword) } }
            assertEquals(listOf(null, null, null, null), listOf(e.error, e.reasonCode, e.serverMessage, e.linkOffer), body)
        }
    }

    @Test
    fun `only the two public offer operations work without a session`() = runBlocking {
        AxiamClient.builder(server.url("/").toString(), TENANT_SLUG).build().use { anonymous ->
            for (op in operations) {
                val route = mount(op.method, op.path, op.status, op.ok)
                if (op.path.startsWith(offers)) {
                    op.call(anonymous)
                    assertEquals(1, route.calls(), op.name)
                    assertNull(route.last().headers["Authorization"], op.name)
                } else {
                    assertTrue(failure { op.call(anonymous) } is AuthError, op.name)
                    assertEquals(0, route.calls(), op.name)
                }
            }
        }
    }

    @Test
    fun `the binding cookie reaches the step-up completion and every offer operation`() = runBlocking {
        val binding = "__Host-axiam_fed_bind=${Redaction.randomHex()}"
        val setsBinding = listOf("Set-Cookie" to "$binding; Path=/; HttpOnly; SameSite=Strict")
        mount("POST", "$links/step-up/start", 200, started, setsBinding)
        val completed = mount("POST", "$links/step-up/complete", 200, """{"step_up_token":"t","expires_in_secs":300}""")
        client.startProviderLinkStepUp(linkId, callback)
        client.completeProviderLinkStepUp("s1", Sensitive.of(code))
        assertTrue(completed.last().headers["Cookie"].orEmpty().contains(binding), "step-up")

        AxiamClient.builder(server.url("/").toString(), TENANT_SLUG).build().use { other ->
            mount("POST", "/api/v1/auth/federation/oidc/start", 200, started, setsBinding)
            mount(
                "POST", "/api/v1/auth/federation/oidc/callback", 409,
                """{"error":"conflict","message":"exists","link_offer":"$offer"}""",
            )
            val described = mount("POST", offers, 200, "{$bareOffer}")
            val accepted = mount("POST", "$links/offer/complete", 200, linked)
            val declined = mount("POST", "$offers/decline", 204, "")

            other.ssoStart(SsoStartParams(configId.toString(), callback, orgSlug = "acme"))
            val refused = assertThrows<AuthzError> { runBlocking { other.ssoComplete(SsoCompleteParams("s1", "c1")) } }
            val token = refused.linkOffer!!
            assertTrue(token.expose() == offer)
            other.getProviderLinkOffer(token)
            login(other)
            other.acceptProviderLinkOffer(token)
            other.declineProviderLinkOffer(token)
            for ((name, route) in listOf("describe" to described, "accept" to accepted, "decline" to declined)) {
                assertTrue(route.last().headers["Cookie"].orEmpty().contains(binding), name)
            }
            assertTrue(accepted.last().headers["Authorization"].orEmpty().startsWith("Bearer "))
        }
    }

    @Test
    fun `a refused provider sign-in carries its offer, if there is one`() = runBlocking {
        val base = "/api/v1/auth/federation"
        val signIns: List<Pair<String, suspend () -> Any>> = listOf(
            "$base/oidc/callback" to { client.ssoComplete(SsoCompleteParams("s", "c")) },
            "$base/oauth2/callback" to { client.ssoCompleteOauth2(SsoCompleteOauth2Params("s", "c")) },
            "$base/handoff" to { client.ssoCompleteHandoff(SsoCompleteHandoffParams("c")) },
        )
        for ((path, call) in signIns) {
            mount("POST", path, 409, """{"error":"conflict","message":"exists","link_offer":"$offer"}""")
            val with = failure { call() } as AuthzError
            assertTrue(with.linkOffer?.expose() == offer, path)
            assertEquals(listOf("conflict", "exists"), listOf(with.error, with.serverMessage), path)
            Redaction.assertNoFragment(render(with), offer, path)

            mount("POST", path, 409, """{"error":"conflict","message":"exists"}""")
            assertNull((failure { call() } as AuthzError).linkOffer, path)
        }
    }

    @Test
    fun `a stored error keeps its codes and not its offer`() {
        mount("POST", "/api/v1/auth/federation/handoff", 409, """{"error":"conflict","link_offer":"$offer"}""")
        val e = failure { client.ssoCompleteHandoff(SsoCompleteHandoffParams("c")) }
        val stored = ByteArrayOutputStream().also { ObjectOutputStream(it).writeObject(e) }.toByteArray()
        Redaction.assertNoFragment(String(stored, Charsets.ISO_8859_1), offer, "serialized")
        val read = java.io.ObjectInputStream(stored.inputStream()).readObject() as AuthzError
        assertEquals("conflict", read.error)
        assertNull(read.linkOffer)
    }

    @Test
    fun `a proof shows nothing of itself`() {
        for (proof in listOf(byPassword, byStepUp)) {
            assertEquals("LinkProof([SENSITIVE])", proof.toString())
            assertTrue(LinkProof::class.java.fields.none { it.type != LinkProof.Companion::class.java })
        }
    }

    @Test
    fun `no secret reaches a log, an error or a rendering of a result`() = runBlocking {
        val rendered = mutableListOf<String>()
        val logged = StringBuffer()
        val root = Logger.getLogger("")
        val level = root.level
        val handler = object : Handler() {
            override fun publish(record: LogRecord) {
                logged.append(record.message).append(record.parameters?.joinToString()).append(record.thrown?.let(::render))
            }
            override fun flush() = Unit
            override fun close() = Unit
        }.also { it.level = Level.ALL }
        root.level = Level.ALL
        root.addHandler(handler)
        try {
            for (op in operations) {
                mount(op.method, op.path, op.status, op.ok)
                rendered += op.call(client).toString()
                for (row in refusals) {
                    mount(op.method, op.path, row.status, row.body)
                    rendered += render(failure { op.call(client) })
                }
            }
        } finally {
            root.removeHandler(handler)
            root.level = level
        }
        for (secret in listOf(password, stepUp, invitation, code, idToken, nonce, offer)) {
            for (text in rendered + logged.toString()) Redaction.assertNoFragment(text, secret, "a rendering")
        }
    }

    @Test
    fun `the 1-7-1 constructors stay for compiled callers`() {
        val string = String::class.java
        val uuid = UUID::class.java
        val link = LinkedProvider::class.java
            .getConstructor(uuid, uuid, string, string, string, string, string)
            .newInstance(linkId, configId, "n", "k", "a", null, "t") as LinkedProvider
        assertNull(link.canStepUp)
        assertNotNull(
            LinkedProvider::class.java.getConstructor(
                uuid, uuid, string, string, string, string, string,
                Int::class.javaPrimitiveType, kotlin.jvm.internal.DefaultConstructorMarker::class.java,
            ),
        )
        val list = MyProviderLinks::class.java.getConstructor(List::class.java, List::class.java)
            .newInstance(listOf(link), emptyList<LinkableProvider>()) as MyProviderLinks
        assertNull(list.stepUp)
        assertNotNull(ConflictError::class.java.getMethod("getReasonCode"))
        assertFalse(LinkedProvider::class.java.getMethod("copy", uuid, uuid, string, string, string, string, string).isBridge)
        assertNotNull(MyProviderLinks::class.java.getMethod("copy", List::class.java, List::class.java))
        assertEquals(link, io.axiam.sdk.compiledCopy(link, 7))
        assertEquals(list, io.axiam.sdk.compiledCopy(list, 2))
    }

    private fun render(t: Throwable): String =
        StringWriter().also { t.printStackTrace(PrintWriter(it)) }.toString() + t.message + t.cause
}
