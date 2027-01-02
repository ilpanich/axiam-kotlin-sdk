package io.axiam.sdk

import io.axiam.sdk.account.LinkProof
import io.axiam.sdk.account.SecondFactorProof
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.oidc.SsoCompleteParams
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.UUID
import java.util.concurrent.TimeUnit

/** CONTRACT.md §5.2 rule 4, §12.1 rule 12e, §24.1 and §38.1 rule 20 (contract 1.77). */
class SecondFactorTest {

    private val totp = SecondFactorProof.totpCode(Sensitive.of("654321"))

    private fun json(text: String): JsonObject = Json.parseToJsonElement(text).jsonObject

    private fun RecordedRequest.json(): JsonObject = json(body.readUtf8())

    private fun signedIn(server: MockWebServer, block: suspend (AxiamClient) -> Unit) {
        server.enqueue(TestSupport.loginOkResponse())
        server.start()
        TestSupport.clientFor(server).use { client ->
            runBlocking {
                client.login("a@example.test", "hunter2hunter2")
                server.takeRequest()
                block(client)
            }
        }
    }

    private fun MockWebServer.sent(): RecordedRequest = takeRequest(5, TimeUnit.SECONDS)!!

    @Test
    fun `the proofs go as given and are left out when not given`() {
        MockWebServer().use { server ->
            signedIn(server) { client ->
                server.enqueue(TestSupport.json(200, """{"mfa_enabled":true}"""))
                client.mfaConfirm("123456", LinkProof.stepUpToken(Sensitive.of("step")), totp)
                assertEquals(
                    json("""{"totp_code":"123456","step_up_token":"step","factor_proof":{"totp_code":"654321"}}"""),
                    server.sent().json(),
                )

                server.enqueue(TestSupport.json(200, """{"mfa_enabled":true}"""))
                client.mfaConfirm("123456")
                assertEquals(json("""{"totp_code":"123456"}"""), server.sent().json())

                val user = UUID.randomUUID()
                server.enqueue(okhttp3.mockwebserver.MockResponse().setResponseCode(204))
                val key = SecondFactorProof.webauthn(Sensitive.of("state"), """{"id":"k"}""")
                client.management().users().resetMfa(user, null, key)
                assertEquals(
                    json("""{"factor_proof":{"state_token":"state","response":{"id":"k"}}}"""),
                    server.sent().json(),
                )
            }
        }
    }

    @Test
    fun `a 401 to a request with a single-use proof is not sent again`() {
        MockWebServer().use { server ->
            signedIn(server) { client ->
                server.enqueue(TestSupport.json(401, "{}"))
                assertThrows(AuthError::class.java) {
                    runBlocking { client.management().users().deleteMfaMethod(UUID.randomUUID(), "totp", null, totp) }
                }
                assertEquals(2, server.requestCount)
            }
        }
    }

    @Test
    fun `the step-up start sends no proof and adopts nothing`() {
        MockWebServer().use { server ->
            signedIn(server) { client ->
                server.enqueue(TestSupport.json(200, """{"challenge":{"a":1},"state_token":"st"}"""))
                val challenge = client.webauthnStepUpStart()
                assertEquals("st", challenge.stateToken.expose())
                assertEquals("/api/v1/auth/webauthn/step-up/start", server.sent().path)
            }
        }
    }

    @Test
    fun `callback_config_id and iss are sent as given and omitted otherwise`() {
        MockWebServer().use { server ->
            signedIn(server) { client ->
                val id = UUID.randomUUID()
                val answer = """{"user_id":"u","session_id":"s","expires_in":900,"redirect_uri":"/"}"""
                fun signInAnswer() = TestSupport.loginOkResponse().setBody(answer)
                server.enqueue(signInAnswer())
                client.ssoComplete(SsoCompleteParams("s", "c", id, "https://idp.example.test"))
                assertEquals(
                    json("""{"state":"s","code":"c","callback_config_id":"$id","iss":"https://idp.example.test"}"""),
                    server.sent().json(),
                )
                server.enqueue(signInAnswer())
                client.ssoComplete(SsoCompleteParams("s", "c"))
                assertEquals(json("""{"state":"s","code":"c"}"""), server.sent().json())
            }
        }
    }

    @Test
    fun `a factor proof shows nothing and refuses what is not an object`() {
        assertFalse("654321" in totp.toString())
        assertThrows(ValidationError::class.java) { SecondFactorProof.webauthn(Sensitive.of("s"), "[1]") }
    }

    @Test
    fun `the link operations send the factor proof and the callback members`() {
        MockWebServer().use { server ->
            signedIn(server) { client ->
                val id = UUID.randomUUID()
                val secret = Sensitive.of("v")
                val proof = LinkProof.password(secret)
                val calls: List<suspend () -> Unit> = listOf(
                    { client.startProviderLinkWithProof(id, "https://app.example.test/cb", proof, null, totp) },
                    { client.unlinkProviderWithProof(id, proof, totp) },
                    { client.linkProviderIdTokenWithProof("google", secret, secret, proof, "st", totp) },
                    { client.acceptProviderLinkOffer(secret, proof, totp) },
                    { client.completeProviderLink("st", secret, id, "https://idp.example.test") },
                    { client.completeProviderLinkStepUp("st", secret, id, "https://idp.example.test") },
                )
                calls.forEachIndexed { index, call ->
                    server.enqueue(TestSupport.json(400, "{}"))
                    runCatching { call() }
                    val sent = server.sent().json()
                    val member = if (index < 4) "factor_proof" else "callback_config_id"
                    assertEquals(true, member in sent, "call $index: ${sent.keys}")
                }
            }
        }
    }
}
