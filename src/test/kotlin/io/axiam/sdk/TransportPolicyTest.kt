package io.axiam.sdk

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.AxiamException
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.mcp.isMetadataDocumentRequest
import io.axiam.sdk.mcp.mcpGuardChallenges
import io.axiam.sdk.oidc.LoginClientCredentialsParams
import kotlinx.coroutines.runBlocking
import okhttp3.Request
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.concurrent.TimeUnit
import javax.net.ssl.HostnameVerifier

/** CONTRACT.md §6 (contract 1.77): what a request is sent to, and what goes with it. */
class TransportPolicyTest {

    private fun discovery(issuer: String, token: String): MockResponse = TestSupport.json(
        200,
        """{"issuer":"$issuer","authorization_endpoint":"$token","token_endpoint":"$token",""" +
            """"userinfo_endpoint":"$token","jwks_uri":"$token","revocation_endpoint":"$token",""" +
            """"introspection_endpoint":"$token","response_types_supported":[],"subject_types_supported":[],""" +
            """"id_token_signing_alg_values_supported":[],"scopes_supported":[],""" +
            """"token_endpoint_auth_methods_supported":[],"claims_supported":[],"grant_types_supported":[]}""",
    )

    @Test
    fun `a base client's host name verifier is replaced`() {
        val permissive = HostnameVerifier { _, _ -> true }
        val base = okhttp3.OkHttpClient.Builder().hostnameVerifier(permissive).build()
        AxiamClient.builder("https://iam.example.test", "acme").httpClient(base).build().use {
            assertEquals(okhttp3.OkHttpClient().hostnameVerifier, it.okHttpClient().hostnameVerifier)
        }
    }

    @Test
    fun `another origin of the base host gets nothing of the session`() {
        MockWebServer().use { base ->
            MockWebServer().use { other ->
                base.enqueue(TestSupport.loginOkResponse())
                other.enqueue(MockResponse())
                base.start()
                other.start()
                TestSupport.clientFor(base).use { client ->
                    runBlocking { client.login("a@example.test", "hunter2hunter2") }
                    client.okHttpClient().newCall(
                        Request.Builder().url(other.url("/api/v1/x")).post(okhttp3.FormBody.Builder().build()).build(),
                    ).execute().close()
                }
                val seen = other.takeRequest(5, TimeUnit.SECONDS)!!
                for (name in listOf("Authorization", "Cookie", "X-CSRF-Token", "X-Tenant-ID")) {
                    assertNull(seen.getHeader(name), name)
                }
            }
        }
    }

    @Test
    fun `a discovered http endpoint on another host is refused before a request`() {
        MockWebServer().use { server ->
            server.enqueue(discovery("https://iam.example.test", "http://iam.example.test/oauth2/token"))
            server.start()
            AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_UUID.toString())
                .oidcClientId("c").oidcClientSecret("s").build().use { client ->
                    val refused = assertThrows(NetworkError::class.java) {
                        runBlocking { client.loginClientCredentials(LoginClientCredentialsParams()) }
                    }
                    assertEquals(true, refused.message!!.contains("token_endpoint"), refused.message)
                }
        }
    }

    @Test
    fun `a document naming another issuer than the configured one is refused`() {
        MockWebServer().use { server ->
            server.enqueue(discovery("https://other.example.test", "https://iam.example.test/token"))
            server.start()
            AxiamClient.builder(server.url("/").toString(), "acme")
                .expectedIssuer("https://iam.example.test").build().use { client ->
                    assertThrows(AuthError::class.java) { runBlocking { client.oidcDiscover() } }
                }
        }
    }

    @Test
    fun `a metadata URL outside the well-known path exempts nothing`() {
        fun challenges(url: String) =
            mcpGuardChallenges(url, "https://mcp.example.test", "test")!!
        val elsewhere = challenges("https://mcp.example.test/admin/users")
        assertEquals(false, isMetadataDocumentRequest(elsewhere, "GET", "/admin/users"))
        val prefixed = challenges("https://mcp.example.test/.well-known/oauth-protected-resourceful")
        assertEquals(false, isMetadataDocumentRequest(prefixed, "GET", "/.well-known/oauth-protected-resourceful"))
        val root = challenges("https://mcp.example.test/.well-known/oauth-protected-resource")
        assertEquals(true, isMetadataDocumentRequest(root, "GET", "/.well-known/oauth-protected-resource"))
        val below = challenges("https://mcp.example.test/.well-known/oauth-protected-resource/mcp")
        assertEquals(true, isMetadataDocumentRequest(below, "GET", "/.well-known/oauth-protected-resource/mcp"))
    }

    @Test
    fun `a Protection API call carries the PAT and nothing of the session`() {
        MockWebServer().use { server ->
            server.enqueue(TestSupport.loginOkResponse())
            server.start()
            TestSupport.clientFor(server).use { client ->
                runBlocking { client.login("a@example.test", "hunter2hunter2") }
                server.takeRequest()
                server.enqueue(TestSupport.json(401, "{}"))
                assertThrows(AxiamException::class.java) {
                    runBlocking { client.umaListResources(Sensitive.of("pat-1")) }
                }
                val sent = server.takeRequest(5, TimeUnit.SECONDS)!!
                assertEquals("Bearer pat-1", sent.getHeader("Authorization"))
                assertNull(sent.getHeader("Cookie"))
                assertNull(sent.getHeader("X-CSRF-Token"))
                assertEquals(2, server.requestCount, "no refresh")
            }
        }
    }
}
