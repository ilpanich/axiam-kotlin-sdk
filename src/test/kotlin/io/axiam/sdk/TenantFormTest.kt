package io.axiam.sdk

import io.axiam.sdk.account.PasswordResetRequest
import io.axiam.sdk.opaque.installFakeOpaque
import io.axiam.sdk.opaque.resetOpaque
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import java.util.UUID
import java.util.concurrent.TimeUnit

/** A configured tenant that is a UUID goes as `tenant_id`; the server reads `tenant_slug` as a slug. */
class TenantFormTest {
    private lateinit var server: MockWebServer
    private var failure: Throwable? = null

    @BeforeEach
    fun start() {
        server = MockWebServer()
        server.start()
        installFakeOpaque()
    }

    @AfterEach
    fun stop() {
        server.shutdown()
        resetOpaque()
    }

    private fun bodyOf(tenant: String, call: suspend (AxiamClient) -> Unit): JsonObject {
        server.enqueue(MockResponse().setResponseCode(500))
        AxiamClient.builder(server.url("/").toString(), tenant)
            .orgId(UUID.randomUUID())
            .build()
            .use { client -> runBlocking { runCatching { call(client) }.also { failure = it.exceptionOrNull() } } }
        val request = server.takeRequest(10, TimeUnit.SECONDS)
        assertNotNull(request, "no request was sent: ${failure?.javaClass?.simpleName}: ${failure?.message}")
        return Json.parseToJsonElement(request!!.body.readUtf8()).jsonObject
    }

    private fun secret(): String = UUID.randomUUID().toString()

    private val calls: Map<String, suspend (AxiamClient) -> Unit> = mapOf(
        "login" to { client -> client.login("alice@example.com", secret()) },
        "loginOpaque" to { client -> client.loginOpaque("alice@example.com", secret().toCharArray()) },
        "opaqueEnrollment" to { client -> client.opaqueEnrollment(secret().toCharArray()) },
        "webauthnDiscoverableStart" to { client -> client.webauthnDiscoverableStart() },
        "requestPasswordReset" to { client ->
            client.requestPasswordReset(PasswordResetRequest("alice@example.com"))
        },
    )

    @Test
    @DisplayName("§5.1: a UUID tenant is sent as tenant_id")
    fun aUuidTenantIsSentAsTenantId() {
        val tenant = UUID.randomUUID().toString()
        for ((name, call) in calls) {
            val body = bodyOf(tenant, call)
            assertEquals(tenant, body["tenant_id"]?.jsonPrimitive?.content, name)
            assertEquals(null, body["tenant_slug"], name)
        }
    }

    @Test
    @DisplayName("§5.1: a slug tenant is sent as tenant_slug")
    fun aSlugTenantIsSentAsTenantSlug() {
        for ((name, call) in calls) {
            val body = bodyOf("acme", call)
            assertEquals("acme", body["tenant_slug"]?.jsonPrimitive?.content, name)
            assertEquals(null, body["tenant_id"], name)
        }
    }
}
