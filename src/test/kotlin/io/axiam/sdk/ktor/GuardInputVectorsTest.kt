package io.axiam.sdk.ktor

import io.axiam.sdk.AccessTokenFixtures
import io.ktor.client.request.get
import io.ktor.client.request.header
import io.ktor.client.statement.bodyAsText
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.testing.testApplication
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.util.Base64

/** The `guard_input` group of `conformance-vectors.json` (CONTRACT.md §11.2 rule 16). */
class GuardInputVectorsTest {

    @Test
    fun `guard_input`() {
        val text = javaClass.getResource("/conformance-vectors.json")!!.readText()
        val cases = Json.parseToJsonElement(text).jsonObject.getValue("groups").jsonObject
            .getValue("guard_input").jsonObject.getValue("cases").jsonArray.map { it.jsonObject }
        val key = AccessTokenFixtures.newKey()
        val jwks = AccessTokenFixtures.Jwks(key)
        val wrong = mutableListOf<String>()
        try {
            for (case in cases) {
                fun member(name: String) = case.getValue(name).jsonPrimitive.content
                val bytes = Base64.getDecoder().decode(member("value_b64"))
                // A server hands header bytes on one to one.
                val value = String(bytes, Charsets.ISO_8859_1)
                testApplication {
                    val axiam = jwks.client()
                    application {
                        install(AxiamAuthentication) { client = axiam }
                        routing {
                            get("/me") { call.requireAuth() ?: return@get; call.respondText("admitted") }
                            get("/r/{id}") {
                                call.requireAccess("read", call.parameters["id"]!!) ?: return@get
                                call.respondText("admitted")
                            }
                        }
                    }
                    val outcome = runCatching {
                        val response = when (member("where")) {
                            "bearer_token" -> client.get("/me") { header("Authorization", "Bearer $value") }
                            "session_cookie" -> client.get("/me") { header("Cookie", "axiam_access=$value") }
                            "resource_id" -> {
                                val token = AccessTokenFixtures.mint(key)
                                val path = bytes.joinToString("") { "%%%02X".format(it) }
                                client.get("/r/$path") { header("Authorization", "Bearer $token") }
                            }
                            else -> error("unknown place: ${member("where")}")
                        }
                        response.status.value to response.bodyAsText()
                    }
                    axiam.close()
                    val (status, body) = outcome.getOrElse { 0 to it.toString() }
                    if (status.toString() != member("status") || member("error") !in body) {
                        wrong += "${member("name")}: $status ${body.take(200)}"
                    }
                }
            }
        } finally {
            jwks.shutdown()
        }
        assertEquals(emptyList<String>(), wrong)
    }
}
