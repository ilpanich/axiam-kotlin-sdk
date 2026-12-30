package io.axiam.sdk.management

import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.management.models.AccountLockReport
import io.axiam.sdk.management.models.DirectoryConfig
import io.axiam.sdk.management.models.DirectoryKind
import io.axiam.sdk.management.models.MfaMethodResponse
import io.axiam.sdk.management.models.ServiceAccountResponse
import io.axiam.sdk.management.models.UpdateDirectoryConfig
import io.axiam.sdk.oidc.OidcTestKit
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.json.Json
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.UUID

/** Contract 1.76: the optional members, path segments and the lock report. */
class Contract176Test : ManagementTestBase() {

    private val json = Json { ignoreUnknownKeys = true }

    private val report = """{"change_id":"${UUID(1, 1)}","changed_at":"2026-12-01T00:00:00Z",""" +
        """"id":"${UUID(1, 2)}","lock_incomplete":false,"old_email":"old@example.test",""" +
        """"new_email":"new@example.test","current_email":"now@example.test","outcome":"locked",""" +
        """"previous_address_restored":false,"reported_at":"2026-12-01T00:00:00Z","status":"open",""" +
        """"tenant_id":"${UUID(1, 3)}","user_id":"${UUID(1, 4)}"}"""

    private fun decodeReport(extra: String = "") =
        json.decodeFromString(AccountLockReport.serializer(), report.dropLast(1) + extra + "}")

    @Test
    fun `an absent address history reads as empty`() {
        assertEquals(0, decodeReport().addressHistory.size)
    }

    @Test
    fun `no address of a lock report is printed`() {
        val read = decodeReport(
            ""","address_history":[{"changed_at":"2026-12-01T00:00:00Z",""" +
                """"old_email":"first@example.test","new_email":"second@example.test"}]""",
        )
        assertEquals("first@example.test", read.addressHistory.single().oldEmail)
        val printed = "$read ${read.addressHistory}"
        assertFalse(printed.contains("@example.test"), printed)
    }

    @Test
    fun `the optional members decode when absent`() {
        assertNull(json.decodeFromString(MfaMethodResponse.serializer(),
            """{"created_at":"2026-12-01T00:00:00Z","method_id":"totp","method_type":"totp","name":"n"}""").algorithm)
    }

    @Test
    fun `the grace period is sent only when stated and survives a read-modify-write`() {
        assertEquals(
            """{"link_deletion_grace_days":0}""",
            ManagementSupport.encodeBody("t", UpdateDirectoryConfig.serializer(), UpdateDirectoryConfig(linkDeletionGraceDays = 0)),
        )
        val id = UUID.randomUUID()
        val read = json.decodeFromString(
            DirectoryConfig.serializer(),
            """{"id":"$id","tenant_id":"$id","base_dn":"dc=corp","bind_dn":"cn=svc","enabled":true,""" +
                """"kind":"active_directory","start_tls":false,"url":"ldaps://dc","user_filter":"(uid={username})",""" +
                """"group_member_attribute":"member","group_nesting_depth":1,"group_mappings":[],""" +
                """"jit_provisioning":false,"sync_interval_secs":3600,"trust_anchors_pem":[],""" +
                """"user_attribute_map":{"username":"u","email":"e","display_name":"d","external_id":"x"},""" +
                """"created_at":"2026-12-01T00:00:00Z","updated_at":"2026-12-01T00:00:00Z","link_deletion_grace_days":30}""",
        )
        assertEquals(30, read.toInput().linkDeletionGraceDays)
    }

    @Test
    fun `a string path parameter stays in its own segment`() = runTest {
        val org = TestSupportIds.ORG
        val route = mount("GET", "/api/v1/organizations/$org/email-templates/a%2F..%2Fb%3Fc%23d%20e", 404, "{}")
        assertThrows(io.axiam.sdk.errors.NotFoundError::class.java) {
            kotlinx.coroutines.runBlocking { client.management().emailTemplates().inOrg(org).getOrg("a/../b?c#d e") }
        }
        assertEquals(1, route.calls())
        for (bad in listOf("", ".", "..")) {
            assertThrows(ValidationError::class.java) {
                kotlinx.coroutines.runBlocking { client.management().emailTemplates().inOrg(org).getOrg(bad) }
            }
        }
    }

    /** §27 "Three are text": the values no UUID parameter could carry. */
    @Test
    fun `totp a URL client id and an opaque token reach the wire`() = runTest {
        val user = UUID.randomUUID()
        val factor = mount("DELETE", "/api/v1/users/$user/mfa-methods/totp", 204, "")
        val consent = mount(
            "DELETE",
            "/api/v1/account/consents/oidc-scopes/https%3A%2F%2Fapp.example.test%2Fclient.json",
            204, "",
        )
        val export = mount("GET", "/api/v1/account/export/ab-c_d.ef", 200, "{}")
        client.management().users().deleteMfaMethod(user, "totp")
        client.management().privacy().withdrawScopeConsent("https://app.example.test/client.json")
        client.management().privacy().downloadExport("ab-c_d.ef")
        assertEquals(listOf(1, 1, 1), listOf(factor.calls(), consent.calls(), export.calls()))
    }

    @Test
    fun `a hand-written route refuses an id that would name another route`() {
        for (bad in listOf("", ".", "..")) {
            assertThrows(ValidationError::class.java) {
                kotlinx.coroutines.runBlocking { client.umaReadResource(io.axiam.sdk.Sensitive.of("pat"), bad) }
            }
            assertThrows(ValidationError::class.java) {
                kotlinx.coroutines.runBlocking {
                    io.axiam.sdk.ssf.SsfReceiver(
                        client,
                        io.axiam.sdk.ssf.SsfReceiverConfig(
                            "https://issuer.example.test", "aud",
                            io.axiam.sdk.ssf.SsfKeySource.JwksUri(server.url("/oauth2/jwks").toString()),
                            accessTokenProvider = { io.axiam.sdk.Sensitive.of("t") },
                            replayStore = io.axiam.sdk.ssf.MemoryReplayStore(),
                        ),
                    ).poll(bad)
                }
            }
        }
    }

    /** An answer that does not decode must not put any of itself into the error. */
    @Test
    fun `an undecodable answer quotes nothing`() {
        val id = UUID.randomUUID()
        val secret = "s3cr3t-${UUID.randomUUID()}"
        for (body in listOf("""{"client_secret":"x",$secret""", """{"client_secret":{"$secret":1}}""")) {
            mount("POST", "/api/v1/service-accounts/$id/rotate-secret", 200, body)
            assertQuotesNothing(secret) { client.management().serviceAccounts().rotateSecret(id) }
        }
        mount("GET", "/api/v1/service-accounts/$id", 200, """{"created_at":"$secret"}""")
        assertQuotesNothing(secret) { client.management().serviceAccounts().get(id) }
    }

    private fun assertQuotesNothing(secret: String, call: suspend () -> Unit) {
        val failure = assertThrows(RuntimeException::class.java) { kotlinx.coroutines.runBlocking { call() } }
        var at: Throwable? = failure
        while (at != null) {
            assertFalse(at.message.orEmpty().contains(secret), at.toString())
            at = at.cause
        }
    }

    @Test
    fun `the redirect uri is left out of the query when not given`() = runTest {
        val route = mount(
            "GET", "/api/v1/account/consents/oidc-client", 200,
            """{"client_id":"c","name":"App","redirect_origins":[],"verified":false}""",
        )
        assertEquals("App", client.management().privacy().getOidcConsentClient("c", null).name)
        assertEquals(mapOf("client_id" to "c"), route.last().query)
    }

    @Test
    fun `discovery decodes without the signing algorithm members`() = runTest {
        mount("GET", "/.well-known/openid-configuration", 200,
            OidcTestKit.discoveryJson(server.url("/").toString().trimEnd('/')))
        val document = client.oidcDiscover()
        assertNull(document.token_endpoint_auth_signing_alg_values_supported)
        assertNull(document.backchannel_authentication_request_signing_alg_values_supported)
    }
}

private object TestSupportIds {
    val ORG: UUID = UUID.fromString(io.axiam.sdk.TestSupport.ORG_ID.toString())
}
