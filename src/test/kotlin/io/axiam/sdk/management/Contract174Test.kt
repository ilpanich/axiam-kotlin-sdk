package io.axiam.sdk.management

import io.axiam.sdk.Redaction
import io.axiam.sdk.Sensitive
import io.axiam.sdk.management.models.AccountLockReportStatus
import io.axiam.sdk.management.models.OidcAuthorizeRequest
import io.axiam.sdk.management.models.OidcCallbackRequest
import io.axiam.sdk.management.models.UnlockOutcome
import io.axiam.sdk.management.models.UnlockRequest
import io.axiam.sdk.management.models.UpdateUserRequest
import io.axiam.sdk.management.models.UserRoleSource
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.util.UUID

/**
 * CONTRACT.md contract 1.74 — the §27.16 model and behaviour notes, and the own-account
 * step-up of §5.2 rule 4 on the hand-written `mfaConfirm` / `webauthnRegisterFinish`.
 *
 * Every password here is generated at run time ([Redaction.randomHex]): no credential literal
 * appears in a test.
 */
class Contract174Test : ManagementTestBase() {

    private val userId = EXAMPLE_ID
    private val groupId: UUID = UUID.fromString("55555555-5555-4555-8555-555555555555")
    private val role = roleBody(EXAMPLE_ID, "editor", "edits")

    // ---- §27.16 (a): list_roles answers UserRoleAssignment -------------

    @Test
    fun `list_roles decodes direct, group with and without group detail, and an unknown source`() = runBlocking {
        val body = "[" +
            """{"role":$role,"source":"direct"},""" +
            """{"role":$role,"source":"group","group_id":"$groupId","group_name":"Editors"},""" +
            """{"role":$role,"source":"group","group_id":null,"group_name":null},""" +
            """{"role":$role,"source":"inherited-from-somewhere-new","resource_id":"$EXAMPLE_ID"}""" +
            "]"
        mount("GET", "/api/v1/users/$userId/roles", 200, body)

        val rows = client.management().users().listRoles(userId)

        assertEquals(4, rows.size)
        assertEquals(UserRoleSource.DIRECT, rows[0].source)
        assertNull(rows[0].groupId)
        assertEquals(UserRoleSource.GROUP, rows[1].source)
        assertEquals(groupId, rows[1].groupId)
        assertEquals("Editors", rows[1].groupName)
        assertEquals(UserRoleSource.GROUP, rows[2].source)
        assertNull(rows[2].groupId, "group detail is absent without groups:get")
        assertNull(rows[2].groupName)
        assertEquals(UserRoleSource.UNKNOWN, rows[3].source, "an unknown source decodes openly")
        assertEquals("editor", rows[3].role.name, "every RoleAssignment member is kept")
        assertEquals(EXAMPLE_ID, rows[3].resourceId)
    }

    // ---- §27.16 (b): users.update carries current_password ------------

    private val userBody =
        """{"id":"$EXAMPLE_ID","tenant_id":"$TENANT_ID","username":"alice","email":"a@example.test",""" +
            """"status":"Active","mfa_enabled":false,"email_verified":true,"failed_login_attempts":0,""" +
            """"is_locked":false,"metadata":null,"created_at":"2026-08-26T00:00:00Z",""" +
            """"updated_at":"2026-08-26T00:00:00Z"}"""

    @Test
    fun `update sends current_password when given and never renders it`() = runBlocking {
        val password = Redaction.randomHex()
        val route = mount("PUT", "/api/v1/users/$userId", 200, userBody)
        val request = UpdateUserRequest(email = "new@example.test", currentPassword = Sensitive.of(password))

        client.management().users().update(userId, request)

        assertEquals(password, route.last().json()["current_password"]!!.jsonPrimitive.content)
        Redaction.assertNoFragment(request.toString(), password, "toString of the request")
    }

    @Test
    fun `update omits current_password when not given`() = runBlocking {
        val route = mount("PUT", "/api/v1/users/$userId", 200, userBody)
        client.management().users().update(userId, UpdateUserRequest(email = "new@example.test"))
        assertEquals(1, route.last().keys().size)
        assertTrue("email" in route.last().keys())
    }

    // ---- §27.16 (d): delete_mfa_method / reset_mfa optional body ------

    @Test
    fun `delete_mfa_method with a password sends exactly the one-key body`() = runBlocking {
        val password = Redaction.randomHex()
        val route = mount("DELETE", "/api/v1/users/$userId/mfa-methods/$groupId", 204, "")
        client.management().users().deleteMfaMethod(userId, groupId.toString(), Sensitive.of(password))
        assertEquals(1, route.last().keys().size)
        assertTrue("current_password" in route.last().keys())
        assertEquals(password, route.last().json()["current_password"]!!.jsonPrimitive.content)
        assertTrue(route.last().headers["Content-Type"]!!.startsWith("application/json"))
    }

    @Test
    fun `delete_mfa_method without a password sends no body and no content type`() = runBlocking {
        val route = mount("DELETE", "/api/v1/users/$userId/mfa-methods/$groupId", 204, "")
        client.management().users().deleteMfaMethod(userId, groupId.toString())
        client.management().users().deleteMfaMethod(userId, groupId.toString(), null)
        for (request in route.requests) {
            assertEquals("", request.body)
            assertNull(request.headers["Content-Type"], "a bodiless step-up op declares no content type")
        }
        assertEquals(2, route.calls())
    }

    @Test
    fun `reset_mfa with a password sends exactly the one-key body`() = runBlocking {
        val password = Redaction.randomHex()
        val route = mount("POST", "/api/v1/users/$userId/reset-mfa", 204, "")
        client.management().users().resetMfa(userId, Sensitive.of(password))
        assertEquals(1, route.last().keys().size)
        assertTrue("current_password" in route.last().keys())
        assertEquals(password, route.last().json()["current_password"]!!.jsonPrimitive.content)
    }

    @Test
    fun `reset_mfa without a password sends no body and no content type`() = runBlocking {
        val route = mount("POST", "/api/v1/users/$userId/reset-mfa", 204, "")
        client.management().users().resetMfa(userId)
        assertEquals("", route.last().body)
        assertNull(route.last().headers["Content-Type"])
    }

    // ---- §27.16 (f): the legacy OIDC link pair ------------------------

    @Test
    fun `oidc_authorize decodes the server's state and wraps current_password`() = runBlocking {
        val password = Redaction.randomHex()
        val route = mount(
            "POST", "/api/v1/federation/oidc/authorize", 200,
            """{"url":"https://idp.example.test/auth?state=srv-state","state":"srv-state"}""",
        )
        val request = OidcAuthorizeRequest(
            configId = EXAMPLE_ID,
            currentPassword = Sensitive.of(password),
            nonce = "n",
            redirectUri = "https://console.example.test/cb",
        )

        val result = client.management().federation().oidcAuthorize(request)

        assertEquals("srv-state", result.state)
        assertEquals(password, route.last().json()["current_password"]!!.jsonPrimitive.content)
        assertFalse("state" in route.last().keys(), "no caller-chosen state is sent")
        Redaction.assertNoFragment(request.toString(), password, "toString of the request")
    }

    @Test
    fun `oidc_callback decodes external_account`() = runBlocking {
        mount(
            "POST", "/api/v1/federation/oidc/callback", 200,
            """{"external_account":"…1234","federation_link_id":"$EXAMPLE_ID",""" +
                """"newly_provisioned":false,"user_id":"$EXAMPLE_ID"}""",
        )
        val result = client.management().federation().oidcCallback(
            OidcCallbackRequest(
                code = "c", configId = EXAMPLE_ID, nonce = "n",
                redirectUri = "https://console.example.test/cb", state = "srv-state",
            ),
        )
        assertEquals("…1234", result.externalAccount)
        assertFalse(result.newlyProvisioned)
    }

    // ---- §27.16 (b)/(c): account-lock reports --------------------------

    private fun report(status: String, outcome: String?) =
        """{"id":"$EXAMPLE_ID","tenant_id":"$TENANT_ID","user_id":"$userId","change_id":"$groupId",""" +
            """"old_email":"old@example.test","new_email":"new@example.test",""" +
            """"changed_at":"2026-12-16T00:00:00Z","reported_at":"2026-12-16T01:00:00Z",""" +
            """"status":"$status","previous_address_restored":true,"lock_incomplete":false""" +
            (if (outcome != null) ""","outcome":"$outcome"""" else "") + "}"

    @Test
    fun `resolve_lock_report sends outcome and note and decodes UnlockResponse`() = runBlocking {
        val route = mount(
            "POST", "/api/v1/account-lock-reports/$EXAMPLE_ID/unlock", 200,
            """{"report":${report("resolved", "restore_previous")},"account_status":"Active",""" +
                """"password_reset_sent":true}""",
        )

        val result = client.management().users().resolveLockReport(
            EXAMPLE_ID,
            UnlockRequest(outcome = UnlockOutcome.RESTORE_PREVIOUS, resolutionNote = "verified by phone"),
        )

        assertEquals("restore_previous", route.last().json()["outcome"]!!.jsonPrimitive.content)
        assertEquals("verified by phone", route.last().json()["resolution_note"]!!.jsonPrimitive.content)
        assertTrue(result.passwordResetSent)
        assertEquals(AccountLockReportStatus.RESOLVED, result.report.status)
        assertEquals(UnlockOutcome.RESTORE_PREVIOUS, result.report.outcome)
    }

    @Test
    fun `resolve_lock_report without a note omits it`() = runBlocking {
        val route = mount(
            "POST", "/api/v1/account-lock-reports/$EXAMPLE_ID/unlock", 200,
            """{"report":${report("resolved", "reject_report")},"account_status":"Active",""" +
                """"password_reset_sent":false}""",
        )
        client.management().users().resolveLockReport(EXAMPLE_ID, UnlockRequest(outcome = UnlockOutcome.REJECT_REPORT))
        assertEquals(1, route.last().keys().size)
        assertTrue("outcome" in route.last().keys())
    }

    @Test
    fun `an unknown report status and outcome decode openly`() = runBlocking {
        mount("GET", "/api/v1/account-lock-reports/$EXAMPLE_ID", 200, report("escalated", "something_new"))
        val got = client.management().users().getLockReport(EXAMPLE_ID)
        assertEquals(AccountLockReportStatus.UNKNOWN, got.status)
        assertEquals(UnlockOutcome.UNKNOWN, got.outcome)
    }

    @Test
    fun `list_lock_reports passes the status filter`() = runBlocking {
        val route = mount("GET", "/api/v1/account-lock-reports", 200, pageOf(report("open", null)))
        val page = client.management().users().listLockReports("open", PageRequest.of(10))
        assertEquals("open", route.last().query["status"])
        assertEquals(AccountLockReportStatus.OPEN, page.items.single().status)
    }

    // ---- §27.1: the registry is 216 operations -------------------------

    @Test
    fun `the vendored registry declares 216 operations`() {
        assertEquals(216, expectedSurface().size)
    }

    // ---- §5.2 rule 4: mfaConfirm and webauthnRegisterFinish -----------

    @Test
    fun `mfaConfirm sends current_password only when given`() = runBlocking {
        val password = Redaction.randomHex()
        val route = mount("POST", "/api/v1/auth/mfa/confirm", 200, """{"mfa_enabled":true}""")

        assertTrue(client.mfaConfirm("123456"))
        assertEquals(1, route.last().keys().size)
        assertTrue("totp_code" in route.last().keys())

        assertTrue(client.mfaConfirm("123456", Sensitive.of(password)))
        assertEquals(2, route.last().keys().size)
        assertTrue("current_password" in route.last().keys())
        assertTrue("totp_code" in route.last().keys())
        assertEquals(password, route.last().json()["current_password"]!!.jsonPrimitive.content)
    }

    @Test
    fun `mfaConfirm with a wrong password is one request and an AuthError`() = runBlocking {
        val password = Redaction.randomHex()
        val route = mount("POST", "/api/v1/auth/mfa/confirm", 401, """{"error":"authentication_failed"}""")
        val e = org.junit.jupiter.api.assertThrows<io.axiam.sdk.errors.AuthError> {
            runBlocking { client.mfaConfirm("123456", Sensitive.of(password)) }
        }
        assertEquals(1, route.calls(), "a request carrying current_password is not re-sent")
        Redaction.assertNoFragment(e.toString() + e.stackTraceToString(), password, "the error")
    }

    private val registrationResponse =
        """{"id":"bmV3","rawId":"bmV3","type":"public-key","response":{"clientDataJSON":"e30","attestationObject":"o2M"}}"""

    private val credentialBody =
        """{"id":"$EXAMPLE_ID","credential_id":"bmV3","name":"k","credential_type":"passkey",""" +
            """"created_at":"2026-08-26T00:00:00Z"}"""

    @Test
    fun `webauthnRegisterFinish sends current_password only when given`() = runBlocking {
        val password = Redaction.randomHex()
        val state = Redaction.randomHex()
        val route = mount("POST", "/api/v1/auth/webauthn/register/finish", 200, credentialBody)

        client.webauthnRegisterFinish(Sensitive.of(state), "k", registrationResponse)
        assertEquals(3, route.last().keys().size)
        assertTrue("credential_name" in route.last().keys())
        assertTrue("response" in route.last().keys())
        assertTrue("state_token" in route.last().keys())

        client.webauthnRegisterFinish(Sensitive.of(state), "k", registrationResponse, Sensitive.of(password))
        assertEquals(4, route.last().keys().size)
        assertTrue("credential_name" in route.last().keys())
        assertTrue("current_password" in route.last().keys())
        assertTrue("response" in route.last().keys())
        assertTrue("state_token" in route.last().keys())
        assertEquals(password, route.last().json()["current_password"]!!.jsonPrimitive.content)
        assertTrue(route.last().body.contains(registrationResponse), "the response JSON is still spliced verbatim")
    }
}
