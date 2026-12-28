package io.axiam.sdk.examples.umaresourceserver

import io.axiam.sdk.AxiamClient
import io.axiam.sdk.ktor.AxiamAuthentication
import io.axiam.sdk.ktor.UmaChallenger
import io.axiam.sdk.ktor.requireAccess
import io.axiam.sdk.oidc.LoginClientCredentialsParams
import io.axiam.sdk.oidc.ResourceSet
import io.ktor.server.application.call
import io.ktor.server.application.install
import io.ktor.server.engine.embeddedServer
import io.ktor.server.netty.Netty
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import java.io.File
import kotlin.time.Duration.Companion.seconds

/**
 * UMA 2.0 (CONTRACT.md §20) — the **resource-server** half of the pair.
 *
 * The situation: this service holds invoices that belong to *users*, not to
 * itself. When someone asks for one, the useful answer is not just "no" — it is
 * "not with what you're carrying, and here is where to go and get better". That
 * actionable refusal is what UMA adds over plain RBAC.
 *
 * **Two identities.** The Protection API is called with the PAT, the token of
 * an OAuth2 client. The guard's decisions are asked by a *service account*
 * whose role grants `authz:check_as`: an OAuth2 client's own token is not
 * admitted on the authorization check. This SDK does not adopt a
 * client-credentials token, so the service account signs in with its
 * certificate ([AxiamClient.authenticateDevice]) over the server's mTLS
 * endpoint. A failed sign-in stops the start-up, and a token that cannot be
 * renewed runs out, after which requests are refused.
 *
 * What this shows, in order:
 *
 *  1. Mint a **PAT** — a client-credentials token carrying `uma_protection`.
 *     §20.2 rule 1 requires a *client* token: a minted ticket is bound to the
 *     `client_id` that minted it, so a user token cannot stand in.
 *  2. **Register** the resource this service guards. The returned id *is* the
 *     AXIAM resource id — there is no parallel resource store to keep in sync.
 *  3. Install [AxiamAuthentication] with a [UmaChallenger], so a denial from
 *     [requireAccess] carries `WWW-Authenticate: UMA` with a fresh ticket.
 *     The guard names its audience (`axiam:user`, what an RPT carries) and
 *     opts in to permission tokens; without both, the RPT the client comes back
 *     with would be a 401. [requireAccess] lets it through only for the
 *     resource and action it lists, and only if the server still agrees.
 *
 * Its counterpart is [io.axiam.sdk.examples.umaclient.UmaClientExample], which
 * consumes that header.
 *
 * Run (from the repo root):
 * ```
 * AXIAM_BASE_URL=... AXIAM_TENANT_ID=... AXIAM_OIDC_CLIENT_ID=... AXIAM_OIDC_CLIENT_SECRET=... \
 * AXIAM_SERVICE_ACCOUNT_CERT_PATH=... AXIAM_SERVICE_ACCOUNT_KEY_PATH=... \
 *   ./gradlew runUmaResourceServerExample
 * ```
 */
object UmaResourceServerExample {

    @JvmStatic
    fun main(args: Array<String>) {
        val baseUrl = env("AXIAM_BASE_URL", "https://localhost:8443")
        // The UUID, not a slug: the guard compares it with the token's `tenant_id`.
        val tenantId = env("AXIAM_TENANT_ID", "00000000-0000-0000-0000-000000000000")
        val port = env("AXIAM_PORT", "8081").toInt()

        val client = AxiamClient.builder(baseUrl, tenantId)
            .oidcClientId(env("AXIAM_OIDC_CLIENT_ID", "invoices-resource-server"))
            .oidcClientSecret(env("AXIAM_OIDC_CLIENT_SECRET", "resource-server-secret"))
            .build()

        // ---- 0. The service account that guards and asks for decisions ----
        val decisions = AxiamClient.builder(baseUrl, tenantId)
            .clientCertificate(pem("AXIAM_SERVICE_ACCOUNT_CERT_PATH"), pem("AXIAM_SERVICE_ACCOUNT_KEY_PATH"))
            .expectedAudience("axiam:user")
            .acceptPermissionTokens()
            .build()
        var session = runBlocking { decisions.authenticateDevice() }

        // A device token has no refresh token: sign in again before it expires.
        CoroutineScope(Dispatchers.IO).launch {
            while (true) {
                delay((session.expiresIn * 4 / 5).seconds)
                runCatching { decisions.authenticateDevice() }
                    .onSuccess { session = it }
                    .onFailure { println("service account sign-in failed: ${it.javaClass.simpleName}") }
            }
        }

        // ---- 1. The PAT ----
        //
        // §20.2 rule 1: a client-credentials token carrying `uma_protection`.
        // Not a user token, and not this client's ambient session — the SDK
        // will not substitute either, and the Protection API would refuse them.
        val pat = runBlocking {
            client.loginClientCredentials(LoginClientCredentialsParams(scope = "uma_protection"))
        }.accessToken

        // ---- 2. Registration ----
        //
        // Registering the same name twice creates two resources, so a real
        // service registers once at provisioning time and stores the id, or
        // reconciles by listing. Inline here because it is the step that shows
        // the returned id is the AXIAM resource id.
        val resource = ResourceSet(
            name = "invoice-7",
            type = "invoice",
            // The declared scopes are the allow-list the permission
            // endpoint validates a ticket request against. A resource
            // registered with none can never appear in a ticket.
            resourceScopes = listOf("invoices:read", "invoices:approve"),
        )
        val registered = runBlocking { client.umaRegisterResource(pat, resource) }

        // ---- 3. The challenger ----
        //
        // `asUri` names where the caller should redeem the ticket. Read it from
        // the discovery document rather than assembling it by hand — a
        // deployment is free to move its endpoints, which is why §12.3 rule 6
        // forbids hardcoding them.
        val configuration = runBlocking { client.oidcDiscover() }
        val challenger = UmaChallenger("invoices", configuration.issuer, pat, client)

        println("registered invoice-7 as ${registered.id}")
        println("try:  curl -i http://127.0.0.1:$port/invoices/${registered.id}")

        // Started outside any `runBlocking`: inside one, Ktor would handle requests
        // on the very thread that `start(wait = true)` blocks.
        embeddedServer(Netty, port = port) {
            // The load-bearing line is `umaChallenge`. Without it this is an
            // ordinary §11 guard and a denial is a bare 403; with it, the
            // denial carries a ticket and the caller can act on it.
            install(AxiamAuthentication) {
                this.client = decisions
                this.umaChallenge = challenger
            }
            routing {
                get("/invoices/{invoiceId}") {
                    // Reached only when the engine allowed it — including
                    // honouring any deny rule, which UMA does not bypass: the
                    // ticket minted on a refusal asks for the same action this
                    // check just evaluated, so the same grants and denies apply
                    // to whatever RPT comes back.
                    val invoiceId = call.parameters["invoiceId"] ?: ""
                    val user = call.requireAccess("invoices:read", invoiceId) ?: return@get
                    call.respondText("""{"id":"$invoiceId","total":"42.00","reader":"${user.userId}"}""")
                }
            }
        }.start(wait = true)
    }

    private fun pem(variable: String): ByteArray {
        val path = requireNotNull(System.getenv(variable)) { "set $variable to the service account's PEM file" }
        return File(path).readBytes()
    }

    private fun env(key: String, fallback: String): String =
        System.getenv(key)?.takeIf { it.isNotBlank() } ?: fallback
}
