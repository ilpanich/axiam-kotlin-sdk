package io.axiam.sdk.account

import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.internal.OneShotBody
import io.axiam.sdk.internal.SessionState
import io.axiam.sdk.internal.SessionTag
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.longOrNull
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import java.io.IOException
import java.util.UUID

/**
 * The wire half of CONTRACT.md §38 rows 1 and 3 — linking a sign-in provider to the
 * signed-in account. [io.axiam.sdk.AxiamClient] holds one and exposes its five operations.
 *
 * Everything here rides the client's ONE OkHttp client, and so its one §4 cookie jar: the
 * browser-binding cookie `start` sets is presented on `complete` without anything in this
 * class touching it (§38.1 rule 10).
 *
 * **No §16 retry** (§38.1 rule 12). Three of the five carry the caller's current password,
 * whose wrong value counts toward the tenant's lockout, and one is a single-use state
 * completion: each of those is exactly one request. The read is refreshed and replayed once on
 * a `401` (§9 rule 1).
 */
internal class ProviderLinkSupport(
    private val http: OkHttpClient,
    private val baseUrl: String,
    private val session: SessionState,
    private val actingTenant: UUID?,
    /** The client's refresh-and-replay-once on a `401`, for the one operation that may be. */
    private val replayedOn401: suspend (suspend (SessionTag) -> Response) -> Response = { attempt ->
        attempt(SessionTag(session.sessionGeneration(), true))
    },
) {

    suspend fun list(): MyProviderLinks {
        val op = "listMyProviderLinks"
        requireConsoleSession(op)
        replayedOn401 { send(op, "GET", LINKS_PATH, null, it) }.use { response ->
            if (response.code != 200) throw errorFor(op, response)
            val wire = readObject(op, response)
            return MyProviderLinks(
                links = array(op, wire, "links").map { linked(op, it) },
                providers = array(op, wire, "providers").map { linkable(op, it) },
            )
        }
    }

    suspend fun start(
        federationConfigId: UUID,
        redirectUri: String,
        currentPassword: Sensitive<String>,
        invitationToken: Sensitive<String>?,
    ): ProviderLinkStart {
        val op = "startProviderLink"
        requireConsoleSession(op)
        // §38.1 rule 11: `redirect_uri` is passed verbatim; the server checks it against the
        // deployment's SPA origins, and the SDK does not second-guess that list.
        val body = JsonObject(
            buildMap {
                put("federation_config_id", JsonPrimitive(federationConfigId.toString()))
                put("redirect_uri", JsonPrimitive(redirectUri))
                put("current_password", JsonPrimitive(currentPassword.expose()))
                invitationToken?.let { put("invitation_token", JsonPrimitive(it.expose())) }
            },
        )
        send(op, "POST", "$LINKS_PATH/start", body).use { response ->
            if (response.code != 200) throw errorFor(op, response)
            val wire = readObject(op, response)
            return ProviderLinkStart(
                authorizeUrl = string(op, wire, "authorize_url"),
                state = string(op, wire, "state"),
                expiresInSecs = (wire["expires_in_secs"] as? JsonPrimitive)?.longOrNull
                    ?: throw malformed(op, "expires_in_secs"),
            )
        }
    }

    suspend fun complete(state: String, code: Sensitive<String>): ProviderLinkResult {
        val op = "completeProviderLink"
        requireConsoleSession(op)
        val body = JsonObject(
            mapOf("state" to JsonPrimitive(state), "code" to JsonPrimitive(code.expose())),
        )
        return result(op, send(op, "POST", "$LINKS_PATH/complete", body))
    }

    suspend fun unlink(linkId: UUID, currentPassword: Sensitive<String>) {
        val op = "unlinkProvider"
        requireConsoleSession(op)
        val body = JsonObject(mapOf("current_password" to JsonPrimitive(currentPassword.expose())))
        send(op, "DELETE", "$LINKS_PATH/$linkId", body).use { response ->
            if (response.code != 204 && response.code != 200) throw errorFor(op, response)
        }
    }

    suspend fun native(
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        currentPassword: Sensitive<String>,
    ): ProviderLinkResult {
        val op = "linkProviderIdToken"
        requireConsoleSession(op)
        // `provider` is sent exactly as given (§37.2 rule 2): the config UUID or its slug.
        // `nonce` is the RAW nonce; the server hashes it to compare with the token's claim.
        val body = JsonObject(
            mapOf(
                "provider" to JsonPrimitive(provider),
                "id_token" to JsonPrimitive(idToken.expose()),
                "nonce" to JsonPrimitive(nonce.expose()),
                "current_password" to JsonPrimitive(currentPassword.expose()),
            ),
        )
        return result(op, send(op, "POST", "$LINKS_PATH/native", body))
    }

    // ---- mechanics ------------------------------------------------------

    /**
     * §38.1 rule 9: every operation here takes the token of a console sign-in and nothing
     * else. Refused locally, with no wire call, when this client holds none — and when it
     * has adopted a §6.1 device token, which is the credential the client would otherwise
     * send and which the server refuses `403` here: the SDK does not try a credential it
     * knows to be the wrong kind. (A §12/§14/§33/§37 token is never this client's own
     * credential; it is handed to the caller, so it cannot be sent here by accident.)
     */
    private fun requireConsoleSession(operation: String) {
        if (session.deviceToken() != null || session.cachedAccessToken() == null) {
            throw AuthError(
                "$operation requires a console sign-in (login() or another first-party " +
                    "sign-in) on this client; a device token or an OAuth2 client's token " +
                    "is refused for linking (CONTRACT.md §38.1 rule 9). Refused locally, " +
                    "nothing was sent.",
            )
        }
    }

    private suspend fun send(
        operation: String,
        method: String,
        path: String,
        body: JsonObject?,
        sent: SessionTag? = null,
    ): Response =
        withContext(Dispatchers.IO) {
            val builder = Request.Builder().url(baseUrl + path)
            sent?.let { builder.tag(SessionTag::class.java, it) }
            actingTenant?.let { builder.header(io.axiam.sdk.AxiamClient.ACTING_TENANT_HEADER, it.toString()) }
            val payload = body?.toString()?.toRequestBody(JSON_MEDIA)
            // §34.2 P11: a write is sent once, a bodiless DELETE included (as an empty body).
            builder.method(
                method,
                if (method == "GET") payload else OneShotBody(payload ?: ByteArray(0).toRequestBody(null)),
            )
            try {
                http.newCall(builder.build()).execute()
            } catch (e: IOException) {
                throw NetworkError("$operation: request failed: ${e.message}", e)
            }
        }

    private fun result(operation: String, response: Response): ProviderLinkResult =
        response.use {
            if (it.code != 200) throw errorFor(operation, it)
            val wire = readObject(operation, it)
            val link = wire["link"] ?: throw malformed(operation, "link")
            ProviderLinkResult(
                link = linked(operation, link),
                alreadyLinked = (wire["already_linked"] as? JsonPrimitive)?.booleanOrNull
                    ?: throw malformed(operation, "already_linked"),
            )
        }

    /**
     * §38.2. `404` is the §27 not-found error and `409` the §27 conflict error (both
     * [io.axiam.sdk.errors.AuthzError] by subtype, as §2 maps them); every other status goes
     * through §2's own mapper: `400` and `429` are [NetworkError] (the latter carrying
     * `Retry-After`), `401` [AuthError], `403` `AuthzError`. The messages name the operation
     * and the status only: nothing the request carried is echoed into them.
     */
    private fun errorFor(operation: String, response: Response): Throwable = when (response.code) {
        404 -> NotFoundError("$operation: not found")
        409 -> ConflictError("$operation: conflict", reasonCode(response))
        else -> ErrorMapper.fromHttpStatus(response.code, "$operation failed", response)
    }

    private fun reasonCode(response: Response): String? = try {
        val text = response.peekBody(MAX_ERROR_PEEK_BYTES).string()
        ((Json.parseToJsonElement(text) as? JsonObject)?.get("reason_code") as? JsonPrimitive)?.contentOrNull
    } catch (_: Exception) {
        null
    }

    private fun readObject(operation: String, response: Response): JsonObject {
        val text = response.body?.string().orEmpty()
        return try {
            Json.parseToJsonElement(text) as JsonObject
        } catch (e: Exception) {
            throw NetworkError("$operation: could not parse the server's response", e)
        }
    }

    private fun linked(operation: String, element: JsonElement): LinkedProvider {
        val o = element as? JsonObject ?: throw malformed(operation, "link")
        return LinkedProvider(
            id = uuid(operation, o, "id"),
            federationConfigId = uuid(operation, o, "federation_config_id"),
            providerName = string(operation, o, "provider_name"),
            providerKind = string(operation, o, "provider_kind"),
            externalAccount = string(operation, o, "external_account"),
            externalEmail = (o["external_email"]?.takeUnless { it is JsonNull } as? JsonPrimitive)?.contentOrNull,
            createdAt = string(operation, o, "created_at"),
        )
    }

    private fun linkable(operation: String, element: JsonElement): LinkableProvider {
        val o = element as? JsonObject ?: throw malformed(operation, "providers")
        return LinkableProvider(
            id = uuid(operation, o, "id"),
            providerName = string(operation, o, "provider_name"),
            providerKind = string(operation, o, "provider_kind"),
            protocol = string(operation, o, "protocol"),
            linkableInBrowser = bool(operation, o, "linkable_in_browser"),
            linkableWithNativeToken = bool(operation, o, "linkable_with_native_token"),
        )
    }

    private fun array(operation: String, o: JsonObject, key: String): JsonArray =
        o[key] as? JsonArray ?: throw malformed(operation, key)

    private fun string(operation: String, o: JsonObject, key: String): String {
        val p = o[key] as? JsonPrimitive
        return if (p != null && p.isString) p.content else throw malformed(operation, key)
    }

    private fun bool(operation: String, o: JsonObject, key: String): Boolean =
        (o[key] as? JsonPrimitive)?.booleanOrNull ?: throw malformed(operation, key)

    private fun uuid(operation: String, o: JsonObject, key: String): UUID = try {
        UUID.fromString(string(operation, o, key))
    } catch (e: IllegalArgumentException) {
        throw malformed(operation, key)
    }

    private fun malformed(operation: String, key: String) =
        NetworkError("$operation: the server's response has no valid `$key`")

    private companion object {
        const val LINKS_PATH = "/api/v1/users/me/federation-links"
        const val MAX_ERROR_PEEK_BYTES = 8192L
        val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
    }
}
