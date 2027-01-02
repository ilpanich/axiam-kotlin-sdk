package io.axiam.sdk.account

import io.axiam.sdk.internal.readText
import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.ErrorMapper
import io.axiam.sdk.errors.ErrorMapper.withRefusal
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
 * The wire half of CONTRACT.md §38 rows 1 and 3, and its rules 14 to 19: linking a sign-in provider to the
 * signed-in account. [io.axiam.sdk.AxiamClient] holds one and exposes its operations.
 *
 * Everything here rides the client's ONE OkHttp client, and so its one §4 cookie jar: the
 * browser-binding cookie `start` sets is presented on `complete` without anything in this
 * class touching it (§38.1 rule 10).
 *
 * **No §16 retry** (§38.1 rule 12). Most carry a proof or a password,
 * whose wrong value counts toward the tenant's lockout, and the others something single-use,
 * a state or a link offer: each is exactly one request. The read is refreshed and replayed once on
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
                stepUp = optional(wire, "step_up"),
                firstPassword = optional(wire, "first_password"),
                managed = (wire["managed"] as? JsonPrimitive)?.booleanOrNull == true,
            )
        }
    }

    suspend fun start(
        op: String,
        federationConfigId: UUID,
        redirectUri: String,
        proof: LinkProof,
        invitationToken: Sensitive<String>?,
        factorProof: SecondFactorProof? = null,
    ): ProviderLinkStart {
        requireConsoleSession(op)
        // §38.1 rule 11: `redirect_uri` is passed verbatim; the server checks it against the
        // deployment's SPA origins, and the SDK does not second-guess that list.
        val body = JsonObject(
            buildMap {
                put("federation_config_id", JsonPrimitive(federationConfigId.toString()))
                put("redirect_uri", JsonPrimitive(redirectUri))
                plusAssign(proof.member())
                invitationToken?.let { put("invitation_token", JsonPrimitive(it.expose())) }
                factorProof?.member()?.let { plusAssign(it) }
            },
        )
        return started(op, post(op, "$LINKS_PATH/start", body))
    }

    suspend fun startStepUp(linkId: UUID, redirectUri: String): ProviderLinkStart {
        val op = "startProviderLinkStepUp"
        requireConsoleSession(op)
        val body = strings("link_id" to linkId.toString(), "redirect_uri" to redirectUri)
        return started(op, post(op, "$LINKS_PATH/step-up/start", body))
    }

    suspend fun completeStepUp(
        state: String,
        code: Sensitive<String>,
        callbackConfigId: UUID? = null,
        iss: String? = null,
    ): ProviderLinkStepUp {
        val op = "completeProviderLinkStepUp"
        requireConsoleSession(op)
        val wire = post(op, "$LINKS_PATH/step-up/complete", callback(state, code, callbackConfigId, iss))
        return ProviderLinkStepUp(
            stepUpToken = Sensitive.of(string(op, wire, "step_up_token")),
            expiresInSecs = seconds(op, wire),
        )
    }

    suspend fun complete(
        state: String,
        code: Sensitive<String>,
        callbackConfigId: UUID? = null,
        iss: String? = null,
    ): ProviderLinkResult {
        val op = "completeProviderLink"
        requireConsoleSession(op)
        return result(op, post(op, "$LINKS_PATH/complete", callback(state, code, callbackConfigId, iss)))
    }

    suspend fun unlink(op: String, linkId: UUID, proof: LinkProof, factorProof: SecondFactorProof? = null) {
        requireConsoleSession(op)
        val body = JsonObject(listOfNotNull(proof.member(), factorProof?.member()).toMap())
        sendForNothing(op, "DELETE", "$LINKS_PATH/$linkId", body)
    }

    suspend fun startNative(provider: String): NativeProviderLinkStart {
        val op = "startNativeProviderLink"
        requireConsoleSession(op)
        val wire = post(op, "$LINKS_PATH/native/start", strings("provider" to provider))
        return NativeProviderLinkStart(
            state = string(op, wire, "state"),
            nonce = Sensitive.of(string(op, wire, "nonce")),
            nonceSha256 = string(op, wire, "nonce_sha256"),
            expiresInSecs = seconds(op, wire),
        )
    }

    suspend fun native(
        op: String,
        provider: String,
        idToken: Sensitive<String>,
        nonce: Sensitive<String>,
        proof: LinkProof,
        state: String?,
        factorProof: SecondFactorProof? = null,
    ): ProviderLinkResult {
        requireConsoleSession(op)
        // `provider` is sent exactly as given (§37.2 rule 2): the config UUID or its slug.
        // `nonce` is the RAW nonce; the server hashes it to compare with the token's claim.
        val body = JsonObject(
            buildMap {
                put("provider", JsonPrimitive(provider))
                put("id_token", JsonPrimitive(idToken.expose()))
                put("nonce", JsonPrimitive(nonce.expose()))
                plusAssign(proof.member())
                state?.let { put("state", JsonPrimitive(it)) }
                factorProof?.member()?.let { plusAssign(it) }
            },
        )
        return result(op, post(op, "$LINKS_PATH/native", body))
    }

    /** Public, like [declineOffer]: the browser's binding cookie is what the server checks. */
    suspend fun offer(offer: Sensitive<String>): ProviderLinkOffer {
        val op = "getProviderLinkOffer"
        val wire = post(op, OFFER_PATH, strings("offer" to offer.expose()))
        return ProviderLinkOffer(
            providerName = string(op, wire, "provider_name"),
            providerKind = string(op, wire, "provider_kind"),
            federationConfigId = uuid(op, wire, "federation_config_id"),
            externalAccount = string(op, wire, "external_account"),
            externalName = optional(wire, "external_name"),
            email = string(op, wire, "email"),
            orgSlug = string(op, wire, "org_slug"),
            tenantSlug = optional(wire, "tenant_slug"),
            expiresInSecs = seconds(op, wire),
        )
    }

    suspend fun declineOffer(offer: Sensitive<String>) =
        sendForNothing("declineProviderLinkOffer", "POST", "$OFFER_PATH/decline", strings("offer" to offer.expose()))

    suspend fun acceptOffer(
        offer: Sensitive<String>,
        proof: LinkProof?,
        factorProof: SecondFactorProof? = null,
    ): ProviderLinkResult {
        val op = "acceptProviderLinkOffer"
        requireConsoleSession(op)
        val body = JsonObject(strings("offer" to offer.expose()) + listOfNotNull(proof?.member(), factorProof?.member()))
        return result(op, post(op, "$LINKS_PATH/offer/complete", body))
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

    /** Sends [body] once and reads the `200`'s object. */
    private suspend fun post(operation: String, path: String, body: JsonObject): JsonObject =
        send(operation, "POST", path, body).use {
            if (it.code != 200) throw errorFor(operation, it)
            readObject(operation, it)
        }

    private suspend fun sendForNothing(operation: String, method: String, path: String, body: JsonObject) =
        send(operation, method, path, body).use {
            if (it.code != 204 && it.code != 200) throw errorFor(operation, it)
        }

    /** §12.1 rule 12e: the two optional members go as given, or not at all. */
    private fun callback(state: String, code: Sensitive<String>, callbackConfigId: UUID?, iss: String?) = strings(
        *listOfNotNull(
            "state" to state,
            "code" to code.expose(),
            callbackConfigId?.let { "callback_config_id" to it.toString() },
            iss?.let { "iss" to it },
        ).toTypedArray(),
    )

    private fun strings(vararg members: Pair<String, String>) = JsonObject(members.toMap().mapValues { JsonPrimitive(it.value) })

    private fun started(operation: String, wire: JsonObject) = ProviderLinkStart(
        authorizeUrl = string(operation, wire, "authorize_url"),
        state = string(operation, wire, "state"),
        expiresInSecs = seconds(operation, wire),
    )

    private fun result(operation: String, wire: JsonObject) = ProviderLinkResult(
        link = linked(operation, wire["link"] ?: throw malformed(operation, "link")),
        alreadyLinked = bool(operation, wire, "already_linked"),
    )

    /**
     * §38.2. `404` is the §27 not-found error and `409` the §27 conflict error (both
     * [io.axiam.sdk.errors.AuthzError] by subtype, as §2 maps them); every other status goes
     * through §2's own mapper: `400` and `429` are [NetworkError] (the latter carrying
     * `Retry-After`), `401` [AuthError], `403` `AuthzError`. The messages name the operation
     * and the status only: nothing the request carried is echoed into them. What the server said
     * is in the members of the error.
     */
    private fun errorFor(operation: String, response: Response): Throwable = when (response.code) {
        404 -> NotFoundError("$operation: not found").withRefusal(response)
        409 -> ConflictError("$operation: conflict").withRefusal(response)
        else -> ErrorMapper.fromHttpStatus(response.code, "$operation failed", response)
    }

    private fun readObject(operation: String, response: Response): JsonObject {
        val text = response.readText(operation)
        return try {
            Json.parseToJsonElement(text) as JsonObject
        } catch (_: Exception) {
            // Without its cause: the parser quotes its input, which may be a token or a nonce.
            throw NetworkError("$operation: could not parse the server's response")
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
            externalEmail = optional(o, "external_email"),
            createdAt = string(operation, o, "created_at"),
            canStepUp = (o["can_step_up"] as? JsonPrimitive)?.booleanOrNull,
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

    private fun optional(o: JsonObject, key: String): String? = (o[key] as? JsonPrimitive)?.contentOrNull

    private fun seconds(operation: String, o: JsonObject): Long =
        (o["expires_in_secs"] as? JsonPrimitive)?.longOrNull ?: throw malformed(operation, "expires_in_secs")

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
        const val OFFER_PATH = "/api/v1/auth/federation/link-offer"
        val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()
    }
}
