package io.axiam.sdk.account

import io.axiam.sdk.Sensitive
import io.axiam.sdk.errors.ValidationError
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/**
 * `factor_proof` (CONTRACT.md §5.2 rule 4, contract 1.77): proof of a second factor the account
 * already has, sent beside the first proof. It is one of two forms, so that neither both nor half of
 * one can be built. The content cannot be read back and is in no log or error.
 */
class SecondFactorProof private constructor(private val members: JsonObject) {

    /** The body member this proof is. Never pass it to a log. */
    internal fun member(): Pair<String, JsonObject> = "factor_proof" to members

    /** Never the content. */
    override fun toString(): String = "SecondFactorProof([SENSITIVE])"

    companion object {
        /** A code of the authenticator app the account has now. Each code works once. */
        @JvmStatic
        fun totpCode(code: Sensitive<String>): SecondFactorProof =
            SecondFactorProof(JsonObject(mapOf("totp_code" to JsonPrimitive(code.expose()))))

        /**
         * A passkey or security key of the account: [stateToken] of
         * [io.axiam.sdk.AxiamClient.webauthnStepUpStart] and [response], the authenticator's answer
         * to that challenge as the platform gave it.
         *
         * @throws ValidationError when [response] is not a JSON object
         */
        @JvmStatic
        fun webauthn(stateToken: Sensitive<String>, response: String): SecondFactorProof {
            // Without a cause: the parser quotes its input.
            val parsed = runCatching { Json.parseToJsonElement(response) }.getOrNull() as? JsonObject
                ?: throw ValidationError("the authenticator response must be a JSON object (CONTRACT.md §24.6a)")
            return SecondFactorProof(
                JsonObject(mapOf("state_token" to JsonPrimitive(stateToken.expose()), "response" to parsed)),
            )
        }
    }
}
