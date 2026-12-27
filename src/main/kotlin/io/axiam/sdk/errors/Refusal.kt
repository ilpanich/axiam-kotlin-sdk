package io.axiam.sdk.errors

import io.axiam.sdk.Sensitive
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** The members of an AXIAM error body the error types expose, each `null` when absent. */
internal class Refusal(
    val error: String? = null,
    val reasonCode: String? = null,
    val message: String? = null,
    /** Never stored with a serialized error. */
    @Transient val linkOffer: Sensitive<String>? = null,
) : java.io.Serializable {

    companion object {
        private const val serialVersionUID = 1L

        /** Reads [body]; a body that is not a JSON object carries nothing. */
        fun parse(body: String): Refusal {
            val members = runCatching { Json.parseToJsonElement(body) as? JsonObject }.getOrNull() ?: return Refusal()
            fun string(key: String) = (members[key] as? JsonPrimitive)?.takeIf { it.isString }?.content
            return Refusal(
                error = string("error"),
                reasonCode = string("reason_code"),
                message = string("message"),
                linkOffer = string("link_offer")?.let { Sensitive.of(it) },
            )
        }
    }
}
