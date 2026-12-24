package io.axiam.sdk.internal

import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.util.JSONObjectUtils

/**
 * Reading a JWKS document entry by entry, so that one entry this SDK cannot use
 * never stops the others from loading (CONTRACT.md §12.4 rule 1).
 */
internal object Jwks {

    /** The entries that are JSON objects with a string `kty`; `null` when [body] has no `keys` array. */
    @Suppress("UNCHECKED_CAST")
    fun entries(body: String): List<Map<String, Any?>>? =
        (JSONObjectUtils.parse(body)["keys"] as? List<*>)
            ?.filterIsInstance<Map<*, *>>()
            ?.filter { it["kty"] is String }
            ?.map { it as Map<String, Any?> }

    /**
     * The keys among [entries] this SDK can use. The key decides the algorithm:
     * an `alg` member that is present and not `EdDSA` (`""`, `null` and a
     * non-string included) rules the entry out. The raw member is inspected
     * because Nimbus reads `null` as absent.
     */
    fun usableKeys(entries: List<Map<String, Any?>>): JWKSet = JWKSet(
        entries.filter { "alg" !in it || it["alg"] == "EdDSA" }
            .mapNotNull { runCatching { JWK.parse(it) }.getOrNull() },
    )
}
