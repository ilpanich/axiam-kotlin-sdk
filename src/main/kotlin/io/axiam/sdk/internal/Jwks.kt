package io.axiam.sdk.internal

import com.nimbusds.jose.JWSAlgorithm
import com.nimbusds.jose.JWSObject
import com.nimbusds.jose.crypto.ECDSAVerifier
import com.nimbusds.jose.crypto.Ed25519Verifier
import com.nimbusds.jose.jwk.Curve
import com.nimbusds.jose.jwk.ECKey
import com.nimbusds.jose.jwk.JWK
import com.nimbusds.jose.jwk.JWKSet
import com.nimbusds.jose.jwk.OctetKeyPair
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
     * The keys among [entries] this SDK can use: Ed25519 (`OKP`) and P-384 (`EC`) keys. The key
     * decides the algorithm: an `alg` member that is present and is not that key's own (`""`, `null`
     * and a non-string included) rules the entry out. The raw member is inspected because Nimbus
     * reads `null` as absent.
     */
    fun usableKeys(entries: List<Map<String, Any?>>): JWKSet = JWKSet(
        entries.mapNotNull { entry ->
            val key = runCatching { JWK.parse(entry) }.getOrNull() ?: return@mapNotNull null
            val algorithm = algorithmOf(key) ?: return@mapNotNull null
            key.takeIf { "alg" !in entry || entry["alg"] == algorithm.name }
        },
    )

    /** The one algorithm a signature under [key] may name (§10.1 rule 1), or `null` when the key is of no use. */
    fun algorithmOf(key: JWK): JWSAlgorithm? = when {
        key is OctetKeyPair && key.curve == Curve.Ed25519 -> JWSAlgorithm.EdDSA
        key is ECKey && key.curve == Curve.P_384 -> JWSAlgorithm.ES384
        else -> null
    }

    /** Whether [alg] is one of the two algorithms this SDK accepts. The list is compiled in. */
    fun isSupported(alg: Any?): Boolean = alg == JWSAlgorithm.EdDSA || alg == JWSAlgorithm.ES384

    /** An `r || s` signature of P-384 (RFC 7518 §3.4). */
    private const val ES384_SIGNATURE_BYTES = 96

    /**
     * Whether the signature of [jws] verifies under [key]. The header's `alg` must be the key's own,
     * and an `ES384` signature must be the 96 bytes of `r || s`.
     */
    fun verifies(jws: JWSObject, key: JWK): Boolean {
        val algorithm = algorithmOf(key) ?: return false
        if (jws.header.algorithm != algorithm) return false
        val verifier = if (key is ECKey) {
            if (jws.signature.decode().size != ES384_SIGNATURE_BYTES) return false
            ECDSAVerifier(key.toECPublicKey())
        } else {
            Ed25519Verifier((key as OctetKeyPair).toPublicJWK())
        }
        return jws.verify(verifier)
    }
}
