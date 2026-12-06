package io.axiam.sdk.management

import io.axiam.sdk.internal.ManagementTransport
import io.axiam.sdk.management.models.Certificate
import io.axiam.sdk.management.models.CertificateType
import io.axiam.sdk.management.models.CreateCaCertificateRequest
import io.axiam.sdk.management.models.CreateCertificateRequest
import io.axiam.sdk.management.models.KeyAlgorithm
import kotlinx.coroutines.test.runTest
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.util.UUID

/**
 * CONTRACT.md §34.15 (contract 1.71) — `KeyAlgorithm` gains `EcdsaP384` and
 * `EcdsaP521`, and is decoded as an **open** enumeration (§27.13 rule 2,
 * extended from `CertificateType` to `KeyAlgorithm`).
 *
 * Clause (f): a `Certificate` and a list of them decode with `"EcdsaP384"`,
 * `"EcdsaP521"` and a value this SDK does not know. Clause (c): a request
 * builder sends both new values, and never re-sends an unknown one (§34.4 R-22).
 * The §6.1 client-identity half of (f) is in `io.axiam.sdk.MtlsTest`.
 */
class Contract171ModelsTest : ManagementTestBase() {

    private fun certificateJson(keyAlgorithm: String, id: UUID = UUID.randomUUID()): String =
        """{"cert_type": "Device", "created_at": "2026-12-06T00:00:00Z",
            "fingerprint": "ab", "id": "$id", "issuer_ca_id": "$EXAMPLE_ID",
            "key_algorithm": "$keyAlgorithm", "metadata": {},
            "not_after": "2027-12-06T00:00:00Z", "not_before": "2026-12-06T00:00:00Z",
            "public_cert_pem": "pem", "status": "Active", "subject": "device-001",
            "tenant_id": "$TENANT_ID"}"""

    @Test
    fun `a Certificate decodes each new key_algorithm and an unknown one`() {
        for ((wire, expected) in listOf(
            "EcdsaP384" to KeyAlgorithm.ECDSA_P384,
            "EcdsaP521" to KeyAlgorithm.ECDSA_P521,
            "MlDsa65" to KeyAlgorithm.UNKNOWN,
        )) {
            val cert = ManagementTransport.WIRE.decodeFromString(Certificate.serializer(), certificateJson(wire))
            assertEquals(expected, cert.keyAlgorithm, "key_algorithm \"$wire\"")
        }
    }

    @Test
    fun `certificates list survives a key_algorithm this SDK does not know`() = runTest {
        mount(
            "GET", "/api/v1/certificates", 200,
            """{"items": [${certificateJson("EcdsaP384")}, ${certificateJson("EcdsaP521")},
                ${certificateJson("MlDsa65")}, ${certificateJson("Ed25519")}],
                "total": 4, "offset": 0, "limit": 50}""",
        )

        val page = client.certificates.list(PageRequest(limit = 50))

        assertEquals(
            listOf(KeyAlgorithm.ECDSA_P384, KeyAlgorithm.ECDSA_P521, KeyAlgorithm.UNKNOWN, KeyAlgorithm.ED25519),
            page.items.map { it.keyAlgorithm },
            "one certificate with an unknown key algorithm must not fail certificates.list",
        )
    }

    @Test
    fun `the new values round-trip to the server's spelling`() {
        for ((wire, known) in listOf(
            "Rsa4096" to KeyAlgorithm.RSA4096,
            "Ed25519" to KeyAlgorithm.ED25519,
            "EcdsaP384" to KeyAlgorithm.ECDSA_P384,
            "EcdsaP521" to KeyAlgorithm.ECDSA_P521,
        )) {
            assertEquals(known, Json.decodeFromString(KeyAlgorithm.serializer(), "\"$wire\""))
            assertEquals("\"$wire\"", Json.encodeToString(KeyAlgorithm.serializer(), known))
        }
    }

    /** Clause (c): the SDK does not refuse either new value client-side. */
    @Test
    fun `generate sends EcdsaP384 and a CA generate sends EcdsaP521`() = runTest {
        mount(
            "POST", "/api/v1/certificates", 201,
            certificateJson("EcdsaP384").replaceFirst("{", "{\"private_key_pem\": \"k\", "),
        )
        val generated = client.certificates.generate(
            CreateCertificateRequest(
                certType = CertificateType.SERVER,
                issuerCaId = EXAMPLE_ID,
                keyAlgorithm = KeyAlgorithm.ECDSA_P384,
                subject = "api.lakeside.internal",
                validityDays = 90,
            ),
        )
        assertEquals(KeyAlgorithm.ECDSA_P384, generated.keyAlgorithm)
        assertEquals(
            "EcdsaP384",
            route("POST", "/api/v1/certificates").last().json()["key_algorithm"]!!.jsonPrimitive.content,
        )

        val ca = ManagementTransport.WIRE.encodeToJsonElement(
            CreateCaCertificateRequest.serializer(),
            CreateCaCertificateRequest(keyAlgorithm = KeyAlgorithm.ECDSA_P521, subject = "Root", validityDays = 1),
        ) as JsonObject
        assertEquals("EcdsaP521", ca["key_algorithm"]!!.jsonPrimitive.content)
    }

    /** §34.4 R-22: a decoded unknown value is refused locally, never re-sent. */
    @Test
    fun `an unknown key_algorithm is never re-sent`() {
        val unknown = Json.decodeFromString(KeyAlgorithm.serializer(), "\"MlDsa65\"")
        assertEquals(KeyAlgorithm.UNKNOWN, unknown)
        assertThrows(SerializationException::class.java) {
            ManagementTransport.WIRE.encodeToJsonElement(
                CreateCertificateRequest.serializer(),
                CreateCertificateRequest(
                    certType = CertificateType.DEVICE,
                    issuerCaId = EXAMPLE_ID,
                    keyAlgorithm = unknown,
                    subject = "device-001",
                    validityDays = 90,
                ),
            )
        }
    }
}
