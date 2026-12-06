package io.axiam.sdk

import io.axiam.sdk.errors.NetworkError
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.MockWebServer
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.ValueSource
import java.io.File
import java.nio.file.Files
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.interfaces.ECPublicKey

/**
 * §6.1 mTLS: a MockWebServer configured with requireClientAuth over HTTPS. All
 * PKI (root CA, server cert, client cert) is generated at test time — in memory
 * via okhttp-tls, or (for the §34.15 P-384/P-521 cases) by `openssl` into a
 * temporary directory deleted afterwards. No key material is ever committed.
 */
class MtlsTest {

    private lateinit var server: MockWebServer
    private lateinit var rootCaPem: String
    private lateinit var clientCertPem: String
    private lateinit var clientKeyPem: String

    @BeforeEach
    fun setUp() {
        val rootCa = HeldCertificate.Builder()
            .certificateAuthority(0)
            .commonName("AXIAM Test Root CA")
            .build()

        val serverCert = HeldCertificate.Builder()
            .commonName("localhost")
            .addSubjectAlternativeName("localhost")
            .addSubjectAlternativeName("127.0.0.1")
            .signedBy(rootCa)
            .build()

        val clientCert = HeldCertificate.Builder()
            .commonName("device-1")
            .signedBy(rootCa)
            .build()

        rootCaPem = rootCa.certificatePem()
        clientCertPem = clientCert.certificatePem()
        clientKeyPem = clientCert.privateKeyPkcs8Pem()

        val serverHandshake = HandshakeCertificates.Builder()
            .heldCertificate(serverCert)
            .addTrustedCertificate(rootCa.certificate) // trust client certs signed by the root
            .build()

        server = MockWebServer()
        server.useHttps(serverHandshake.sslSocketFactory(), false)
        server.requireClientAuth()
        server.start()
    }

    @AfterEach
    fun tearDown() = server.shutdown()

    @Test
    fun `client presenting a certificate completes the mTLS handshake`() = runBlocking {
        server.enqueue(TestSupport.json(200, """{"allowed":true}"""))
        val client = AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID)
            .customCa(rootCaPem.toByteArray())
            .clientCertificate(clientCertPem.toByteArray(), clientKeyPem.toByteArray())
            .build()
        client.use {
            val result = it.checkAccess("read", "r-1")
            assertTrue(result.allowed)
        }
    }

    @Test
    fun `client without a certificate fails the required client auth`() {
        // Trusts the server (customCa) but presents NO client identity — the
        // server's requireClientAuth rejects the handshake → NetworkError.
        val client = AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID)
            .customCa(rootCaPem.toByteArray())
            .build()
        client.use {
            assertThrows(NetworkError::class.java) {
                runBlocking { it.checkAccess("read", "r-1") }
            }
        }
    }

    @Test
    fun `mTLS configured with only one of cert or key is rejected at construction`() {
        assertThrows(NetworkError::class.java) {
            // Reflectively force the invalid one-sided state is not possible via the
            // public builder (clientCertificate takes both), so assert the builder
            // path with a garbage PEM key surfaces a clear construction error.
            AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID)
                .customCa(rootCaPem.toByteArray())
                .clientCertificate(clientCertPem.toByteArray(), "not-a-pem-key".toByteArray())
                .build()
        }
    }

    /**
     * CONTRACT.md §34.15 (contract 1.71) clauses (d) and (e): a PEM PKCS#8
     * ECDSA P-384 (MUST) or P-521 (SHOULD) client identity, issued under a CA
     * on the same curve, loads at construction and is presented in the
     * handshake; and a server whose own certificate is on that curve, under
     * that CA trusted through `customCa`, is verified like any other.
     *
     * The JDK's JSSE signs and verifies both curves (`ecdsa_secp384r1_sha384`,
     * `ecdsa_secp521r1_sha512`), so neither is declined.
     *
     * The PKI is generated at test time with the `openssl` CLI into a temporary
     * directory and deleted afterwards (repository rule: no committed private
     * keys). okhttp-tls's `HeldCertificate.Builder` cannot be used here: it
     * always writes the P-256 curve OID into the public key it encodes.
     */
    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = ["P-384", "P-521"])
    fun `an ECDSA client identity and server chain on the curve complete the mTLS handshake`(curve: String) {
        assumeTrue(opensslAvailable(), "the openssl CLI is needed to generate $curve test PKI")
        val dir = Files.createTempDirectory("axiam-ec-pki").toFile()
        try {
            val pki = EcPki.generate(dir, curve)
            val serverHeld = HeldCertificate.decode(pki.serverCertPem + pki.serverKeyPem)
            val ecServer = MockWebServer()
            ecServer.useHttps(
                HandshakeCertificates.Builder()
                    .heldCertificate(serverHeld)
                    .addTrustedCertificate(pki.caCert)
                    .build()
                    .sslSocketFactory(),
                false,
            )
            ecServer.requireClientAuth()
            ecServer.start()
            try {
                ecServer.enqueue(TestSupport.json(200, """{"allowed":true}"""))
                val client = AxiamClient.builder(ecServer.url("/").toString(), TestSupport.TENANT_ID)
                    .customCa(pki.caCertPem.toByteArray())
                    .clientCertificate(pki.clientCertPem.toByteArray(), pki.clientKeyPem.toByteArray())
                    .build()
                client.use { runBlocking { assertTrue(it.checkAccess("read", "r-1").allowed) } }

                val presented = ecServer.takeRequest().handshake!!.peerCertificates.first() as X509Certificate
                assertEquals(pki.clientCert, presented, "the server saw the $curve client certificate")
                assertEquals(
                    if (curve == "P-384") 384 else 521,
                    (presented.publicKey as ECPublicKey).params.curve.field.fieldSize,
                )
            } finally {
                ecServer.shutdown()
            }
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun opensslAvailable(): Boolean = try {
        ProcessBuilder("openssl", "version").redirectErrorStream(true).start().waitFor() == 0
    } catch (_: Exception) {
        false
    }

    /** A CA, a `localhost` server leaf and a client leaf, all on one curve, made by `openssl`. */
    private class EcPki(dir: File) {
        val caCertPem = File(dir, "ca.crt").readText()
        val serverCertPem = File(dir, "server.crt").readText()
        val serverKeyPem = File(dir, "server.key").readText()
        val clientCertPem = File(dir, "client.crt").readText()
        val clientKeyPem = File(dir, "client.key").readText()
        val caCert = parse(caCertPem)
        val clientCert = parse(clientCertPem)

        companion object {
            private fun parse(pem: String) = CertificateFactory.getInstance("X.509")
                .generateCertificate(pem.byteInputStream()) as X509Certificate

            fun generate(dir: File, curve: String): EcPki {
                val digest = if (curve == "P-384") "-sha384" else "-sha512"
                File(dir, "ca.ext").writeText(
                    "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n",
                )
                File(dir, "server.ext").writeText(
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
                        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
                )
                File(dir, "client.ext").writeText(
                    "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n" +
                        "extendedKeyUsage=clientAuth\n",
                )
                for (name in listOf("ca", "server", "client")) {
                    run(dir, "openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:$curve",
                        "-out", "$name.key")
                    run(dir, "openssl", "req", "-new", "-key", "$name.key", "-subj", "/CN=axiam-test-$name",
                        "-out", "$name.csr")
                }
                run(dir, "openssl", "x509", "-req", "-in", "ca.csr", "-signkey", "ca.key", digest,
                    "-days", "1", "-extfile", "ca.ext", "-out", "ca.crt")
                for ((name, serial) in listOf("server" to "2", "client" to "3")) {
                    run(dir, "openssl", "x509", "-req", "-in", "$name.csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                        "-set_serial", serial, digest, "-days", "1", "-extfile", "$name.ext", "-out", "$name.crt")
                }
                return EcPki(dir)
            }

            private fun run(dir: File, vararg cmd: String) {
                val p = ProcessBuilder(*cmd).directory(dir).redirectErrorStream(true).start()
                val out = p.inputStream.bufferedReader().readText()
                check(p.waitFor() == 0) { "${cmd.joinToString(" ")} failed: $out" }
            }
        }
    }
}
