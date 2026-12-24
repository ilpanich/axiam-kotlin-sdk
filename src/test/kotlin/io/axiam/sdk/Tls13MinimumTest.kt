package io.axiam.sdk

import io.axiam.sdk.internal.TlsFactory
import io.axiam.sdk.reactor.reactorConnectionFactory
import okhttp3.Request
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Test
import java.io.IOException
import java.net.InetAddress
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

/**
 * CONTRACT.md §6.3 (contract 1.73) — TLS 1.3 minimum. Against a local server trusted through
 * `customCa`, on every transport the SDK builds (REST, the JWKS fetch, the §22 AMQP reactor): a
 * server capped at TLS 1.2 is refused, and a TLS 1.3 server handshakes. The §6.2 "no global state"
 * test in [PostQuantumKexTest] covers rule 2.
 */
class Tls13MinimumTest {

    // ---- REST ---------------------------------------------------------------------------------

    @Test
    fun `REST - a TLS 1_2-only server is refused`() = LocalTlsServer(TLS_1_2).use { server ->
        client(server).use { c -> assertThrows(IOException::class.java) { restGet(c, server.url) } }
        assertEquals(false, server.nextHandshake())
    }

    @Test
    fun `REST - a TLS 1_3 server is accepted`() = LocalTlsServer(TLS_1_3).use { server ->
        client(server).use { c -> assertEquals("ok", restGet(c, server.url)) }
        assertEquals(true, server.nextHandshake())
    }

    @Test
    fun `REST - a base client whose specs allow only TLS 1_2 cannot lower the floor`() {
        val tls12Only = okhttp3.ConnectionSpec.Builder(okhttp3.ConnectionSpec.MODERN_TLS)
            .tlsVersions(okhttp3.TlsVersion.TLS_1_2)
            .build()
        val base = okhttp3.OkHttpClient.Builder().connectionSpecs(listOf(tls12Only)).build()
        LocalTlsServer(TLS_1_2).use { server ->
            AxiamClient.builder(server.url, TestSupport.TENANT_ID).acceptAnyTenantAudience().customCa(server.caPem).httpClient(base).build()
                .use { c ->
                    assertEquals(listOf(AxiamClient.TLS_1_3_ONLY), c.okHttpClient().connectionSpecs)
                    assertThrows(IOException::class.java) { restGet(c, server.url) }
                }
            assertEquals(false, server.nextHandshake())
        }
    }

    // ---- JWKS ---------------------------------------------------------------------------------

    @Test
    fun `JWKS - a TLS 1_2-only server is refused`() = LocalTlsServer(TLS_1_2).use { server ->
        client(server).use { c -> jwksFetch(c) }
        assertEquals(false, server.nextHandshake())
    }

    @Test
    fun `JWKS - a TLS 1_3 server is accepted`() = LocalTlsServer(TLS_1_3).use { server ->
        client(server).use { c -> jwksFetch(c) }
        assertEquals(true, server.nextHandshake())
    }

    // ---- AMQP ---------------------------------------------------------------------------------

    @Test
    fun `AMQP - a TLS 1_2-only broker is refused`() = LocalTlsServer(TLS_1_2).use { server ->
        amqpConnect(server)
        assertEquals(false, server.nextHandshake())
    }

    @Test
    fun `AMQP - a TLS 1_3 broker is accepted`() = LocalTlsServer(TLS_1_3).use { server ->
        amqpConnect(server)
        assertEquals(true, server.nextHandshake())
    }

    // ---- The factory itself -------------------------------------------------------------------

    @Test
    fun `every socket and engine the factory builds enables TLS 1_3 alone`() {
        val ctx = TlsFactory.build(null, null, null).sslContext
        val expected = listOf(TLS_1_3)
        assertEquals(expected, (ctx.socketFactory.createSocket() as SSLSocket).use { it.enabledProtocols.toList() })
        assertEquals(expected, ctx.createSSLEngine().enabledProtocols.toList())
        assertEquals(expected, ctx.createSSLEngine("localhost", 443).enabledProtocols.toList())
        assertEquals(expected, ctx.defaultSSLParameters.protocols.toList())
        val jwksDefault = TlsFactory.systemTrustSocketFactory.createSocket() as SSLSocket
        assertEquals(expected, jwksDefault.use { it.enabledProtocols.toList() })
    }

    // ---- Helpers ------------------------------------------------------------------------------

    private fun client(server: LocalTlsServer): AxiamClient =
        AxiamClient.builder(server.url, TestSupport.TENANT_ID).acceptAnyTenantAudience().customCa(server.caPem).build()

    private fun restGet(client: AxiamClient, url: String): String =
        client.okHttpClient().newCall(Request.Builder().url(url).build()).execute().use { it.body.string() }

    /** Triggers one JWKS fetch; the server is not AXIAM, so verification fails whatever the handshake did. */
    private fun jwksFetch(client: AxiamClient) {
        try {
            assertThrows(Exception::class.java) { client.verifySession(AccessTokenFixtures.mint(AccessTokenFixtures.newKey("k1"))) }
        } finally {
            client.jwksVerifier().awaitIdleForTesting()
        }
    }

    /** Opens a reactor connection; the server is not a broker, so only the TLS handshake can succeed. */
    private fun amqpConnect(server: LocalTlsServer) {
        val factory = reactorConnectionFactory("amqps://127.0.0.1:${server.port}", customCaPem = server.caPem)
        factory.isAutomaticRecoveryEnabled = false
        factory.connectionTimeout = 5_000
        factory.handshakeTimeout = 5_000
        assertThrows(Exception::class.java) { factory.newConnection().close() }
    }

    /** A local TLS server enabling only [protocol], answering every request with `ok`. */
    private class LocalTlsServer(protocol: String) : AutoCloseable {
        private val outcomes = LinkedBlockingQueue<Boolean>()
        private val socket: SSLServerSocket
        val caPem: ByteArray
        val port: Int get() = socket.localPort
        val url: String get() = "https://127.0.0.1:$port/"

        init {
            val ca = HeldCertificate.Builder().certificateAuthority(0).commonName("TLS Floor Test CA").build()
            val leaf = HeldCertificate.Builder()
                .commonName("localhost")
                .addSubjectAlternativeName("localhost")
                .addSubjectAlternativeName("127.0.0.1")
                .signedBy(ca)
                .build()
            val ctx = HandshakeCertificates.Builder().heldCertificate(leaf, ca.certificate).build().sslContext()
            socket = ctx.serverSocketFactory.createServerSocket(0, 50, InetAddress.getLoopbackAddress()) as SSLServerSocket
            socket.enabledProtocols = arrayOf(protocol)
            caPem = ca.certificatePem().toByteArray()
            thread(isDaemon = true) {
                while (!socket.isClosed) {
                    val conn = try {
                        socket.accept() as SSLSocket
                    } catch (_: IOException) {
                        break
                    }
                    thread(isDaemon = true) { serve(conn) }
                }
            }
        }

        private fun serve(conn: SSLSocket) = conn.use {
            it.soTimeout = 10_000
            try {
                it.startHandshake()
            } catch (_: IOException) {
                outcomes.put(false)
                return@use
            }
            outcomes.put(true)
            runCatching {
                it.inputStream.read(ByteArray(4096))
                it.outputStream.write("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".toByteArray())
                it.outputStream.flush()
            }
        }

        /** The next connection's outcome: `true` handshake completed, `false` failed, `null` none seen. */
        fun nextHandshake(): Boolean? = outcomes.poll(10, TimeUnit.SECONDS)

        override fun close() = socket.close()
    }

    private companion object {
        const val TLS_1_2 = "TLSv1.2"
        const val TLS_1_3 = "TLSv1.3"
    }
}
