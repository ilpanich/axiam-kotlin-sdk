package io.axiam.sdk

import io.axiam.sdk.internal.NamedGroupsAccess
import io.axiam.sdk.internal.PostQuantumTls
import io.axiam.sdk.reactor.reactorConnectionFactory
import okhttp3.Request
import okhttp3.tls.HandshakeCertificates
import okhttp3.tls.HeldCertificate
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Assumptions.assumeTrue
import org.junit.jupiter.api.Test
import java.io.BufferedReader
import java.io.File
import java.io.IOException
import java.io.InputStreamReader
import java.nio.file.Files
import java.security.Security
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread

/**
 * CONTRACT.md §6.2 (contract 1.70) — the three required tests, per shipped transport (REST and
 * the §22 AMQP reactor transport), against a local TLS 1.3 server that accepts exactly ONE
 * key-exchange group.
 *
 * Every assertion about the hybrid group is made *according to the capability query*: where
 * [AxiamClient.postQuantumKexAvailable] says `true` the handshake with a hybrid-only server must
 * succeed, and where it says `false` it must fail. That keeps the query honest, and makes the test
 * correct on the JDK 17 floor (no `X25519MLKEM768` in JSSE) and on a JDK that has it alike.
 *
 * The server is `src/test/go/pqtlsserver` (Go >= 1.24, built here at test time), or — when no Go
 * toolchain can build it — a JDK `SSLServerSocket` restricted to the group, where the running JDK
 * can do that (JDK 20+, and a JSSE that implements the group for the hybrid case). When neither
 * can serve a group, only the tests that need that server are skipped, with a message saying so.
 * The server's certificate is generated at start-up; no key material is committed.
 *
 * JSSE cannot report which group a connection negotiated, so this SDK implements no
 * `negotiatedKeyExchangeGroup` (§6.2 rule 5, a SHOULD); the single-group server stands in for it.
 */
class PostQuantumKexTest {

    // ---- Required test 1: hybrid-only server --------------------------------------------------

    @Test
    fun `REST - a hybrid-only server handshakes exactly when the query says the group is offered`() {
        val server = startServer(Group.HYBRID)
        server.use {
            AxiamClient.builder(server.url, TestSupport.TENANT_ID).customCa(server.caPem).build().use { client ->
                val offered = client.postQuantumKexAvailable().rest
                if (offered) {
                    assertEquals("ok", restGet(client, server.url))
                    assertEquals(true, server.nextHandshake())
                } else {
                    assertThrows(IOException::class.java) { restGet(client, server.url) }
                    assertEquals(false, server.nextHandshake())
                }
            }
        }
    }

    @Test
    fun `AMQP - a hybrid-only broker handshakes exactly when the query says the group is offered`() {
        val server = startServer(Group.HYBRID)
        server.use {
            val offered = AxiamClient.builder(server.url, TestSupport.TENANT_ID).build()
                .use { it.postQuantumKexAvailable().amqp }
            amqpConnect(server)
            if (offered) {
                assertEquals(true, server.nextHandshake())
            } else {
                assertEquals(false, server.nextHandshake())
            }
        }
    }

    // ---- Required test 2: X25519-only server --------------------------------------------------

    @Test
    fun `REST - an X25519-only server handshakes in every runtime`() {
        val server = startServer(Group.X25519)
        server.use {
            AxiamClient.builder(server.url, TestSupport.TENANT_ID).customCa(server.caPem).build().use { client ->
                assertEquals("ok", restGet(client, server.url))
                assertEquals(true, server.nextHandshake())
            }
        }
    }

    @Test
    fun `AMQP - an X25519-only broker handshakes in every runtime`() {
        val server = startServer(Group.X25519)
        server.use {
            amqpConnect(server)
            assertEquals(true, server.nextHandshake())
        }
    }

    // ---- Contract 1.75, §6.2 rule 7: the further hybrid groups -----------------------------------

    @Test
    fun `the further hybrid groups follow X25519MLKEM768 and pure ML-KEM is dropped`() {
        val access = FakeAccess(
            supported = arrayOf(
                "x25519", "MLKEM768", "secp256r1", "SecP384r1MLKEM1024",
                "X25519MLKEM768", "secp384r1", "SecP256r1MLKEM768", "secp521r1",
            ),
        )
        val inner = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        PostQuantumTls.wrap(inner, access).createSSLEngine()
        assertEquals(
            listOf("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "x25519", "secp256r1", "secp384r1", "secp521r1"),
            access.lastSet(),
        )
    }

    @Test
    fun `the ClientHello of REST and AMQP lists the hybrid groups the runtime has, in order, and no pure ML-KEM`() {
        val context = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        val supported = NamedGroupsAccess.RUNTIME?.get(context.supportedSSLParameters).orEmpty()
        val hybrids = if (PostQuantumTls.runtimeSupports(context)) {
            listOf("X25519MLKEM768" to 0x11EC, "SecP256r1MLKEM768" to 0x11EB, "SecP384r1MLKEM1024" to 0x11ED)
                .filter { (name, _) -> name in supported }
                .map { it.second }
        } else {
            emptyList()
        }
        ClientHelloCapture().use { capture ->
            AxiamClient.builder(capture.url, TestSupport.TENANT_ID).customCa(capture.caPem).build().use { client ->
                assertThrows(IOException::class.java) { restGet(client, capture.url) }
            }
            val rest = capture.nextGroups()
            amqpConnect(capture)
            for (groups in listOf(rest, capture.nextGroups())) {
                assertEquals(hybrids, groups.take(hybrids.size))
                assertTrue(0x001D in groups, "x25519 is not offered: $groups")
                assertTrue(groups.none { it in 0x0200..0x0202 }, "pure ML-KEM offered: $groups")
            }
        }
    }

    @Test
    fun `REST - a SecP256r1MLKEM768-only server handshakes exactly when the runtime has the group`() {
        val server = startServer(Group.P256_HYBRID)
        server.use {
            AxiamClient.builder(server.url, TestSupport.TENANT_ID).customCa(server.caPem).build().use { client ->
                if (runtimeHas(Group.P256_HYBRID)) {
                    assertEquals("ok", restGet(client, server.url))
                    assertEquals(true, server.nextHandshake())
                } else {
                    assertThrows(IOException::class.java) { restGet(client, server.url) }
                    assertEquals(false, server.nextHandshake())
                }
            }
        }
    }

    @Test
    fun `AMQP - a SecP256r1MLKEM768-only broker handshakes exactly when the runtime has the group`() {
        val server = startServer(Group.P256_HYBRID)
        server.use {
            amqpConnect(server)
            assertEquals(runtimeHas(Group.P256_HYBRID), server.nextHandshake())
        }
    }

    // ---- Required test 3: no global state -----------------------------------------------------

    @Test
    fun `building a client and completing handshake 1 leaves process-global TLS state unchanged`() {
        val before = globalTlsState()
        // Handshake 1 is the hybrid one; where no hybrid-only server can be started, an X25519 one.
        val server = tryStartServer(Group.HYBRID) ?: startServer(Group.X25519)
        server.use {
            AxiamClient.builder(server.url, TestSupport.TENANT_ID).customCa(server.caPem).build().use { client ->
                runCatching { restGet(client, server.url) }
                server.nextHandshake()
            }
            amqpConnect(server)
            server.nextHandshake()
        }
        assertEquals(before, globalTlsState())
    }

    // ---- The capability query and the wrapper, on any JDK -------------------------------------

    @Test
    fun `the query agrees with what the running JDK can offer`() {
        val runtime = PostQuantumTls.runtimeSupports(SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) })
        AxiamClient.builder("https://axiam.example", TestSupport.TENANT_ID).build().use { client ->
            assertEquals(PostQuantumKexAvailability(rest = runtime, amqp = runtime), client.postQuantumKexAvailable())
        }
    }

    @Test
    fun `a base client that excludes TLS 1_3 cannot lower the floor and is left unmodified`() {
        val tls12Only = okhttp3.ConnectionSpec.Builder(okhttp3.ConnectionSpec.MODERN_TLS)
            .tlsVersions(okhttp3.TlsVersion.TLS_1_2)
            .build()
        val base = okhttp3.OkHttpClient.Builder().connectionSpecs(listOf(tls12Only)).build()
        val baseFactory = base.sslSocketFactory
        val runtime = PostQuantumTls.runtimeSupports(SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) })
        AxiamClient.builder("https://axiam.example", TestSupport.TENANT_ID).httpClient(base).build().use { client ->
            // §6.3 (contract 1.73): the SDK's TLS 1.3 spec replaces the base's, so the REST answer is the runtime's.
            assertEquals(runtime, client.postQuantumKexAvailable().rest)
        }
        // The caller's own client keeps its own TLS stack (§6.2 rule 3).
        assertEquals(baseFactory, base.sslSocketFactory)
        assertEquals(listOf(tls12Only), base.connectionSpecs)
    }

    @Test
    fun `allowsTls13 reads the connection specs`() {
        assertEquals(true, AxiamClient.allowsTls13(listOf(okhttp3.ConnectionSpec.MODERN_TLS)))
        assertEquals(false, AxiamClient.allowsTls13(listOf(okhttp3.ConnectionSpec.CLEARTEXT)))
        assertEquals(false, AxiamClient.allowsTls13(emptyList()))
        val allVersions = okhttp3.ConnectionSpec.Builder(okhttp3.ConnectionSpec.MODERN_TLS).allEnabledTlsVersions().build()
        assertEquals(true, AxiamClient.allowsTls13(listOf(allVersions)))
    }

    @Test
    fun `hybridFirst moves the hybrid group to the front and keeps every other group in order`() {
        assertEquals(
            listOf("X25519MLKEM768", "x25519", "secp256r1"),
            PostQuantumTls.hybridFirst(arrayOf("x25519", "x25519mlkem768", "secp256r1")).toList(),
        )
        assertEquals(listOf("X25519MLKEM768"), PostQuantumTls.hybridFirst(null).toList())
    }

    @Test
    fun `a disabledAlgorithms entry naming the group is recognised`() {
        assertEquals(true, PostQuantumTls.disabledBySecurityProperty("SSLv3, X25519MLKEM768 ,RC4"))
        assertEquals(false, PostQuantumTls.disabledBySecurityProperty("SSLv3, RC4"))
        assertEquals(false, PostQuantumTls.disabledBySecurityProperty(null))
    }

    @Test
    fun `the named-group accessor exists exactly from JDK 20`() {
        assertEquals(Runtime.version().feature() >= 20, NamedGroupsAccess.RUNTIME != null)
        assertEquals(null, NamedGroupsAccess.lookup(String::class.java))
        val access = NamedGroupsAccess.RUNTIME ?: return
        val params = javax.net.ssl.SSLParameters()
        access.set(params, arrayOf("x25519"))
        assertEquals(listOf("x25519"), access.get(params)?.toList())
    }

    @Test
    fun `a runtime without the group leaves the context untouched`() {
        val ctx = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        assertEquals(ctx, PostQuantumTls.wrap(ctx, null))
        assertEquals(ctx, PostQuantumTls.wrap(ctx, FakeAccess(supported = arrayOf("x25519"))))
        assertEquals(false, PostQuantumTls.offers(ctx))
    }

    @Test
    fun `the wrapped context configures every socket and engine it creates, and delegates the rest`() {
        val access = FakeAccess(supported = arrayOf("X25519MLKEM768", "x25519", "secp256r1"))
        val inner = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        val ctx = PostQuantumTls.wrap(inner, access)
        assertEquals(true, PostQuantumTls.offers(ctx))
        val expected = listOf("X25519MLKEM768", "x25519", "secp256r1")

        // Engines (the RabbitMQ client's NIO path).
        ctx.createSSLEngine()
        assertEquals(expected, access.lastSet())
        ctx.createSSLEngine("localhost", 443)
        assertEquals(expected, access.lastSet())
        ctx.defaultSSLParameters
        assertEquals(expected, access.lastSet())

        // Sockets (OkHttp, HttpsURLConnection and the RabbitMQ client's blocking IO).
        val factory = ctx.socketFactory
        assertEquals(inner.socketFactory.defaultCipherSuites.toList(), factory.defaultCipherSuites.toList())
        assertEquals(inner.socketFactory.supportedCipherSuites.toList(), factory.supportedCipherSuites.toList())
        java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress()).use { listener ->
            val loopback = java.net.InetAddress.getLoopbackAddress()
            val port = listener.localPort
            val sockets = listOf(
                factory.createSocket(),
                factory.createSocket(java.net.Socket(loopback, port), "localhost", port, true),
                factory.createSocket("127.0.0.1", port),
                factory.createSocket("127.0.0.1", port, loopback, 0),
                factory.createSocket(loopback, port),
                factory.createSocket(loopback, port, loopback, 0),
            )
            sockets.forEach { assertEquals(true, it is SSLSocket) }
            assertEquals(3 + sockets.size, access.setCalls)
            sockets.forEach { it.close() }
        }

        // Everything else is the SDK's own context.
        assertEquals(inner.supportedSSLParameters.protocols.toList(), ctx.supportedSSLParameters.protocols.toList())
        assertEquals(inner.clientSessionContext, ctx.clientSessionContext)
        assertEquals(inner.serverSessionContext, ctx.serverSessionContext)
        assertEquals(inner.serverSocketFactory.javaClass, ctx.serverSocketFactory.javaClass)
        assertEquals(inner.protocol, ctx.protocol)
        ctx.init(null, null, null)
    }

    @Test
    fun `a connection with no group list of its own gets the context default behind the hybrid group`() {
        val access = FakeAccess(supported = arrayOf("X25519MLKEM768", "x25519"), current = emptyArray())
        val configurer = PostQuantumTls.Configurer(access, arrayOf("x25519", "secp384r1"))
        configurer.configure(javax.net.ssl.SSLParameters())
        assertEquals(listOf("X25519MLKEM768", "x25519", "secp384r1"), access.lastSet())
        // A plain socket is not TLS and is left alone.
        val plain = java.net.Socket()
        assertEquals(plain, configurer.configure(plain))
    }

    /**
     * A [NamedGroupsAccess] that works on the JDK 17 floor too: it answers [supported] for every
     * query (or [current] once that is set) and records what was set.
     */
    private class FakeAccess(
        private val supported: Array<String>,
        private val current: Array<String>? = null,
    ) : NamedGroupsAccess {
        private val sets = mutableListOf<List<String>>()
        val setCalls: Int get() = sets.size
        fun lastSet(): List<String> = sets.last()
        override fun get(params: javax.net.ssl.SSLParameters): Array<String> = current ?: supported
        override fun set(params: javax.net.ssl.SSLParameters, groups: Array<String>) {
            sets += groups.toList()
        }
    }

    // ---- Helpers ------------------------------------------------------------------------------

    private enum class Group(val goName: String, val jsseName: String) {
        HYBRID("hybrid", PostQuantumTls.HYBRID_GROUP),
        X25519("x25519", "x25519"),
        P256_HYBRID("p256hybrid", "SecP256r1MLKEM768"),
    }

    private fun runtimeHas(group: Group): Boolean {
        val context = SSLContext.getInstance("TLSv1.3").apply { init(null, null, null) }
        return NamedGroupsAccess.RUNTIME?.get(context.supportedSSLParameters).orEmpty()
            .any { it.equals(group.jsseName, ignoreCase = true) }
    }

    /** Records the `supported_groups` (extension 10) of each ClientHello, then hangs up. */
    private class ClientHelloCapture : TestServer {
        private val socket = java.net.ServerSocket(0, 50, java.net.InetAddress.getLoopbackAddress())
        private val hellos = LinkedBlockingQueue<List<Int>>()
        override val port: Int get() = socket.localPort
        override val url: String get() = "https://127.0.0.1:$port/"
        override val caPem: ByteArray =
            HeldCertificate.Builder().certificateAuthority(0).build().certificatePem().toByteArray()

        init {
            thread(isDaemon = true) {
                while (!socket.isClosed) {
                    runCatching {
                        socket.accept().use { hellos.put(supportedGroups(java.io.DataInputStream(it.getInputStream()))) }
                    }
                }
            }
        }

        fun nextGroups(): List<Int> = hellos.poll(10, TimeUnit.SECONDS) ?: error("no ClientHello")

        override fun nextHandshake(): Boolean? = null

        override fun close() = socket.close()

        private fun supportedGroups(input: java.io.DataInputStream): List<Int> {
            // A ClientHello carrying a hybrid key share can span several records.
            val message = java.io.ByteArrayOutputStream()
            fun complete(): Boolean {
                val b = message.toByteArray()
                return b.size >= 4 &&
                    b.size - 4 >= ((b[1].toInt() and 0xff shl 16) or (b[2].toInt() and 0xff shl 8) or (b[3].toInt() and 0xff))
            }
            while (!complete()) {
                input.skipNBytes(3) // content type, legacy version
                message.write(input.readNBytes(input.readUnsignedShort()))
            }
            val hello = java.nio.ByteBuffer.wrap(message.toByteArray())
            fun skip(length: Int) = hello.position(hello.position() + length)
            fun u8() = hello.get().toInt() and 0xff
            fun u16() = hello.getShort().toInt() and 0xffff
            skip(4 + 2 + 32) // handshake header, legacy version, random
            skip(u8()) // session id
            skip(u16()) // cipher suites
            skip(u8()) // compression methods
            u16() // extensions length
            while (hello.hasRemaining()) {
                val type = u16()
                val length = u16()
                if (type == 10) return List(u16() / 2) { u16() }
                skip(length)
            }
            return emptyList()
        }
    }

    /** A local single-group TLS 1.3 server. */
    private interface TestServer : AutoCloseable {
        val url: String
        val port: Int
        val caPem: ByteArray

        /** The next connection's outcome: `true` handshake completed, `false` failed, `null` none seen. */
        fun nextHandshake(): Boolean?
    }

    private fun restGet(client: AxiamClient, url: String): String =
        client.okHttpClient().newCall(Request.Builder().url(url).build()).execute().use { it.body.string() }

    /** Opens a reactor connection; the server is not a broker, so only the TLS handshake can succeed. */
    private fun amqpConnect(server: TestServer) {
        val factory = reactorConnectionFactory("amqps://127.0.0.1:${server.port}", customCaPem = server.caPem)
        factory.isAutomaticRecoveryEnabled = false
        factory.connectionTimeout = 5_000
        factory.handshakeTimeout = 5_000
        assertThrows(Exception::class.java) { factory.newConnection().close() }
    }

    /** `AXIAM_PQ_TEST_SERVER=go|jdk` forces one implementation; by default Go, then the JDK. */
    private fun tryStartServer(group: Group): TestServer? = when (System.getenv("AXIAM_PQ_TEST_SERVER")) {
        "jdk" -> JdkServer.start(group)
        "go" -> GoServer.start(group)
        else -> GoServer.start(group) ?: JdkServer.start(group)
    }

    private fun startServer(group: Group): TestServer {
        val server = tryStartServer(group)
        assumeTrue(
            server != null,
            "no local TLS server can accept only ${group.jsseName}: Go >= 1.24 is not available to build " +
                "src/test/go/pqtlsserver, and this JDK cannot restrict a server to that group",
        )
        return server!!
    }

    private class GoServer(private val process: Process, private val certFile: File) : TestServer {
        private val lines = LinkedBlockingQueue<String>()
        override val port: Int
        override val url: String get() = "https://127.0.0.1:$port/"
        override val caPem: ByteArray

        init {
            val reader = BufferedReader(InputStreamReader(process.inputStream))
            thread(isDaemon = true) { reader.lineSequence().forEach { lines.put(it) } }
            val first = lines.poll(30, TimeUnit.SECONDS) ?: error("Go test server did not report its port")
            port = first.removePrefix("PORT ").trim().toInt()
            // Written before the PORT line, so it is complete now.
            caPem = certFile.readBytes()
        }

        override fun nextHandshake(): Boolean? = when (lines.poll(10, TimeUnit.SECONDS)) {
            "HANDSHAKE OK" -> true
            "HANDSHAKE FAIL" -> false
            else -> null
        }

        override fun close() {
            process.outputStream.close()
            process.destroy()
            process.waitFor(5, TimeUnit.SECONDS)
            certFile.delete()
        }

        companion object {
            private val binary: File? by lazy { build() }

            private fun build(): File? {
                val source = File("src/test/go/pqtlsserver/main.go").absoluteFile
                if (!source.isFile) return null
                val dir = Files.createTempDirectory("axiam-pq-go").toFile().apply { deleteOnExit() }
                val out = File(dir, "pqtlsserver").apply { deleteOnExit() }
                return try {
                    val p = ProcessBuilder("go", "build", "-o", out.path, source.path)
                        .directory(dir)
                        .redirectErrorStream(true)
                        .start()
                    p.inputStream.readBytes()
                    if (p.waitFor(180, TimeUnit.SECONDS) && p.exitValue() == 0 && out.isFile) out else null
                } catch (_: IOException) {
                    null // no `go` on PATH
                }
            }

            fun start(group: Group): GoServer? {
                val bin = binary ?: return null
                val cert = Files.createTempFile("axiam-pq-ca", ".pem").toFile()
                val process = ProcessBuilder(bin.path, "-group", group.goName, "-cert", cert.path)
                    .redirectError(ProcessBuilder.Redirect.INHERIT)
                    .apply { environment()["GODEBUG"] = "tlssecpmlkem=1" }
                    .start()
                return GoServer(process, cert)
            }
        }
    }

    /** A JDK TLS server, available where the running JDK can restrict a server to [Group]. */
    private class JdkServer(private val socket: SSLServerSocket, override val caPem: ByteArray) : TestServer {
        private val outcomes = LinkedBlockingQueue<Boolean>()
        override val port: Int get() = socket.localPort
        override val url: String get() = "https://127.0.0.1:$port/"

        init {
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
            val input = it.inputStream
            val seen = StringBuilder()
            while (!seen.contains("\r\n\r\n") && !(seen.startsWith("AMQP") && seen.length >= 8)) {
                val b = runCatching { input.read() }.getOrDefault(-1)
                if (b < 0) break
                seen.append(b.toChar())
            }
            runCatching {
                it.outputStream.write(
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".toByteArray(),
                )
                it.outputStream.flush()
            }
        }

        override fun nextHandshake(): Boolean? = outcomes.poll(10, TimeUnit.SECONDS)

        override fun close() = socket.close()

        companion object {
            fun start(group: Group): JdkServer? {
                val access = NamedGroupsAccess.RUNTIME ?: return null
                val ca = HeldCertificate.Builder().certificateAuthority(0).commonName("PQ Test CA").build()
                val leaf = HeldCertificate.Builder()
                    .commonName("localhost")
                    .addSubjectAlternativeName("localhost")
                    .addSubjectAlternativeName("127.0.0.1")
                    .signedBy(ca)
                    .build()
                val handshake = HandshakeCertificates.Builder().heldCertificate(leaf, ca.certificate).build()
                val ctx = handshake.sslContext()
                val supported = access.get(ctx.supportedSSLParameters).orEmpty()
                if (supported.none { it.equals(group.jsseName, ignoreCase = true) }) return null
                val socket = ctx.serverSocketFactory.createServerSocket(
                    0,
                    50,
                    java.net.InetAddress.getLoopbackAddress(),
                ) as SSLServerSocket
                socket.enabledProtocols = arrayOf("TLSv1.3")
                val params = socket.sslParameters
                access.set(params, arrayOf(group.jsseName))
                socket.sslParameters = params
                return JdkServer(socket, ca.certificatePem().toByteArray())
            }
        }
    }

    companion object {
        /**
         * Process-global TLS state a careless SDK could change to obtain the group (§6.2 rule 3):
         * JVM system and security properties, the provider list, the default `SSLContext` and its
         * named groups, and the default HTTPS socket factory.
         */
        private fun globalTlsState(): Map<String, String?> {
            val state = linkedMapOf<String, String?>()
            System.getProperties().stringPropertyNames()
                .filter { it.startsWith("jdk.tls.") || it.startsWith("javax.net.") || it.startsWith("https.") }
                .sorted()
                .forEach { state["sys:$it"] = System.getProperty(it) }
            listOf(
                "jdk.tls.disabledAlgorithms",
                "jdk.tls.keyLimits",
                "jdk.tls.legacyAlgorithms",
                "jdk.certpath.disabledAlgorithms",
            ).forEach { state["sec:$it"] = Security.getProperty(it) }
            state["providers"] = Security.getProviders().joinToString { "${it.name}@${System.identityHashCode(it)}" }
            val default = SSLContext.getDefault()
            state["defaultContext"] = System.identityHashCode(default).toString()
            state["defaultGroups"] = NamedGroupsAccess.RUNTIME?.get(default.defaultSSLParameters)?.joinToString()
            state["defaultProtocols"] = default.defaultSSLParameters.protocols.joinToString()
            state["httpsFactory"] = System.identityHashCode(HttpsURLConnection.getDefaultSSLSocketFactory()).toString()
            return state
        }
    }
}
