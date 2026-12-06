package io.axiam.sdk.internal

import java.lang.reflect.Method
import java.net.InetAddress
import java.net.Socket
import java.security.SecureRandom
import java.security.Security
import javax.net.ssl.KeyManager
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLContextSpi
import javax.net.ssl.SSLEngine
import javax.net.ssl.SSLParameters
import javax.net.ssl.SSLServerSocketFactory
import javax.net.ssl.SSLSessionContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory
import javax.net.ssl.TrustManager

/**
 * Reads and writes [SSLParameters]' named-group list.
 *
 * `SSLParameters.getNamedGroups` / `setNamedGroups` arrived in JDK 20, and this SDK targets JVM 17
 * bytecode, so the real implementation ([RUNTIME]) reaches them reflectively and is `null` on a
 * runtime that does not have them. An interface rather than the two [Method]s so the wrapping
 * logic is testable on the JDK 17 floor too.
 */
internal interface NamedGroupsAccess {
    /** The parameters' named groups, or `null` when they carry none. */
    fun get(params: SSLParameters): Array<String>?

    /** Replaces the parameters' named groups with [groups], most preferred first. */
    fun set(params: SSLParameters, groups: Array<String>)

    companion object {
        /** The running JDK's accessor, or `null` below JDK 20. */
        val RUNTIME: NamedGroupsAccess? = lookup(SSLParameters::class.java)

        /** Resolves the accessor on [type]; `null` when either method is missing. */
        fun lookup(type: Class<*>): NamedGroupsAccess? = try {
            ReflectiveNamedGroupsAccess(
                type.getMethod("getNamedGroups"),
                type.getMethod("setNamedGroups", Array<String>::class.java),
            )
        } catch (_: NoSuchMethodException) {
            null
        }
    }
}

private class ReflectiveNamedGroupsAccess(private val getter: Method, private val setter: Method) :
    NamedGroupsAccess {
    @Suppress("UNCHECKED_CAST")
    override fun get(params: SSLParameters): Array<String>? = getter.invoke(params) as Array<String>?

    override fun set(params: SSLParameters, groups: Array<String>) {
        setter.invoke(params, groups)
    }
}

/**
 * CONTRACT.md §6.2 (contract 1.70): offer the hybrid post-quantum key-exchange group
 * `X25519MLKEM768` first, on the TLS contexts this SDK builds — and only on those (rule 3).
 *
 * The JDK has no per-context "named groups" setting, only a per-connection one
 * ([SSLParameters.setNamedGroups], JDK 20+) and the process-global `jdk.tls.namedGroups` system
 * property, which rule 3 forbids. [wrap] therefore returns an [SSLContext] that delegates
 * everything to the SDK's own context and, on every socket and engine it creates, moves
 * `X25519MLKEM768` to the front of that connection's group list. The rest of the list is the
 * context's own default order (x25519, secp256r1, … on a stock JDK), so X25519 and P-256 stay
 * offered as fallbacks, and an operator's `jdk.tls.namedGroups` restriction still decides which
 * classical groups appear.
 *
 * Where the runtime cannot offer the group — no `setNamedGroups` (JDK < 20), a JSSE provider that
 * does not implement it (JDK 17/21), `jdk.tls.namedGroups` leaving it out, it being listed in
 * `jdk.tls.disabledAlgorithms`, or TLS 1.3 being unavailable — [wrap] returns the context
 * unchanged: classical key exchange, nothing fails, and [offers] answers `false`.
 */
internal object PostQuantumTls {

    /** The IANA `NamedGroup` name of the hybrid group (0x11EC), as JSSE spells it. */
    const val HYBRID_GROUP: String = "X25519MLKEM768"

    /** Whether [context] — as built, with nothing else applied — would offer [HYBRID_GROUP]. */
    fun runtimeSupports(context: SSLContext, access: NamedGroupsAccess? = NamedGroupsAccess.RUNTIME): Boolean {
        if (access == null) return false
        val supported = access.get(context.supportedSSLParameters).orEmpty()
        if (supported.none { it.equals(HYBRID_GROUP, ignoreCase = true) }) return false
        if (disabledBySecurityProperty(Security.getProperty("jdk.tls.disabledAlgorithms"))) return false
        return context.defaultSSLParameters.protocols.orEmpty().contains("TLSv1.3")
    }

    /** Whether [context] is one [wrap] configured to offer the hybrid group first. */
    fun offers(context: SSLContext): Boolean = context is PostQuantumSslContext

    /**
     * [context] configured to offer [HYBRID_GROUP] first on every connection it creates, or
     * [context] itself where the runtime cannot offer the group.
     */
    fun wrap(context: SSLContext, access: NamedGroupsAccess? = NamedGroupsAccess.RUNTIME): SSLContext {
        if (access == null || !runtimeSupports(context, access)) return context
        val fallback = access.get(context.defaultSSLParameters)
        return PostQuantumSslContext(PostQuantumSpi(context, Configurer(access, fallback)), context)
    }

    /** [groups] with [HYBRID_GROUP] moved (or added) to the front; everything else keeps its order. */
    fun hybridFirst(groups: Array<String>?): Array<String> =
        arrayOf(HYBRID_GROUP) + groups.orEmpty().filterNot { it.equals(HYBRID_GROUP, ignoreCase = true) }

    /** Whether a `jdk.tls.disabledAlgorithms` value names the hybrid group. */
    fun disabledBySecurityProperty(value: String?): Boolean =
        value.orEmpty().split(',').any { it.trim().equals(HYBRID_GROUP, ignoreCase = true) }

    /** Applies the hybrid-first list to one connection's parameters. */
    internal class Configurer(private val access: NamedGroupsAccess, private val fallback: Array<String>?) {
        fun configure(params: SSLParameters): SSLParameters {
            val current = access.get(params)?.takeIf { it.isNotEmpty() } ?: fallback
            access.set(params, hybridFirst(current))
            return params
        }

        fun configure(socket: Socket): Socket {
            if (socket is SSLSocket) socket.sslParameters = configure(socket.sslParameters)
            return socket
        }

        fun configure(engine: SSLEngine): SSLEngine {
            engine.sslParameters = configure(engine.sslParameters)
            return engine
        }
    }

    /** The SDK's own context, re-exposed so every client socket and engine is configured. */
    private class PostQuantumSslContext(spi: SSLContextSpi, delegate: SSLContext) :
        SSLContext(spi, delegate.provider, delegate.protocol)

    private class PostQuantumSpi(private val delegate: SSLContext, private val configurer: Configurer) :
        SSLContextSpi() {
        override fun engineInit(km: Array<out KeyManager>?, tm: Array<out TrustManager>?, sr: SecureRandom?) =
            delegate.init(km, tm, sr)

        override fun engineGetSocketFactory(): SSLSocketFactory =
            PostQuantumSocketFactory(delegate.socketFactory, configurer)

        override fun engineGetServerSocketFactory(): SSLServerSocketFactory = delegate.serverSocketFactory

        override fun engineCreateSSLEngine(): SSLEngine = configurer.configure(delegate.createSSLEngine())

        override fun engineCreateSSLEngine(host: String?, port: Int): SSLEngine =
            configurer.configure(delegate.createSSLEngine(host, port))

        override fun engineGetServerSessionContext(): SSLSessionContext = delegate.serverSessionContext

        override fun engineGetClientSessionContext(): SSLSessionContext = delegate.clientSessionContext

        override fun engineGetDefaultSSLParameters(): SSLParameters =
            configurer.configure(delegate.defaultSSLParameters)

        override fun engineGetSupportedSSLParameters(): SSLParameters = delegate.supportedSSLParameters
    }

    /** Every socket the delegate creates, configured before its handshake starts. */
    internal class PostQuantumSocketFactory(
        private val delegate: SSLSocketFactory,
        private val configurer: Configurer,
    ) : SSLSocketFactory() {
        override fun getDefaultCipherSuites(): Array<String> = delegate.defaultCipherSuites

        override fun getSupportedCipherSuites(): Array<String> = delegate.supportedCipherSuites

        override fun createSocket(): Socket = configurer.configure(delegate.createSocket())

        override fun createSocket(s: Socket?, host: String?, port: Int, autoClose: Boolean): Socket =
            configurer.configure(delegate.createSocket(s, host, port, autoClose))

        override fun createSocket(host: String?, port: Int): Socket =
            configurer.configure(delegate.createSocket(host, port))

        override fun createSocket(host: String?, port: Int, localHost: InetAddress?, localPort: Int): Socket =
            configurer.configure(delegate.createSocket(host, port, localHost, localPort))

        override fun createSocket(host: InetAddress?, port: Int): Socket =
            configurer.configure(delegate.createSocket(host, port))

        override fun createSocket(address: InetAddress?, port: Int, localAddress: InetAddress?, localPort: Int): Socket =
            configurer.configure(delegate.createSocket(address, port, localAddress, localPort))
    }
}
