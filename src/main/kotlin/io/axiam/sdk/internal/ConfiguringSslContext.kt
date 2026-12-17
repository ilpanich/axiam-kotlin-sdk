package io.axiam.sdk.internal

import java.net.InetAddress
import java.net.Socket
import java.security.SecureRandom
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
 * Per-connection TLS settings, applied to every client socket and engine a [ConfiguringSslContext]
 * creates. The JDK has no per-context knob for them, only per-connection [SSLParameters] and
 * process-global properties, which CONTRACT.md §6.2 rule 3 / §6.3 rule 2 forbid.
 */
internal interface ConnectionConfigurer {
    /** Applies this configurer's settings to [params] and returns them. */
    fun configure(params: SSLParameters): SSLParameters

    /** Configures [socket] when it is a TLS socket; any other socket is returned untouched. */
    fun configure(socket: Socket): Socket {
        if (socket is SSLSocket) socket.sslParameters = configure(socket.sslParameters)
        return socket
    }

    /** Configures [engine] before its handshake starts. */
    fun configure(engine: SSLEngine): SSLEngine {
        engine.sslParameters = configure(engine.sslParameters)
        return engine
    }
}

/**
 * An [SSLContext] that delegates everything to [delegate] and runs [configurer] on every client
 * socket and engine it creates, and on its default parameters. Server-side objects and the
 * supported parameters are the delegate's own.
 */
internal open class ConfiguringSslContext(delegate: SSLContext, configurer: ConnectionConfigurer) :
    SSLContext(Spi(delegate, configurer), delegate.provider, delegate.protocol) {

    private class Spi(private val delegate: SSLContext, private val configurer: ConnectionConfigurer) :
        SSLContextSpi() {
        override fun engineInit(km: Array<out KeyManager>?, tm: Array<out TrustManager>?, sr: SecureRandom?) =
            delegate.init(km, tm, sr)

        override fun engineGetSocketFactory(): SSLSocketFactory =
            ConfiguringSocketFactory(delegate.socketFactory, configurer)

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
    private class ConfiguringSocketFactory(
        private val delegate: SSLSocketFactory,
        private val configurer: ConnectionConfigurer,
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
