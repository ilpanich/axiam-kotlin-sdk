package io.axiam.sdk.internal

import java.lang.reflect.Method
import java.security.Security
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLParameters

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
 * `SecP256r1MLKEM768` and `SecP384r1MLKEM1024` follow it where the runtime has them (rule 7;
 * JDK 17, 21 and 25 do not).
 *
 * The JDK has no per-context "named groups" setting, only a per-connection one
 * ([SSLParameters.setNamedGroups], JDK 20+) and the process-global `jdk.tls.namedGroups` system
 * property, which rule 3 forbids. [wrap] therefore returns an [SSLContext] that delegates
 * everything to the SDK's own context and, on every socket and engine it creates, moves
 * the hybrid groups to the front of that connection's group list. The rest of the list is the
 * context's own default order (x25519, secp256r1, … on a stock JDK), so X25519 and P-256 stay
 * offered as fallbacks, and an operator's `jdk.tls.namedGroups` restriction still decides which
 * classical groups appear. Pure ML-KEM groups, which have no classical half, are dropped.
 *
 * Where the runtime cannot offer the group — no `setNamedGroups` (JDK < 20), a JSSE provider that
 * does not implement it (JDK 17/21), `jdk.tls.namedGroups` leaving it out, it being listed in
 * `jdk.tls.disabledAlgorithms`, or TLS 1.3 being unavailable — [wrap] returns the context
 * unchanged: classical key exchange, nothing fails, and [offers] answers `false`.
 */
internal object PostQuantumTls {

    /** The IANA `NamedGroup` name of the hybrid group (0x11EC), as JSSE spells it. */
    const val HYBRID_GROUP: String = "X25519MLKEM768"

    /** The NIST-curve hybrid groups (rule 7), offered after [HYBRID_GROUP] in this order. */
    private val FURTHER_HYBRID_GROUPS = listOf("SecP256r1MLKEM768", "SecP384r1MLKEM1024")

    /** Whether [context] — as built, with nothing else applied — would offer [HYBRID_GROUP]. */
    fun runtimeSupports(context: SSLContext, access: NamedGroupsAccess? = NamedGroupsAccess.RUNTIME): Boolean {
        if (access == null) return false
        val supported = access.get(context.supportedSSLParameters).orEmpty()
        if (supported.none { it.equals(HYBRID_GROUP, ignoreCase = true) }) return false
        if (disabledBySecurityProperty(disabledAlgorithms(), HYBRID_GROUP)) return false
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
        val supported = access.get(context.supportedSSLParameters).orEmpty()
        val further = FURTHER_HYBRID_GROUPS.filter { group ->
            supported.any { it.equals(group, ignoreCase = true) } &&
                !disabledBySecurityProperty(disabledAlgorithms(), group)
        }
        val fallback = access.get(context.defaultSSLParameters)
        return PostQuantumSslContext(context, Configurer(access, fallback, further))
    }

    /**
     * [HYBRID_GROUP], then [further], then [groups] in their own order without those and without
     * the pure ML-KEM groups.
     */
    fun hybridFirst(groups: Array<String>?, further: List<String> = emptyList()): Array<String> {
        val first = listOf(HYBRID_GROUP) + further
        val rest = groups.orEmpty().filterNot { group ->
            group.startsWith("MLKEM", ignoreCase = true) || first.any { it.equals(group, ignoreCase = true) }
        }
        return (first + rest).toTypedArray()
    }

    private fun disabledAlgorithms(): String? = Security.getProperty("jdk.tls.disabledAlgorithms")

    /** Whether a `jdk.tls.disabledAlgorithms` value names [group]. */
    fun disabledBySecurityProperty(value: String?, group: String = HYBRID_GROUP): Boolean =
        value.orEmpty().split(',').any { it.trim().equals(group, ignoreCase = true) }

    /** Applies the hybrid-first list to one connection's parameters. */
    internal class Configurer(
        private val access: NamedGroupsAccess,
        private val fallback: Array<String>?,
        private val further: List<String> = emptyList(),
    ) : ConnectionConfigurer {
        override fun configure(params: SSLParameters): SSLParameters {
            val current = access.get(params)?.takeIf { it.isNotEmpty() } ?: fallback
            access.set(params, hybridFirst(current, further))
            return params
        }
    }

    /** The SDK's own context, re-exposed so every client socket and engine is configured. */
    private class PostQuantumSslContext(delegate: SSLContext, configurer: Configurer) :
        ConfiguringSslContext(delegate, configurer)
}
