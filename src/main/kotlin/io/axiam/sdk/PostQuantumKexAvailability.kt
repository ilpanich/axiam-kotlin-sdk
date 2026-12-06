package io.axiam.sdk

/**
 * CONTRACT.md §6.2 rule 4 (contract 1.70) — whether each TLS transport this SDK ships will offer
 * the hybrid post-quantum key-exchange group `X25519MLKEM768`, in this runtime, as configured.
 *
 * One boolean per shipped transport. This SDK ships no gRPC transport, so there is no `grpc`
 * member. Every answer is derived from the TLS stack actually in use (the running JDK's JSSE
 * provider, its `jdk.tls.namedGroups` / `jdk.tls.disabledAlgorithms` settings, and the client's
 * own configuration), never hard-coded, and reading it performs no network I/O. `false` means the
 * transport negotiates classical key exchange (X25519 first); nothing fails because of it.
 *
 * Offering is not obtaining: a peer that does not support the group — an older server, a broker,
 * a reverse proxy — still negotiates a classical group (§6.2 rule 2).
 *
 * @property rest the REST transport (the client's OkHttp transport, its JWKS fetch included).
 *   `false` where the runtime cannot offer the group, and also where a base `OkHttpClient` given
 *   to [AxiamClient.Builder.httpClient] carries connection specs that exclude TLS 1.3.
 * @property amqp the §22 reactor transport, as built by
 *   [io.axiam.sdk.reactor.reactorConnectionFactory] in this runtime. A caller who later replaces
 *   that factory's socket factory or SSL context owns the replacement's key exchange.
 */
data class PostQuantumKexAvailability(
    val rest: Boolean,
    val amqp: Boolean,
)
