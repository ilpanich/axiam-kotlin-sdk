package io.axiam.sdk

import com.nimbusds.jose.jwk.OctetKeyPair
import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.internal.JwksVerifier
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.concurrent.atomic.AtomicLong

/**
 * CONTRACT.md §12.4 rule 2, "Conformance test for the window" (contract 1.68; C5).
 *
 * One re-fetch per cooldown window, not per token. nimbus's
 * `DefaultJWKSetCache` refetches on every `kid` miss, so the window is kept by
 * [JwksVerifier] itself; its clock is injected here and held still, never slept.
 */
class JwksUnknownKidCooldownTest {

    private lateinit var key: OctetKeyPair
    private lateinit var jwks: AccessTokenFixtures.Jwks
    private val now = AtomicLong(1_000_000_000_000L)

    @BeforeEach
    fun setUp() {
        key = AccessTokenFixtures.newKey("k1")
        jwks = AccessTokenFixtures.Jwks(key)
    }

    @AfterEach
    fun tearDown() = jwks.shutdown()

    @Test
    fun `fifty unknown kids in one window cause at most one JWKS fetch`() {
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            // Warm the cache with one token carrying the served kid.
            assertEquals("user-1", v(c, AccessTokenFixtures.mint(key)).userId)
            val warm = jwks.fetches.get()
            assertEquals(1, warm)

            for (i in 0 until 50) {
                val forged = AccessTokenFixtures.mint(key, kid = "forged-$i")
                assertThrows(AuthError::class.java) { v(c, forged) }
            }
            val duringBurst = jwks.fetches.get() - warm
            assertTrue(duringBurst <= 1, "50 unknown kids must cause at most one JWKS fetch, saw $duringBurst")
        }
    }

    @Test
    fun `a rotated key is accepted after one fetch once the window has passed`() {
        val rotated = AccessTokenFixtures.newKey("key-2")
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            assertEquals("user-1", v(c, AccessTokenFixtures.mint(key)).userId)

            jwks.published.set(listOf(rotated))
            val token = AccessTokenFixtures.mint(rotated, kid = "key-2")

            // Inside the window: refused, and no fetch.
            val before = jwks.fetches.get()
            assertThrows(AuthError::class.java) { v(c, token) }
            assertEquals(before, jwks.fetches.get(), "no JWKS fetch inside the cooldown window")

            // Past the window: one fetch picks the new key up. "Never re-fetch" would fail here.
            now.addAndGet(JwksVerifier.UNKNOWN_KID_COOLDOWN_NANOS + 1)
            assertEquals("user-1", v(c, token).userId)
            assertEquals(before + 1, jwks.fetches.get())
        }
    }

    /** §12.4 rule 2 (contract 1.76): a set with two keys, selected by `kid`. */
    @Test
    fun `either of two listed keys is accepted and an unlisted one refused`() {
        val second = AccessTokenFixtures.newKey("k2")
        jwks.published.set(listOf(key, second))
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            assertEquals("user-1", v(c, AccessTokenFixtures.mint(second, kid = "k2")).userId)
            assertEquals("user-1", v(c, AccessTokenFixtures.mint(key)).userId)
            assertEquals(1, jwks.fetches.get(), "both keys come from the one set")
            val foreign = AccessTokenFixtures.mint(AccessTokenFixtures.newKey("k3"), kid = "k3")
            assertThrows(AuthError::class.java) { v(c, foreign) }
            assertTrue(jwks.fetches.get() <= 2, "at most one re-fetch, saw ${jwks.fetches.get()}")
        }
    }

    /** A guard only says the token was refused; the failed fetch leaves a trace for the operator. */
    @Test
    fun `a failed key fetch is logged without the token`() {
        val logger = java.util.logging.Logger.getLogger(JwksVerifier::class.java.name)
        val records = java.util.concurrent.CopyOnWriteArrayList<String>()
        val handler = object : java.util.logging.Handler() {
            override fun publish(record: java.util.logging.LogRecord) {
                records += record.message
            }
            override fun flush() = Unit
            override fun close() = Unit
        }
        logger.addHandler(handler)
        try {
            jwks.published.set(emptyList())
            jwks.client().use { c ->
                val token = AccessTokenFixtures.mint(key)
                assertThrows(AuthError::class.java) { v(c, token) }
                assertEquals(1, records.size, records.toString())
                assertTrue(!records.single().contains(token))
            }
        } finally {
            logger.removeHandler(handler)
        }
    }

    @Test
    fun `a cold cache and an unknown kid cause one fetch, not a load plus a miss fetch`() {
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            val forged = AccessTokenFixtures.mint(key, kid = "forged")
            assertThrows(AuthError::class.java) { v(c, forged) }
            assertEquals(1, jwks.fetches.get(), "a cold cache and a forged kid must cost one JWKS fetch")
            // And the window holds from there.
            for (i in 0 until 49) {
                assertThrows(AuthError::class.java) { v(c, AccessTokenFixtures.mint(key, kid = "forged-$i")) }
            }
            assertEquals(1, jwks.fetches.get())
        }
    }

    @Test
    fun `the first unknown kid after the window costs exactly one fetch`() {
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            assertEquals("user-1", v(c, AccessTokenFixtures.mint(key)).userId)
            val warm = jwks.fetches.get()
            now.addAndGet(JwksVerifier.UNKNOWN_KID_COOLDOWN_NANOS + 1)
            assertThrows(AuthError::class.java) { v(c, AccessTokenFixtures.mint(key, kid = "forged")) }
            assertEquals(warm + 1, jwks.fetches.get(), "one fetch for the first miss after the window")
            for (i in 0 until 49) {
                assertThrows(AuthError::class.java) { v(c, AccessTokenFixtures.mint(key, kid = "forged-$i")) }
            }
            assertEquals(warm + 1, jwks.fetches.get())
        }
    }

    @Test
    fun `fifty tokens against a failing JWKS endpoint cause at most one fetch per window`() {
        jwks.status = 500
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            for (i in 0 until 50) {
                assertThrows(AuthError::class.java) { v(c, AccessTokenFixtures.mint(key)) }
            }
            assertEquals(1, jwks.fetches.get(), "a failing endpoint is fetched once per window, not once per token")

            // The endpoint recovers: after the window one fetch brings the key in.
            jwks.status = 200
            now.addAndGet(JwksVerifier.UNKNOWN_KID_COOLDOWN_NANOS + 1)
            assertEquals("user-1", v(c, AccessTokenFixtures.mint(key)).userId)
            assertEquals(2, jwks.fetches.get())
        }
    }

    @Test
    fun `a failing endpoint keeps serving a known key until TTL plus 300 s and then refuses it`() {
        jwks.client().use { c ->
            c.jwksVerifier().setClockForTesting { now.get() }
            val known = AccessTokenFixtures.mint(key)
            assertEquals("user-1", v(c, known).userId)
            assertEquals(1, jwks.fetches.get())

            // Within the TTL the held set answers with no fetch, past the cooldown window too.
            now.addAndGet(JwksVerifier.UNKNOWN_KID_COOLDOWN_NANOS + 1)
            assertEquals("user-1", v(c, known).userId)
            assertEquals(1, jwks.fetches.get(), "a known kid inside the TTL costs no fetch")

            jwks.status = 500
            // Past the TTL: one (failed) fetch, and the held key is still accepted.
            now.addAndGet(300_000_000_000L)
            assertEquals("user-1", v(c, known).userId)
            assertEquals(2, jwks.fetches.get())
            // Inside the new window: accepted with no fetch.
            assertEquals("user-1", v(c, known).userId)
            assertEquals(2, jwks.fetches.get())

            // 301 s past the TTL (the anchor never moved): refused.
            now.set(T0 + 600_000_000_000L + 1_000_000_000L)
            assertThrows(AuthError::class.java) { v(c, known) }
        }
    }

    private companion object {
        const val T0 = 1_000_000_000_000L
    }

    /** Verifies, then waits for any refresh the call started behind a usable held key to publish its outcome. */
    private fun v(c: AxiamClient, token: String) =
        try {
            c.verifySession(token)
        } finally {
            c.jwksVerifier().awaitIdleForTesting()
        }
}
