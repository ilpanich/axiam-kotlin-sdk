package io.axiam.sdk.opaque

import io.axiam.sdk.errors.NetworkError
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows

/**
 * The C ABI takes NUL-terminated strings, so a password with an embedded NUL
 * would reach the library shortened. It is refused before any native call.
 */
class OpaqueEmbeddedNulTest {

    private val truncatable = "abc\u0000def".toCharArray()
    private lateinit var lib: FakeOpaqueNative

    @BeforeEach
    fun installFake() {
        lib = installFakeOpaque()
    }

    @AfterEach
    fun restoreLoader() {
        resetOpaque()
    }

    private fun argon2id(): KsfParams = KsfParams.fromWire(
        buildJsonObject {
            put("ksf", "argon2id")
            put("memory_kib", 19456)
            put("iterations", 2)
            put("parallelism", 1)
        },
    )

    private fun assertRefused(call: () -> Unit) {
        val message = assertThrows<NetworkError> { call() }.message!!
        assertTrue(message.contains("NUL"), message)
        assertFalse(message.contains("abc"), "the error must not echo the password")
        assertFalse(message.contains("def"), "the error must not echo the password")
    }

    @Test
    fun `start refuses an embedded NUL`() {
        assertRefused { Opaque.startLogin(truncatable) }
        assertRefused { Opaque.startRegistration(truncatable) }
        assertEquals(0, lib.statesAlive)
    }

    @Test
    fun `finish refuses an embedded NUL and spends nothing`() {
        Opaque.startLogin("abc".toCharArray()).use { login ->
            Opaque.startRegistration("abc".toCharArray()).use { registration ->
                assertRefused { login.finish(truncatable, "00", argon2id()) }
                assertRefused { registration.finish(truncatable, "00", argon2id()) }
                assertEquals(2, lib.statesAlive)
                assertEquals(0, lib.ksfAlive)
            }
        }
        assertEquals(0, lib.statesAlive)
    }
}
