package io.axiam.sdk.opaque

import io.axiam.sdk.errors.AuthError
import io.axiam.sdk.errors.NetworkError
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.DisplayName
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import org.junit.jupiter.api.io.TempDir
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.CsvSource
import org.junit.jupiter.params.provider.ValueSource
import java.security.SecureRandom

/**
 * The JNA binding to `libaxiam_opaque_ffi`.
 *
 * §23.1 forbids this SDK from implementing OPAQUE, so there is no cryptography
 * here to test. What these cover is the part a binding gets wrong: ownership of
 * library-allocated strings, single-use state handles, the key-stretching
 * function the *server* named being the one used, and an absent library
 * reporting rather than resembling a wrong password.
 */
class OpaqueBindingTest {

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

    private fun scrypt(): KsfParams = KsfParams.fromWire(
        buildJsonObject {
            put("ksf", "scrypt")
            put("log_n", 15)
            put("r", 8)
            put("p", 1)
        },
    )

    // -----------------------------------------------------------------
    // Availability (§23.2) -- reporting, never throwing
    // -----------------------------------------------------------------

    @Test
    @DisplayName("available() is true when the library loads and says yes")
    fun availableWhenPresent() {
        assertTrue(Opaque.available())
    }

    @Test
    @DisplayName("a library that is present but built without OPAQUE reports false")
    fun availableFalseWhenLibrarySaysNo() {
        // Present is not the same as usable, and answering from the file's
        // existence would strand a caller at login.
        lib.availableValue = 0
        assertFalse(Opaque.available())
    }

    @Test
    @DisplayName("an absent library reports false rather than throwing")
    fun availableFalseWhenAbsent() {
        installAbsentOpaque()
        assertFalse(Opaque.available())
    }

    @Test
    @DisplayName("an absent library names the artifact, not the password")
    fun absentLibraryNamesTheArtifact() {
        installAbsentOpaque()
        val error = assertThrows<NetworkError> { Opaque.startLogin(PASSWORD) }
        assertTrue(error.message!!.contains("libaxiam_opaque_ffi"))
        assertTrue(error.message!!.contains("AXIAM_OPAQUE_LIBRARY"))
        assertTrue(error.message!!.contains("jna"))
    }

    @Test
    @DisplayName("the real loader treats an unloadable library as absent, and memoizes that")
    fun realLoaderReportsAbsentRatherThanThrowing() {
        // No libaxiam_opaque_ffi is installed in CI, so this exercises the
        // genuine dlopen failure path -- including that retrying it is not a
        // per-login filesystem walk.
        resetOpaque()
        System.setProperty(OpaqueLibrary.LIBRARY_PROPERTY, "/nonexistent/libabsent.so")
        try {
            assertNull(OpaqueLibrary.load())
            assertNull(OpaqueLibrary.load())
        } finally {
            System.clearProperty(OpaqueLibrary.LIBRARY_PROPERTY)
            resetOpaque()
        }
    }

    // -----------------------------------------------------------------
    // Which name the loader may hand to JNA (SB-31, audit lead N26)
    //
    // JNA's fallback for a base name is a leaf-name dlopen/LoadLibrary, and the
    // JVM's default java.library.path on macOS and Windows includes ".". On
    // those platforms the loader must hand JNA only an absolute override, or
    // nothing. No CI runner of this repository is macOS or Windows, so os.name
    // is injected.
    // -----------------------------------------------------------------

    @ParameterizedTest
    @ValueSource(strings = ["Mac OS X", "Darwin", "Windows 11", "Windows Server 2022"])
    @DisplayName("macOS and Windows have no base-name default")
    fun noBaseNameDefaultOnMacOrWindows(osName: String) {
        assertNull(OpaqueLibrary.libraryTarget(osName, null))
        assertNull(OpaqueLibrary.libraryTarget(osName, " "))
    }

    @ParameterizedTest
    @ValueSource(strings = ["", "/usr/local/lib", "/usr/local/lib:/opt/axiam/lib", "/a:/b:/c"])
    @DisplayName("Linux keeps the base name when LD_LIBRARY_PATH is unset or all absolute")
    fun linuxKeepsTheBaseNameWhenLdLibraryPathIsSafe(ld: String) {
        assertEquals("axiam_opaque_ffi", OpaqueLibrary.libraryTarget("Linux", null, ld))
        assertEquals("axiam_opaque_ffi", OpaqueLibrary.libraryTarget("Linux", null, null))
    }

    // Review L1: an empty LD_LIBRARY_PATH element means "." and a relative one resolves against
    // the working directory, so the base name could find a planted library there.
    @ParameterizedTest
    @ValueSource(
        strings = [
            "/usr/local/lib:", ":/usr/local/lib", "/a::/b", "lib", "/a:rel/dir", ".", "/a:.", ":", "::",
        ],
    )
    @DisplayName("Linux refuses the base name when LD_LIBRARY_PATH has an empty or relative element")
    fun linuxRefusesTheBaseNameOnAnUnsafeLdLibraryPath(ld: String) {
        assertNull(OpaqueLibrary.libraryTarget("Linux", null, ld))
        // An explicit absolute override never goes through the search.
        assertEquals("/srv/lib.so", OpaqueLibrary.libraryTarget("Linux", "/srv/lib.so", ld))
    }

    // Review L2: JNA keeps searching after an absolute path fails (classpath resource extraction,
    // relative to the cwd). An absolute path that is not a file is never handed over.
    @Test
    @DisplayName("an absolute override that is not a file is never handed to JNA, even with a planted resource")
    fun anAbsentAbsoluteOverrideIsNeverHandedToJna(@TempDir dir: java.nio.file.Path) {
        val planted = dir.resolve("opt/absent/libaxiam_opaque_ffi.so")
        java.nio.file.Files.createDirectories(planted.parent)
        java.nio.file.Files.writeString(planted, "not a library")
        val handed = mutableListOf<String>()

        assertNull(OpaqueLibrary.attemptLoad("Linux", "/opt/absent/libaxiam_opaque_ffi.so", null) { t, _ ->
            handed += t
            null
        })
        // A directory is not a file either.
        assertNull(OpaqueLibrary.attemptLoad("Linux", dir.toString(), null) { t, _ ->
            handed += t
            null
        })
        assertTrue(handed.isEmpty(), "JNA was handed $handed")

        // An existing absolute file is handed over, as given.
        OpaqueLibrary.attemptLoad("Linux", planted.toString(), null) { t, _ ->
            handed += t
            null
        }
        assertEquals(listOf(planted.toString()), handed)
    }

    @Test
    @DisplayName("the base name is handed to JNA only when LD_LIBRARY_PATH is safe")
    fun theBaseNameIsHandedToJnaOnlyWhenLdLibraryPathIsSafe() {
        val handed = mutableListOf<String>()
        assertNull(OpaqueLibrary.attemptLoad("Linux", null, "/a::/b") { t, _ ->
            handed += t
            null
        })
        assertTrue(handed.isEmpty())
        OpaqueLibrary.attemptLoad("Linux", null, "/a:/b") { t, _ ->
            handed += t
            null
        }
        assertEquals(listOf("axiam_opaque_ffi"), handed)
    }

    // Review L3: JNA 5 hands Library.OPTION_OPEN_FLAGS to LoadLibraryExW on Windows (its default,
    // LOAD_WITH_ALTERED_SEARCH_PATH, is replaced, not combined).
    @Test
    @DisplayName("on Windows the JNA options carry LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | DEFAULT_DIRS")
    fun windowsOptionsCarryTheSearchFlags() {
        assertEquals(0x1100, OpaqueLibrary.loadOptions("Windows 11")["open-flags"])
        assertEquals(0x1100, OpaqueLibrary.loadOptions("Windows Server 2022")["open-flags"])
        assertTrue(OpaqueLibrary.loadOptions("Linux").isEmpty())
        assertTrue(OpaqueLibrary.loadOptions("Mac OS X").isEmpty())
        // The key spelling must be JNA's own.
        assertEquals(com.sun.jna.Library.OPTION_OPEN_FLAGS, OpaqueLibrary.OPTION_OPEN_FLAGS)
    }

    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        value = [
            "Linux|/opt/axiam/libaxiam_opaque_ffi.so",
            "Mac OS X|/opt/axiam/libaxiam_opaque_ffi.dylib",
            "Windows 11|C:\\axiam\\axiam_opaque_ffi.dll",
            "Windows 11|D:/axiam/axiam_opaque_ffi.dll",
            "Windows 11|\\\\server\\share\\axiam_opaque_ffi.dll",
        ],
    )
    @DisplayName("an absolute override is handed over as given")
    fun absoluteOverrideIsUsed(osName: String, path: String) {
        assertEquals(path, OpaqueLibrary.libraryTarget(osName, path))
    }

    @ParameterizedTest
    @CsvSource(
        delimiter = '|',
        value = [
            "Linux|libaxiam_opaque_ffi.so",
            "Linux|./libaxiam_opaque_ffi.so",
            "Mac OS X|libaxiam_opaque_ffi.dylib",
            "Mac OS X|lib/libaxiam_opaque_ffi.dylib",
            "Windows 11|axiam_opaque_ffi.dll",
            "Windows 11|.\\axiam_opaque_ffi.dll",
            "Windows 11|C:axiam_opaque_ffi.dll",
            "Windows 11|\\axiam\\axiam_opaque_ffi.dll",
            "Windows 11|/axiam/axiam_opaque_ffi.dll",
        ],
    )
    @DisplayName("a relative override is refused on every platform")
    fun relativeOverrideIsRefused(osName: String, path: String) {
        assertNull(OpaqueLibrary.libraryTarget(osName, path))
    }

    @Test
    @DisplayName("the real loader refuses a relative override rather than resolving it against the cwd")
    fun realLoaderRefusesARelativeOverride() {
        resetOpaque()
        System.setProperty(OpaqueLibrary.LIBRARY_PROPERTY, "./libaxiam_opaque_ffi.so")
        try {
            assertNull(OpaqueLibrary.load())
        } finally {
            System.clearProperty(OpaqueLibrary.LIBRARY_PROPERTY)
            resetOpaque()
        }
    }

    @Test
    @DisplayName("the absent-library message asks for an absolute path")
    fun absentMessageAsksForAnAbsolutePath() {
        installAbsentOpaque()
        val error = assertThrows<NetworkError> { OpaqueLibrary.require() }
        assertTrue(error.message!!.contains("absolute"))
    }

    // -----------------------------------------------------------------
    // KsfParams -- absence preserved, bounds enforced (§23.4 rules 2-5)
    // -----------------------------------------------------------------

    @Test
    @DisplayName("fromWire preserves absence rather than defaulting to zero")
    fun absenceIsPreserved() {
        val params = argon2id()
        assertEquals("argon2id", params.ksf)
        assertEquals(19456, params.memoryKib)
        // scrypt's fields do not apply. Reading them as 0 would stretch at the
        // wrong cost and fail against a record that is perfectly good.
        assertNull(params.logN)
        assertNull(params.r)
        assertNull(params.p)
    }

    @Test
    @DisplayName("a cost the named function needs but the server omitted is refused")
    fun missingCostIsRefused() {
        val wire = buildJsonObject {
            put("ksf", "argon2id")
            put("iterations", 2)
            put("parallelism", 1)
        }
        val error = assertThrows<NetworkError> { KsfParams.fromWire(wire).build(lib) }
        assertTrue(error.message!!.contains("without `memory_kib`"))
        assertEquals(0, lib.ksfAlive)
    }

    @ParameterizedTest
    @CsvSource(
        "argon2id, memory_kib, 4096",
        "argon2id, memory_kib, 2097152",
        "argon2id, iterations, 0",
        "argon2id, iterations, 99",
        "argon2id, parallelism, 64",
        "scrypt, log_n, 13",
        "scrypt, log_n, 21",
        "scrypt, r, 0",
        "scrypt, p, 17",
    )
    @DisplayName("a cost outside the accepted band is refused, naming the field")
    fun costsOutsideTheBandAreRefused(ksf: String, field: String, value: Int) {
        // A server is trusted to name its own policy, not to name a cost that
        // would wedge every device an account owns.
        val wire = buildJsonObject {
            put("ksf", ksf)
            if (ksf == "argon2id") {
                put("memory_kib", 19456)
                put("iterations", 2)
                put("parallelism", 1)
            } else {
                put("log_n", 15)
                put("r", 8)
                put("p", 1)
            }
            put(field, value)
        }
        val error = assertThrows<NetworkError> { KsfParams.fromWire(wire).build(lib) }
        assertTrue(error.message!!.contains(field), error.message)
        assertEquals(0, lib.ksfAlive)
    }

    @ParameterizedTest
    @ValueSource(strings = ["bcrypt", "pbkdf2_sha256", ""])
    @DisplayName("an unrecognised key-stretching function is refused, never substituted")
    fun unknownKsfIsRefused(ksf: String) {
        // Substituting produces a well-formed randomized password no AXIAM
        // server agrees with, which surfaces to the user as a wrong password.
        val wire: JsonObject = buildJsonObject { put("ksf", ksf) }
        assertThrows<NetworkError> { KsfParams.fromWire(wire).build(lib) }
        assertEquals(0, lib.ksfAlive)
    }

    @Test
    @DisplayName("a null ksf handle reports the library's own message")
    fun nullKsfHandleReportsLibraryMessage() {
        lib.fail("ksf_argon2id")
        val error = assertThrows<NetworkError> { argon2id().build(lib) }
        assertTrue(error.message!!.contains("argon2id parameters rejected"))
    }

    @Test
    @DisplayName("both key-stretching functions are reachable")
    fun bothKsfsReachable() {
        listOf(argon2id(), scrypt()).forEach { lib.axiam_opaque_ksf_free(it.build(lib)) }
        assertEquals(0, lib.ksfAlive)
    }

    // -----------------------------------------------------------------
    // Registration
    // -----------------------------------------------------------------

    @Test
    @DisplayName("a registration round trip frees every allocation exactly once")
    fun registrationRoundTrip() {
        val exchange = Opaque.startRegistration(PASSWORD)
        assertEquals("req:${String(PASSWORD)}", decodeHex(exchange.request))

        val record = exchange.finish(PASSWORD, REGISTRATION_RESPONSE, argon2id())

        assertTrue(
            decodeHex(record).startsWith("record:${String(PASSWORD)}:$REGISTRATION_RESPONSE:"),
        )
        // Two library allocations were handed over -- the request and the
        // record -- and both were released. A binding that leaks here leaks
        // once per enrolment.
        assertEquals(2, lib.freed.size)
        assertEquals(2, lib.freed.distinct().size)
        assertEquals(0, lib.allocationsAlive)
        assertEquals(0, lib.ksfAlive)
        assertEquals(0, lib.statesAlive)
    }

    @Test
    @DisplayName("a failed registration start reports the library's message")
    fun registrationStartFailure() {
        lib.fail("registration_start")
        val error = assertThrows<NetworkError> { Opaque.startRegistration(PASSWORD) }
        assertTrue(error.message!!.contains("registration could not be started"))
    }

    @Test
    @DisplayName("a failed registration finish still consumed the handle, and leaks nothing")
    fun registrationFinishFailure() {
        lib.fail("registration_finish")
        val exchange = Opaque.startRegistration(PASSWORD)
        val error = assertThrows<NetworkError> {
            exchange.finish(PASSWORD, REGISTRATION_RESPONSE, argon2id())
        }
        assertTrue(error.message!!.contains("the envelope could not be sealed"))
        // The library consumes the state whether it succeeds or fails, so the
        // binding must not free it again -- and must not leak the ksf either.
        assertEquals(0, lib.statesAlive)
        assertEquals(0, lib.ksfAlive)
    }

    // -----------------------------------------------------------------
    // Login
    // -----------------------------------------------------------------

    @Test
    @DisplayName("a login round trip frees every allocation exactly once")
    fun loginRoundTrip() {
        val exchange = Opaque.startLogin(PASSWORD)
        assertEquals("ke1:${String(PASSWORD)}", decodeHex(exchange.ke1))

        val ke3 = exchange.finish(PASSWORD, KE2, scrypt())

        assertTrue(decodeHex(ke3).startsWith("ke3:${String(PASSWORD)}:$KE2:"))
        assertEquals(2, lib.freed.size)
        assertEquals(0, lib.allocationsAlive)
        assertEquals(0, lib.ksfAlive)
        assertEquals(0, lib.statesAlive)
    }

    @Test
    @DisplayName("a failed login start reports the library's message")
    fun loginStartFailure() {
        lib.fail("login_start")
        val error = assertThrows<NetworkError> { Opaque.startLogin(PASSWORD) }
        assertTrue(error.message!!.contains("login could not be started"))
    }

    @Test
    @DisplayName("a failed login finish is an AuthError -- it IS the credential check")
    fun failedLoginFinishIsAnAuthError() {
        // Both halves of the mutual authentication live here: the envelope only
        // opens under the right password, and KE2's MAC only verifies if the
        // server actually holds the record. AuthError rather than NetworkError
        // is what keeps a misconfigured KSF from being shown as a wrong password.
        lib.fail("login_finish")
        val exchange = Opaque.startLogin(OTHER_PASSWORD)
        val error = assertThrows<AuthError> { exchange.finish(OTHER_PASSWORD, KE2, argon2id()) }
        assertTrue(error.message!!.contains("invalid credentials"))
        assertEquals(0, lib.statesAlive)
        assertEquals(0, lib.ksfAlive)
    }

    @Test
    @DisplayName("a silent library still produces a sentence")
    fun failedLoginFinishFallsBackWhenLibraryIsSilent() {
        lib.fail("login_finish")
        lib.failMessage("login_finish", "")
        val exchange = Opaque.startLogin(OTHER_PASSWORD)
        val error = assertThrows<AuthError> { exchange.finish(OTHER_PASSWORD, KE2, argon2id()) }
        assertTrue(error.message!!.contains("the OPAQUE envelope did not open"))
    }

    @Test
    @DisplayName("an exchange is single-use")
    fun exchangeIsSingleUse() {
        val exchange = Opaque.startLogin(PASSWORD)
        exchange.finish(PASSWORD, KE2, argon2id())
        val error = assertThrows<NetworkError> { exchange.finish(PASSWORD, KE2, argon2id()) }
        assertTrue(error.message!!.contains("already been completed"))
    }

    @Test
    @DisplayName("a refused ksf leaves the exchange intact")
    fun refusedKsfLeavesTheExchangeIntact() {
        // The key-stretching handle is built before the state is spent, so a
        // refusal is not a spent exchange. Built the other way round the state
        // would be out of its one-shot slot and unreachable by close() -- a
        // leaked Rust allocation per refused attempt, which is once per login
        // against a misconfigured tenant.
        val exchange = Opaque.startRegistration(PASSWORD)
        val unknown = KsfParams.fromWire(buildJsonObject { put("ksf", "bcrypt") })

        assertThrows<NetworkError> { exchange.finish(PASSWORD, REGISTRATION_RESPONSE, unknown) }

        assertEquals(1, lib.statesAlive, "the state must still be reachable")
        assertEquals(0, lib.ksfAlive, "a refused ksf allocates nothing to leak")

        // And a caller who fixes the parameters can simply carry on.
        val record = exchange.finish(PASSWORD, REGISTRATION_RESPONSE, argon2id())
        assertTrue(decodeHex(record).startsWith("record:"))
        assertEquals(0, lib.statesAlive)
    }

    @Test
    @DisplayName("an out-of-band cost also leaves the exchange intact")
    fun outOfBandCostLeavesTheExchangeIntact() {
        val exchange = Opaque.startLogin(PASSWORD)
        val tooSmall = KsfParams.fromWire(
            buildJsonObject {
                put("ksf", "argon2id")
                put("memory_kib", 4096)
                put("iterations", 2)
                put("parallelism", 1)
            },
        )

        assertThrows<NetworkError> { exchange.finish(PASSWORD, KE2, tooSmall) }

        assertEquals(1, lib.statesAlive)
        // Nothing spent it, so the ordinary release path still works.
        exchange.close()
        assertEquals(0, lib.statesAlive)
    }

    @Test
    @DisplayName("use { } releases an exchange that was never finished")
    fun useReleasesAnAbandonedExchange() {
        Opaque.startLogin(PASSWORD).use {
            assertEquals(1, lib.statesAlive)
            assertTrue(it.ke1.isNotEmpty())
        }
        assertEquals(0, lib.statesAlive)
    }

    @Test
    @DisplayName("close() after a finish is a no-op, not a double free")
    fun closeAfterFinishIsIdempotent() {
        Opaque.startLogin(PASSWORD).use {
            it.finish(PASSWORD, KE2, argon2id())
            it.close()
        }
        assertEquals(0, lib.statesAlive)
    }

    @Test
    @DisplayName("an abandoned registration is released too")
    fun useReleasesAnAbandonedRegistration() {
        Opaque.startRegistration(PASSWORD).use {
            assertEquals(1, lib.statesAlive)
        }
        assertEquals(0, lib.statesAlive)
    }

    // -----------------------------------------------------------------
    // Encoding
    // -----------------------------------------------------------------

    @Test
    @DisplayName("passwords cross the ABI as UTF-8, not as the platform charset")
    fun passwordsCrossAsUtf8() {
        // A password that encoded differently under a different default locale
        // would derive a randomized password no AXIAM server agrees with, and
        // would surface as a wrong password on that machine only. The
        // conformance vectors require UTF-8.
        val accented = "pàsswörd-ünïcøde-🔐".toCharArray()
        Opaque.startLogin(accented).use {
            assertEquals("ke1:${String(accented)}", decodeHex(it.ke1))
        }
    }

    @Test
    @DisplayName("an empty password is still a password")
    fun emptyPasswordIsEncoded() {
        Opaque.startLogin(CharArray(0)).use {
            assertEquals("ke1:", decodeHex(it.ke1))
        }
    }

    companion object {
        /**
         * Minted per run rather than written down. Nothing here depends on the
         * value — only on the two differing — and a literal that reads like a
         * credential is a finding for every secret scanner that looks at this
         * repository, which trains people to wave those findings through.
         */
        private fun password(label: String): CharArray {
            val entropy = ByteArray(8).also { SecureRandom().nextBytes(it) }
            return (label + "-" + entropy.joinToString("") { "%02x".format(it) }).toCharArray()
        }

        val PASSWORD: CharArray = password("correct")
        val OTHER_PASSWORD: CharArray = password("incorrect")

        const val KE2: String = "ke2-hex"
        const val REGISTRATION_RESPONSE: String = "resp-hex"
    }
}
