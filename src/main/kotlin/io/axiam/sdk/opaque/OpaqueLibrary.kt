package io.axiam.sdk.opaque

import com.sun.jna.Native
import io.axiam.sdk.errors.NetworkError

/**
 * Loads `libaxiam_opaque_ffi` once per process, memoizing failure as well as
 * success.
 *
 * Two independent things can be absent, and both are normal:
 *
 * - **JNA.** `net.java.dev.jna:jna` is `compileOnly` here, so it does not reach
 *   a consumer's classpath. A REST/gRPC/AMQP consumer whose tenant does not use
 *   OPAQUE should not be made to carry a native-access library — the same
 *   posture this SDK already takes for Ktor and the RabbitMQ client.
 * - **The shared library.** It is a Rust `cdylib` published as a per-platform
 *   asset of the AXIAM release, not an artifact on Maven Central.
 *
 * Either absence makes [Opaque.available] report `false` rather than throwing,
 * so an application chooses the password path up front instead of discovering
 * the gap mid-login. Memoizing the failure matters as much as memoizing the
 * success: retrying `dlopen` on every login is a per-request filesystem walk
 * for a file that is not going to appear.
 */
internal object OpaqueLibrary {

    /** Overrides the search: an absolute path to the shared library. A relative one is refused. */
    const val LIBRARY_PROPERTY: String = "axiam.opaque.library"

    /** The environment-variable form of [LIBRARY_PROPERTY]. */
    const val LIBRARY_ENV: String = "AXIAM_OPAQUE_LIBRARY"

    /**
     * The base name JNA expands per platform: `libaxiam_opaque_ffi.so`,
     * `libaxiam_opaque_ffi.dylib`, `axiam_opaque_ffi.dll`.
     */
    private const val LIBRARY_NAME = "axiam_opaque_ffi"

    private val lock = Any()
    private var library: OpaqueNative? = null
    private var attempted = false

    /** The library, or `null` when it — or JNA — is not present. */
    fun load(): OpaqueNative? = synchronized(lock) {
        if (attempted) return library
        attempted = true
        library = attemptLoad()
        library
    }

    private fun attemptLoad(): OpaqueNative? = try {
        val override = System.getProperty(LIBRARY_PROPERTY) ?: System.getenv(LIBRARY_ENV)
        libraryTarget(System.getProperty("os.name").orEmpty(), override)
            ?.let { Native.load(it, OpaqueNative::class.java) }
    } catch (_: NoClassDefFoundError) {
        // JNA itself is absent, which is the compileOnly case.
        null
    } catch (_: UnsatisfiedLinkError) {
        // JNA is here and the shared library is not -- or it loaded and is
        // missing our symbols, which means some other library of the same name
        // is on the search path and must be treated as absent rather than
        // called into.
        null
    } catch (_: RuntimeException) {
        null
    }

    /**
     * The exact string handed to JNA's `Native.load`, or `null` when nothing
     * may be loaded at all (SB-31, audit lead N26).
     *
     * The override ([LIBRARY_PROPERTY] or [LIBRARY_ENV]) wins when set, but
     * only as an absolute path: a relative one resolves against the working
     * directory, and is refused.
     *
     * Without it, Linux keeps the base name, which JNA expands and searches on
     * `jna.library.path`, `java.library.path` and the system loader path, none
     * of which includes the working directory there. macOS and Windows get no
     * default at all: JNA's fallback for a base name is a leaf-name `dlopen` or
     * `LoadLibrary`, and the JVM's default `java.library.path` on both includes
     * `"."`, so the working directory could supply the library that later
     * receives the password.
     *
     * @param osName the `os.name` system property, injectable for tests
     * @param override the configured path, or `null` when unset
     * @return the absolute override, the Linux base name, or `null`
     */
    internal fun libraryTarget(osName: String, override: String?): String? {
        val windows = osName.startsWith("Windows")
        if (!override.isNullOrBlank()) {
            return override.takeIf { isAbsolute(it, windows) }
        }
        if (windows || osName.startsWith("Mac") || osName.startsWith("Darwin")) return null
        return LIBRARY_NAME
    }

    /**
     * Whether [path] is absolute, judged without touching the host. On Windows
     * only a drive-qualified (`C:\...`, `C:/...`) or UNC (`\\server\share`) path
     * counts.
     */
    private fun isAbsolute(path: String, windows: Boolean): Boolean =
        if (!windows) {
            path.startsWith("/")
        } else {
            WINDOWS_ABSOLUTE.containsMatchIn(path)
        }

    private val WINDOWS_ABSOLUTE = Regex("""^(?:[A-Za-z]:[\\/]|[\\/]{2})""")

    /**
     * The library, or a refusal naming the artifact.
     *
     * Never an [io.axiam.sdk.errors.AuthError]: absent is a deployment fact,
     * and reporting it as a credential failure would send a user off to reset a
     * password that works.
     */
    fun require(): OpaqueNative = load() ?: throw NetworkError(
        "OPAQUE is not available: the shared library `libaxiam_opaque_ffi` could not be " +
            "loaded. Download the asset for your platform from the axiam release page, then " +
            "set -D$LIBRARY_PROPERTY=/absolute/path/to/it (or the $LIBRARY_ENV environment " +
            "variable); an absolute path is required on macOS and Windows, and on Linux " +
            "java.library.path also works. This SDK's `jna` dependency is compileOnly, " +
            "so also check that net.java.dev.jna:jna is on the classpath.",
    )

    /** Installs a binding, bypassing the loader. Test-only. */
    fun setForTests(stub: OpaqueNative?) = synchronized(lock) {
        library = stub
        attempted = true
    }

    /** Forgets the memoized load. Test-only. */
    fun resetForTests() = synchronized(lock) {
        library = null
        attempted = false
    }
}
