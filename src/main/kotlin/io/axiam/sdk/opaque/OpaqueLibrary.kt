package io.axiam.sdk.opaque

import com.sun.jna.Native
import io.axiam.sdk.errors.NetworkError
import java.io.File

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

    /** JNA's `Library.OPTION_OPEN_FLAGS`, spelled out so this object does not need JNA to be present. */
    internal const val OPTION_OPEN_FLAGS: String = "open-flags"

    /** Win32 `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR`: the DLL's own directory, for its dependencies. */
    internal const val LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR: Int = 0x100

    /** Win32 `LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`: application dir, System32 and added dirs; never the cwd. */
    internal const val LOAD_LIBRARY_SEARCH_DEFAULT_DIRS: Int = 0x1000

    private fun attemptLoad(): OpaqueNative? = attemptLoad(
        System.getProperty("os.name").orEmpty(),
        System.getProperty(LIBRARY_PROPERTY) ?: System.getenv(LIBRARY_ENV),
        System.getenv("LD_LIBRARY_PATH"),
    ) { target, options -> Native.load(target, OpaqueNative::class.java, options) }

    /**
     * One load attempt with every input injectable (the platform, the override,
     * `LD_LIBRARY_PATH` and the JNA call itself), so a test can observe what
     * would be handed to JNA.
     */
    internal fun attemptLoad(
        osName: String,
        override: String?,
        ldLibraryPath: String?,
        jna: (String, Map<String, Any>) -> OpaqueNative?,
    ): OpaqueNative? = try {
        val target = libraryTarget(osName, override, ldLibraryPath)
        // An absolute override must name an existing file. JNA keeps searching after an absolute
        // path fails -- it extracts a classpath resource of the same relative name, which can
        // resolve against the working directory -- so a path that is not a file is never handed over.
        if (target == null || (target != LIBRARY_NAME && !File(target).let { it.isAbsolute && it.isFile })) {
            null
        } else {
            jna(target, loadOptions(osName))
        }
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
     * The JNA options for `Native.load`. On Windows, `open-flags` selects
     * `LoadLibraryExW`'s `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`
     * so the DLL's own dependencies resolve from its directory and the system directories, never
     * the working directory. JNA's default there is `LOAD_WITH_ALTERED_SEARCH_PATH`, which is
     * mutually exclusive with these flags, so it is replaced rather than combined. The DLL load
     * directory flag requires an absolute path, which the Windows override rule already guarantees.
     */
    internal fun loadOptions(osName: String): Map<String, Any> =
        if (osName.startsWith("Windows")) {
            mapOf(OPTION_OPEN_FLAGS to (LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR or LOAD_LIBRARY_SEARCH_DEFAULT_DIRS))
        } else {
            emptyMap()
        }

    /**
     * Whether every element of an `LD_LIBRARY_PATH` value is absolute. An empty element (`a::b`, a
     * leading or trailing colon) is read by the loader as the working directory and a relative one
     * resolves against it. Unset or empty has no elements, which is safe.
     */
    internal fun ldLibraryPathIsSafe(value: String?): Boolean =
        value.isNullOrEmpty() || value.split(':').all { it.startsWith("/") }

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
     * of which includes the working directory there UNLESS `LD_LIBRARY_PATH`
     * (injected as [ldLibraryPath]; it seeds `java.library.path` and the loader's
     * own search) has an empty or relative element: the base name is then
     * refused. (`jna.library.path` and a relative `DT_RUNPATH` of the JVM are
     * the deployer's.) macOS and Windows get no
     * default at all: JNA's fallback for a base name is a leaf-name `dlopen` or
     * `LoadLibrary`, and the JVM's default `java.library.path` on both includes
     * `"."`, so the working directory could supply the library that later
     * receives the password.
     *
     * @param osName the `os.name` system property, injectable for tests
     * @param override the configured path, or `null` when unset
     * @param ldLibraryPath the `LD_LIBRARY_PATH` value, or `null` when unset
     * @return the absolute override, the Linux base name, or `null`
     */
    internal fun libraryTarget(osName: String, override: String?, ldLibraryPath: String? = null): String? {
        val windows = osName.startsWith("Windows")
        if (!override.isNullOrBlank()) {
            return override.takeIf { isAbsolute(it, windows) }
        }
        if (windows || osName.startsWith("Mac") || osName.startsWith("Darwin")) return null
        return LIBRARY_NAME.takeIf { ldLibraryPathIsSafe(ldLibraryPath) }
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
            "java.library.path also works unless LD_LIBRARY_PATH has an empty or relative " +
            "element, which is refused: fix it or set the override. This SDK's `jna` dependency is compileOnly, " +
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
