package io.axiam.sdk.internal

import okhttp3.HttpUrl
import okhttp3.HttpUrl.Companion.toHttpUrlOrNull

/**
 * CONTRACT.md §6, "`https` only" (contract 1.77): every address a request is sent to is `https`,
 * or `http` on a loopback host — `localhost`, `127.0.0.0/8` or `[::1]`, as OkHttp reads the host.
 * There is no option that accepts another `http` address.
 */
internal object UrlPolicy {

    /** An absolute URL with a host: OkHttp alone reads `https:///base` as the host `base`. */
    private val ABSOLUTE = Regex("""(?i)https?://[^/?#\\\s][^\\\s]*""")

    private val LOOPBACK_V4 = Regex("""127(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}""")

    fun isLoopback(host: String): Boolean {
        val name = host.removeSurrounding("[", "]")
        return name.equals("localhost", ignoreCase = true) || name == "::1" || LOOPBACK_V4.matches(name)
    }

    fun allows(url: HttpUrl): Boolean = url.isHttps || isLoopback(url.host)

    /** [raw] as OkHttp reads it when a request may be sent to it, else `null`. */
    fun parse(raw: String): HttpUrl? = raw.takeIf(ABSOLUTE::matches)?.toHttpUrlOrNull()?.takeIf(::allows)
}
