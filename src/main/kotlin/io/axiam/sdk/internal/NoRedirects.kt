package io.axiam.sdk.internal

import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.Response

/**
 * No redirect is followed for any request other than `GET` or `HEAD`, whatever the host: a
 * followed `POST` would present its body, or the request, a second time. A network interceptor,
 * because OkHttp's follow-up happens above it: a redirect without a `Location` is not followed,
 * and the caller gets the status.
 */
internal object NoRedirects : Interceptor {
    override fun intercept(chain: Interceptor.Chain): Response {
        val request = chain.request()
        val response = chain.proceed(request)
        val read = request.method == "GET" || request.method == "HEAD"
        // A read is followed within the origin only (§12.1 rule 3, "Reads"): a redirect
        // elsewhere would take the tenant header, the session cookie or a token in the path along.
        return if (!response.isRedirect || (read && sameOrigin(request.url, response.header("Location")))) {
            response
        } else {
            response.newBuilder().removeHeader("Location").build()
        }
    }

    /** Scheme, host and port of the request, or the upgrade of http:80 to https:443. */
    private fun sameOrigin(from: HttpUrl, location: String?): Boolean {
        val to = location?.let { from.resolve(it) } ?: return false
        if (to.host != from.host) return false
        val upgrade = !from.isHttps && to.isHttps && from.port == 80 && to.port == 443
        return upgrade || (to.scheme == from.scheme && to.port == from.port)
    }
}
