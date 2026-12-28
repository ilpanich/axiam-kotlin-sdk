package io.axiam.sdk.internal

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
        return if (read || !response.isRedirect) response else response.newBuilder().removeHeader("Location").build()
    }
}
