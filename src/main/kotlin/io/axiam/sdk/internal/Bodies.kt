package io.axiam.sdk.internal

import io.axiam.sdk.errors.NetworkError
import okhttp3.Response
import java.io.IOException

/**
 * The whole answer body. A transfer that breaks off is a [NetworkError] (§2), not the HTTP
 * library's own exception, whose text can quote the URL: the cause keeps its class name only.
 */
internal fun Response.readText(operation: String? = null): String =
    try {
        body?.string().orEmpty()
    } catch (e: IOException) {
        val prefix = operation?.let { "$it: " }.orEmpty()
        throw NetworkError("${prefix}the server's answer broke off", IOException(e.javaClass.simpleName))
    }
