package io.axiam.sdk

/**
 * Calls `copy` of a data class the way Kotlin code compiled against 1.7.1 does when it names no
 * argument: through the synthetic `copy$default`, with [parameters] parameters and every one of
 * them left out. A missing overload is what such a caller would meet as `NoSuchMethodError`.
 */
@Suppress("UNCHECKED_CAST")
internal fun <T : Any> compiledCopy(value: T, parameters: Int): T {
    val method = value.javaClass.declaredMethods.single {
        it.name == "copy\$default" && it.parameterCount == parameters + 3
    }
    val left = arrayOfNulls<Any>(parameters)
    return method.invoke(null, value, *left, (1 shl parameters) - 1, null) as T
}
