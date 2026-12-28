package io.axiam.sdk.internal

import kotlin.math.ceil

/** CONTRACT.md §10.1 "Time claims" (contract 1.75): the one range every judged NumericDate is held to. */
internal object TimeClaims {

    /** 9999-12-31T23:59:59Z. */
    const val MAX_EPOCH_SECONDS: Long = 253_402_300_799L

    /** A JSON number in `0..MAX_EPOCH_SECONDS`, fraction allowed; a string, `null`, NaN or infinity is not one. */
    fun isNumericDate(value: Any?): Boolean =
        value is Number && value.toDouble() >= 0.0 && value.toDouble() <= MAX_EPOCH_SECONDS

    /** [value] rounded up to a whole second, for `nbf` and `iat`: a token never lives longer for a fraction. */
    fun roundUp(value: Number): Long = ceil(value.toDouble()).toLong()
}
