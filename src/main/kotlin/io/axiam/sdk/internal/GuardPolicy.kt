package io.axiam.sdk.internal

import io.axiam.sdk.errors.FieldError
import io.axiam.sdk.errors.ValidationError

/**
 * What the §10 guard was told about the two claims an application has to decide
 * on: `aud` (§10.1 rule 6, "Rule 6 at start-up") and `permissions` (rule 14).
 * A plain client needs neither, so nothing is refused until a guard asks.
 *
 * @param single `expectedAudience(...)`, the one-element form
 * @param several `expectedAudiences(...)`
 */
internal class GuardPolicy(
    private val single: String?,
    private val several: List<String>?,
    val acceptAnyTenantAudience: Boolean,
    val acceptPermissionTokens: Boolean,
) {
    // A blank value, an empty list and a list with a blank member are all "not configured".
    private val fromSingle: Set<String>? = single?.takeIf { it.isNotBlank() }?.let(::setOf)
    private val fromSeveral: Set<String>? =
        several?.takeIf { list -> list.isNotEmpty() && list.none { it.isBlank() } }?.toSet()

    // A list with a blank member hides a setting that is missing: nothing stands in for it.
    private val malformed: Boolean = several?.any { it.isBlank() } == true

    /** The configured audiences; empty when none is. */
    val audiences: Set<String> = if (malformed) emptySet() else fromSeveral ?: fromSingle.orEmpty()

    /**
     * Refuses anything but exactly one decision about `aud`.
     *
     * @param operation the guard or function that refuses
     * @throws ValidationError naming both options
     */
    fun requireAudienceDecision(operation: String) {
        if (malformed) {
            refuse(
                operation,
                "expectedAudiences holds a blank value, so no audience is configured: set exactly one of " +
                    "expectedAudience (or expectedAudiences) and acceptAnyTenantAudience",
            )
        }
        if (fromSingle != null && fromSeveral != null && fromSingle != fromSeveral) {
            refuse(operation, "expectedAudience and expectedAudiences name different audiences")
        }
        if (audiences.isEmpty() != acceptAnyTenantAudience) {
            refuse(
                operation,
                "set exactly one of expectedAudience (usually \"axiam:user\" for people or \"axiam:m2m\" " +
                    "for machines) and acceptAnyTenantAudience, which admits a token issued for any " +
                    "service of the tenant",
            )
        }
    }

    private fun refuse(operation: String, detail: String): Nothing {
        val message = "$operation: $detail (CONTRACT.md §10.1)"
        throw ValidationError(message, listOf(FieldError("expectedAudience", detail)))
    }
}
