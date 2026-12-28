package io.axiam.sdk.internal

import io.axiam.sdk.errors.AuthError

/**
 * The §9 single-flight refresh guard (CONTRACT.md §9): at most ONE in-flight
 * `POST /api/v1/auth/refresh` across any number of concurrent coroutines that
 * observed the same stale/expired access token.
 *
 * One instance per [io.axiam.sdk.AxiamClient], shared by every request path.
 *
 * Implementation: a dedicated [SingleFlight] instance — the
 * `Mutex`-guarding-a-shared-`Deferred` mechanism §9's per-language table
 * prescribes for Kotlin. Read [SingleFlight]'s documentation for how §9 rule 6
 * (contract 1.6) is satisfied: publish-before-vacate (6a), occupancy is not
 * liveness (6b), identity-checked uncancellable vacate (6c), and a fresh
 * attempt for callers arriving after full settlement (6d). The actual network
 * refresh runs OUTSIDE the mutex, and in the guard's own scope rather than in
 * whichever caller happened to be elected leader — so cancelling one caller
 * can never strand the others.
 *
 * **No retry loop (§9.3):** a failing refresh hands every waiter that same
 * failure, as the original throwable instance, and the guard does not
 * re-attempt. The caller must re-authenticate.
 */
class RefreshGuard(
    // §9 rule 8: a result or a flight of an earlier session is neither handed out nor joined.
    private val sessionGeneration: () -> Long = { 0L },
) {

    private val flight = SingleFlight<TokenPair>()

    // The token the last successful refresh replaced.
    @Volatile private var replaced: String? = null

    // The last successfully refreshed pair. @Volatile so a hot-path reader
    // (cachedAccessToken) sees the refreshing coroutine's write.
    @Volatile
    private var current: Pair<Long, TokenPair>? = null

    private fun held(): TokenPair? = current?.takeIf { it.first == sessionGeneration() }?.second

    /** Non-blocking read of the last cached access token, or `null`. */
    fun cachedAccessToken(): String? = held()?.access

    /**
     * Visible-for-testing seam; see [SingleFlight.afterPublishHook]. Never set
     * in production.
     */
    internal var afterPublishHook: (() -> Unit)?
        get() = flight.afterPublishHook
        set(value) {
            flight.afterPublishHook = value
        }

    /**
     * Ensures exactly one call to [doRefresh] is in flight at a time.
     *
     * Double-check: if another coroutine already refreshed while this one waited
     * for the mutex (the cached token no longer equals what this caller observed
     * as stale), the cached pair is returned without a new refresh.
     *
     * [current] is published BEFORE the shared outcome reaches any waiter and
     * therefore before the in-flight slot is vacated, so a caller arriving at
     * any instant either joins the one attempt or finds the fresh pair already
     * cached — never "slot empty and nothing cached", the only state that would
     * let it issue a redundant second refresh (§9 rule 6a).
     *
     * @param observedAccessToken the token this caller observed as stale/rejected
     * @param doRefresh           performs the real refresh POST; invoked at most
     *                            once per single-flight round, outside the mutex
     * @return the resolved (freshly refreshed or already-current) token pair
     * @throws io.axiam.sdk.errors.AxiamException whatever [doRefresh] throws,
     *   delivered to every waiter as-is (§9.3)
     */
    suspend fun refreshIfNeeded(
        observedAccessToken: String,
        doRefresh: suspend () -> TokenPair,
    ): TokenPair = refreshIfNeeded(observedAccessToken, sessionGeneration(), doRefresh)

    /**
     * As [refreshIfNeeded], for a caller whose need arose under [askedUnder]: once that session has
     * been replaced or ended the caller neither starts nor joins a refresh (CONTRACT.md §9 rule 8).
     */
    internal suspend fun refreshIfNeeded(
        observedAccessToken: String,
        askedUnder: Long,
        doRefresh: suspend () -> TokenPair,
    ): TokenPair {
        if (askedUnder != sessionGeneration()) {
            throw AuthError("the session changed (login, logout or close); it is not refreshed for an earlier one")
        }
        return flight.run(
            key = askedUnder,
            // Someone already refreshed while we waited for the lock.
            // §9 rule 6(d): a settled result is only for a caller that still holds the token it
            // replaced. Anyone else refreshes anew.
            fastPath = {
                held()?.takeIf {
                    observedAccessToken.isNotEmpty() && replaced == observedAccessToken &&
                        it.access != observedAccessToken
                }
            },
            beforePublish = {
                replaced = observedAccessToken
                current = askedUnder to it
            },
            joinSettled = false,
            block = doRefresh,
        )
    }
}
