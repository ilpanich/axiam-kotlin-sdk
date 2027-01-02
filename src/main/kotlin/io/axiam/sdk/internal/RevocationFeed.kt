package io.axiam.sdk.internal

import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CompletableFuture
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.longOrNull
import okhttp3.ConnectionSpec
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.TlsVersion

/**
 * A poller for one deployment's session-revocation feed (CONTRACT.md §10.4,
 * contract 1.44 — AXIAM threats T-39 and T-143).
 *
 * ## What this narrows, and what it is not
 *
 * An AXIAM access token is self-contained and valid for up to fifteen minutes,
 * and [io.axiam.sdk.AxiamClient.verifySession] verifies it locally. A logout, a
 * role removal or an account disable therefore does not reach a token already in
 * a caller's hands until it expires — §10.2 records that, and the documented
 * answer has been "route the decision through gRPC introspection instead", which
 * is correct and costs a round trip **per request**.
 *
 * A deployment may publish `GET /oauth2/revocations`: the base64url-unpadded
 * SHA-256 of every session id revoked within the last access-token lifetime. A
 * guard that polls it rejects a revoked session within **one poll interval**
 * instead of one token lifetime, for one cacheable fetch per interval.
 *
 * It is **not a control**, and every rule below follows from that:
 *
 *  * **Default off.** Nothing polls unless a caller attaches one with
 *    [io.axiam.sdk.AxiamClient.Builder.revocationFeed].
 *  * **Never on the request path.** [isRevoked] answers from the cached set; fetches run in the
 *    background, one at a time, and only the first one is waited for.
 *  * **Never fail closed.** An unreachable feed, a non-200, a body that does not
 *    parse, an `alg` this build does not know — every one of them behaves
 *    exactly as no feed at all. Not as an empty list: an empty list asserts that
 *    nothing has been revoked, which is a guard that silently honours no
 *    revocations while appearing to honour them.
 *  * **It only ever rejects.** Every §10.1 rule runs first and still decides.
 *  * **A token with no `sid` is never matched.** There is no session behind a
 *    client-credentials token, an RPT or a token exchange, and hashing `jti`
 *    instead would match nothing while looking like it worked.
 *
 * Thread-safe, and meant to be shared: several guards built from one feed poll
 * once between them rather than once each.
 *
 * @param httpClient the client to fetch through, so a caller that pins a proxy
 *        or a CA bundle keeps them here too; the fetch has its own 5 s deadline and a TLS 1.3
 *        floor. [io.axiam.sdk.AxiamClient.Builder.revocationFeed] with no feed builds one on the
 *        client's own stack.
 * @param baseUrl the AXIAM server base URL (trailing slash tolerated).
 * @param pollIntervalSeconds how often a check after this long refetches;
 *        anything below [MIN_POLL_INTERVAL_SECONDS] is raised to it rather than
 *        refused.
 */
class RevocationFeed(
    private val httpClient: OkHttpClient,
    baseUrl: String,
    pollIntervalSeconds: Long = DEFAULT_POLL_INTERVAL_SECONDS,
) {

    /** The feed document's URL, for diagnostics. */
    val feedUrl: String = baseUrl.trimEnd('/') + FEED_PATH

    init {
        require(UrlPolicy.parse(feedUrl) != null) {
            "the revocation feed's baseUrl must be an https URL (http only on a loopback host)"
        }
    }

    /** The poll interval actually in force, after the floor is applied. */
    val pollIntervalSeconds: Long = maxOf(pollIntervalSeconds, MIN_POLL_INTERVAL_SECONDS)

    /**
     * The monotonic clock the staleness check reads, in nanoseconds. A testing
     * seam only — internal so it can never be reached from configuration —
     * exposed so a test can age the cache without sleeping fifteen seconds,
     * which is a test nobody runs.
     */
    internal var nanoTime: () -> Long = System::nanoTime

    /**
     * `null` means "never successfully fetched", which is NOT the same as a
     * fetched-but-empty document, and is why this is nullable rather than an
     * always-present set.
     */
    /** The last good set and the nanoTime it ages out at: its document's `ttl` from the fetch. */
    private class Held(val entries: Set<String>, val fetchedNanos: Long, val ttlNanos: Long)

    /** One fetch: the set, or why there is none. */
    private class Outcome(val held: Held? = null, val failure: String? = null)

    /** `null` means "no usable document", which is NOT the same as a fetched, empty one. */
    @Volatile private var held: Held? = null

    /** Guards the fields below; never held across the network. */
    private val lock = ReentrantLock()
    private var lastAttemptNanos: Long? = null
    private var flight: CompletableFuture<Unit>? = null
    private var failures = 0

    /** Until a first attempt has ended, guards wait for it. */
    @Volatile private var attempted = false

    /** The deadline of one fetch, connect, headers and body together. Replaceable by tests. */
    internal var fetchTimeoutMillis: Long = FETCH_TIMEOUT_MILLIS

    /**
     * Has this session been revoked, as far as this poller knows?
     *
     * `false` whenever the answer is not a confident yes — a feed never fetched,
     * unreachable, malformed, or simply not listing this session. The caller
     * admits the request in all of those cases, which is §10.4 rule 3 and is the
     * whole reason the feature is safe to turn on.
     *
     * A set that is due for a poll starts one fetch in the background and is answered from what
     * is held, without waiting. Only until the first attempt has ended does a caller wait for it,
     * and no longer than the fetch's own timeout.
     *
     * A blank `sid` is never matched: there is no session behind one.
     */
    fun isRevoked(sid: String?): Boolean {
        if (sid.isNullOrEmpty()) return false
        val running = lock.withLock {
            flight ?: lastAttemptNanos.let { last ->
                if (last != null && nanoTime() - last < pollIntervalSeconds * NANOS_PER_SECOND) null else start()
            }
        }
        if (!attempted && running != null) await(running)
        val current = held?.takeIf { nanoTime() - it.fetchedNanos < it.ttlNanos } ?: return false
        return entryFor(sid) in current.entries
    }

    /**
     * Fetch now, whatever the interval says, and wait for the answer (joining a fetch that is
     * already running). For tests, and for a caller that wants the first poll to have happened
     * before it starts serving.
     */
    fun refresh() {
        await(lock.withLock { flight ?: start() })
    }

    private fun await(running: CompletableFuture<Unit>) {
        try {
            running.get(fetchTimeoutMillis + 1_000, TimeUnit.MILLISECONDS)
        } catch (_: InterruptedException) {
            // The caller gives up; the fetch belongs to the feed and goes on.
            Thread.currentThread().interrupt()
        } catch (_: Exception) {
            // Whatever the fetch published, if anything, is what is read.
        }
    }

    /** Starts the one fetch, on a thread of the SDK's own. Call with [lock] held. */
    private fun start(): CompletableFuture<Unit> {
        val done = CompletableFuture<Unit>()
        val started = nanoTime()
        lastAttemptNanos = started
        flight = done
        FETCH_EXECUTOR.execute {
            var outcome = Outcome(failure = "the fetch failed")
            try {
                outcome = fetchOnce(started)
            } finally {
                lock.withLock {
                    // On failure the held set stays until it ages out: a blip must not un-revoke.
                    outcome.held?.let { held = it }
                    report(outcome.failure)
                    attempted = true
                    flight = null
                }
                done.complete(Unit)
            }
        }
        return done
    }

    /** Three failures in a row are reported once, and so is the success that follows. No token is logged. */
    private fun report(failure: String?) {
        if (failure == null) {
            if (failures >= REPORT_AFTER_FAILURES) LOG.info("axiam_sdk.revocation_feed: the feed loads again")
            failures = 0
        } else if (++failures == REPORT_AFTER_FAILURES) {
            LOG.warning(
                "axiam_sdk.revocation_feed: $REPORT_AFTER_FAILURES fetches in a row failed ($failure); " +
                    "revoked sessions are admitted once the held set has aged out",
            )
        }
    }

    /**
     * One fetch. Every kind of failure is an [Outcome] with no set, which the caller treats
     * identically — see the class documentation on why "unusable" must not
     * collapse into "empty".
     */
    private fun fetchOnce(started: Long): Outcome {
        // The caller's own stack (its CA, identity and proxy), with this fetch's deadline, the
        // §6.3 floor and no redirect from https to http.
        val client = httpClient.newBuilder()
            .callTimeout(fetchTimeoutMillis, TimeUnit.MILLISECONDS)
            .followSslRedirects(false)
            .connectionSpecs(CONNECTION_SPECS)
            .build()
        val body = try {
            client.newCall(Request.Builder().url(feedUrl).get().build()).execute().use { response ->
                if (response.code != 200) return Outcome(failure = "HTTP status ${response.code}")
                response.body.string()
            }
        } catch (e: Exception) {
            return Outcome(failure = e.javaClass.simpleName)
        }

        return try {
            val document = LENIENT_JSON.parseToJsonElement(body).jsonObject
            if (document["alg"]?.jsonPrimitive?.contentOrNull != SUPPORTED_ALG) {
                return Outcome(failure = "the document's alg is not $SUPPORTED_ALG")
            }
            val revoked = document["revoked"]?.jsonArray ?: return Outcome(failure = "the document lists nothing")
            // Overflow drops the WHOLE set rather than truncating it: a truncated
            // set is a guard that admits some revoked sessions and reports none.
            if (revoked.size > MAX_ENTRIES) return Outcome(failure = "the document is over $MAX_ENTRIES entries")
            val ttl = document["ttl"]?.jsonPrimitive?.longOrNull?.coerceIn(0, MAX_TTL_SECONDS) ?: DEFAULT_TTL_SECONDS
            val entries = revoked.mapNotNull { it.jsonPrimitive.contentOrNull }.toSet()
            Outcome(Held(entries, started, ttl * NANOS_PER_SECOND))
        } catch (_: Exception) {
            Outcome(failure = "the document does not parse")
        }
    }

    companion object {
        /** The published feed's path, appended to a deployment's base URL. */
        const val FEED_PATH: String = "/oauth2/revocations"

        /**
         * The shortest interval a caller may configure (§10.4 rule 2).
         *
         * Bounded because the feed is one deployment-wide document and a fleet
         * of guards polling it at a hundred milliseconds is a load source rather
         * than a security improvement. The floor is applied by clamping, not by
         * refusing: a caller who asked for something faster gets the fastest
         * thing on offer.
         */
        const val MIN_POLL_INTERVAL_SECONDS: Long = 15

        /** The default interval, and the one §10.4 recommends. */
        const val DEFAULT_POLL_INTERVAL_SECONDS: Long = 30

        /**
         * The largest number of entries kept in the cache (§10.4 rule 2).
         *
         * The server bounds the document by its own revocation rate over one
         * token lifetime, so this is defence against a server that stops doing
         * so — a cache with no ceiling is an allocation an unauthenticated
         * endpoint controls.
         */
        const val MAX_ENTRIES: Int = 100_000

        /**
         * The only digest the feed publishes, and the only one this poller
         * accepts.
         *
         * A document naming anything else is treated as unusable — exactly as an
         * unreachable feed is — rather than as a list of entries that happen not
         * to match. Silently matching nothing is how a guard ends up reporting
         * that it honours revocations while honouring none.
         */
        private const val SUPPORTED_ALG: String = "SHA-256"

        private const val NANOS_PER_SECOND: Long = 1_000_000_000

        private const val FETCH_TIMEOUT_MILLIS: Long = 5_000

        /** For a document that states no `ttl`: the server's default access-token lifetime. */
        private const val DEFAULT_TTL_SECONDS: Long = 900

        private const val MAX_TTL_SECONDS: Long = 31_536_000

        private const val REPORT_AFTER_FAILURES = 3

        private val LOG = java.util.logging.Logger.getLogger(RevocationFeed::class.java.name)

        private val FETCH_EXECUTOR = Executors.newCachedThreadPool { r ->
            Thread(r, "axiam-revocation-feed").apply { isDaemon = true }
        }

        /** TLS 1.3 for `https` (§6.3); cleartext is only ever a loopback address (§6). */
        private val CONNECTION_SPECS = listOf(
            ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS).tlsVersions(TlsVersion.TLS_1_3).build(),
            ConnectionSpec.CLEARTEXT,
        )

        private val LENIENT_JSON = Json { ignoreUnknownKeys = true }

        /**
         * The feed entry for a [sid], as the server computes it.
         *
         * Base64url without padding over the claim's **exact string** — never a
         * parsed-and-re-rendered UUID, or the answer would depend on this SDK's
         * UUID handling rather than on the feed.
         */
        @JvmStatic
        fun entryFor(sid: String): String {
            val digest = MessageDigest.getInstance("SHA-256").digest(sid.toByteArray(Charsets.UTF_8))
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest)
        }
    }
}
