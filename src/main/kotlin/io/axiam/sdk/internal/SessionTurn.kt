package io.axiam.sdk.internal

import okhttp3.Cookie
import okhttp3.HttpUrl
import okhttp3.Response
import java.util.UUID
import kotlin.coroutines.AbstractCoroutineContextElement
import kotlin.coroutines.CoroutineContext
import kotlin.coroutines.coroutineContext
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withContext

/**
 * The session a request belongs to. [required] requests (a replay, a retry, a later request of one
 * operation, one that names an id of the session) are not sent once that session has been replaced
 * or ended.
 */
internal class SessionTag(val generation: Long, val required: Boolean)

/**
 * An organization or tenant id a request names, with the session it was taken from: such a request
 * goes out only under the credentials of that session (CONTRACT.md §27.4 rule 3). [generation] is
 * `null` for an id of the handle or the configuration.
 */
internal class ScopeId(val id: UUID, val generation: Long?) {
    /** The id alone, as it goes into a path. */
    override fun toString(): String = id.toString()
}

/** Marks a logout's own requests: their headers are complete, and nothing is taken from them. */
internal object Detached

/** A sign-in's response cookies and CSRF token, held until the session is adopted. */
/** [order] is this sign-in's place in the order in which sign-ins were started. */
internal class SignIn(val endings: Long, val order: Long) {
    var url: HttpUrl? = null
        private set
    var cookies: List<Cookie> = emptyList()
        private set
    var csrfToken: String? = null
        private set

    /** Whether the answer set an `axiam_access` cookie that has a value and has not expired. */
    fun hasLiveAccessCookie(): Boolean = cookies.any {
        it.name == SessionState.ACCESS_COOKIE && it.value.isNotEmpty() && it.expiresAt > System.currentTimeMillis()
    }

    fun hold(response: Response) {
        val from = response.request.url
        url = from
        cookies = Cookie.parseAll(from, response.headers)
        csrfToken = response.header("X-CSRF-Token")
    }

    val accessToken: String? get() = cookies.firstOrNull { it.name == SessionState.ACCESS_COOKIE }?.value
}

/** What a logout takes with it: the credentials of the session it ends, detached from the client. */
internal class Departure(
    val access: String?,
    val usable: Boolean,
    val csrfToken: String?,
    val logoutCookies: List<Cookie>,
    val refreshCookies: List<Cookie>,
    val tenantId: String?,
    val orgId: String?,
    val inFlight: CompletableDeferred<Answer>?,
) {
    /** The answer to a refresh. */
    class Answer(val status: Int, val cookies: List<Cookie>, val csrfToken: String?)

    val canRefresh: Boolean
        get() = tenantId != null && orgId != null &&
            refreshCookies.any { it.name == SessionState.REFRESH_COOKIE }

    /** These credentials with what [answer] re-issued, or `null` if it set no access token. */
    fun renewedBy(answer: Answer): Departure? {
        var renewed: String? = null
        val cookies = logoutCookies.toMutableList()
        for (set in answer.cookies) {
            if (set.name == SessionState.ACCESS_COOKIE) renewed = set.value
            if (set.name == SessionState.ACCESS_COOKIE || set.name == "axiam_csrf") {
                cookies.removeAll { it.name == set.name }
                cookies.add(set)
            }
        }
        if (renewed == null) return null
        return Departure(
            renewed, true, answer.csrfToken ?: csrfToken, cookies, emptyList(), tenantId, orgId, null,
        )
    }
}

/**
 * Holds the requests of one operation (a manifest plan or apply, a `listAll`) to the session its
 * first request was made under.
 */
internal class OperationPin : AbstractCoroutineContextElement(Key) {

    companion object Key : CoroutineContext.Key<OperationPin> {
        suspend fun <T> pinned(operation: suspend () -> T): T =
            if (coroutineContext[OperationPin] != null) {
                operation()
            } else {
                withContext(OperationPin()) { operation() }
            }
    }

    private var session: SessionState? = null
    private var generation = 0L

    /**
     * The tag of a request this operation makes on [on], or `null` for another session's.
     * [madeUnder] is the session the request belongs to, where its ids already say so.
     */
    @Synchronized
    fun tag(on: SessionState, madeUnder: Long?): SessionTag? {
        if (session == null) {
            session = on
            generation = madeUnder ?: on.sessionGeneration()
        }
        return if (session === on) SessionTag(generation, true) else null
    }
}
