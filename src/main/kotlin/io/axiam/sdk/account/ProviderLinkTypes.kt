package io.axiam.sdk.account

import io.axiam.sdk.Sensitive
import kotlinx.serialization.json.JsonPrimitive
import java.util.UUID

/**
 * One sign-in provider linked to the signed-in account (CONTRACT.md §38, contract 1.74):
 * `LinkedProviderResponse` on the wire.
 *
 * @property id the link's own id — what [io.axiam.sdk.AxiamClient.unlinkProvider] takes
 * @property federationConfigId the federation configuration (provider) the link is for
 * @property providerName the provider's display name
 * @property providerKind the provider's kind (`google`, `apple`, `microsoft`, …), verbatim.
 *   A plain string on purpose: the set is open and a value this SDK has never seen is
 *   surfaced as the server sent it, never refused (§27.13 rule 2).
 * @property externalAccount what the link is to, for the person to recognise: the email the
 *   provider reported, or the provider's subject masked to its last four characters
 *   (§38.1 rule 3). Show it before calling a link done (rule 13). Not a secret.
 * @property externalEmail the email the provider reported, when it reported one
 * @property createdAt when the link was made (RFC 3339), verbatim
 * @property canStepUp whether a new sign-in at this provider can confirm a change (contract 1.75).
 *   `true` is no promise: the provider may turn out not to say when the person signed in. `null`
 *   when the server did not say
 */
data class LinkedProvider(
    val id: UUID,
    val federationConfigId: UUID,
    val providerName: String,
    val providerKind: String,
    val externalAccount: String,
    val externalEmail: String? = null,
    val createdAt: String,
    val canStepUp: Boolean? = null,
) {
    /** The constructor of 1.7.1, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(
        id: UUID,
        federationConfigId: UUID,
        providerName: String,
        providerKind: String,
        externalAccount: String,
        externalEmail: String? = null,
        createdAt: String,
    ) : this(id, federationConfigId, providerName, providerKind, externalAccount, externalEmail, createdAt, null)

    /** The `copy` of 1.7.1, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(
        id: UUID = this.id,
        federationConfigId: UUID = this.federationConfigId,
        providerName: String = this.providerName,
        providerKind: String = this.providerKind,
        externalAccount: String = this.externalAccount,
        externalEmail: String? = this.externalEmail,
        createdAt: String = this.createdAt,
    ): LinkedProvider = LinkedProvider(
        id, federationConfigId, providerName, providerKind, externalAccount, externalEmail, createdAt, canStepUp,
    )
}

/**
 * A provider the signed-in person may link, and how (CONTRACT.md §38):
 * `LinkableProviderResponse` on the wire.
 *
 * @property id the federation configuration id — what
 *   [io.axiam.sdk.AxiamClient.startProviderLink] takes, and one of the two spellings
 *   [io.axiam.sdk.AxiamClient.linkProviderIdToken] accepts
 * @property providerName the provider's display name
 * @property providerKind the provider's kind, verbatim (open, as on [LinkedProvider])
 * @property protocol `oidc`, `oauth2`, `saml`, …, verbatim; open in the same way
 * @property linkableInBrowser whether the browser flow (start/complete) can link it
 * @property linkableWithNativeToken whether a native app can link it with the provider's ID
 *   token ([io.axiam.sdk.AxiamClient.linkProviderIdToken]). Sign in with Apple, for
 *   one, is typically linkable only this way.
 */
data class LinkableProvider(
    val id: UUID,
    val providerName: String,
    val providerKind: String,
    val protocol: String,
    val linkableInBrowser: Boolean,
    val linkableWithNativeToken: Boolean,
)

/**
 * The answer of [io.axiam.sdk.AxiamClient.listMyProviderLinks]: what is linked, and what
 * could be (`MyFederationLinksResponse`).
 *
 * @property links the providers linked to the signed-in account
 * @property providers the providers the tenant offers for linking
 * @property stepUp how the account confirms a change (contract 1.75, an open set): `password`,
 *   `provider` (step up at a link whose [LinkedProvider.canStepUp] is `true`) or `unavailable`.
 *   `null` when the server did not say
 * @property firstPassword only with [stepUp] `unavailable`: how the account can get a password (an
 *   open set): `reset_mail`, `verify_email_first` or `administrator`. Whether an account without a
 *   password can set one by "forgot password" depends on its providers. Show the server's message,
 *   or use this value; do not add advice of your own
 * @property managed whether a provider manages the account (§38.1 rule 19); `false` when an older
 *   server does not say. Then only an administrator can change the links, or invite the person to
 *   add one: any other change is a `403` with `reasonCode` `managed_by_provider`, whatever [stepUp]
 *   and [LinkedProvider.canStepUp] say. Leave the decision to the server
 */
data class MyProviderLinks(
    val links: List<LinkedProvider>,
    val providers: List<LinkableProvider>,
    val stepUp: String? = null,
    val firstPassword: String? = null,
    val managed: Boolean = false,
) {
    /** The constructor of 1.7.1, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    constructor(links: List<LinkedProvider>, providers: List<LinkableProvider>) : this(links, providers, null, null)

    /** The `copy` of 1.7.1, for compiled callers. */
    @Deprecated("Binary compatibility only", level = DeprecationLevel.HIDDEN)
    fun copy(
        links: List<LinkedProvider> = this.links,
        providers: List<LinkableProvider> = this.providers,
    ): MyProviderLinks = MyProviderLinks(links, providers, stepUp, firstPassword, managed)
}

/**
 * The answer of [io.axiam.sdk.AxiamClient.startProviderLink] (`StartFederationLinkResponse`).
 *
 * The SDK does not run the browser leg (CONTRACT.md §38.1 rule 11): send the browser to
 * [authorizeUrl], and at the `redirect_uri` callback pass [state] and the provider's `code`
 * to [io.axiam.sdk.AxiamClient.completeProviderLink] **on the same client** — the start set a
 * browser-binding cookie in this client's jar, and the completion is refused `401` without it
 * (rule 10).
 *
 * @property authorizeUrl where to send the browser. Not a secret.
 * @property state the single-use state the completion must carry back. Not secret, but
 *   single-use and bound to this account and this client.
 * @property expiresInSecs how long the attempt stays valid, in seconds (ten minutes today)
 */
data class ProviderLinkStart(
    val authorizeUrl: String,
    val state: String,
    val expiresInSecs: Long,
)

/**
 * A successful link (`FederationLinkResultResponse`): the answer of
 * [io.axiam.sdk.AxiamClient.completeProviderLink] and
 * [io.axiam.sdk.AxiamClient.linkProviderIdToken].
 *
 * [alreadyLinked] `true` is a **success**, not an error (§38.1 rule 12): the identity was
 * already linked to this same account, and nothing changed. Show [LinkedProvider.externalAccount]
 * of [link] to the person either way (rule 13).
 *
 * @property link the link, new or existing
 * @property alreadyLinked whether the identity was already linked to this account
 */
data class ProviderLinkResult(
    val link: LinkedProvider,
    val alreadyLinked: Boolean,
)

/**
 * What confirms a change to the links (CONTRACT.md §38.1 rule 15): the caller's current password,
 * or the token of a step-up at a linked provider. The application chooses; the SDK never picks,
 * keeps or converts one. The content cannot be read back and is in no log or error.
 */
class LinkProof private constructor(private val member: String, private val value: Sensitive<String>) {

    /** The one body member this proof is. Never pass it to a log. */
    internal fun member(): Pair<String, JsonPrimitive> = member to JsonPrimitive(value.expose())

    /** Never the content. */
    override fun toString(): String = "LinkProof($value)"

    companion object {
        /** The account's current password (a directory account: its directory password). */
        @JvmStatic
        fun password(currentPassword: Sensitive<String>): LinkProof = LinkProof("current_password", currentPassword)

        /**
         * The [ProviderLinkStepUp.stepUpToken] of
         * [io.axiam.sdk.AxiamClient.completeProviderLinkStepUp]. Used once, valid five minutes.
         */
        @JvmStatic
        fun stepUpToken(token: Sensitive<String>): LinkProof = LinkProof("step_up_token", token)
    }
}

/**
 * `complete_provider_link_step_up`'s answer (CONTRACT.md §38.1 rule 14).
 *
 * @property stepUpToken   give it to [LinkProof.stepUpToken]; used once, and belongs to this session
 * @property expiresInSecs seconds until the token expires (five minutes on the server)
 */
data class ProviderLinkStepUp(val stepUpToken: Sensitive<String>, val expiresInSecs: Long)

/**
 * `start_native_provider_link`'s answer (CONTRACT.md §38.1 rule 16).
 *
 * @property state         pass it to [io.axiam.sdk.AxiamClient.linkProviderIdTokenWithProof]
 * @property nonce         the raw nonce, to pass beside [state]; not for the provider
 * @property nonceSha256   the lower-case SHA-256 hex of [nonce]: give this one to the provider's SDK
 * @property expiresInSecs seconds until the attempt expires (ten minutes on the server)
 */
data class NativeProviderLinkStart(
    val state: String,
    val nonce: Sensitive<String>,
    val nonceSha256: String,
    val expiresInSecs: Long,
)

/**
 * Who is about to be linked, all of it as the provider reported it (CONTRACT.md §38.1 rule 17).
 * It says nothing about the account, so do not conclude that the account has a password.
 *
 * @property providerName       the provider's display name
 * @property providerKind       the provider's kind (open set)
 * @property federationConfigId the provider, as in the public provider list
 * @property externalAccount    the account at the provider. **Show it, and [externalName], before
 *   asking for a password.** Without an [externalName] it is the provider's masked subject
 * @property externalName       the provider's name for the person, or `null` when it gave none
 * @property email              the address, to fill in on the sign-in page
 * @property orgSlug            the organization to sign in to
 * @property tenantSlug         the tenant to sign in to; `null` for the organization's own scope
 * @property expiresInSecs      seconds until the offer expires
 */
data class ProviderLinkOffer(
    val providerName: String,
    val providerKind: String,
    val federationConfigId: UUID,
    val externalAccount: String,
    val externalName: String?,
    val email: String,
    val orgSlug: String,
    val tenantSlug: String?,
    val expiresInSecs: Long,
)
