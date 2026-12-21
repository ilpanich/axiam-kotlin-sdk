package io.axiam.sdk.account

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
 */
data class LinkedProvider(
    val id: UUID,
    val federationConfigId: UUID,
    val providerName: String,
    val providerKind: String,
    val externalAccount: String,
    val externalEmail: String? = null,
    val createdAt: String,
)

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
 */
data class MyProviderLinks(
    val links: List<LinkedProvider>,
    val providers: List<LinkableProvider>,
)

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
