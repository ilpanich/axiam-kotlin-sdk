# axiam-sdk-kotlin

[![CI](https://github.com/ilpanich/axiam-kotlin-sdk/actions/workflows/sdk-ci-kotlin.yml/badge.svg?branch=main)](https://github.com/ilpanich/axiam-kotlin-sdk/actions/workflows/sdk-ci-kotlin.yml)
[![Coverage Status](https://coveralls.io/repos/github/ilpanich/axiam-kotlin-sdk/badge.svg?branch=main)](https://coveralls.io/github/ilpanich/axiam-kotlin-sdk?branch=main)
[![Maven Central](https://img.shields.io/maven-central/v/io.github.ilpanich/axiam-sdk-kotlin.svg)](https://central.sonatype.com/artifact/io.github.ilpanich/axiam-sdk-kotlin)
[![javadoc](https://javadoc.io/badge2/io.github.ilpanich/axiam-sdk-kotlin/javadoc.svg)](https://javadoc.io/doc/io.github.ilpanich/axiam-sdk-kotlin)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Official Kotlin client SDK for [AXIAM](https://github.com/ilpanich/axiam) — Access eXtended Identity and Authorization Management.

**Platform documentation:** <https://ilpanich.github.io/axiam/> — getting started, the authorization model, the OAuth2/OIDC surface, and the operations guides. This README covers the SDK; the site covers the server it talks to.

Source: [ilpanich/axiam-kotlin-sdk](https://github.com/ilpanich/axiam-kotlin-sdk)

## Package identity

- **Maven coordinates:** `io.github.ilpanich:axiam-sdk-kotlin`
- **GroupId:** `io.github.ilpanich`
- **ArtifactId:** `axiam-sdk-kotlin`
- **Registry:** Maven Central (Sonatype Central Portal)
- **Versioning:** stable from 1.0.0; follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
  **A contract record may add a member or widen a type in a minor release** — a generated model
  gains a property, a request member loses a narrower type, an enum gains a constant — and a
  removal waits for 2.0.0. Adding a constructor parameter to a Kotlin data class or an entry to a
  public enum can break a call that builds one positionally or a `when` that was exhaustive, so each
  such change is named in [CHANGELOG.md](CHANGELOG.md), under "Changed (source-breaking)" where it
  applies.
- **API docs:** [javadoc.io](https://javadoc.io/doc/io.github.ilpanich/axiam-sdk-kotlin) — served from the Dokka `-javadoc.jar`
- **License:** Apache-2.0
- **Kotlin:** 2.2.21 minimum · **JVM:** 17 minimum — see [Supported Kotlin and JVM versions](#supported-kotlin-and-jvm-versions)

## Contract conformance

This SDK conforms to **contract 1.77** (§34.21, see
[below](#contract-177-1100-security-round)): the management surface is 218 operations in 30 namespaces. The
operations of contract 1.76 need AXIAM 1.9.0 or later. Against AXIAM 1.9.0,
`serviceAccounts.rotateSecret` also ends the `authenticateDevice()` token of that account, so the
SDK drops it. It covers CONTRACT.md §1–§7 including §6.2 and §6.3 (§1.1's `getUserInfo` and §1.1.1's
`validateToken`/`introspectToken` declined — gRPC-only, and this SDK ships no gRPC transport; see
[Scope of this SDK (v1)](#scope-of-this-sdk-v1) below), §9–§13 and §12.7, §14, §15, §17, §19,
§20, §21, §22, §23, §24, §25, §26, §27, §28 (including §6.1 mTLS), and §28.12, §29, §30, §31, §32,
§33, §36, §37 and §38 (rows 1, 2 and 3), with §32.7 and §33.2 signed. Manifest pruning: not offered in any namespace (§27.10). §12 is implemented in full at its
1.38 shape: all **thirteen** operations, including the four public "Sign in with X" entry points,
as `suspend` functions on the same `AxiamClient`.

### Contract 1.77 (1.10.0 security round)

| Clause | In this SDK |
| --- | --- |
| `https` only (§6) | Every address a request is sent to — base URL, JWKS, revocation feed, SSF keys, and each endpoint a discovery document names — is `https`, or `http` on `localhost`, `127.0.0.0/8` or `[::1]`. There is no opt-out. A redirect from `https` to `http` is not followed. |
| Custom CA and caller's client (§6) | `customCa` **adds** its certificates to the system roots. Of a client given to `httpClient(...)`, the SDK replaces the TLS socket factory, trust manager, connection specs (TLS 1.3) and cookie jar. The **host name verifier**, interceptors, DNS and proxy stay the caller's: whoever supplies that client answers for host name verification and for what these do. |
| Session scope | The bearer token, cookies, CSRF token and tenant header go only to the base URL's origin (scheme, host and port). |
| Algorithms (§10.1, §12.4, §21.7) | Tokens: `EdDSA` or `ES384`, bound to the key type. DPoP proofs: `PS256`, `ES256`, `ES384` or `EdDSA`. `RS256` proofs are refused. |
| Limits of a check (§11.2 rule 15) | `batchCheck` **splits** a longer list into requests of at most 100, sent in order; if one fails, or answers with another number of results, the call fails. An `action` or `scope` over 256 bytes of UTF-8 is refused before a request. |
| Guards on types (§11.2 rule 14) | **The SDK has none.** The annotations may be written on a class, but no declaration is read from a type: `call.enforce(...)` applies what it is given. An application that gathers them itself passes the method's annotations **first**, then those of the class, its base classes and interfaces; of `AxiamRequireRole` and of `AxiamRequireAccess` only the first is applied, and every `AxiamRequireScope` is. |
| Manifest grants (§27.6.1) | A grant whose `effect` or scopes differ is revoked and granted again. Between the two the role holds neither, so a `deny` being changed **widens access** for that moment, and stays gone if the grant then fails (`roleHoldsNeither`). An empty `scopes` list reads as not stated: it cannot clear scopes. |
| Ids (§27.4 rule 2) | Management operations take `UUID`; the resource-set ids of §20 are checked for the 36-character form before a request. |
| Second factor (§5.2 rule 4) | `SecondFactorRequired`, `SecondFactorProof`, `webauthnStepUpStart`. An account whose password a directory holds sends that password for every factor, the first included. |
| Mailed links (§25.4) | The token of a mailed link is in the URL **fragment** (`#token=…`); an application with its own page reads it there, and falls back to the query for an older server. The SDK has no link parser. |
| Reactor `grantee_kind` (§22.5) | Contract 1.77 adds kinds. A handler refuses a value it does not know. |
| Sign-in overlap (§9 rule 9) | `logout()` ends the session that is current when it is called, also while a refresh of an earlier one is in flight. Once a logout, a `close()` or a later sign-in has overtaken a sign-in of several requests, it sends nothing more and its caller gets `AuthError`. |

`privacy().downloadExport(token)` and `tenants().exportAudit(tenantId)` return the export as `ByteArray`,
exactly as received, held in memory (request a very large audit trail directly). It holds personal
data. The request timeout covers the transfer, so a large export can need a longer one. A download link works once and the call is never retried: if the answer is lost, request a new
export.

```kotlin
val export = client.management().privacy().downloadExport(token)   // the link works once: store it
File("my-data.json").writeBytes(export)
val trail = client.management().tenants().exportAudit(tenantId = tenantId)
File("audit.ndjson").writeBytes(trail)
```

**Contract 1.75 — second round of the audit (§34.19, §27.17).** `CONTRACT.md`, `openapi.json` and
`management-registry.json` are now those of contract 1.75 (207 operations in 29 namespaces) and the §27 layer is
regenerated. [CHANGELOG.md](CHANGELOG.md) lists what changed in this SDK. AXIAM 1.8.0 is the first server release that implements contract 1.75. The SDK also works with an
older one, which does not have what is new:

- `oauth2Clients.revokeRegistrationToken(tokenId)` ends an initial access token that has not been used (RFC 7591).
  Repeating it succeeds. `404`: not a token of the tenant, or cleaned up. `409`: already used; delete the client that
  was registered with it, if there is one. `listRegistrationTokens()` gives `revokedAt`.
- `TokenExchangeParams.clientIp`: the end user's address, see [Token exchange](#token-exchange-15).
- `managesAccounts` of a federation configuration, and `allowedClientIds` and `singleUse` of its `tokenExchange`
  block. From a server up to AXIAM 1.7.1, which sends none of them, they read as `false`, an empty list and `false`.
  On an update an omitted one keeps its stored value.
- After a change of a webhook's `secret` the previous one keeps signing for `secretGraceSecs` (default one day);
  `previousSecretExpiresAt` says until when.
- `PrincipalScope.actingTenantName`: the display name of the acting tenant. A label to show; never compare it or send
  it as a tenant. `null` when the server does not send it.

**Contract 1.74 — security audit 2026-12-16 remediation (§34.18).** Re-vendored `CONTRACT.md`,
`openapi.json` and `management-registry.json` (206 operations in 29 namespaces) and regenerated the §27 layer.
(a) own-account step-up (§5.2 rule 4): `users.update` carries `UpdateUserRequest.currentPassword`
(`Sensitive<String>`); `users().deleteMfaMethod(userId, methodId, currentPassword)` (`methodId` is text) and
`users().resetMfa(userId, currentPassword)` send exactly `{"current_password": …}` when a password is given and
no body and no `Content-Type` when it is `null` (the pre-1.74 overloads are kept); `mfaConfirm(totpCode,
currentPassword)` and `webauthnRegisterFinish(…, currentPassword)` add an optional password, omitted from the body
when `null`. None of these requests is re-sent by a refresh after its `401`. (b) `users.listLockReports` /
`getLockReport` / `resolveLockReport` and their models, with open enumerations; `users.update` (also to
`PendingVerification`) and `users.unlock` answer `409` while a report is open. After resolving one, read
`accountStatus` of the answer: an account that was `Inactive` or `Locked` before keeps that status, so do not take
`Active` for granted. (d) `users.listRoles` answers
`UserRoleAssignment` (`source`, `groupId`, `groupName`). (e) `federation.oidcAuthorize` takes
`currentPassword` and returns the server's `state`; `oidcCallback` returns `externalAccount`.

**§38 — linking a sign-in provider (contract 1.74).** On `AxiamClient`: `listMyProviderLinks()`,
`startProviderLink(federationConfigId, redirectUri, currentPassword, invitationToken?)`,
`completeProviderLink(state, code)`, `unlinkProvider(linkId, currentPassword)` and the native
`linkProviderIdToken(provider, idToken, nonce, currentPassword)` (also taking the `ProviderNonce` from
`nativeNonce()`, whose `raw` half is sent); `users().inviteProviderLink(...)` is the generated §27 operation. They
take a **console sign-in only** (§38.1 rule 9): call them on a client signed in with `login()` (or another
first-party sign-in). An Android app that signed its user in with `loginWithProviderIdToken` (§37) holds an OAuth2
client's token, which the server refuses `403` here, and the SDK does not try another credential: sign the person
in with `login()` first, then link — natively with the provider SDK's ID token, or in a browser — or send them to
the AXIAM console. Start and complete one browser link on the same `AxiamClient` (its cookie jar carries the
`__Host-axiam_fed_bind` binding); the SDK never opens `authorizeUrl` or follows a redirect, and passes
`redirectUri` verbatim. No link operation that changes something is retried or refreshed on any status (`listMyProviderLinks`, a read,
is refreshed and replayed once after a `401`); `alreadyLinked = true` is a success,
and `link.externalAccount` is always returned for the app to show.

*An account without a password* (contract 1.75, rules 14 and 15). `stepUp` of `listMyProviderLinks()` says how the
account confirms a change: `password`, `provider` or `unavailable`. With `provider`, sign in again at a linked
provider whose `canStepUp` is `true` and use the token once, within five minutes:

```kotlin
val step = client.startProviderLinkStepUp(linkId, callbackUrl)
// ... send the browser to step.authorizeUrl; at the callback compare `state` with step.state first ...
val token = client.completeProviderLinkStepUp(step.state, code).stepUpToken
client.startProviderLinkWithProof(providerId, callbackUrl, LinkProof.stepUpToken(token))
```

`LinkProof.password(...)` is the other proof; `unlinkProviderWithProof` and `linkProviderIdTokenWithProof` take one
too. The SDK never chooses a proof or starts a step-up. A `403` is an `AuthzError` with `error` (`step_up_required`,
`step_up_unavailable`), `reasonCode` and `serverMessage`. Show the server's message; do not add advice of your own.
What helps after `step_up_unavailable`, by `reasonCode` (an open set):

| `reasonCode` | What helps |
|---|---|
| `sign_in_too_old` | sign out at the provider, then try again |
| `sign_in_time_missing`, `provider_cannot_prove_sign_in` | another linked provider, or a password (`firstPassword` of `listMyProviderLinks()` says how to get one) |
| `managed_by_provider` | only an administrator can change the links |

At the callback the provider can return `error` instead of `code`: `another_identity`, `sign_in_time_missing`,
`sign_in_too_old`, `provider_error` or a code of its own (an open set).

*An account managed by its provider* (rule 19). `managed` of `listMyProviderLinks()` is `true` (`false` from a server
that does not send it). Its links are changed by an administrator only; every change by the person is `403`
`managed_by_provider`, whatever `stepUp` and `canStepUp` say. The SDK refuses nothing by itself, and an application
should not either: an administrator's invitation (`invitationToken`) still works. Do not offer "forgot password" as a
way out.

*Native link, new code* (rule 16). Call `startNativeProviderLink(provider)` first, give `nonceSha256` to the
provider's SDK and ask it for a new sign-in, then
`linkProviderIdTokenWithProof(provider, idToken, start.nonce, proof, start.state)`.

*An address that already has an account* (contract 1.75, rules 17 and 18). A first provider sign-in whose address
belongs to an account is refused with `409`, which may carry an offer to link the two. The person signs in to the
account once, in the ordinary way, and accepts:

```kotlin
try {
    client.ssoComplete(SsoCompleteParams(state, code))
} catch (e: AuthzError) {
    val token = e.linkOffer ?: throw e
    val offer = client.getProviderLinkOffer(token)
    // Show BOTH names before asking for a password. The offer does not say whether the account has one.
    showProviderAccount(offer.providerName, offer.externalName, offer.externalAccount)
    val login = client.login(offer.email, password)
    if (login.mfaRequired) client.verifyMfa(login.challengeToken!!, totpCode)
    client.acceptProviderLinkOffer(token) // or declineProviderLinkOffer(token)
}
```

Use one `AxiamClient` for all of it. An offer lives fifteen minutes. `logout()` empties the cookie jar and with it
the cookie the offer needs, so after `409` `signed_in_to_another_account` sign in as the other person without
logging out; the offer can still be used. `401` with `reasonCode` `link_offer_invalid` means that it cannot; `401`
without one is a wrong proof. A session from before the offer, or from a provider, needs a proof as second argument:
on `403` `step_up_required` with `reasonCode` `current_password` send the password, without it a step-up token. SAML
and Apple return to your callback page instead, with `error=account_exists`, `state` and `axiam_link_offer`: compare
`state` before you use the offer. An offer, a step-up token and a nonce are `Sensitive` and are in no log or error.

| SDK | Row 1 (browser link) | Row 3 (native link) | Row 2 (`users.invite_provider_link`) |
|---|---|---|---|
| Kotlin | MUST — implemented | MUST — implemented | MUST — implemented |

**Contract 1.73 — TLS 1.3 minimum (§6.3, §34.17).** This SDK conforms to contract 1.73 §6.3: (a) every TLS
connection it builds — REST, the JWKS fetch, the §22 AMQP reactor transport and every §6.1 mTLS connection — offers
TLS 1.3 only, set on the SDK's own `SSLContext` per connection and never process-wide; (b) no API lowers the floor,
and a peer capped at TLS 1.2 fails the handshake as a transport error; (d) tests show a local TLS 1.2-only server
refused and a TLS 1.3 server accepted on each transport. See [TLS 1.3 minimum (§6.3)](#tls-13-minimum-63). No
operation is added and no schema changes.

**Contract 1.71 — ECDSA P-384 and P-521 keys (§34.15).** This SDK meets contract 1.71's §34.15. No operation is
added. `KeyAlgorithm` gains `ECDSA_P384` (`"EcdsaP384"`) and `ECDSA_P521` (`"EcdsaP521"`), and is
decoded as an **open** enum exactly as `CertificateType` is (§27.13 rule 2): a value this SDK does not know decodes
to `KeyAlgorithm.UNKNOWN` instead of failing the response, and `UNKNOWN` is refused locally if carried back into a
write (§34.4 R-22). Request builders accept both new values. (d) A PEM PKCS#8 ECDSA P-384 **and** P-521 §6.1 client
identity loads and is presented: the JDK's JSSE signs with both curves. (e) A server certificate on P-384 or
P-521 under a P-384 or P-521 CA trusted through `customCa` is verified like any other: JSSE verifies both. Tests
run a real mTLS handshake for each curve. `EcdsaP384` is the value for a `Server` certificate a browser will
validate — browsers refuse Ed25519 (leaf or CA) and P-521 TLS leaves.

**Contract 1.70 — post-quantum key exchange (§6.2, §34.14).** This SDK conforms to contract 1.70 §6.2: the REST
transport and the §22 AMQP reactor transport offer the hybrid group `X25519MLKEM768` first wherever the running JDK
can, never require it, configure only the TLS contexts the SDK builds, and report what they will offer through
`AxiamClient.postQuantumKexAvailable()`. The floor per transport, and what happens below it, is in
[Post-quantum key exchange (§6.2)](#post-quantum-key-exchange-62). No operation is added and no schema changes.

**Contract 1.69 — back-channel logout tokens carry their JWKS `kid` (§34.13, #880).** No operation is added and
no API changes. §12.7.3 rule 1: `verifyLogoutToken` selects the key **by `kid`**, through the same §12.4 verifier
as the ID token — a token with no `kid` is refused as `unknown_kid` (no single-key fallback, no trying every
key), and an unknown `kid` costs at most one JWKS fetch per window. A logout token from a server before 1.69
carries no `kid` and is therefore refused. §10.1 rules 10 and 11 do **not** apply on this path or on the ID-token
path (the logout token's `typ` is `logout+jwt`); a test verifies a server-shaped token against a two-key JWKS and
shows the access-token guard refusing both token kinds.

**Contract 1.68 — the security-audit 2026-11-14 fixes (§34.12). This release (1.4.0) changes behaviour; see
[`CHANGELOG.md`](CHANGELOG.md) for the migration notes.** No operation is added. §10.1 rules 10–12: the guard
refuses a token whose header `typ` is not `at+jwt` (`JWT`, `logout+jwt`, `axiam-…+jwt`), one whose claims carry
a `purpose` member, and one with no `kid`. §11.2 rule 11: `requireRole` reads the **`roles` claim only** and fails
closed, `scope` is no longer mapped to roles, and `requireScope` is new — **the application must request the
`roles` scope for `requireRole` to work**. §3a: the Ktor guard applies the cookie double-submit check to a
credential read from `axiam_access` on `POST`/`PUT`/`PATCH`/`DELETE`. §12.8: the Ktor login glue binds the
callback to the browser that began it (`__Host-axiam_oidc_bind`), follows `return_to` only as a same-origin
relative path, and hands the request to the success callback. §12.4 rule 2: at most one JWKS re-fetch per
unknown-`kid` cooldown window.

**Contract 1.66 — federated sign-in bound to its client (§34.10).** No operation is added and no API
changes. §12.1 rule 12b: `ssoStart`, `ssoStartOauth2` and the SAML login answer with the
`__Host-axiam_fed_bind` cookie, and `ssoComplete`, `ssoCompleteOauth2` and `ssoCompleteHandoff` refuse
with `401` unless it is presented, so start and complete one sign-in through the **same** `AxiamClient`
(one §4 cookie jar); a test confirms the jar carries it. The optional `reauthenticate` start input
(rule 12c) is not exposed.

**Contract 1.65 — native sign-in and `idp_hint` (§34.9).** The claim above holds at 1.65 with these:

- **§37 — native sign-in with a provider ID token.** `loginWithProviderIdToken` and the
  `nativeNonce()` companion (see [Native sign-in](#native-sign-in-with-a-provider-id-token-37) below).
- **§12.1 / §26.2 rule 8 — `idpHint`** on `OidcBeginParams` (emitted as `axiam_idp_hint`) and on
  `OidcParParams` (pushed in the body, never on the redirect). See [Choosing the provider](#choosing-the-provider-idphint-121-262-rule-8).
- **§9 — a replayed refresh token now ends the session** on the server by default
  (`oauth2.refresh_reuse_response = revoke_session`). Nothing changes in this SDK: `invalid_grant` on
  `oidcRefresh` is an `OAuthProtocolError`, the single-flight guard keeps one burst to one wire call, and a
  test confirms both against a mocked `400 invalid_grant`. Refreshing the same token from two places
  (two clients, or two processes sharing a token store) defeats the guard and is a defect.
- **Server floor (D-N33).** The federation-config admin calls (`federation.create_config`, `get_config`,
  `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
  `FederationConfigResponse.nativeLogin` is required from 1.2.0, and a response from an older server
  fails to decode.
- **`oidcPar` and the hint:** when `OidcParParams.idpHint` is `null`, the hint `oidcBegin` put on the
  begin URL is pushed; the argument wins when both are set.
- **Regenerated §27 members:** `default_idp` on the OAuth2 client types and the federation `native_login`
  block, and `oauth2.refresh_reuse_response` on the settings types.

**Contract 1.64 — the 1.1.2 release (§34.8).** The claim above holds at 1.64 with these:

- **§14.2 rule 9 — a `429 rate_limit_exceeded` on a poll is waited out.** `deviceLogin` waits the
  `Retry-After` as a minimum (capped at the `expires_in` deadline), counts it as one interval, does
  not raise the interval for it, and polls again; a single `devicePoll` still raises it as an
  `OAuthProtocolError` (`error == "rate_limit_exceeded"`). The **status decides**: any `429` on a poll
  is that wait, a `429` whose body says `slow_down` included; only the `400 slow_down` raises the
  interval. A `5xx` is a transport failure whatever its body, and (like a transport failure) is
  §16-retried inside the poll (three attempts in total, never a `429`), bounded by the grant's deadline. See [Device authorization grant](#device-authorization-grant-14).
- **§27.6.2 item 4 — the refusal names the member and the value.** An unknown `termination_action`
  or `service_type` read from the server, on a member the manifest does not state, is refused at
  `plan` as a `ValidationError` whose `fields` name the member and whose message quotes the value
  (`NetworkReplyProfile.terminationActionRaw` / `serviceTypeRaw` keep the server's text).
- **§12.1 rule 3 — the `/oauth2/*` exclusion follows the endpoints discovery advertises**, not only
  the base URL's `/oauth2/` prefix.

**Contract 1.63 — the 1.1.1 release.** The claim above holds at 1.63 with these:

- **§31.3 rule 4 — SCIM `expected_updated_at` is the server's own string.**
  `ScimTargetResponse.updatedAtRaw` keeps the spelling the response carried and `toInput()` sends it;
  `ScimTargetInput.expectedUpdatedAt` is now a `String?` (**source-breaking**, see the change log).
- **§27.6.2 item 4 — an unknown `termination_action` / `service_type` read from the server, on a
  member the manifest does not state, is refused at `plan`** with no write (a `ValidationError`
  since 1.64).
- **§6.1 rule 11, §12.1 rule 3 — no session cookie and no `X-CSRF-Token` on `/oauth2/*`:** already
  so; a test now guards it.

**Contract 1.62 — the 1.1.0 release (§34.6).** The claim above holds at 1.62 with these:

- **§36, §27.1 — the `network` namespace** (`client.network`, 12 operations; 202 operations across
  29 namespaces now): segments, reply profiles and the tenant's `Session-Timeout` cap. Every write
  is version-conditional and never retried; a `409` is a `ConflictError` whose `reasonCode` is the
  body's `reason_code` (verbatim, an open vocabulary). `POST /api/v1/network/decide` is not SDK
  work (§36.11) and has no method. See [Network segments and reply profiles](#network-segments-and-reply-profiles-36).
- **§27.6.2 — `network` in a manifest.** `ManagementManifest.network`
  (`NetworkSpec` / `NetworkSegmentSpec` / `NetworkProfileSpec` / `NetworkPolicySpec`), reconciled
  after everything else: the policy, then the segments, then the profiles. See
  [Declarative manifests](#declarative-manifests-276).
- **§14.1, §14.2 — the device grant authenticates its client.** A client built with an
  `oidcClientSecret` sends it as `client_secret` **in the form body** at both `deviceAuthorize` and
  every `devicePoll` — never `Authorization: Basic`, whatever the client is registered for; a client
  built with a §6.1 certificate presents it; a **public** client sends neither and is never refused
  client-side. `devicePoll` names its client (`client_id`) on every poll, and a `401 invalid_client`
  from either is an `OAuthProtocolError`, never retried, never refreshed. See
  [Device authorization grant](#device-authorization-grant-14).
- **§32.2 — the change-taking form for a stream:** `SsfStream.toInput(SsfStreamChanges(...))` sends
  the `eventsRequested` and `expectedUpdatedAt` it read and cuts `eventsRequested` to a lowered
  `eventsAllowed`; the plain `toInput()` remains and its KDoc names the caller's duty. The three
  meanings of `events_requested` are stated in the KDoc of `ssf.updateStream` itself.
- **§32.2 (g) — `expected_updated_at` is the server's own string.** `SsfStream.updatedAtRaw` keeps
  the spelling the response carried next to the parsed `updatedAt`, and both converters send it.
- **§27.11 rule 5 (i), (f)** — the request `userId` of `CreateCertificateRequest` and
  `SignCertificateCsrRequest` is a `String?`, not a `UUID?` (**source-breaking**, see the change
  log): a value that is not a UUID reaches the server and its `400` is surfaced. An assigned
  `null` is "none" for it and for `expectedUpdatedAt`: the key is omitted and `null` is never sent.

**Contract 1.61 — the 1.0.1 fields (§34.5).** Additive; the claim above holds at 1.61 with these:

- **§27.11 rule 5** — `Certificate.userId` and `GeneratedCertificate.userId` (`UUID?`): `null` and an
  absent member (a server before 1.0.1) both read as "no account named"; never required, never
  synthesised from `metadata` or the subject. `CreateCertificateRequest.userId` and
  `SignCertificateCsrRequest.userId` are sent exactly as given and the key is omitted, never
  `null`, when unset.
- **§32.2, §32.3 rule 4** — `SsfStreamInput.expectedUpdatedAt` (a `String?`: the `updated_at` you
  read, sent as given and omitted when unset; a `409` is a `ConflictError`, never retried).
  `eventsRequested` has three meanings on an update (absent resets to every allowed event, `[]` is
  sent as `[]`, a list as given), and `SsfStream.toInput()` sends back the `eventsRequested` and
  the `updatedAt` it read.
- **§33.3 rule 16** — `CibaPendingList.total_pending` / `truncated` belong to a console route no
  registry operation returns and this SDK does not drive, so it has no model for them.

**Contract 1.60 — the answers to the §34 review (§34.4) and the 1.0.0 model additions.** No
section is added or dropped (§35, the certificate revocation list, is informative and has no SDK
surface); the claim above holds at 1.60 with these:

- **§32.7 (§34.2 P1, P3, P4, P6)** — a replay store that cannot answer gives no verdict (a
  `NetworkError`, never `replayed`); a failed JWKS fill or failed refresh of the expired cache
  counts toward the once-a-minute limit; the key cache lives 300 s, inside P6's 10-minute bound; a
  `poll` that returns leaving SETs unjudged emits the §19.1 `ssf_unjudged` telemetry event.
- **§32.2 (§34.2 P12.2 (b))** — an unseen event-type URI round-trips through `ssf.updateStream`
  unchanged; **(a), B5** — every local refusal of a value is a `ValidationError`.
- **§31.3 rule 4** — `ScimTargetInput.expectedUpdatedAt`, sent exactly as set; a read's
  `toInput()` carries its `updatedAtRaw` (since 1.63; `updatedAt` rendered for a value built by
  hand), so an overtaken replacement is a `409`.
- **§27.15** — `windowMinutes` on the `notificationRules` models, passed through and never
  clamped; `allowSha1Signatures` and `idpMetadataSigningCertPem` on the three federation
  configuration models (`allowSha1Signatures` absent from a response reads `false`); the ten
  clearable members of `UpdateFederationConfigRequest` are `JsonNullable<String>`, so "omitted,
  keep it" and "`null`, clear it" are different requests (note 8).
- **§12.1** — `oidcRefresh` returns the refresh response's `scope`, which may be narrower than
  the grant's; **§21.5** — a discovery document with or without the four revocation and
  introspection auth members decodes.
- **§15.2 rule 9** — the `actorToken` of `tokenExchange` is the same client's own
  `loginClientCredentials()` token, in the KDoc, this README and `examples/token-exchange`.

**Contract 1.59 — the §34 review's clarifications applied** (follow-up F-59-08):

- **§29.7, §30.7, §31.7, §32 writes (§34.2 P11)** — management writes go out with OkHttp's own
  re-send after a dropped connection switched off, so a write is never sent twice.
- **§32.7 `poll` (§34.2 P1)** — a `jti` is never recorded without being returned: a key fetch or
  replay-store failure leaves the SET and the rest of the batch unjudged (`result.unjudged`).
- **§32.7 step 4 (§34.2 P6)** — the receiver's JWKS cache expires after 300 s, as §10's does.
- **§33.4 / §33.7 rule 5 (§34.2 P8)** — a `5xx` on `cibaPoll` is transient whatever its body.
- **§7 rules 2 – 3** — the clear-text management writer is no longer public; `expose()` is the one
  path to a raw `Sensitive`.
- **§29.2, §31.2, §32.2 (§34.2 P12.2)** — a value this SDK does not know is refused locally, never
  sent as `""`; §32's event types are strings with named constants.

**Contract 1.53 – 1.58 additions:**

- **§28.12 — RFC 7592 client configuration.** `readClientRegistration` /
  `updateClientRegistration` / `deleteClientRegistration` on the client. See
  [RFC 7592 client configuration](#rfc-7592-client-configuration-2812) below.
- **§29, §30, §31, §32 — four new §27 namespaces**: `saml`, `directory`, `scimTargets`, `ssf`. See
  [Directory, SAML, SSF and SCIM targets](#directory-saml-ssf-and-scim-targets-29--32) below.
- **§32.7 — the SSF receiver helper** (`io.axiam.sdk.ssf.SsfReceiver`). See
  [SSF receiver](#ssf-receiver-327) below.
- **§33 — CIBA**, including the §33.2 signed request form for `PS256`, `ES256` and `EdDSA` (a MAY
  for this SDK; shipped in full, no carve-out). See [CIBA](#ciba-33) below.
- **§21.3.1 (amended in 1.58)** — `mtls_endpoint_aliases` carries a seventh member,
  `backchannel_authentication_endpoint`, and vector A is pinned with it.

**Contract 1.51 additions:**

- **§5.2 rule 1 — acting tenant.** `AxiamClient.Builder.withActingTenant(UUID)` at build time, or
  `client.actingTenant(tenantId)` / `client.clearActingTenant()` on an existing client, each
  returning a handle sharing the session but sending `X-Axiam-Tenant` on every request. See
  [Acting tenant](#acting-tenant-52-rule-1-contract-151) below.
- **§6.1 rules 6–10 — `authenticateDevice()`.** mTLS device login: a client built with
  `clientCertificate(...)` can exchange its presented certificate for a bearer token with no
  password. See [Device login](#device-login-61-rules-610-contract-151) below.
- **§10.1 rule 9 — sender-constrained tokens are now enforced at the default entry point.** See
  [What the guard checks](#what-the-guard-checks-101-minimum-local-verification-set) below — this
  is a **breaking** behavioral fix, not a new feature; see CHANGELOG.md.
- **§27.6.1 — manifest additions.** Resource `metadata`, two-shape (`Plain` / `Scoped`) role
  bindings with `inherit`, and service accounts. See
  [Manifest additions](#manifest-additions-2761-contract-151) below — the `RoleBinding` change to
  `GroupSpec.roles` / `UserSpec.roles` is **breaking** for any manifest built from the record
  constructors directly (the `Builder` stays source-compatible).

§12.7, §14, §15, §20, §22, §23, §24, §25, §26, §27, §28 and the 1.53 – 1.58 sections are named
rather than folded into the range because they landed after this SDK already stated its coverage: widening the range silently
would turn a statement that was true when written into a different claim without anyone editing it.

`CONTRACT.md`, `openapi.json`, `management-registry.json` and `proto/` are vendored byte for byte
from `axiam` (contract 1.71) at `656b055` (`proto/` unchanged since 1.62; spec digest
`sha256:b405dda9…13639`), and the §27 surface is generated from them. See
[MCP resource-server helpers](#mcp-resource-server-helpers-ioaxiamsdkmcp-28-opt-in) below for §28.

**§27 is the Management API** — all 218 operations across 30 namespaces, with the §27.6 declarative
layer (and, from contract 1.62, its `network` section). See [Management API](#management-api-27) below.

**§24.6b — the linked-API ceremony helper — is deliberately absent, and this is not a capability
gap.** See [WebAuthn / passkeys](#webauthn--passkeys-ioaxiamsdkwebauthn-24) below: Android's
Credential Manager is a JSON string in and a JSON string out, so §24.6a's bridge is what makes this
plain-JVM artifact fully usable from an Android app — no AAR, no Android Gradle Plugin, no second
published coordinate.

**§8 is a narrower gap than it was.** The §22 reactor runtime *is* an AMQP consumer — §22.10 says so
in as many words — so shipping it meant implementing §8's v2 verification set (HKDF-derived tenant
subkey, `HMAC-SHA256` over the canonical bytes compared in constant time, the `key_version` floor of
2, the ±300 s two-sided freshness window, the nonce seen-set) and §8b's transport rules
(`amqps://` only, a supplied CA bundle, no verification-skip switch, no plaintext fallback) for the
reactor exchange. What remains out of scope is §8's *other* two message types, `AuthzRequest` and
`AuditEventMessage`, and the async-authz and audit-ingestion surfaces built on them — which is why
the range is still written with a gap at §8 rather than as §1–§13.

See [`CONTRACT.md`](CONTRACT.md) for the full cross-language behavioral contract. AXIAM is
multi-tenant: a tenant identifier is a **required** constructor argument (§5) — there is no
default tenant.

### Scope of this SDK (v1)

- **In scope:** the REST surface — authentication (`login`, `verifyMfa`, `refresh`, `logout`),
  authorization (`checkAccess`, `can`, `batchCheck`), the §2 error taxonomy, §3 CSRF
  forwarding, §4 per-client cookie jar, §5 tenant header, §6 strict TLS + §6.1 mTLS client
  certificates, §7 `Sensitive`, §9 single-flight refresh, JWKS (`EdDSA`/`ES384`) session
  verification, the §10/§11 Ktor route guard + declarative-authorization helpers, the
  §12 OIDC/SSO relying-party helpers (see "OIDC / SSO relying-party helpers" below), and the
  §13 webhook-signature verifier (see "Webhook signature verification" below), the §24 WebAuthn
  relying-party layer with its §24.6a JSON bridge, the §25 account-lifecycle and MFA-enrolment
  operations, §26 Pushed Authorization Requests, and the §28 MCP resource-server helpers (see
  "MCP resource-server helpers" below). Plus, on the AMQP side, the §22 reactor runtime (see
  "Reactors" below) and the §8 v2 / §8b primitives it carries.
- **Deferred follow-ups (not in v1):** the gRPC transport — including the gRPC-only
  `getUserInfo` operation (CONTRACT §1.1, contract 1.3), and, as of contract 1.51, `validateToken`
  / `introspectToken` (CONTRACT §1.1.1, wrapping `axiam.v1.TokenService/ValidateToken` and
  `/IntrospectToken`) — and §8's `AuthzRequest` / `AuditEventMessage` consumers (async
  authorization and audit ingestion). The contract does not list Kotlin among the SDKs that speak
  those; gRPC (and with it `getUserInfo`, `validateToken` and `introspectToken`) is a planned
  addition. Per CONTRACT §1.1, this SDK does **not** substitute the REST `/oauth2/userinfo`
  endpoint for the gRPC operation, and per §1.1.1 it does not substitute local `verifySession`
  for `validateToken`/`introspectToken` either — those inspect a token this SDK issued nothing
  about (a token minted for a different audience, or a raw opaque refresh token), which local
  verification cannot answer by design.

## Getting started

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("io.github.ilpanich:axiam-sdk-kotlin:1.9.0")
    // Optional — only if you use the Ktor route guard / §11 helpers:
    implementation("io.ktor:ktor-server-core:3.2.4")
}
```

### Maven

```xml
<dependency>
  <groupId>io.github.ilpanich</groupId>
  <artifactId>axiam-sdk-kotlin</artifactId>
  <version>1.9.0</version>
</dependency>
```

## Supported Kotlin and JVM versions

This SDK has **two** version axes, and floor + newest applies to each:

| Axis | Floor | Newest tested | What the floor means |
|---|---|---|---|
| **JVM** | 17 | 27 | `jvmTarget` — the bytecode level in every class file. An older JVM fails with `UnsupportedClassVersionError` at class-load. |
| **Kotlin** | 2.2.21 | 2.5.0 | The language/API level and `kotlin-stdlib` the artifact is *published* against. An older consumer compiler cannot read the SDK's `@Metadata`. |

Both are exported as `io.axiam.sdk.SupportedVersions`.

**Each floor enforces itself downward; neither enforces itself upward.** That
asymmetry is the whole reason this section exists. JVM 17 bytecode loads on
JDK 27 whether or not anybody ever ran it there, and 2.2-compiled metadata is
read by a 2.5 compiler whether or not anybody ever compiled against it. Both
upper claims are unproven unless something builds them — so the gating matrix in
`sdk-ci-kotlin.yml` runs two legs, each pinning one end of *both* axes:

| Leg | JDK | Kotlin |
|---|---|---|
| floor | 17 | 2.2.21 |
| newest | 27 | 2.5.0 |

### Why the published Kotlin stays at the floor (2.2.21)

Kotlin metadata is forward-compatible: a library compiled with 2.2 is readable
by any later compiler. Publishing 2.4 metadata would not widen support, it
would **narrow** it — every consumer still on 2.2 or 2.3 would be locked out.

The build tool and the published target are two separate settings in
`gradle.properties`. `kotlinVersion` is the Kotlin Gradle plugin and compiler
that run the build; it tracks the newest release that CodeQL can analyse,
because a build tool's security fixes matter (GHSA-r937-wjx7-w2jp, a build-cache
deserialization flaw, is fixed only in plugin 2.4.20). It is 2.4.21 for now:
CodeQL's Kotlin extractor refuses 2.5.0 ("supports versions below 2.4.30"), so
the newest leg passes `-PkotlinVersion=2.5.0` instead. `kotlinFloor` is what consumers see: the build
pins `apiVersion`, `languageVersion` and `coreLibrariesVersion` to it, so the
`@Metadata` and the POM's `kotlin-stdlib` say 2.2.21 whichever compiler wrote
them. `VersionPolicyTest` reads both back from the compiled classes and the
test classpath.

The floor moved from 2.1.0 to 2.2.21 for OkHttp 5: every OkHttp 5.x release
is built with Kotlin 2.2 and requires `kotlin-stdlib` 2.2, so a 2.1 floor could
no longer be honoured by the SDK's own dependency tree. So the published target stays at the floor, the floor
leg proves the sources still compile with a 2.2.21 compiler, and the newest leg proves the forward direction. That is the same shape as the JVM
axis: build at the floor, prove it works at the newest.

Both ends are Gradle properties, so either leg is reproducible locally:

```bash
./gradlew test -PkotlinVersion=2.2.21                       # floor
./gradlew test -PtestJavaVersion=27 -PkotlinVersion=2.5.0   # newest
```

### Why the tests fork a separate JVM

`-PtestJavaVersion` selects a **toolchain launcher for the test JVM only** —
Gradle itself keeps running on JDK 17.

That separation is not incidental. It was first forced by Gradle 8.10.2, the
wrapper at the time, which could not run on Java 25 at all; it aborted with a
bare, unrecognised `25.0.4` before configuring anything. The wrapper is now
Gradle 9.8, which runs on 27, but the separation stays, because the claim being
made here was never about Gradle's own runtime:
it is that the SDK's **JVM 17 bytecode runs on a modern JVM**, which is a
statement about the process the tests execute in. A toolchain launcher says
exactly that and nothing more.

`VersionPolicyTest` asserts the fork actually happened, comparing the JVM it is
running on against the version the build requested. A toolchain that silently
fell back to Gradle's JVM would otherwise leave the leg green while testing
nothing it was added to test.

Kotlin 2.2 and 2.3 and JDKs 18–26 sit between two green legs. See
[`examples/version-compatibility`](./examples/version-compatibility) for a
runnable preflight, and `VersionPolicyTest` for the gate that fails the build
when `jvmTarget`, `gradle.properties`, the CI matrix and `SupportedVersions`
stop agreeing.

## Quickstart

Every operation is a `suspend` function (coroutines) — the canonical name IS the suspend form
(§1); there are no `*Async` twins. Use `runBlocking` for a blocking call site.

```kotlin
import io.axiam.sdk.AxiamClient
import io.axiam.sdk.Sensitive
import kotlinx.coroutines.runBlocking

runBlocking {
    // §5.1: login/refresh require organization context in addition to the
    // tenant (a tenant slug is only unique within an org) — supply it with
    // .orgSlug("acme") (or .orgId(UUID)), else login fails with HTTP 400
    // "must provide org_id or org_slug".
    AxiamClient.builder("https://axiam.example.com", tenantId = "acme")
        .orgSlug("acme")
        .build()
        .use { client ->
            // Authentication
            val result = client.login("alice@example.com", "s3cret")
            if (result.mfaRequired) {
                client.verifyMfa(result.challengeToken!!, totpCode = "123456")
            }

            // Authorization — argument order is always (action, resource[, scope])
            // A resource is named by its UUID: the `id` management().resources() returns.
            val documentId = System.getenv("AXIAM_RESOURCE_ID")
            if (client.can("documents:read", resourceId = documentId)) {
                println("allowed")
            }

            val results = client.batchCheck(
                listOf(
                    io.axiam.sdk.AccessCheck("documents:read", documentId),
                    io.axiam.sdk.AccessCheck("documents:delete", documentId),
                ),
            )

            client.logout()
        }
}
```

Access, refresh, and MFA-challenge tokens are wrapped in `Sensitive<T>`, whose `toString()`
is always `"[SENSITIVE]"` — tokens never leak into logs, error messages, or stack traces (§7).

## TLS and mTLS

Strict server certificate verification is **always on** (§6). There is no `insecure()` /
`skipTlsVerification()` surface anywhere in this SDK. The only escape hatch is a custom CA
added to (never replacing) the system trust store:

```kotlin
AxiamClient.builder(baseUrl, "acme")
    .customCa(File("dev-ca.pem").readBytes())   // PEM only
    .build()
```

The JWKS fetch behind `verifySession` and ID-token / logout-token validation honours `customCa` too. The §6.1
client identity is sent to it only when the `jwks_uri` has the same origin as the base URL.

For IoT / service-account **mutual TLS** (§6.1), present a client identity certificate (a PEM
cert chain plus a PEM PKCS#8 private key). It is applied to the client's transport and the
private key is held behind `Sensitive` — never logged or exposed:

```kotlin
AxiamClient.builder(baseUrl, "acme")
    .clientCertificate(
        certPem = File("device.crt").readBytes(),
        keyPem = File("device.key").readBytes(),   // PKCS#8 PEM
    )
    .build()
```

The key may be RSA, Ed25519 or ECDSA, including P-384 and P-521 (contract 1.71, §34.15); the JDK's TLS stack
signs and verifies with every one of them, so no curve is refused at construction.

### Post-quantum key exchange (§6.2)

Conforms to contract **1.70 §6.2**. Every TLS connection this SDK opens itself offers the hybrid key-exchange group
`X25519MLKEM768` (ML-KEM-768 combined with X25519) **first**, wherever the running JDK can, so a session recorded
today cannot be decrypted later by breaking only one of the two. It changes key exchange only: certificates, their
signatures, the TLS `CertificateVerify` signature, AXIAM's EdDSA JWTs and the PKI stay classical.

```kotlin
val pq = client.postQuantumKexAvailable()   // PostQuantumKexAvailability(rest = true, amqp = true)
```

| Transport | TLS stack | Offers `X25519MLKEM768` from | Below that floor |
|---|---|---|---|
| REST (OkHttp, the JWKS fetch included) | the JDK's JSSE, through the SDK's own `SSLContext` | a JDK whose JSSE implements the group **and** has `SSLParameters.setNamedGroups` (JDK 20+). Verified on OpenJDK 25.0.5 (Ubuntu build), where JSSE lists it; JDK 17 and 21 do not implement it. | classical key exchange (X25519 first), the query reports `rest = false`, nothing fails |
| AMQP (§22 `reactorConnectionFactory`, blocking IO and NIO) | the same JSSE `SSLContext` | the same JDK floor | the same: classical, `amqp = false`, nothing fails |

There is no gRPC transport in this SDK, so there is no `grpc` answer.

**Further hybrid groups (§6.2 rule 7, contract 1.75).** Behind `X25519MLKEM768` the SDK lists
`SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, for a peer limited to the NIST curves, on REST and AMQP wherever the
running JDK's JSSE has them. JDK 17, 21 and 25.0.5 have neither, so this is not verified against a real JDK that
does, including which key shares that JDK sends. The pure ML-KEM groups are never offered. This is no claim of FIPS
compliance.

**`preferStrongestKex` is not offered (rule 8).** No JDK this SDK is built and tested on has `SecP384r1MLKEM1024`,
so the setting would change nothing on them and could not be tested against a handshake.

**How it is configured.** The JDK has no per-context named-group setting, only a per-connection one and the
process-wide `jdk.tls.namedGroups` property, which §6.2 rule 3 forbids an SDK to touch. The SDK therefore hands out
its own `SSLContext` through a thin wrapper that, on every socket and SSL engine it creates, moves the hybrid groups
to the front of that connection's group list. The rest of the list is the JDK's own default order (x25519,
secp256r1, secp384r1, … on a stock JDK), so X25519 and P-256 stay offered as fallbacks. Recent JDKs already put the
group first by default; the explicit setting makes it first regardless, including where an operator's
`jdk.tls.namedGroups` lists it later. Nothing process-wide is changed: no system or security property, no
provider, no default `SSLContext` or default HTTPS socket factory — a test asserts all of them are unchanged after a
handshake.

**What the query reports.** `postQuantumKexAvailable()` derives each answer from the stack in use and performs no
network I/O. It is `true` only when the JDK implements the group, exposes `setNamedGroups`, neither
`jdk.tls.namedGroups` nor `jdk.tls.disabledAlgorithms` excludes it, and TLS 1.3 is enabled. It reports on a
caller-supplied client honestly: a base `OkHttpClient` given to `Builder.httpClient(...)` is never modified (the SDK
derives its own client from it with `newBuilder()` and applies its own TLS stack and, since contract 1.73, its own
TLS 1.3 connection spec, so a base client's specs cannot turn `rest` off). A caller who replaces the socket factory or SSL context of the
`ConnectionFactory` that `reactorConnectionFactory` returns owns that replacement's key exchange. On Android, where
the TLS provider is Conscrypt rather than the JDK's JSSE, the query is `false` unless that provider implements both.

**Offered, never required.** A server, broker or proxy that does not support the group negotiates a classical one,
and the handshake succeeds; there is no "require post-quantum" switch. AXIAM 1.5.0's REST and gRPC listeners support
the group; a RabbitMQ broker or reverse proxy in front of AXIAM negotiates whatever it supports.

**The negotiated group is not exposed.** JSSE has no public API that reports which named group a connection
negotiated, so this SDK has no `negotiatedKeyExchangeGroup` (§6.2 rule 5 is a SHOULD). To see it, run the JVM with
`-Djavax.net.debug=ssl:handshake` in a diagnostic session.

### TLS 1.3 minimum (§6.3)

Conforms to contract **1.73 §6.3**. Every TLS connection this SDK opens itself enables **TLS 1.3 only**: the REST
client (OkHttp), the JWKS fetch (including the public `JwksVerifier` constructors, which use the system trust
store), the §22 AMQP reactor transport, and every §6.1 mTLS connection. A server, proxy or broker that offers only
TLS 1.2 or older fails the handshake, surfaced as the usual transport error (`IOException` / `NetworkError`).

The floor is set on the SDK's own `SSLContext` (a `TLSv1.3` context whose every socket and SSL engine enables
`TLSv1.3` alone) and on the REST client's OkHttp connection spec; no JVM-wide property or default is touched.
There is no opt-out: a base `OkHttpClient` given to `Builder.httpClient(...)` cannot lower it, since the SDK
replaces that client's TLS connection specs with its own (cleartext, allowed only for a loopback `baseUrl`, keeps
whatever the base client said). A caller who replaces the socket factory or SSL context of the `ConnectionFactory`
that `reactorConnectionFactory` returns, or supplies its own `ReactorTransport` (§22.11), owns that transport's
floor: **floor enforced by the caller**.

### Device login (§6.1 rules 6–10, contract 1.51)

A client already built with `clientCertificate(...)` can exchange the certificate it presents for
a bearer session, with no password at all — the point of mTLS for a device that has no human to
type one:

```kotlin
val device = AxiamClient.builder(baseUrl, tenantId)
    .clientCertificate(certPem = certBytes, keyPem = keyBytes)
    .build()

val auth = device.authenticateDevice()   // POST /api/v1/auth/device
// auth.accessToken: Sensitive<String>, auth.tokenType, auth.expiresIn
```

Calling it on a client with **no** client certificate configured throws `AuthError` before any
request — there is nothing on the wire for the server to authenticate. A certificate the server
does not recognise comes back as `AuthError` too, carrying the server's own message rather than
this SDK's fixed 401 text, and is never retried: §16.3 retries `NetworkError`, not a credential the
server has already looked at and refused.

The token this adopts is a **bearer credential on the client's session**, not a cookie: it
replaces whatever cookie session the client held (a device that authenticates by certificate has
no further use for a stale password session) and is sent as `Authorization: Bearer …` on every
subsequent request, cookie-free. It carries `cnf.x5t#S256` bound to the certificate that won it
(§6.1 rule 9) — see the next section for what that means for a caller *verifying* one of these
tokens rather than holding it.

**Held until a later session-establishing call replaces it.** `login`, `verifyMfa`, an OPAQUE
finish, the MFA-setup and WebAuthn-setup completions, a plain WebAuthn authentication, and an
SSO/federation completion each release an adopted device token on their own success — so, for
example, calling `login()` after `authenticateDevice()` puts the client back on the login's cookie
session, and the device bearer stops riding. `logout()` ends only a session that this client's own
sign-in created: a device token names none, so `logout()` discards it, sends nothing and succeeds.
An application that holds a refresh token from CIBA or the device grant ends that grant with
`revoke(...)`. `refresh()` does **not**:
a device credential has no refresh token, so nothing about `refresh()` touches it either way.

**A later `401` on the device token is never refreshed.** §6.1 rule 6 gives it no refresh token to
spend, so a `401` surfaces as `AuthError` with the server's message as-is; the only recovery is
calling `authenticateDevice()` again. A `429` — the route's own per-IP rate limit — is **not** an
`AuthError`: it falls through to the ordinary §16 status mapping instead.

### RFC 8705 §5 `mtls_endpoint_aliases` (contract 1.40, CONTRACT.md §21.3 rule 2)

A TLS listener decides whether to ask for a client certificate during the handshake, before
it has seen a byte of HTTP, so "request one on `/oauth2/token` but not on
`/oauth2/authorize`" is not something a single listener can do. A deployment that wants both
runs two — and `mtls_endpoint_aliases` in the discovery document is how the second one is
named.

Once a client is built with `clientCertificate(...)`, every request it makes presents that
certificate, so the §12 helpers **prefer the alias** over the top-level entry of the same
name wherever the document publishes one:

| Operation | Endpoint aliased |
|---|---|
| `oidcExchange`, `oidcRefresh`, `loginClientCredentials`, `devicePoll`, `tokenExchange`, `umaExchangeTicket` | `token_endpoint` |
| `introspect` | `introspection_endpoint` |
| `revoke` | `revocation_endpoint` |
| `deviceAuthorize` | `device_authorization_endpoint` |
| `oidcPar` | `pushed_authorization_request_endpoint` |

Three things this deliberately does **not** do:

- **A null `mtls_endpoint_aliases` is not an error.** It means "this deployment terminates
  mutual TLS on the issuer's own host", so the conventional endpoints keep being used. A
  deployment running `client_auth = optional` on one listener serves both populations there
  and correctly publishes nothing. The same holds one level in: every property of
  `MtlsEndpointAliases` is nullable, and an endpoint the object does not name falls back
  rather than failing the document.
- **No alias is ever synthesised.** Only the six endpoints RFC 8705 §5 lists can be aliased —
  never `authorization_endpoint`, `end_session_endpoint` or `jwks_uri`. The first two are
  front-channel and the third is public key material; sending a browser to an mTLS host
  raises a native certificate-chooser dialog most users cannot answer.
- **`issuer` does not move.** It is an identifier, not an endpoint. §12.4 rule 3 still
  requires a token's `iss` to equal the document's `issuer` by exact string comparison,
  including for a token minted at an alias endpoint — the expected issuer is never derived
  from the host that was called.

A client built without `clientCertificate(...)` keeps using the top-level endpoints even when
the document publishes aliases: the alias exists for the handshake, and there is no handshake
to make.

#### A malformed alias is refused, never fallen back from (contract 1.43)

An alias that is *present* and cannot carry a certificate throws `AuthError` rather than
reverting to the top-level endpoint. Falling back looks like the safe answer and is the
dangerous one: the caller asked to authenticate with a certificate, the operator published
something unusable, and sending the certificate to the front-channel host authenticates nothing
while appearing to work.

Two defects, each a refusal on its own — **not an absolute URL**, and **a scheme weaker than the
top-level endpoint the alias replaces**. The second compares like with like: an alias substitutes
for exactly one endpoint, so `https` → `http` is a downgrade, while `http` → `http` is a
development deployment and is accepted.

It is an `AuthError`, not a `NetworkError`, and that is not cosmetic: §16.3 retries `NetworkError`
and only `NetworkError`, so the other choice would have attempted a permanent, deterministic
misconfiguration three times and reported it as transient.

The refusal is per endpoint, like the fallback itself: one malformed alias stops the calls that
would have used it and leaves every other endpoint working. And a client built without
`clientCertificate(...)` never reads the member at all, not even to validate it, so a deployment
whose aliases are malformed cannot break the clients that never use them.

## Framework integration (§10 / §11)

For **Ktor**, install the `AxiamAuthentication` plugin with a client; it verifies the incoming
session (the full §10.1 set below) and injects an `AxiamUser`. The §11 helpers
(`requireAuth`, `requireAccess`, `requireRole`, `requireScope`) and the annotation-driven `enforce`
compose on top of it:

**The client says which audience it serves.** `install(AxiamAuthentication)` throws
`ValidationError` unless the client was built with `expectedAudience(...)` (or
`expectedAudiences(...)`), or with `acceptAnyTenantAudience()`, which admits a token issued for any
service of the tenant; naming both is refused too. People's tokens carry `axiam:user`, machines'
`axiam:m2m`. A permission token (UMA RPT) is refused unless the client opts in with
`acceptPermissionTokens()`.

```kotlin
import io.axiam.sdk.ktor.*

val axiamClient = AxiamClient.builder(baseUrl, tenantUuid).expectedAudience("axiam:user").build()
install(AxiamAuthentication) { client = axiamClient }

routing {
    get("/documents/{id}") {
        val user = call.requireAccess("documents:read", call.parameters["id"]!!) ?: return@get
        call.respondText("hello ${user.userId}")
    }
}
```

`requireAccess` and `@AxiamRequireAccess` ask AXIAM about the user of the request, never about the application's own
account, so that account needs a role granting `authz:check_as`.

The framework-free annotations `@AxiamRequireAuth`, `@AxiamRequireAccess(action, …)`, and
`@AxiamRequireRole(…)` and `@AxiamRequireScope(…)` (repeatable: any listed scope within one annotation, every
annotation must pass) are also provided (`io.axiam.sdk.annotations`), applied by `call.enforce(...)`. **Spring Boot** users can
reuse the Java SDK's `AxiamAuthorizationInterceptor` (`io.github.ilpanich:axiam-sdk`), which
enforces the same annotation vocabulary.

### What the guard checks (§10.1 minimum local-verification set)

`AxiamClient.verifySession` — the entry point the Ktor plugin uses — applies **every** rule below.
A signature check alone is not a guard.

| # | Claim | Rule |
| --- | --- | --- |
| 1 | signature | Against the org JWKS (`GET /oauth2/jwks`, cached 300s), with `alg` limited to **`EdDSA` or `ES384` before key lookup** — `alg: none` and HS-family confusion never reach a key. The key decides the algorithm: a JWK is usable when it is `OKP`/`Ed25519` (`EdDSA`) or `EC`/`P-384` (`ES384`) and its `alg` member is absent or matches. |
| 2 | `exp` | **Required.** Absent or non-numeric ⇒ reject. An absent `exp` is a permanent credential, not "no expiry constraint". |
| 3 | `nbf` | Honoured when present; a future `nbf` rejects. Absent `nbf` is fine. |
| 4 | `tenant_id` | **Required** and matched against the configured tenant. |
| 5 | `iss` | Checked only when `expectedIssuer(...)` was configured on the builder. |
| 6 | `aud` | Must contain one of the expected audiences, unless `acceptAnyTenantAudience()` was set. A guard with neither does not start, and `verifySession` throws `ValidationError`. |
| 7 | clock skew | One named 60s constant, `JwksVerifier.CLOCK_SKEW_SECONDS`, on rules 2 and 3. Not settable. |
| 9 | `cnf` (sender-constrained tokens, contract 1.51) | Absent `cnf` ⇒ an ordinary bearer token, rules 1–7 alone decide. A **present** `cnf.x5t#S256` (a device-login token, §6.1 rule 9) is now checked against what the caller proves it holds — see below. |
| 10 | `typ` (contract 1.68) | When the header carries `typ` it must be `at+jwt` (any case, with or without `application/`). `JWT`, `logout+jwt` and the `axiam-…+jwt` purpose types are refused. A header with no `typ` is not refused by this rule. |
| 11 | `purpose` (contract 1.68) | A payload with a `purpose` member is refused, whatever its value and whatever `typ` says — the MFA-challenge and WebAuthn-state tokens share the access-token key and carry no `aud`. |
| 12 | `kid` (contract 1.68) | Required. The key is selected by `kid`; there is no "the only key in the set" fallback. An unknown `kid` causes at most one JWKS re-fetch per 60 s window (§12.4 rule 2). |
| 13 | `sub` | **Required**: a non-empty JSON string. |
| 14 | `permissions` | A token with the member, whatever its value, is a UMA permission token and is refused. With `acceptPermissionTokens()` it is admitted when the claim is well formed, and `AxiamUser.permissions` lists its unexpired entries (`null` for any other token). |

Every rule fails **closed** — a required claim that is absent, unparseable, or of the wrong JSON
type rejects the token.

```kotlin
val guardClient = AxiamClient.builder(baseUrl, tenantId = "22222222-…-uuid")
    .expectedIssuer("https://axiam.example.com")   // optional; unset ⇒ `iss` not checked
    .expectedAudience("axiam:user")                // required by a guard; see rule 6
    .build()
```

`JwksVerifier.verifySignatureOnlyUnchecked(...)` is the raw signature primitive §10.1 permits for
integrators writing their own policy. As its name says, it checks **no** claims — it is not a
guard, and the SDK's own guards never stop there.

#### Cookie-sourced credentials: the CSRF double submit (§3a, contract 1.68)

The Ktor plugin remembers where the credential came from. When it is the `axiam_access` **cookie**
(not an `Authorization: Bearer` header) and the method is anything but `GET`, `HEAD` or `OPTIONS`, the
`X-CSRF-Token` header must be present and equal — compared in constant time — to the `axiam_csrf`
cookie, or the call is rejected `403` (`csrf_validation_failed`) **before any handler or §11 helper
runs**. A Bearer credential is exempt. The SDK does not assume Ktor's own CSRF plugin is installed.
Browsers and this SDK's own `AxiamClient` already echo the cookie as the header (§3).

#### `requireRole` and `requireScope` (§11.2 rule 11, contract 1.68)

`requireRole("admin")` is a **local** check of the token's **`roles` claim only** — exact,
case-sensitive — and it **fails closed**: a token with no `roles` claim, one that is not an array of
strings, or `[]`, is `403`. It never reads `scope`. `requireScope("admin")` reads only the
space-separated `scope` claim (whole entries) and is `403` when it is absent. `AxiamUser` carries
both: `roles`, `scopes`, and `rolesClaimPresent` to tell an absent claim from an empty one.

**The application must request the `roles` scope** — add `roles` to the scope it passes to
`oidcBegin` (or `scope=roles` on a client-credentials grant) — and an administrator must register
`roles` for the client. The SDK never adds it on its own. Without it every `requireRole` is a `403`.
The claim is a snapshot taken when the token was minted (stale for at most one access-token
lifetime), and role names are tenant-defined, so `requireAccess` remains the authoritative check.

#### Permission tokens in the §11 helpers (§11.2 rule 12)

Behind the bare guard (or `requireAuth`) a handler reached with an RPT must look at
`user.permissions`: getting there proves only that the token is genuine. `requireAccess(action,
resourceId)` passes an RPT only when an unexpired entry names that resource and action, then still
asks the server, whose answer is final; otherwise it is `403` with no check request.
`requireRole` and `requireScope` are always `403` for an RPT.

#### Rule 9 — sender-constrained tokens (contract 1.51, breaking fix)

`verifySession(token, presentedProofs = PresentedProofs.none())` — the entry point `AxiamUser`,
the §11 guard helpers, and the Ktor `AxiamAuthentication` plugin all reach — now checks a token's
`cnf` claim, where before it did not. This closes a real gap: a device-login token (§6.1, bound to
a client certificate via `cnf.x5t#S256`) lifted off a device and replayed as an ordinary bearer
credential used to verify successfully. It no longer does.

The default — `PresentedProofs.none()` — is the safe reading of rule 9's own first row: an
**unbound** token (`cnf` absent, which is every token before §6.1 existed, and every token a
non-mTLS deployment will ever mint) verifies exactly as before. A **bound** token now verifies
only when the caller supplies what it proved on *this* connection:

```kotlin
import io.axiam.sdk.internal.PresentedProofs

// A caller with genuine mTLS evidence for this request — e.g. an Armeria/
// Netty handler that terminates the client's TLS connection itself:
val proofs = PresentedProofs.certificate(peerCertificateThumbprintS256)
val user = client.verifySession(token, proofs)
```

This SDK ships no HTTP server framework of its own, so nothing in it has today's evidence to
thread through automatically — **including the Ktor `AxiamAuthentication` plugin**, which still
calls the zero-argument `verifySession(token)` and therefore refuses **every** sender-constrained
token behind it: a device-login token (`cnf.x5t#S256`, §6.1) presented to a Ktor route is refused
exactly as a DPoP-bound one (`cnf.jkt`, RFC 9449) would be, neither silently accepted. Wiring real
peer-certificate or DPoP-proof evidence out of a specific underlying Ktor engine (Netty, CIO and
Jetty each expose it differently, if at all) is a separate integration this SDK does not attempt
to guess at. An integrator with that evidence supplies it exactly as above, directly to
`verifySession`.

### The session-revocation feed (§10.4, contract 1.44, opt-in)

§10.2 records the gap this narrows: local verification proves a token was issued and has not
expired, never that the session behind it still exists. A logout or a role removal does not reach
a token already in a caller's hands until it expires — up to fifteen minutes. The documented
answer has been "route the decision through gRPC introspection instead", which is correct and
costs a round trip **per request**.

A deployment can publish `GET /oauth2/revocations`: the hashed ids of the sessions revoked within
the last access-token lifetime. Attach a poller and `verifySession` rejects a revoked session
within **one poll interval** instead, for one cacheable fetch per interval:

```kotlin
val guardClient = AxiamClient.builder(baseUrl, tenantId)
    .revocationFeed()            // on the client's own HTTP stack, custom CA included
    .build()
```

**It is not a control, and every property follows from that.** It is unset by default, and left
unset the client is exactly the one it was. It is fetched in the background, one request at a
time with a 5 s deadline; only the checks before the first answer wait for it. The held set ages out
after the document's `ttl`. A feed that is *down* is not retried on every request either, because the
interval is measured from the last *attempt*; three failures in a row are logged once. And it **never fails closed**: an unreachable feed, a non-`200`, a body
that does not parse, or an `alg` this build does not know all behave exactly as no feed at all —
and specifically not as an empty list, which would assert that nothing has been revoked and is a
guard silently honouring no revocations while appearing to honour them. Every rule above runs
first and still decides; the feed can only ever turn an accept into a reject, and the `AuthError`
it throws names the session rather than the credential — "the session is gone" is not "this token
was never valid".

A token with no `sid` — a client-credentials token, an RPT, a token exchange — is never matched
against it, and asks the feed no question at all. There is no session behind one, and hashing
`jti` instead would match nothing while looking like it worked.

`RevocationFeed.DEFAULT_POLL_INTERVAL_SECONDS` is 30 and `MIN_POLL_INTERVAL_SECONDS` clamps
anything shorter to 15; the cached set is bounded at `MAX_ENTRIES`, and a document larger than the
bound is treated as unusable rather than truncated — a truncated set is a guard that admits some
revoked sessions and reports none. A `RevocationFeed` is thread-safe: share one across the guards
that should poll once between them rather than once each.

## OIDC / SSO relying-party helpers (§12)

Thirteen canonical operations (CONTRACT.md §12) let this SDK offer "Login with AXIAM"
(authorization-code + PKCE), service-account machine-to-machine login, token
introspection/revocation, the upstream-IdP federation pair, and — as of **contract 1.38** — the
public "Sign in with X" buttons — all as `suspend` functions directly on `AxiamClient` (no
separate client type, no `*Async` twins):

| Operation | Wire call | Notes |
| --- | --- | --- |
| `oidcDiscover()` | `GET /.well-known/openid-configuration` | Cached ≥5 min, single-flight, per-client-instance |
| `oidcBegin(params)` | *(none — pure local computation)* | **Not `suspend`**: no network I/O (§12.1). Builds `state`/`nonce`/PKCE `codeVerifier` |
| `oidcExchange(params)` | `POST /oauth2/token` (`authorization_code`) | Validates the `id_token` in full (§12.4) before returning |
| `oidcRefresh(params)` | `POST /oauth2/token` (`refresh_token`) | Own single-flight guard (§9); distinct from `refresh()` |
| `loginClientCredentials(params?)` | `POST /oauth2/token` (`client_credentials`) | No `openid` scope, no `id_token` |
| `introspect(params)` | `POST /oauth2/introspect` | Requires confidential-client credentials |
| `revoke(params)` | `POST /oauth2/revoke` | Public and confidential clients. Idempotent: any `200` (including for an unknown token) is success |
| `ssoStart(params)` | `POST /api/v1/auth/federation/oidc/start` | Upstream-IdP SSO step 1 — no JWT required |
| `ssoComplete(params)` | `POST /api/v1/auth/federation/oidc/callback` | Step 2 — session arrives as `Set-Cookie` via the §4 cookie jar |
| `ssoProviders(params?)` | `GET /api/v1/auth/federation/providers` | Which "Sign in with X" buttons to render. Identifiers go in the **query string**, not a body. An **empty list is a success** — see below |
| `ssoStartOauth2(params)` | `POST /api/v1/auth/federation/oauth2/start` | Step 1 through a **plain-OAuth2** upstream (GitHub, Facebook, `generic_oauth2`). PKCE is mandatory here and is generated and held **server-side** |
| `ssoCompleteOauth2(params)` | `POST /api/v1/auth/federation/oauth2/callback` | Step 2 of the OAuth2 variant; same `Set-Cookie` session as `ssoComplete` |
| `ssoCompleteHandoff(params)` | `POST /api/v1/auth/federation/handoff` | Redeems the single-use `axiam_handoff` code the SAML and Apple flows deliver. Valid 60 s, redeemable **once**; a `401` is terminal and is **never retried** |

### The four public login-provider operations, and their rules (contract 1.38)

**An empty provider list is a success** (§12.1 note 9). An unknown organization, a known one with
nothing configured, and a request naming no workspace at all *all* answer `200` with an empty
array. `ssoProviders` returns every one of them as an ordinary result and never throws: the
endpoint is deliberately shaped so it cannot be used to enumerate organization or tenant slugs, and
telling the three apart client-side would rebuild that oracle. For the same reason `ssoProviders`
is the one federation operation that does **not** throw client-side when no workspace resolves — it
sends the request. You learn you named the workspace wrongly at the start operations, where every
failure is a uniform `401`.

**`protocol` selects which start operation to call** (§12.1 note 10) — never `providerKind`, which
is branding:

| `provider.protocol` | call |
| --- | --- |
| `PROTOCOL_OIDC_CONNECT` | `ssoStart` |
| `PROTOCOL_OAUTH2` | `ssoStartOauth2` |
| `PROTOCOL_SAML` | the SAML login endpoint — not a §12 vocabulary operation |

The server refuses a mismatch with `400` rather than accepting it silently, so a client that assumes
OIDC fails on every GitHub button. An `OAuth2` provider also issues **no ID token**: the server
authenticates by calling a configured userinfo endpoint, so there is no signature, no `nonce` and no
`aud`. A UI rendering these buttons should make that distinction visible rather than presenting the
two as equivalent.

**`FederationProvider` is modelled faithfully** — `id`, `providerKind`, `displayName`, `protocol`,
`hasBundledMark`, `inherited`, and the nullable `buttonIcon` (a `data:` URL, `null` for most
providers). Inheritance from the organization is resolved **server-side** (§12.1 note 13): pass back
the workspace and the `id` `ssoProviders` gave you, and compute nothing locally. `inherited` is
reported so an admin surface can show that a provider is not the tenant's to edit.

**A `400` from a start call is a configuration refusal** (§12.1 rule 12a). On the SAML and Apple
flows the identity provider never validates the SPA `redirectUri`, so the server confines it to its
own issuer origin plus `AXIAM__AUTH__SSO_SPA_ORIGINS`. That refusal surfaces as **`NetworkError`** —
§2's `400` row, the taxonomy's configuration/programming-error member, as distinct from the
`AuthError` a `401` gets — and is not retried, because the same origin will be refused again. Never
build a `redirectUri` out of anything the identity provider supplied.

```kotlin
val providers = client.ssoProviders().providers
// An empty list is normal: render a password form, not an error.
for (provider in providers) {
    when (provider.protocol) {
        PROTOCOL_OIDC_CONNECT -> client.ssoStart(SsoStartParams(provider.id, redirectUri))
        PROTOCOL_OAUTH2 -> client.ssoStartOauth2(SsoStartOauth2Params(provider.id, redirectUri))
        else -> { /* Saml: use the SAML login endpoint */ }
    }
}

// SAML / Apple come back through a handoff code on your own callback route.
val code = call.request.queryParameters[HANDOFF_QUERY_PARAM]!!
val session = client.ssoCompleteHandoff(SsoCompleteHandoffParams(code)) // once, never retried
```

Configure the relying party's `client_id`/`client_secret` **at construction time** (needed by
`oidcExchange`'s §12.4 rule 4 audience check, so it can never disagree with a per-call value):

```kotlin
val client = AxiamClient.builder(baseUrl, tenantId = "22222222-2222-2222-2222-222222222222")
    .oidcClientId("my-app")
    .oidcClientSecret("secret")   // omit for a public client
    .build()
```

### Native sign-in with a provider ID token (§37)

For an Android or JVM-desktop app holding the ID token that Google, Apple or Facebook Limited Login's
native SDK produced. One `POST /oauth2/token` with
`grant_type=urn:axiam:params:oauth:grant-type:provider-id-token`; a public client (no secret) is the
normal caller.

```kotlin
val nonce = client.nativeNonce()                    // pure local computation, nothing is stored
val providerIdToken = googleSdk.signIn(nonce = nonce.hashed)   // give the provider the HASH

val tokens = client.loginWithProviderIdToken(
    ProviderIdTokenLoginParams(
        provider = "corp-google",                   // a provider UUID or its slug, not "google"
        idToken = Sensitive.of(providerIdToken),
        nonce = nonce.raw,                          // the RAW value, sent byte for byte
        scopes = listOf("openid"),                  // omit for no scopes (and no ID token)
    ),
)
```

- `provider` is a UUID or the operator's `provider_slug`; a kind name is not accepted unless it is also the slug.
- The call is **never retried**, by the SDK or a wrapper: the provider token is single-use across the
  deployment. `invalid_grant` is one generic answer (`OAuthProtocolError`) that is surfaced as received and
  never refined; recover with a **fresh** provider token and a **fresh** `nativeNonce()`.
- No scope is added: without `openid` the response has no ID token. With it, the ID token is validated
  under §12.4 against the raw nonce.
- Neither the provider ID token nor the raw nonce is logged or kept; hold the raw nonce only for the
  length of the attempt. The result is not adopted as the client's own credential.

### Choosing the provider (`idpHint`, §12.1, §26.2 rule 8)

```kotlin
val request = client.oidcBegin(OidcBeginParams(config, redirectUri, idpHint = "corp-okta"))
// ...authorization URL carries axiam_idp_hint=corp-okta, once.

val pushed = client.oidcPar(OidcParParams(request, redirectUri, idpHint = "corp-okta"))
// ...the hint is in the pushed body; the redirect URL stays client_id + request_uri.
```

The value is a provider UUID, slug or branded kind name, passed on untouched (only an empty value or one over
256 bytes is refused, with a `ValidationError`). The server ignores a hint it cannot resolve. There is no
`kc_idp_hint`.

For a client registered `honour`, a request with `prompt=login`, `consent` or `select_account`, or with
`max_age=0`, is completed only in the browser that started it and after the interaction took place;
otherwise the callback gets `login_required`. Do not repeat it automatically, and never add
`axiam_login_hop` or `axiam_consent_hop`: those are the server's own parameters.

### The caller owns all login state (§12.3 rule 1)

`oidcBegin` and `oidcExchange` are **stateless**: the SDK stores no copy of `state`, `nonce`, or
`codeVerifier` anywhere. Persist the three values returned by `oidcBegin` in your own session
between the login redirect and the callback, and pass `nonce`/`codeVerifier` back into
`oidcExchange` explicitly:

```kotlin
val configuration = client.oidcDiscover()
val request = client.oidcBegin(
    OidcBeginParams(configuration = configuration, redirectUri = redirectUri, scope = "openid profile"),
)
// …persist request.state / request.nonce / request.codeVerifier, then redirect the browser…
res.redirect(request.url)

// …on the callback, having checked the returned `state` matches…
val tokens = client.oidcExchange(
    OidcExchangeParams(
        code = code,
        codeVerifier = request.codeVerifier,
        redirectUri = redirectUri,
        nonce = request.nonce,
    ),
)
println(tokens.idClaims?.sub)   // the validated ID-token subject (§12.4)
```

`OidcStateStore` / `MemoryOidcStateStore` (`io.axiam.sdk.oidc`) are an **optional** reference
implementation of that same pattern (10-minute TTL, single-use `consume`) for a redirect flow
split across two separate HTTP requests — the Ktor glue below uses one internally.

### Ktor "Login with AXIAM" glue

```kotlin
import io.axiam.sdk.ktor.axiamOidcLogin

routing {
    axiamOidcLogin(
        client = axiamClient,
        redirectUri = "https://app.example.com/auth/callback",
        onSuccess = { tokens, entry -> /* establish YOUR OWN session here */ },
    )
}
```

Installs a `GET /login` (redirect to the IdP) and a `GET /callback` (exchanges the code) pair,
using an in-memory `OidcStateStore` by default.

**The tenant of the code exchange (§12.8 rule 5).** The exchange carries a tenant UUID: the
`tenantId` argument, else the client's tenant when it was built with a UUID, else the one an earlier
login on that client resolved. With a tenant slug and none of the others, both routes answer
`500 configuration_error` and nobody is sent to sign in.

**Browser binding (§12.8, contract 1.68; login CSRF).** The login route sets a random
`__Host-axiam_oidc_bind` cookie (`HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=600`) and stores its
SHA-256 on the entry (`OidcStateEntry.bindingDigest`). The callback consumes the entry first, then
answers the same `401` it gives an unknown state — no code exchange, no `onSuccess` — unless the
request carries a matching cookie; it clears the cookie on every response. On a plain-HTTP loopback
`redirectUri` (`localhost`, `127.0.0.1`, `[::1]`) the name is `axiam_oidc_bind` without `Secure`, there
only. A custom `OidcStateStore` must persist and return `bindingDigest` unchanged.
**`return_to`** is followed only as a same-origin relative path (a single leading `/`, no `//`, `/\`,
backslash or control character), checked when stored and again before redirecting; `allowReturnTo` may
widen it (e.g. an allowlist) and `successRedirect` still wins. Pass `onSuccessWithCall = { tokens, entry, call -> … }`
to create the application session on the request that completed the sign-in (`onSuccess` is unchanged). Kept `compileOnly`-safe exactly like
`AxiamAuthentication` — the core §12 operations above compile and run with Ktor absent from a
consumer's classpath; only importing `io.axiam.sdk.ktor.*` requires adding `ktor-server-core`.

### Error taxonomy additions (§12.3 rule 3)

An RFC 6749 `OAuth2ErrorResponse` body (e.g. `invalid_grant`) surfaces as `OAuthProtocolError`
— a **subclass of `AuthError`**, so existing `catch (e: AuthError)` handling keeps matching it —
exposing `error`/`errorDescription` with `message` exactly `"<error>: <error_description>"`. A
§12.4 ID-token validation failure raises a plain `AuthError` whose `reason` carries one of the
seven stable codes: `invalid_alg`, `unknown_kid`, `invalid_signature`, `invalid_issuer`,
`invalid_audience`, `token_expired`, `nonce_mismatch`.

The five §12.5 secret fields — `accessToken`, `refreshToken`, `idToken`, `oidcClientSecret`, and
`AuthorizationRequest.codeVerifier` — are `Sensitive<String>`, exactly like every other token
material in this SDK (§7); `state` and `nonce` are not secrets and are plain strings.

See [`examples/oidc-login/OidcLoginExample.kt`](examples/oidc-login/OidcLoginExample.kt) for a
complete, framework-free walk-through of the original nine operations.

## UMA 2.0 — protecting resources whose owner isn't the caller (§20)

For a resource server holding data that belongs to *users*: instead of answering an
unauthorized request with a bare 403, tell the caller where to go and get authority.

Registration and the ticket grant are suspending methods on `AxiamClient`
(`umaRegisterResource` / `umaReadResource` / `umaUpdateResource` / `umaDeleteResource` /
`umaListResources`, `umaRequestTicket`, `umaExchangeTicket`). Every Protection API call takes
the **PAT** as an explicit first argument — a client-credentials token carrying
`uma_protection` (§20.2 rule 1) rather than the client's ambient session, because that session
is usually a *user* session and a minted ticket binds to a `client_id`.

The registered id **is** the AXIAM resource id, so UMA scopes are AXIAM actions: the same
grants — deny rules included — govern an RPT-carrying request and an ordinary one.

### Emitting the challenge from the §11 guard

Configure a `UmaChallenger` on the plugin and a `requireAccess` denial carries the ticket with
it:

A resource server that challenges has to accept what it sends callers to fetch, so its client is
built with `expectedAudience("axiam:user")` (an RPT's audience) **and**
`acceptPermissionTokens()`:

```kotlin
install(AxiamAuthentication) {
    client = axiam
    umaChallenge = UmaChallenger("invoices", configuration.issuer, pat, axiam)
}
// A denied requireAccess(...) now answers 403 with
//   WWW-Authenticate: UMA realm="invoices", as_uri="…", ticket="…"
```

Opt-in, deliberately: minting on every denial by default would put a Protection API call — and
a live credential — behind every unauthorized request, which is a denial-of-service amplifier
pointed at your own authorization server. And a minting failure still denies plainly, never a
503 and never an allow. The requested scope is the AXIAM **action**, so the ticket asks for
exactly the authority just refused.

### Consuming it

`umaParseChallenge(header)` parses and *stops there*. It does not exchange the ticket, because
the `as_uri` it names was chosen by the server that just refused you; auto-redeeming would send
the requesting party's token wherever a 403 pointed. The trust decision is the caller's:

```kotlin
val challenge = umaParseChallenge(response.headers["WWW-Authenticate"] ?: "")
val ticket = challenge?.ticket
if (ticket != null && trustworthy(challenge.asUri)) {
    val rpt = client.umaExchangeTicket(UmaExchangeTicketParams(ticket, userToken))
}
```

`umaExchangeTicket` sends **one** request and never retries — the documented exception to the
§16 retry policy, because a ticket is consumed before the request is evaluated, so a retry
cannot succeed and under concurrency is exactly the double redemption to avoid. On failure,
obtain a *new* ticket.

Both halves run in [`examples/uma-resource-server`](examples/uma-resource-server) and
[`examples/uma-client`](examples/uma-client).

## Device authorization grant (§14)

RFC 8628 — signing in a device that cannot show a browser: a TV, a CLI, a headless commissioning
tool.

```kotlin
val tokens = client.deviceLogin(
    DeviceLoginParams(
        onUserCode = { authorization ->
            // Called BEFORE the first poll, and awaited — a device rendering a QR code may
            // need a paint first. Display it however the device can; the SDK never prints it.
            println("visit ${authorization.verificationUri} and enter ${authorization.userCode}")
        },
    ),
)
```

`deviceAuthorize` and `devicePoll` are also public, for an application driving its own loop. The
polling rules are where implementations go wrong:

- **`slow_down` raises the interval permanently.** An SDK that backs off for one round and returns
  to the original interval will be told to slow down again, forever.
- **`access_denied` and `expired_token` stay distinct.** A human said no, versus nobody answered —
  the only information the device can act on.
- **Polling stops at `expiresIn`**, even if the server has not yet said `expired_token`.
- **A `5xx` mid-poll is not terminal.** A server restart must not lose a grant the user has already
  approved.
- **A `429 rate_limit_exceeded` is waited out (§14.2 rule 9, contract 1.64).** `deviceLogin` waits
  the `Retry-After` as a minimum (never below the interval, capped at the `expiresIn` deadline),
  counts the wait as one interval, does **not** raise the interval for it, and polls again. Only the
  `400 slow_down` raises it. A hand-rolled loop over `devicePoll` sees the `429` as an
  `OAuthProtocolError` with `error == "rate_limit_exceeded"` and decides for itself.

`deviceCode` is `Sensitive`; `userCode` deliberately is not — it exists to be read aloud, and
wrapping it would defeat the one thing it is for. The inter-poll wait is `delay`, so cancelling the
calling coroutine cancels the login promptly rather than after the current interval.

**The grant authenticates its client (§14.1, contract 1.62).** Both endpoints authenticate the client
by the method it is registered for, as the token endpoint does, and this SDK sends the credential it
was **configured** with at **both** `deviceAuthorize` and every `devicePoll` — and only that one; it
never borrows a secret from elsewhere and never invents one:

| The client was built with | `deviceAuthorize` and each `devicePoll` send |
|---|---|
| `oidcClientSecret(...)` | `client_id` and `client_secret`, **in the form body** — never `Authorization: Basic`, even for a client registered `client_secret_basic` (§12.1 rule 3 stands; the server accepts either form) |
| `clientCertificate(...)` (§6.1), no secret | `client_id` and the certificate on the connection (the `mtls_endpoint_aliases` host when the server publishes one) |
| neither (a **public** client — the usual device) | `client_id` alone. The server refuses a public client that sends a credential, and this SDK refuses nothing client-side |

No session credential rides on either request: no `Authorization` header and no cookie, even from a
client that is also signed in. `devicePoll` sends `client_id` on **every** poll (a poll without one
is `400 invalid_request`). A `401` with `{"error":"invalid_client"}` from either operation — an
unknown client, a failed or missing credential, a credential sent by a public client, a client that
no longer holds the grant — is an `OAuthProtocolError` with that `error`: terminal, sent once, never
refreshed (§14.2 rule 5). At `deviceAuthorize` a client that does not hold the grant is `400
unauthorized_client`.

**Not driven by this SDK:** a client registered for `private_key_jwt` (§21.8 is optional and there
is no client-assertion role here, so `client_assertion` is never sent) and a client registered for
DPoP-bound tokens (§14.2 rule 8): this SDK verifies DPoP proofs and does not generate them, so such
a client's poll is refused `401 invalid_client`, which surfaces as above. A client registered for
mTLS-bound tokens works: the certificate accompanies each poll.

A device or CIBA poll belongs to the session in effect when it started (or to none): a sign-in,
`logout()` or `close()` on the same client abandons it with `AuthError`.

Per §14.3 rule 4, `deviceLogin` **returns** the token set; this SDK does not adopt it, matching its
`loginClientCredentials` posture. See
[`examples/device-login/DeviceLoginExample.kt`](examples/device-login/DeviceLoginExample.kt).

## Token exchange (§15)

RFC 8693 — a service holding a user's token exchanging it for a *narrower* one before calling the
next service.

```kotlin
val exchanged = client.tokenExchange(
    TokenExchangeParams(
        subjectToken = Sensitive.of(userToken),
        subjectTokenType = ACCESS_TOKEN_TYPE, // required (§15.1)
        scopes = listOf("orders:read"),
        audience = "orders-service",
    ),
)
```

Most of what this method does is refuse to be helpful:

- **No default `actorToken`.** Leaving it `null` asks for *impersonation*; the SDK will not quietly
  substitute the client's own session token and turn that into a delegation. For a **delegation**
  you pass the actor token yourself, and the server accepts only one **issued to the exchanging
  client** (§15.2 rule 9, contract 1.60) — the usual one is the same client's own
  `client_credentials` token, whose `sub` (and so the issued token's `act.sub`) is its `client_id`:

  ```kotlin
  val actor = client.loginClientCredentials()          // this client's client_credentials grant
  val delegated = client.tokenExchange(
      TokenExchangeParams(
          subjectToken = Sensitive.of(userToken),
          subjectTokenType = ACCESS_TOKEN_TYPE,
          actorToken = actor.accessToken,              // issued to THIS client
          scopes = listOf("orders:read"),
          audience = "orders-service",
      ),
  )
  ```

  An actor token issued to another client, a console sign-in or a service account is answered
  `400 invalid_request` (`actor_token was not issued to the exchanging client`); the SDK surfaces it
  unchanged — one request, no retry, never rewritten into an impersonation.
- **No auto-narrowing after `invalid_scope`.** The server refuses rather than silently narrowing
  precisely so the caller finds out here.
- **`clientIp` is a statement, not evidence** (§15.2 rule 11). Optional: the end user's address as your
  backend saw it, one IPv4 or IPv6 address without a port. The server records it, marked as
  unverified, in its audit and reactor events; no decision uses it. The SDK sends it as given and never
  takes it from a request header by itself. A malformed one is `invalid_request`. AXIAM before 1.8.0
  ignores it.
- **No refresh token, ever** — `ExchangedToken` has no such property. Re-run the exchange.
- **No adoption.** A MUST NOT, where `loginClientCredentials` adoption is a MAY.

See [`examples/token-exchange/TokenExchangeExample.kt`](examples/token-exchange/TokenExchangeExample.kt).

### External-IdP subject tokens (§15.7)

The same method exchanges a token minted by a **trusted external IdP** — a partner's Entra, Okta
or Keycloak — for an AXIAM token scoped to what the resolved AXIAM user may actually do. There is
no separate operation:

```kotlin
val exchanged = client.tokenExchange(
    TokenExchangeParams(
        subjectToken = Sensitive.of(partnerToken),
        subjectTokenType = JWT_TOKEN_TYPE, // required; named, never guessed
        scopes = listOf("read:orders"),
        audience = "https://orders.internal",
    ),
)
```

- **`subjectTokenType` is yours to state, and is required** (§15.1). The SDK never decodes the
  subject token to pick it, and never overrides what you named. It is non-null with no default —
  omitting it does not compile, because a default would be the SDK choosing for you.
- **No actor token.** Delegation across a trust boundary is unsupported in v1; sending one is
  `invalid_request`, which the SDK will not work around by dropping it and re-sending.
- **One refusal is distinguishable.** `invalid_grant` whose `errorDescription` is `the subject
  token's issuer is not configured for token exchange` means *fix the AXIAM trust configuration*.
  Every other `invalid_grant` means *fix your token*, and is deliberately generic.
- **Forward the result as-is.** It carries an `ext_exchange` claim naming the partner issuer; never
  strip it, and never read it as an authorization input. It also cannot be exchanged again —
  exchanges do not compose.

The operator guide is `docs/api/federated-token-exchange.md`.

## Logout — RP-initiated and back-channel (§12.7)

`logoutUrl` builds the redirect; `verifyLogoutToken` validates a token the OP **pushed** to your
back-channel endpoint.

```kotlin
val url = client.logoutUrl(LogoutUrlParams(idToken = Sensitive.of(storedIdToken)))

// …and at your registered backchannel_logout_uri:
val verified = client.verifyLogoutToken(logoutToken)
verified.sid?.let { endSession(it) }   // that session ONLY
```

The verifier is where the security weight sits — the input arrives unsolicited and instructs you to
terminate a session. It checks the signature (same JWKS path and same algorithm and `kid` discipline as
§12.4), `iss`, `aud`, that `events` carries the back-channel-logout key (**the only thing separating
a logout token from an ID token**), that `nonce` is *absent* (its presence is how an ID token gets
replayed as one), that something is named, and freshness.

It returns `sid`/`sub`/`jti` rather than a bare `Boolean`: you have to know *which* session to end.
**Dedup on `jti` yourself** — delivery is at-least-once, so a valid token legitimately arrives twice;
the SDK has no durable store and an in-memory guard would silently drop a real second logout after a
restart.

The URL's query holds the ID token: redirect to it, do not log it. Without a valid `id_token_hint`
for the browser's current session, AXIAM (1.9.0) asks the person "Do you want to sign out?". They
may stay signed in, so your `post_logout_redirect_uri` is not certain to be called.

See [`examples/logout/LogoutExample.kt`](examples/logout/LogoutExample.kt).

## Decision reason codes (§11 rule 9)

`AccessResult.reasonCode` distinguishes `no_grant` ("ask an admin for access") from
`denied_by_rule` ("an admin has already decided") — opposite instructions to the person on the other
end, which is why the contract forbids collapsing them into a bare `false`. `ReasonCode` holds the
three defined values as constants rather than an enum, so an unrecognised code is surfaced verbatim
and never changes `allowed`; `null` means the server did not send one.

## MCP resource-server helpers (`io.axiam.sdk.mcp`, §28, opt-in)

The resource-server half of the Model Context Protocol authorization handshake: publish the
RFC 9728 protected-resource metadata document that tells an MCP client which authorization server
guards this resource, and answer its first, credential-less request with a `WWW-Authenticate`
challenge that names the document. AXIAM is the authorization server and implements none of
this — an MCP server built with this SDK is the resource server, and `io.axiam.sdk.mcp` plus the
`AxiamAuthentication` plugin option below are the whole of its REST-surface side. Nothing here
performs network I/O: the document and the challenge are pure local computation, and neither is
ever consulted when deciding whether a request is authorized — that stays §10.1's and §11's
decision, unchanged.

**Off by default, and additive when off.** With `AxiamAuthConfig.resourceMetadataUrl` unset, the
Ktor plugin and the §11 helpers behave byte-for-byte as they always have — no header, no status
change, no exempted path.

```kotlin
import io.axiam.sdk.mcp.Mcp

val metadata = Mcp.protectedResourceMetadata(
    resource = "https://mcp.example.com/mcp",
    authorizationServers = listOf("https://axiam.example.com"),
    scopesSupported = listOf("mcp:read", "mcp:tools"),
)

metadata.metadataPath // "/.well-known/oauth-protected-resource/mcp"
metadata.metadataUrl  // "https://mcp.example.com/.well-known/oauth-protected-resource/mcp"
```

Validation happens at construction and it refuses rather than repairs — a `resource` with a query
or fragment, an `http` scheme off loopback, a duplicate authorization server or scope, all throw
`ValidationError` (CONTRACT.md §2's existing taxonomy; §28 adds no new type) before any route
exists. `bearerChallenge`'s `error` parameter is a `BearerChallengeError` enum of exactly RFC
6750 §3.1's three codes, so an invalid one — `invalid_grant`, say — is unrepresentable rather than
a runtime refusal.

**Wiring it into Ktor** touches the same two collaborators every other §10/§11 route already uses:

```kotlin
import io.axiam.sdk.ktor.*

val guardClient = AxiamClient.builder(baseUrl, tenantId)
    .expectedAudience(metadata.document.resource)   // §28.5 rule 2: mandatory once resourceMetadataUrl is set
    .build()

install(AxiamAuthentication) {
    client = guardClient
    resourceMetadataUrl = metadata.metadataUrl
}

routing {
    serveProtectedResourceMetadata(metadata, metadata.metadataUrl, guardClient.expectedAudience())
    get("/documents/{id}") {
        val user = call.requireAccess("documents:read", call.parameters["id"]!!, scope = "mcp:tools") ?: return@get
        call.respondText("hello ${user.userId}")
    }
}
```

- **`AxiamAuthentication`** validates the §28 configuration once, at install time — refusing if
  `resourceMetadataUrl` is set without exactly one `client.expectedAudience()`, or together with
  `acceptAnyTenantAudience()` — and from then on every 401 it
  emits (a missing credential, or a presented-and-rejected one, including a wrong `aud`) carries the
  matching challenge. It also exempts the one `GET`/`HEAD` of the metadata document's own path from
  its credential check, so `serveProtectedResourceMetadata` can answer it unauthenticated regardless
  of registration order.
- **`requireAuth`/`requireAccess`** carry the same challenge on their own 401s, and `requireAccess`
  additionally emits `insufficient_scope` on a 403 — but *only* when the route named a `scope` and
  the decision's `reasonCode` is `ReasonCode.NO_GRANT`; a `denied_by_rule` denial, an absent/unknown
  reason code, `requireRole`, and a `requireAccess` call with no `scope` argument all stay
  header-free. Where a `UmaChallenger` (§20.3) is also configured and mints a ticket, that ticket
  wins — a working ticket beats a hint pointing at a document to go discover one from.
- **`serveProtectedResourceMetadata`** is the `Route` extension registering the one `GET` route at
  the derived (never chosen) path, `200`, unauthenticated, identical for every caller, with
  `Cache-Control: public, max-age=3600` and `Access-Control-Allow-Origin: *`. Passing it the paired
  guard's `resourceMetadataUrl`/`expectedAudience`, as above, applies §28.5 rule 3's cross-check at
  registration time; omit both where the guard lives in a different process.

**Spring Boot reuses the Java SDK — no parallel Kotlin implementation.** `io.axiam.sdk.mcp.Mcp`
(the framework-independent document/challenge builder), `AxiamAuthenticationFilter`,
`AxiamMcpAuthenticationEntryPoint`, `AxiamAuthorizationInterceptor` and
`AxiamProtectedResourceMetadataController` all already carry §28 support in
`io.github.ilpanich:axiam-sdk` (the Java SDK's Spring MVC surface, which this SDK's own README
already points Spring Boot users at for §10/§11). A Kotlin Spring Boot application configures §28
exactly as a Java one does — see that SDK's README for the full three-collaborator wiring — with
nothing Kotlin-specific to add or divergent to learn. This SDK's own contribution is REST-surface
only: the Ktor plugin, the route, and `io.axiam.sdk.mcp.Mcp` itself, which the Java collaborators do
**not** depend on (they use the Java SDK's own `io.axiam.sdk.mcp.Mcp`, a separate class in a
separate artifact of the same name and shape).

**gRPC and AMQP are out of scope for this SDK**, per this README's [Scope of this SDK
(v1)](#scope-of-this-sdk-v1) section — §28.5 rule 8 makes attaching the challenge to a gRPC
`UNAUTHENTICATED` trailer optional (MAY) for an SDK whose guard covers gRPC, and forbids an AMQP
equivalent outright ("there is no client waiting on a response to re-authorize with"). Kotlin
implements neither transport's inbound guard, so neither clause applies here.

## Webhook signature verification (§13)

AXIAM signs every delivery:
`X-Axiam-Signature: t=<unix_seconds>,v1=<hex>,v2=<hex>`, where
`v1 = HMAC-SHA256(secret, "<t>.<raw_body>")` and
`v2 = HMAC-SHA-512(secret, "axiam-webhook-v2\n<t>\n<X-Axiam-Delivery>\n<X-Axiam-Event>\n<raw_body>")`.
`v2` covers the delivery id and the event type; `v1` covers neither. After a secret change the server
signs with the new and the previous secret until the grace window ends.

Pass the `X-Axiam-Delivery` and `X-Axiam-Event` headers. When your server is AXIAM 1.8.0 or later,
switch on `requireV2`: without it, somebody who captured a delivery can strip the new signature and
replay the body for up to five minutes under another delivery id.

A `v1` or `v2` value that is not hex of its length does not match, but it is present: with both headers
given, a delivery whose only `v2` is malformed is refused even beside a good `v1`.

`io.axiam.sdk.webhook.AxiamWebhooks.verify(...)` checks the freshness window (default 300 s, both
directions) and compares in constant time. It returns a sealed `WebhookVerifyResult` —
`Success(WebhookEvent)` or `Failure(WebhookVerifyError)` — never throws on a bad signature, and never
surfaces the expected MAC or the secret. An **empty secret** is refused as `SignatureMismatch`.

**Pass the exact raw request body bytes.** Re-serializing a parsed JSON object changes key order
and/or whitespace and breaks the MAC.

```kotlin
import io.axiam.sdk.Sensitive
import io.axiam.sdk.webhook.AxiamWebhooks
import io.axiam.sdk.webhook.SignatureVersion
import io.axiam.sdk.webhook.WebhookVerifyResult

// Ktor example: rawBody is the untouched ByteArray this route received.
suspend fun handleWebhook(call: ApplicationCall, rawBody: ByteArray) {
    val webhookSecret = Sensitive.of(System.getenv("AXIAM_WEBHOOK_SECRET"))
    val result = AxiamWebhooks.verify(
        secret = webhookSecret,
        signatureHeader = call.request.headers["X-Axiam-Signature"].orEmpty(),
        body = rawBody,
        deliveryHeader = call.request.headers["X-Axiam-Delivery"],
        eventHeader = call.request.headers["X-Axiam-Event"],
        requireV2 = true, // AXIAM 1.9.0 or later
    )
    when (result) {
        is WebhookVerifyResult.Success -> {
            val event = result.event
            // Deduplicate on (this webhook, deliveryId), from a v2 result only.
            val key = event.deliveryId
                ?.takeIf { event.signatureVersion == SignatureVersion.V2 }
                ?.let { "orders-webhook:$it" }
            if (key == null) {
                handle(event)
                return call.respond(HttpStatusCode.OK)
            }
            // One atomic step: set if absent, with a lease that is longer than the work takes and
            // shorter than the retry time that remains.
            when (seen.claim(key, Duration.ofMinutes(1))) {
                Claim.DONE -> return call.respond(HttpStatusCode.OK)
                Claim.IN_PROGRESS -> return call.respond(HttpStatusCode.ServiceUnavailable) // AXIAM retries
                Claim.CLAIMED -> Unit
            }
            try {
                handle(event)
            } catch (e: Exception) {
                seen.release(key) // the retry may claim it again
                throw e
            }
            seen.done(key, Duration.ofHours(24)) // only after the work succeeded
            call.respond(HttpStatusCode.OK)
        }
        is WebhookVerifyResult.Failure -> call.respond(HttpStatusCode.Unauthorized)
    }
}
```

**Deduplication.** The SDK ships no store. The key is the webhook plus `deliveryId`, only from a
result verified with `v2`; keep it at least as long as the webhook retries and never less than
24 hours. A key that is done is answered `2xx`. One that is in progress is answered `503`, so that
AXIAM sends the delivery again: a `2xx` there loses the event if the first copy fails. A new one is
claimed in one atomic step before the work (set if absent, with a short lease, for example Redis
`SET key value NX EX 60`), marked done after the work succeeded and released when the work failed: a
separate read and write lets two concurrent deliveries both run. The lease is **shorter than the retry
time that remains**, or a crash during the work loses the event: AXIAM retries at most
`retry_policy.max_retries` times (default 5, may be 0). The `seen` store and
its `Claim` result above are your code. Never key on the signature, `t` or the body. With a
`v1` result there is no safe key (`deliveryId` is `null`). Give each webhook its own secret.

After `v1`, `eventType` is the body's `event` member; an unsigned header value is never returned.
AXIAM's user events have no such member, so expect `null` for them from a server older than AXIAM 1.8.0, and
do not read the `X-Axiam-Event` header in its place: nothing signs it. Upgrade the server first.

## Reactors — AMQP extension actors (`io.axiam.sdk.reactor`, §22)

A **reactor** is your process, subscribed to named hook events on the AXIAM AMQP bus, answering
allow / deny / mutate inside a timeout the server declared. It is AXIAM's answer to Zitadel Actions
and Keycloak SPIs, and the difference is the whole design: those load third-party code *into* the
authorization server, and this keeps it outside, reachable only through a signed reply schema the
server validates before it believes a word of it.

```kotlin
val connection = reactorConnectionFactory(
    uri = "amqps://broker.internal:5671",     // §8b: amqps only, enforced not documented
    customCaPem = File(caPath).readBytes(),   // an in-cluster broker is not publicly issued
).newConnection()

val options = ReactorServeOptions(
    transport = RabbitMqReactorTransport(connection.createChannel()),
    tenantId = tenantId,
    signingKey = Sensitive.of(subkeyBytes),   // §22.12 — a credential, never logged
    reactorId = reactorId,                    // the queue is the server's; we only consume it
    handler = ReactorHandler { event ->
        when (event.event) {
            ReactorEvents.TOKEN_PRE_ISSUE ->
                ReactorDecision.mutate(mapOf("ext.department" to "engineering"))
            ReactorEvents.LOGIN_POST_AUTH ->
                if (embargoed(event)) ReactorDecision.deny("embargoed region")
                else ReactorDecision.allow()
            else -> ReactorDecision.allow()
        }
    },
)

reactorServe(options).use { server ->
    println("serving ${server.queue}")
    Thread.currentThread().join()
}
```

### Binding handlers per event (§22.14)

The `when` above is the shape every multi-event reactor grows, and its `else` branch —
`ReactorDecision.allow()` — answers on behalf of code that never ran. That is the defect
§22.10 rule 2 forbids the *runtime* from committing, relocated into your file where the rule
does not reach it: an operator who set `fail_closed` on the registration has it defeated there.

`reactorHandlers { }` is §22.14's declarative form for Kotlin:

```kotlin
val options = ReactorServeOptions(
    transport = RabbitMqReactorTransport(connection.createChannel()),
    tenantId = tenantId,
    signingKey = Sensitive.of(subkeyBytes),
    reactorId = reactorId,
    handler = reactorHandlers {
        on(ReactorEvents.TOKEN_PRE_ISSUE) { ReactorDecision.mutate(mapOf("ext.department" to "engineering")) }
        on(ReactorEvents.LOGIN_POST_AUTH) { event -> screen(event) }
    },
)
```

- **A misspelled event is refused when you bind it** — `on(...)` accepts only §22.5 registry
  names, which is also how it refuses the three hot-path operations §22.7 excludes: they are
  in no registry row. The message names the registry, never the exclusions.
- **An unbound event abstains** — the composed handler throws
  `UnboundReactorEventException`, and `ReactorServer` publishes **nothing** for a handler
  that threw, so the registration's `failure_policy` decides (§22.8) exactly as it decides a
  timeout. Never a synthesized `allow`.
- Binding the same event twice throws rather than silently overwriting, and
  `reactorHandlerEvents { … }` feeds `ReactorEvents.defaultFailurePolicyFor` so you can see
  what an unreachable reactor costs before you go live.

A type-safe builder rather than the `@OnReactorEvent` annotation the Java SDK ships, and the
reason is worth stating: a Kotlin handler is a `suspend` function, and collecting annotated
`suspend` members needs `kotlin-reflect` on every consumer's runtime classpath to invoke
through the hidden `Continuation` parameter. A builder is Kotlin's own declarative
mechanism, costs no dependency, and — because the lambda is checked against
`suspend (ReactorEvent) -> ReactorDecision` at compile time — catches a wrong-shaped handler
earlier than reflection ever could.

It is pure sugar: what it returns is exactly the `ReactorHandler` `reactorServe` already
takes. It opens nothing, verifies nothing, signs nothing, does not filter a patch, and a
handler's own throwable reaches the runtime unchanged so nothing is published.

Register the reactor first — the queue it consumes is declared by the **server**, from a
`POST /api/v1/reactors` registration. See [`examples/reactor`](examples/reactor) for a runnable one
that enriches a token and screens a login.

The handler is a `suspend` function, so it can call the rest of this SDK — a fraud lookup, a
`checkAccess` — without a thread being blocked by hand.

### Both directions are signed

The server signs the event with the tenant's HKDF-derived AMQP subkey; this SDK signs the reply with
**the same** subkey. An unsigned or stale reply is not a weak reply — the server discards it as
though the reactor had never answered, and the registration's `failure_policy` takes over.

Everything is §8 v2 verbatim (same key derivation — `ReactorProtocol.deriveTenantKey` if you hold the
master key rather than fetching the subkey from the management API — same constant-time
HMAC-SHA256, same ±300 s window applied in **both** directions, same `key_version` floor of 2) with
**one** difference, and it is the one that costs an implementer a day if it is not stated: a reactor
body is signed with `hmac_signature` **present and set to `null`**, where §8's own two message types
omit it. `ReactorProtocol` is the only place that rule lives, and it is proven byte-for-byte against
the server-generated §22.13 vectors — including the omission rules for `reason`, `patch` and
`require_mfa` (a reply serializing `"require_mfa": false` rather than omitting it produces a
different MAC).

Before your handler runs, the runtime rejects `key_version < 2`, verifies the MAC, checks freshness
in **both** directions, and checks the nonce. A runtime that hands an unverified payload to user
code has already lost.

### Transport (§8b)

`reactorConnectionFactory(uri, customCaPem, clientCertPem, clientKeyPem)` builds the broker
connection factory, and it **enforces** §8b rather than documenting it: an `amqp://` URI is refused
rather than downgraded, hostname verification is on with no switch anywhere to turn it off, a
private CA is supported because an in-cluster broker's certificate is not publicly issued, and half
a client identity (a certificate without its key, or the mirror case) fails closed rather than
connecting without the mutual half. There is no plaintext fallback: a failed `amqps://` connection
is an error to surface, not a condition to work around.

The RabbitMQ Java client is a **`compileOnly`** dependency of this SDK, exactly as Ktor is — the
core compiles and runs without it, and a consumer who writes no reactor never carries it. Reactor
authors add `com.rabbitmq:amqp-client` themselves. `ReactorTransport` is the seam if you use a
different client: five verbs, and deliberately no `declare` or `bind` among them.

### Five events, and what each may change

| Event | Mutable fields (the complete allow-list) | Default failure policy |
|---|---|---|
| `token.pre_issue` | **`ext.` namespace only** | `fail_open` |
| `login.post_auth` | — (veto, or `require_mfa`) | `fail_closed` |
| `user.pre_create` | `username`, `email`, `metadata.` namespace | `fail_closed` |
| `user.pre_update` | `username`, `email`, `metadata.` namespace | `fail_closed` |
| `grant.pre_assign` | — (veto only) | `fail_closed` |

An entry ending in `.` is a namespace prefix and needs at least one character after the dot:
`ext.department` and `ext.a.b.c` are in, and `ext.`, `ext`, `extra`, `external_id` and
`evil.ext.department` are not. No standard claim is reachable from `token.pre_issue`, because none
of them begins with `ext.` — a **correctly signed** reply setting `sub` is refused exactly as a
forged one is.

A registration naming no `failure_policy` inherits the **strictest** default among its events, in
either array order (`ReactorEvents.defaultFailurePolicyFor`). A reactor registered for both
`token.pre_issue` and `login.post_auth` can veto a login, so it gets `fail_closed`.

### `authz.check` is not hookable, and never will be

`authz.check`, `authz.check_batch` and `token.introspect` are **absent** from
`ReactorEvents.REGISTRY` and from every constant this SDK exposes — asserted by a test against the
list, not documented by a comment. The reason is arithmetic, not policy: a reactor round trip is
milliseconds and the check path's budget is microseconds. Hooking it would not produce a slower
check, it would produce a different product.

This SDK also offers no interceptor, middleware hook or callback presenting itself as the reactor
equivalent for those operations. An application that needs external input on an authorization
decision writes a **deny grant**, which the engine evaluates in the hot path at hot-path cost.

### What the runtime will not do for you

- **It will not declare topology.** `ReactorTransport` has no declare or bind method at all, so this
  is a property of the type rather than a discipline — a reactor that can bind is a reactor that can
  bind itself to `*.token.pre_issue` and read another tenant's issuance events. `reactorId` names
  your own queue and no other.
- **It will not synthesize an `allow` for a handler that threw.** Throwing publishes *nothing*, and
  the operator's `failure_policy` decides what that costs. Answering `allow` on your behalf would
  defeat a `fail_closed` setting from inside the library.
- **It will not filter your patch.** A forbidden key goes on the wire as written and the server
  refuses the whole patch. Trimming it silently would leave you believing a field was set when it
  was dropped. (`ReactorEventSpec.patchFieldAllowed` is there so you can check a key *before*
  writing the handler — never to filter one afterwards.)
- **It will not wait past `timeout_ms`.** The runtime stops waiting for a handler and acknowledges the
  delivery; a blocking handler is left to finish on its own thread. A body over 1 MiB or nested more than
  128 levels is refused before it is parsed, and the MAC is checked over the bytes received.
- **It will not reply late.** When your handler returns after `event.timeoutMs` has elapsed, the
  reply is abandoned — the server stopped listening, and publishing anyway only adds load. Consult
  `event.remaining(now)` and shed load rather than push on.
- **It will not retry a reply (§16).** A correlation is single-use and a late reply is discarded;
  the recovery mechanism for an unanswered dispatch is the server-side `failure_policy`, not a
  resend. Connection recovery is the RabbitMQ client's, left on.

`close()` is §18-deterministic: it cancels the consumer so no new delivery starts, drains what is in
flight up to `shutdownGrace`, and is idempotent. §19 telemetry emits one `RequestStart`/`RequestEnd`
pair per dispatch with the event name as the path template — a closed set of five values, so it
cannot become a cardinality bomb.

### Listeners

`mode: "listen"` is fire-and-forget observation: the server never waits and never reads a reply.
Pass `listener = ReactorListener { ... }` instead of `handler` — it returns `Unit`, so a listener
*cannot* publish a reply rather than merely being told not to. Write it idempotently: a redelivery
after a broker hiccup is normal.

### Logging

The signing key is a credential and is wrapped in `Sensitive` — never logged at any level, never in
a reconnect diagnostic. The `payload`, `patch`, `reason` and `decision` are **not** secrets and stay
readable (a handler that cannot inspect the event cannot decide anything), but they are tenant
business data: this SDK never logs the payload, and neither should you at `info` level. The `nonce`,
`correlation_id` and `hmac_signature` are not secrets and may be logged for correlation.
Diagnostics go to a `ReactorLog` you supply — a one-method sink, because this SDK does not pick a
logging framework for its consumers.

## OPAQUE (`io.axiam.sdk.opaque`, §23)

`loginOpaque` proves the password to the server without the password — or
anything from which it can be cheaply recovered — ever crossing the wire. The
server stores a **registration record** sealed under a tenant-wide oblivious PRF
seed, and what travels is a blinded group element and a MAC, neither useful
without both.

```kotlin
val password = readPassword()
try {
    val result = client.loginOpaque("alice", password.copyOf())
} finally {
    password.fill(' ')
}
```

It takes the same arguments as `login` and returns the same `LoginResult`, MFA
branch included, so switching a tenant to OPAQUE needs no change to how the
result is handled. A runnable end-to-end example, including the fallback and the
enrolment call, is in [`examples/opaque-login`](examples/opaque-login).

Unlike the SRP-6a it replaces, there is no separate server-proof step and
nothing has been dropped: RFC 9807's AKE authenticates the server during the
handshake, so opening `KE2` **is** the proof that it holds the record. The old
contract had to mandate an `M2` check in capitals because skipping it kept only
half the protocol; there is now nothing to skip.

### The protocol is not implemented here

CONTRACT.md §23.1 forbids an SDK from writing its own OPAQUE. SRP-6a was
arithmetic every language can express, which is why `io.axiam.sdk.srp` existed at
~500 lines of modular exponentiation. OPAQUE is not: it needs an oblivious PRF,
`hash_to_curve`, `expand_message_xmd`, an envelope construction and a
three-message AKE, and eleven independent implementations of that is eleven
chances to be subtly and silently wrong in a way that still interoperates until
it does not.

`io.axiam.sdk.opaque` therefore contains **no cryptography**. It is a JNA binding
to `libaxiam_opaque_ffi`, the same implementation the AXIAM server links, plus
the ownership bookkeeping a binding has to get right.

### Installing

Two things are needed, and both are deliberately optional:

1. **JNA** — declared `compileOnly` here, exactly as Ktor and the RabbitMQ client
   are, so it does not reach your classpath unless you ask for it. A
   REST/gRPC/AMQP consumer whose tenant does not use OPAQUE should not be made to
   carry a native-access library. Add it explicitly to use OPAQUE:

   ```kotlin
   implementation("net.java.dev.jna:jna:5.19.1")
   ```

2. **The shared library** — a Rust `cdylib` published as a per-platform asset on
   the [axiam release page](https://github.com/ilpanich/axiam/releases), not an
   artifact on Maven Central. Point at it by **absolute** path:

   ```bash
   java -Daxiam.opaque.library=/opt/axiam/libaxiam_opaque_ffi.so ...
   # or: export AXIAM_OPAQUE_LIBRARY=/opt/axiam/libaxiam_opaque_ffi.so
   ```

   A relative value is refused on every platform: it would resolve against the
   working directory. On **macOS and Windows** the property or variable is
   required — JNA's fallback for a bare name is a leaf-name `dlopen` /
   `LoadLibrary`, and the JVM's default `java.library.path` there includes `.`,
   so the SDK never hands JNA a bare name. On **Linux**, `java.library.path` (or
   `jna.library.path`) also works: those searches do not include the working
   directory, with two caveats. An **empty or relative element in `LD_LIBRARY_PATH`**
   (`a::b`, a leading or trailing `:`, `lib`) is read against it, so with no override
   the SDK **refuses** the base name then — OPAQUE is unavailable, with an error naming
   the override — until you fix `LD_LIBRARY_PATH` or set the override; a relative
   `jna.library.path` or a relative `DT_RUNPATH` of the JVM is the deployer's to avoid.
   An override must also name an existing file: JNA keeps searching after an absolute
   path fails, so a path that is not a file is never handed to it. On **Windows** the
   SDK passes `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_DEFAULT_DIRS`
   (JNA's `open-flags` option, which it hands to `LoadLibraryExW`), so the DLL's own
   dependencies resolve from its directory and the system directories, never the
   working directory.

This SDK targets JVM 17, where the FFM API (`java.lang.foreign`) does not exist
at all. Raising the target to 22 to avoid one optional dependency would be the
larger break by a wide margin.

Ask before you need it:

```kotlin
val result = if (client.opaqueAvailable()) {
    client.loginOpaque(user, password.copyOf())
} else {
    client.login(user, String(password))
}
```

Unlike the `srpAvailable()` it replaces — hard-coded `true` on the JVM because
`BigInteger` and BouncyCastle are always there — this can genuinely answer
`false`. It reports rather than throwing, so an application chooses the password
path up front instead of discovering the gap mid-exchange.

> **Note for existing users:** `org.bouncycastle:bcprov-jdk18on` is no longer a
> dependency. It was here for the SRP client's Argon2id and nothing else in
> `src/main` imported it, so keeping an ~8 MB provider on every consumer's
> classpath for a code path that no longer exists would be a dependency nobody
> could explain a year from now. Add it back yourself if your application was
> relying on it transitively.

### What this buys, and what it does not

OPAQUE closes holes TLS 1.3 does not:

- a TLS-terminating reverse proxy, ingress controller, CDN or service mesh sees
  every plaintext password today; under OPAQUE it sees `KE1` and `KE3`;
- an accidental request-body log, a heap dump or a crash reporter can no longer
  capture a plaintext password, because the server never has one;
- **a stolen record database is not offline-crackable on its own.** This is the
  substantive gain over SRP: cracking a record also requires the tenant's OPRF
  seed, which is AES-256-GCM encrypted at rest under a key the database does not
  hold.

It does **not** protect against a compromised AXIAM server, and this SDK does not
claim it does.

### Tenant policy, and the errors that are not credential failures

`opaque_mode` is an organization baseline a tenant may tighten:

| mode | `login` | `loginOpaque` |
|---|---|---|
| `disabled` (default) | works | `NetworkError` — the endpoint answers `404` |
| `optional` | works | works |
| `required` | `AuthzError` | works |

Which exception you get is most of what this SDK owns on this path:

| condition | exception | why |
|---|---|---|
| tenant has OPAQUE disabled | `NetworkError` | a property of the tenant, not of any user — fall back to `login` |
| shared library or JNA absent | `NetworkError` | a deployment fact, raised before any request is sent |
| server named a KSF this build cannot perform | `NetworkError` | a configuration problem; substituting one would surface as a wrong password |
| `/start` response missing `ke2` | `NetworkError` | malformed response |
| envelope did not open / `KE2` did not verify | `AuthError` | the **whole** of the credential check — under `optional`, only if the `login` retry also fails |
| tenant refuses password login (`login`) | `AuthzError` | the credentials were never examined |

That `AuthError` covers both halves of the mutual authentication: a wrong
password, an account that does not exist, an account with no registration
record, and a server that does not hold the record are indistinguishable by
design. **Nothing is sent to `login/finish` in that case** (§23.4 rule 7).

What happens after that is decided by the `mode` field the `login/start`
response carries — the tenant's `opaque_mode` — and by nothing else:

| `mode` | after a failed `KE2` |
|---|---|
| `optional` | `loginOpaque` retries over `login()` itself, with the same credentials, and returns that call's outcome — its `LoginResult`, or its exception |
| `required` | `AuthError`; nothing is retried |
| unrecognised, or **absent** (a server older than the field) | as `required` — it fails closed |

Under `optional`, one mistyped password of a user who has a record counts as **two** failed attempts at
the server: the OPAQUE exchange, then the password sign-in.

The retry under `optional` is not a courtesy: every account has no registration
record the moment an operator enables OPAQUE and acquires one only when its
password is next set, so an SDK that treated the failed exchange as final would
lock out every user of a tenant mid-migration — the exact state `optional` exists
to serve. Under `required` the retry would be refused anyway (`403
opaque_required` for every principal) and would put a plaintext password on the
wire for nothing.

`mode` is **not** downgrade protection, and this SDK does not present it as such:
a hostile server that wanted the plaintext could answer `404` and get a fallback
whatever it put there. What closes that is server-side — `required` refusing
`/auth/login` before it examines any credential.

`required` refuses **every** principal in the tenant, not only the enrolled ones.
Splitting the response on whether an account has a record would turn
`/auth/login` into an enumeration oracle costing one junk password per name. It
also means `required` locks out anyone not yet enrolled: a record needs the
plaintext password, and a stored Argon2id hash is not invertible, so nobody can
be enrolled retroactively. Operators turn it on last, after a password-reset
campaign.

### Enrolment

The server cannot build a registration record, so any request that **sets** a
password has to carry one. `opaqueEnrollment` produces the `opaque` object for
`POST /api/v1/users`, `/auth/password/change`, `/auth/reset/confirm` and
`/admin/bootstrap`:

```kotlin
val enrolment = client.opaqueEnrollment(newPassword)
requestBody["opaque"] = enrolment.toJson()
```

The typed management API takes its own type for the same two values; convert with
`toManagementModel()`:

```kotlin
val body = request.copy(opaque = enrolment.toManagementModel()) // a CreateUserRequest
```

Note the parameters that are gone. There is no `identity`: the SRP version
required the account's canonical **username**, an email there produced a verifier
no login could ever satisfy — and renaming a user invalidated their verifier
outright. A record binds to a credential identifier the server chooses, so
neither is true any more. There is no `group` or `SrpKdfParams` either: those
come from the `register/start` response, so a caller cannot pick a cost the
server will not honour.

Unlike `srpEnrollment` this is a genuinely suspending call that performs network
I/O — one `register/start` round trip. The envelope is sealed under the server's
oblivious PRF, so there is no offline computation that produces a valid record.

### Cost

`loginOpaque` runs the tenant's key-stretching function: Argon2id at 19 MiB and
t=2 by default, which is tens to hundreds of milliseconds of CPU plus that
memory, per login attempt. That cost is the point — it is what makes a stolen
record expensive to attack even by someone holding the OPRF seed. Both
`loginOpaque` and `opaqueEnrollment` run it on `Dispatchers.Default` rather than
the caller's dispatcher, which is the difference between a slow login and a
stalled event loop. Size that pool and your request timeouts accordingly; it is
not a cost `login` has.

### Cryptographic parameters

The ciphersuite is `OPAQUE-3DH` over **ristretto255** with **SHA-512**,
HKDF-SHA-512 and HMAC-SHA-512, fixed AXIAM-wide. It is not negotiated and not
read from the server: a client that accepted a suite from the endpoint it is
authenticating would be accepting a downgrade.

The key-stretching function *is* the server's to name, per exchange, and is
honoured as given rather than cached or defaulted — a credential enrolled under
one cost keeps working after a tenant raises its policy. `argon2id` and `scrypt`
are accepted; anything else is refused rather than substituted. Costs outside the
bands this SDK will act on (`memory_kib` 8 MiB–1 GiB, `iterations` 1–10,
`parallelism` 1–16, `log_n` 14–20, `r`/`p` 1–16) are refused too: a server is
trusted to name its own policy, not to name a cost that would wedge every device
an account owns.

### Zeroization

`loginOpaque` and `opaqueEnrollment` take the password as a `CharArray` so the
caller can clear it, and clear every copy they make of it — including the UTF-8
bytes handed across the ABI. They cannot clear the caller's array; do that
yourself, in a `finally`. If your password arrives as a `String` (from a JSON
body, say), it is already immutable and already copied; the `CharArray` signature
is honest about where this SDK's reach ends rather than implying a guarantee it
cannot keep.

The password crosses the ABI as **UTF-8**, explicitly, never through JNA's
`String` mapping — which uses the platform charset unless `jna.encoding` says
otherwise. A password that encoded differently under a different default locale
would derive a randomized password no AXIAM server agrees with, and would surface
as a wrong password on that machine only.

## WebAuthn / passkeys (`io.axiam.sdk.webauthn`, §24)

Eight wire operations, two ceremonies (plus the setup-token twin below), and one thing this SDK
deliberately does not do.

```kotlin
// Enrolment — requires a session (§24.1), refused client-side without one.
val challenge = client.webauthnRegisterStart()
val credential = client.webauthnRegisterFinish(
    challenge.stateToken,
    credentialName = "Pixel 9",
    response = platformResponseJson,     // verbatim
)

// Sign-in with no username at all — the authenticator picks the account.
val signIn = client.webauthnDiscoverableStart()
val result = client.webauthnDiscoverableFinish(signIn.stateToken, assertionJson)
```

**The server chooses every option and verifies every response; this SDK passes both through
byte-for-byte** (§24.0). `WebauthnChallenge.challenge` is a raw `JsonObject`, not a modelled type:
no defaulting, no validation-that-rejects, no re-encoding. On the way back the `*Finish` body is
assembled as **text**, splicing the caller's response string in unmodified — parsing and
re-serializing it would hand the server a byte sequence the authenticator never signed.

### Android, via the §24.6a JSON bridge

`axiam-kotlin-sdk` is a plain `kotlin("jvm")` library and it stays one. An Android artifact would
mean the Android Gradle Plugin, AAR packaging, an Android SDK in CI and a second published
coordinate — a large change to the shape of the deliverable, taken to wrap an API that is already a
string in and a string out. So the same jar serves a desktop or server JVM and an Android app
unchanged:

```kotlin
// build.gradle.kts — the SDK is an ordinary JVM dependency
implementation("io.github.ilpanich:axiam-kotlin-sdk:<version>")
implementation("androidx.credentials:credentials:1.3.1")
implementation("androidx.credentials:credentials-play-services-auth:1.3.1")

// Enrolment
val challenge = client.webauthnRegisterStart()

val response = CredentialManager.create(context).createCredential(
    context,
    CreatePublicKeyCredentialRequest(requestJson = challenge.requestJson),
) as CreatePublicKeyCredentialResponse

client.webauthnRegisterFinish(
    challenge.stateToken,
    credentialName = "Pixel 9",
    response = response.registrationResponseJson,
)

// Sign-in
val signIn = client.webauthnDiscoverableStart()

val credential = CredentialManager.create(context).getCredential(
    context,
    GetCredentialRequest(listOf(GetPublicKeyCredentialOption(signIn.requestJson))),
).credential as PublicKeyCredential

client.webauthnDiscoverableFinish(signIn.stateToken, credential.authenticationResponseJson)

// Forced first-login enrolment (§25.2, contract 1.45) — a passkey or security
// key instead of TOTP, from the SAME setup_token a 403 mfaSetupRequired login
// handed back. No session either side: setupToken is the only credential, and
// the SDK will not attach one of its own even if this client also happens to
// hold a signed-in session.
val setup = client.webauthnSetupRegisterStart(setupToken)

val enrolled = CredentialManager.create(context).createCredential(
    context,
    CreatePublicKeyCredentialRequest(requestJson = setup.requestJson),
) as CreatePublicKeyCredentialResponse

val loginResult = client.webauthnSetupRegisterFinish(
    setupToken,
    setup.stateToken,
    credentialName = "Pixel 9",
    response = enrolled.registrationResponseJson,
)
// loginResult.user is set: this call completed the interrupted login, exactly
// as mfaSetupConfirm(setupToken, code) does for TOTP.
```

`requestJson` is the inner options object — the `publicKey` wrapper belongs to the DOM's
`CredentialCreationOptions`, and the platform JSON APIs do not want it. Nothing is destructured,
nothing is re-encoded, and the SDK links no Android class.

Passing something that is not JSON, or is not a JSON object, raises `AuthError` client-side with no
wire call: the SDK will not POST a body it already knows the server cannot verify.

### Forced first-login enrolment takes no session at all (§24.1, contract 1.45)

`webauthnSetupRegisterStart`/`Finish` is the WebAuthn twin of `mfaSetupEnroll`/`mfaSetupConfirm`
(§25.1, §25.2): reached from the **same** `result.setupToken` a `login()` answering
`mfaSetupRequired` hands back, when the tenant lets a new user choose a passkey or security key
instead of a TOTP app. Unlike every other call in this section, this pair:

- raises **no** client-side session guard — there is no session yet, so there is nothing to guard;
- and, unlike `webauthnRegisterStart`/`Finish`, **withholds this client's own session credentials**
  even when one happens to be configured. The setup token in the body is the only credential either
  call accepts; a second one riding along on the same cookie-jar-backed client would invite a server
  that changes its mind about which to trust.

`webauthnSetupRegisterFinish` adopts credentials exactly as `mfaSetupConfirm` does — it *is* the
completion of the login the forced enrolment interrupted, cookies and all (§24.3, §25.2 rule 2). What
may register does not differ from the profile-page ceremony: the tenant's attestation and
user-verification policies are read from the token's own tenant, so a `403` from either call is that
policy speaking, surfaced verbatim exactly as `register/finish`'s is (§24.4 rule 1).

### The two authentication ceremonies are different flows (§24.2)

`webauthnAuthenticateStart`/`Finish` is a **second factor** — it continues a `login()` that answered
`mfaRequired` with `"webauthn"` among its methods, and the challenge token names the user so the
server can send an `allowCredentials` list. `webauthnDiscoverableStart`/`Finish` is a **primary
factor**: nothing precedes it, `allowCredentials` is empty, and the assertion itself identifies the
user. They are not one operation with an optional token — merging them reproduces a bug the server
already fixed, which is why the token is a required argument on one and absent from the other.

One difference a reactor author will ask about: `discoverable/finish` fires the `login.post_auth`
hook event (§22.5) and `authenticate/finish` does not. The latter continues a login already gated at
its password step; the former has no such step to have been gated at.

### Saying something useful when a ceremony fails (§24.6b rule 5)

Every platform reports a ceremony failure as one opaque type whose only machine-readable part is a
name. `WebauthnFailure.classify` turns that into five outcomes — and takes either the name or the
throwable, so an Android caller can hand it a `CreateCredentialException` directly without this
artifact linking `androidx.credentials`:

```kotlin
try {
    CredentialManager.create(context).createCredential(context, request)
} catch (e: CreateCredentialException) {
    when (WebauthnFailure.classify(e)) {
        WebauthnFailure.ALREADY_REGISTERED -> offerADifferentDevice()
        else -> showRetry(WebauthnFailure.classify(e).message)
    }
}
```

`ALREADY_REGISTERED` is the exclusion list doing its job, and the only classification whose remedy
is "use a different device" rather than "try again". `CANCELLED` covers **both** an explicit refusal
and a silent timeout — the spec deliberately refuses to distinguish them, because telling a website
which one happened leaks whether an authenticator was present — so its copy does not accuse anyone
of cancelling.

### Two error rows that are not the §2 defaults (§24.4)

- A **403 from `register/finish`** is the tenant's *attestation policy* rejecting this particular
  authenticator. The server's message is the only place that says which one would be accepted, so it
  is lifted into the `AuthzError`'s message rather than discarded. Show it.
- A **503 from `register/start`** means the policy needs FIDO metadata the server cannot reach. That
  is a configuration state, not a transient one, and it is **not retried** — the second documented
  exception to §16 after §20's.

Session cookies: as of contract 1.28 both `*Finish` authentication calls set the `axiam_access` /
`axiam_refresh` / `axiam_csrf` triple alongside the token body, so a completed ceremony leaves the
client signed in for every cookie-driven call that follows (§24.3).

Worked end to end in [`examples/webauthn-passkeys`](examples/webauthn-passkeys)
(`./gradlew runWebauthnPasskeysExample`).

## Account lifecycle and MFA enrolment (`io.axiam.sdk.account`, §25)

Nine operations covering the things a user does to their own account — none of which is
administration, and all of which were previously reachable only by hand-rolling HTTP.

```kotlin
val result = client.login("alice@example.com", password)

if (result.mfaSetupRequired) {
    // The third outcome. The tenant requires MFA, this account has none, and
    // the server handed back a setup token to finish with. There is no session
    // yet — the token IS the credential.
    val setupToken = result.setupToken!!
    val enrollment = client.mfaSetupEnroll(setupToken)
    renderQr(enrollment.totpUri.expose())
    client.mfaSetupConfirm(setupToken, code)     // completes the LOGIN
}
```

`LoginResult` gained two properties with defaults rather than changing shape, so every pre-1.28
construction still compiles and still reads `false`. **Handle the new outcome anyway.** A tenant
that turns on required MFA will start returning it, and a client that only branches on `mfaRequired`
reports a successful login that has no session.

`mfaSetupConfirm` adopts credentials exactly as `login()` does, because it *is* the completion of a
login (§25.2 rule 2). `mfaEnroll`/`mfaConfirm` are the voluntary pair, from inside an existing
session, and they do **not** clear the §17 decision memo — the subject has not changed, and
discarding a warm memo on an unrelated profile action costs a round trip on every check that
follows.

The same `setupToken` also unlocks a **second** pair: `webauthnSetupRegisterStart`/`Finish` enrols a
passkey or security key as the first factor instead of TOTP, adopting credentials the same way — see
[Forced first-login enrolment takes no session at all](#forced-first-login-enrolment-takes-no-session-at-all-241-contract-145).

Both halves of an `MfaEnrollment` are `Sensitive`, and the second one matters: the `otpauth://` URI
*contains* the secret (§25.3). Wrapping the bare secret and then logging the URI leaks the same
bytes.

### Password reset, and the two things it will not tell you

```kotlin
client.requestPasswordReset(PasswordResetRequest("alice@example.com"))
// returns Unit, whether or not that address has an account

val context = client.passwordResetContext(token)
if (context.opaque != null) {
    // This tenant runs §23. Build a registration record from these parameters;
    // a plaintext password would be refused, and refused late (§25.4 rule 1).
}
client.confirmPasswordReset(PasswordResetConfirmation(token, newPassword, tenantId))
```

`requestPasswordReset` returns nothing and throws nothing on an unknown address, and this SDK
exposes no way to tell the two cases apart. That is not an omission to improve on: a client that
surfaced a "no such user" state — even one inferred from timing — would turn the endpoint into the
account-enumeration oracle its uniform response exists to prevent. Likewise a `404` from
`passwordResetContext` means unknown, expired **or** already-consumed, and the SDK does not
distinguish them either (§25.4 rule 3).

`verifyEmail` and `resendVerification` are unauthenticated — a user whose address is unverified may
have no session at all — and carry the tenant as a **body** field, since §12.1 rule 2's
`?tenant_id=` convention is scoped to the `/oauth2` endpoints.

### Two resends, and picking the wrong one is silent (§25.7)

```kotlin
client.resendVerification(email, tenantId)   // anonymous caller
client.resendOwnVerification()               // signed-in caller
```

Use the second whenever you have a session.

`resendVerification` takes an address from an *unauthenticated* caller, so it returns normally
whatever happens — unknown address, already verified, over the daily limit. That constancy is the
point: anything else is an oracle for which addresses have accounts.

`resendOwnVerification` is for a caller signed in to the account it is asking about. It takes **no
address at all** (the server reads it off your own record, and a parameter would let a session mail
an arbitrary one) and it says what happened:

```kotlin
try {
    client.resendOwnVerification()       // minted and enqueued
} catch (e: ConflictError) {
    // 409 — already verified, or this account may not be sent one
} catch (e: NetworkError) {
    // 429 — the daily resend limit
}
```

A profile page that called the *first* one reports success while doing nothing, which is the bug
this pair exists to separate. This SDK does not fall back from the second to the first on either
failure — that would turn both back into a normal return with an extra round-trip. And returning
means *enqueued*: delivery is asynchronous and can still fail at the provider.

### Organization-level principals (§5.2)

A completed `LoginResult` also reports whether the account is an **organization-level** principal —
one whose record lives in its organization's reserved tenant, so its global grants apply in every
tenant of that organization:

```kotlin
val result = client.login(email, password)
if (result.organizationLevel) {
    // Acts on any tenant of its organization by sending a different
    // X-Tenant-ID on the next request. No re-login: it already is a
    // principal of every tenant there.
}
```

Check it *before* offering a tenant switch. An ordinary tenant principal is a principal of exactly
one tenant, and changing the header for one of those produces a `403` — so a UI that offers the
switch to everyone has turned a distinction the server made into a failure the user discovers.
`false` against a server older than contract 1.31, which is the safe reading of absent.

#### Signing one in (§5.2.1)

The reserved tenant has a fixed slug, `organization`, the same in every deployment — so signing in
as an organization-level principal needs no new surface, only the ordinary factory:

```kotlin
val client = AxiamClient.builder("https://iam.example.com", "organization")
    .orgSlug("globex")
    .build()
val result = client.login("root@example.com", password)
```

Prefer that form. The server also reads a login body naming *no* tenant as "the organization's own
scope", but §5 rule 2 still requires a tenant on the `X-Tenant-ID` header of every request after the
login, so the client needs one either way.

What §5.2.1 forbids is the third possibility: an empty-string slug. Nothing can carry one, so
`tenant_slug: ""` resolves nothing — and on `/auth/opaque/login/start` it fails on the workspace
*before* the tenant's OPAQUE mode is read, so the `404` that means "OPAQUE is not offered here"
never arrives and this SDK has no fallback to take. Sign-in then fails even against a tenant with
OPAQUE disabled. `builder(baseUrl, tenantId)` already rejected a blank tenant; `orgSlug` now
rejects one too.

Worked end to end in [`examples/account-lifecycle`](examples/account-lifecycle)
(`./gradlew runAccountLifecycleExample`).

### Acting tenant (§5.2 rule 1, contract 1.51)

An organization-level principal (above) is a principal of *every* tenant in its organization, but
still needs to tell the server which one it means on any given request. `actingTenant(tenantId)`
derives a new handle that sends `X-Axiam-Tenant` on every REST request, sharing everything else —
the cookie jar, the refresh guard, the decision memo, telemetry:

```kotlin
val acme = client.actingTenant(acmeTenantId)   // a NEW AxiamClient; `client` itself is unchanged
acme.groups().list()                           // carries X-Axiam-Tenant: <acmeTenantId>

val back = acme.clearActingTenant()            // another new handle, header removed
```

Refused **client-side** with `AuthzError` and zero wire calls when this client holds a login
result that rules the tenant out: the session reported `organizationLevel = false`, or it
reported `reachableTenantIds` and `tenantId` is not among them (§5.2.3 rule 4). A login result is
held after `login`, `verifyMfa`, `loginOpaque`, `mfaSetupConfirm` and
`webauthnSetupRegisterFinish`, whose responses all carry `LoginUserInfo`. A client holding **no**
login result — one that has not logged in, or whose session came from a WebAuthn login, an
SSO/federation completion, the device login, or an injected token — has nothing to check, so it
sends the header and lets the server's own `403` answer.

This differs from the Rust reference, which treats OPAQUE and the two setup completions as holding
no login result. Their responses carry the same `LoginUserInfo` a password login does (the server
builds OPAQUE's `200` with the password path's builder, though the spec leaves that body
undocumented), so gating on it is tighter than gating on nothing; the TypeScript, Go, Python, C#
and Java ports made the same choice. A login response that carries no `user` object at all is
read as `organizationLevel = false`, the value §5.2 gives a server too old to report the field.

**Every call that completes a NEW session resets this gate to unknown** — a fresh login has not
yet said what it can reach — unless that call's own response reports `LoginUserInfo`: `refresh()`
does **not** reset it (it is not a new session), but `webauthnFinish()`, `logout()`, and every
SSO/federation completion (`ssoComplete`, `ssoCompleteOauth2`, the OIDC handoff) do, since none of
those report reach information either.

Two handles derived from one client acting on two different tenants cannot rewrite each other's
header between deciding and sending: `actingTenant`/`clearActingTenant` return a new client rather
than mutating the one they were called on.

## Pushed Authorization Requests (§26, RFC 9126)

PAR moves the authorization request off the browser. Instead of putting `scope`, `redirect_uri`,
`state` and the PKCE challenge into a URL the user agent carries, the client POSTs them straight to
AXIAM over an authenticated back channel and puts an opaque `request_uri` in the redirect.

```kotlin
val config = client.oidcDiscover()
if (config.pushed_authorization_request_endpoint == null) {
    // §26 is optional; fall back to the plain oidcBegin redirect.
}

val begun = client.oidcBegin(OidcBeginParams(config, redirectUri, scope = "openid profile"))
val pushed = client.oidcPar(OidcParParams(begun, redirectUri, config, scope = "openid profile"))

redirect(pushed.url)   // exactly ?tenant_id=…&client_id=…&request_uri=…
```

Four things worth knowing:

- **The server answers `201`,** not `200` — RFC 9126 §2.2 specifies *Created*. A success predicate
  written `== 200` treats every successful push as a failure.
- **The redirect URL carries exactly two AUTHORIZATION parameters, plus the tenant.** The server
  refuses a request that mixes a `request_uri` with inline authorization parameters rather than
  merging them; merging is where parameter confusion lives (§26.2 rule 2). Any other query the
  discovered `authorization_endpoint` already carried is dropped.

  `tenant_id` is not one of those authorization parameters — it is the tenant-routing parameter
  the server publishes on `authorization_endpoint` itself, read **only** when the request carries
  no authenticated principal and ignored whenever one is resolved from a token. It is carried
  through, and it is the same tenant the push used, because `/oauth2/authorize` consumes the
  handle with `(tenant_id, client_id, request_uri)`: a redirect that dropped it sends a browser
  with no session to a `401` instead of a login page, and one that named a different tenant looks
  the handle up in a store that does not hold it.
- **`oidcBegin` still owns `state`, `nonce` and the PKCE pair.** There is no second generator
  (§26.2 rule 1), and `PushedAuthorizationRequest` carries all three straight through to the
  exchange.
- **`dpopJkt` is optional and caller-supplied** (RFC 9449 §10.1). Pushing the JWK thumbprint of
  the key you will prove possession of at the token endpoint binds the eventual authorization
  code to that key at push time. This SDK **verifies** DPoP proofs and does not generate them, so
  it never holds that key and cannot compute the value for you — compute the RFC 7638 base64url
  SHA-256 JWK thumbprint of your own DPoP public key and pass it in. Left `null`, the parameter is
  not sent at all.

The push is **not retried** on a 5xx or a transport failure: it is a POST that creates server state,
so it falls outside §16.2's read-only eligibility exactly as `oidcExchange` does. The safe recovery
is a fresh push, which costs one round trip and cannot double-consume anything. The `requestUri` is
`Sensitive` because between the push and the redirect it is a bearer handle to a fully-formed
authorization request (§26.5).

A **FAPI 2.0 client has no alternative**: `profile: "fapi2"` refuses a registration that does not
set `require_par`, so such a client cannot authorize any other way (§21.1).

Worked end to end in [`examples/par-login`](examples/par-login) (`./gradlew runParLoginExample`).

## Management API (§27)

The administrative surface: 218 operations across 30 namespaces — users, groups, roles,
permissions, resources, scopes, service accounts, certificates, CA certificates, PGP keys, webhooks,
OAuth2 clients, federation, notification rules, e-mail config, settings, SCIM tokens, reactors,
e-mail templates, WebAuthn policy, audit, privacy, organizations, tenants, platform, (contract 1.54 – 1.57)
directory, SAML, SCIM targets and SSF streams, and (contract 1.62) network segments and reply
profiles.

The namespace handles sit **directly on the client** as properties — `client.serviceAccounts
.rotateSecret(id)`, the form §27.3's Kotlin row shows — and the same 30 handles are also reachable
behind one accessor, `client.management()` (§27.2 rule 4), which reads better where a call site is
already dense with §1 methods. The two forms are **equivalent**: the direct properties delegate to
`management()`, so rule 4's "where an SDK offers both, the two MUST return equivalent handles" holds
structurally rather than by two code paths agreeing, and the suite asserts it by comparing the
method, path and query each actually puts on the wire.

It is **generated** from the vendored `management-registry.json` and `openapi.json` by
`scripts/gen_management.py`, and the generated output is committed. A CI job re-runs the generator
with `--check` on every pull request, so the committed surface and the vendored contract cannot
drift apart.

```kotlin
AxiamClient.builder(baseUrl, "acme").orgSlug("acme").build().use { client ->
    client.login(admin, password)

    // A namespace handle is a view over this client's session, not a
    // connection. Acquiring one performs no I/O (§27.2).
    val page = client.users.list(PageRequest.of(25))

    // Or reach the same handles behind one accessor.
    val same = client.management().users().list(PageRequest.of(25))

    // page.total is the size of the WHOLE set, not of this page (§27.4 rule 4).
    println("${page.items.size} of ${page.total}")

    // listAll walks to exhaustion, stopping on an empty page even if the
    // server's total disagrees.
    val roles = client.roles.listAll()

    // The server filters, before offset/limit, so total counts MATCHES.
    val found = client.users.list(PageRequest.matching(25, "ada"))
}
```

Eight things worth knowing:

- **The client's org and tenant are implicit.** A route with `{org_id}` or `{tenant_id}` in it takes
  them from the client (§27.4 rule 3). The handles that carry such routes — and only those — expose
  `.inOrg(id)` / `.forTenant(id)` to name a different one for a single call; each returns a new
  handle and leaves the original alone. Where `{tenant_id}` names the tenant being *administered*
  rather than the calling context — `tenants`, and the signing CAs under `caCertificates` — it is an
  ordinary argument instead, and `client.resolvedTenantId()` is what you pass it.
- **A sparse update sends only what you name.** Bodies whose properties are all optional default
  every one of them to `null`, and the request writer is configured with `encodeDefaults = false`,
  so a property you never named is absent from the JSON rather than sent as `null` — which the
  server reads as "clear this" (§27.4 rule 5). There is no builder because Kotlin does not need one.
  Replacement bodies have no defaults: their constructor takes every property, so forgetting one is
  a compile error.
- **Three statuses are classified, and each keeps the parent §2 gave it.** `NotFoundError` (404) and
  `ConflictError` (409) are `AuthzError`s; `ValidationError` (400/422) is a `NetworkError`. Existing
  `catch` blocks keep working; code that wants the distinction can ask for it (§27.4 rule 7).
  `ValidationError.fields` carries the server's per-field detail when it sent any.

  404 sorts under `AuthzError` because on a multi-tenant surface "does not exist" and "is not yours"
  are *deliberately* the same answer — a server that distinguished them would let a probing caller
  enumerate another tenant's objects. 409 stays there because §2 already put it there.
- **Only GETs are retried.** A create that times out is reported, never repeated — one retried
  `POST` is two roles (§27.4 rule 8).
- **One-time secrets are `Sensitive`.** A generated private key, a fresh client secret, a SCIM
  provisioning token: returned by exactly one call and never again, redacted from `toString()`, and
  reachable only through the explicit `expose()` (§27.5). Write it down before doing anything else
  that could fail. A `Sensitive` is `@Contextual`, so serializing a §27 model with your own `Json`
  throws rather than quietly emitting either the secret or a placeholder the server would reject.
- **A management call with no session never reaches the network.** It fails locally with an
  `AuthError` naming the missing session (§27.4 rule 1).
- **`search` is on the page request, and the server does the filtering** (§27.4 rule 4).
  `PageRequest.matching(25, "ada")` puts the term where `offset` and `limit` already live, and that
  is what makes `listAll` carry it across the whole walk — a walk that filtered its first request
  and not the rest would return the matches followed by the unfiltered tail. `total` counts matches
  rather than rows, because the server applies the term before paging. A blank or whitespace-only
  term is the same request as none, so a box that fires on every keystroke does not ask a different
  question once it has been cleared; and the server's length cap is deliberately not copied here,
  because a client-side truncation the server would not have made is a silently different query.
- **Three properties arrived with contract 1.31, and each `null` means something specific**
  (§27.11). `Tenant.kind` is `null` on a row written before organization scope existed — read it as
  `standard`. `MtlsTrustAnchorResponse.trustedAnchors` is `null` when nothing was reloaded, which is
  *not* zero: "the listener trusts no CAs" and "there was no listener to ask" are different states,
  and only one is a problem. `restartRequired` can be `true` beside a number, so do not derive one
  from the other. `Certificate.boundServiceAccountId` is resolved by
  `certificates().list()` and `null` on `get`; the SDK does not issue a second request to fill it in.

  Generated enums also gained an `UNKNOWN` constant, decoded through a hand-rolled `KSerializer`.
  kotlinx.serialization's own enum serializer *throws* on a value outside the constants, which fails
  the whole response — taking down every record on the page over one field of one of them. A `when`
  over these constants now needs an `UNKNOWN` branch. `UNKNOWN` is never sent: carrying an
  unrecognised value back into a write is refused locally, before any request, rather than sent as
  `""` for the server to refuse (contract 1.59, §34.2 P12.2). §32's event types are the exception to
  the enum shape: `SsfEventType` is a string type with the six URIs as named constants (§32.2), so an
  event-type URI this SDK has not seen decodes with its value in `wire` and goes back **unchanged** on
  `ssf.updateStream` — the server judges it (contract 1.60, §34.2 P12.2 (b)). A local refusal of an
  unknown enum value or union arm is a `ValidationError` (a `NetworkError` by subtype), never a bare
  `NetworkError` (contract 1.60, B5).

Worked end to end in [`examples/management-basics`](examples/management-basics).

### Declarative manifests (§27.6)

`client.management().manifest()` takes a description of the tenant you want and reconciles toward
it.

```kotlin
val manifest = ManagementManifest.builder()
    .resource("docs", "documents", "collection")
    .scope("docs", "draft", "draft", "Unpublished work")
    .permission("read", "document:read", "Read a document")
    .role("editor", "Editor", "Edits documents")
    .grant("editor", "read", null, "draft")
    .group("staff", "Staff", "Everyone", "editor")
    .build()

val plan = client.management().manifest().plan(manifest)   // reads only
if (!plan.isConverged) {
    val report = client.management().manifest().apply(manifest)
}
```

- **`plan` writes nothing.** Every request it makes is a read, so it is safe to run against
  production to find out what an `apply` would do.
- **Ordering is derived, not declared.** Resources before their scopes, permissions before the
  grants that name them, roles before the assignments; the builder checks back-references as they
  are made, so a grant naming a role that no `role(...)` call has declared is refused at `build()` —
  before any request, and reporting every problem at once rather than the first.
- **`apply` deletes no role, user or resource.** A role the manifest does not mention is a role it
  has no opinion about (§27.6 rule 4). **It does remove role assignments**: see below.
- **`apply` stops at the first failure and does not roll back** (§27.6 rule 7). Everything before
  the failure stands; everything after it is reported as `NOT_ATTEMPTED`. An automatic rollback
  would be a second unreviewed batch of writes issued at exactly the moment the tenant is in an
  unknown state.
- **Applying twice is applying once.** A converged tenant plans nothing and takes no writes.

Worked end to end in [`examples/management-manifest`](examples/management-manifest), and combined
with §6.1 mTLS for a full device provisioning lifecycle in
[`examples/device-mtls-provisioning`](examples/device-mtls-provisioning).

#### Manifest additions (§27.6.1, contract 1.51)

**Resource `metadata`.** `resource(key, name, type, metadata = jsonObject)` / `childResource(...)`
now take an optional `JsonElement`. Drift is equality of the WHOLE object, never a merge; leaving
it out (the default) means unstated — the field is silent no matter what the server holds, and a
stated `JsonObject(emptyMap())` matches what the server stores for a resource created with none.

**Two-shape role bindings.** A binding is now either "no resource" (`RoleBinding.of(roleKey)` —
reaches wherever the role does) or "scoped" (`RoleBinding.at(roleKey, resourceKey)`, inheriting to
descendants, or `RoleBinding.atOnly(roleKey, resourceKey)`, stopping at that resource). The
`group(key, name, desc, vararg roleKeys)` convenience shown above still works unchanged — each
name becomes a plain `RoleBinding.of(...)` — but a scoped binding needs `bindGroupRole` /
`assignRole` / `bindServiceAccountRole`:

```kotlin
val manifest = ManagementManifest.builder()
    .resource("site", "Site One", "site")
    .role("resident", "Resident", "Lives here")
    .group("residents", "Residents", "All residents")
    .bindGroupRole("residents", ManagementManifest.RoleBinding.atOnly("resident", "site"))
    .build()
```

**One role on several scopes (contract 1.75).** A subject may be bound to one role at several
resources, and tenant-wide as well: repeat the role with each. A binding's key is (subject, role,
resource), and **for a subject and role the manifest names, the scopes listed are the complete list:
`apply` removes an assignment of that role on any scope that is not listed** (`Change.REMOVE`,
`Status.REMOVED`). That includes assignments made by hand, so **run `plan` first** and read the
`REMOVE` entries. A role a subject's list does not name, and a subject with no roles, lose nothing.
Within one subject and role, new scopes are assigned before old ones are removed, so a move never
leaves the subject without access; a failed removal leaves both, and running `apply` again removes
it. A new assignment carries the `tenant_scope` the subject's other assignments of the role share;
if they differ, `plan` throws `ValidationError`. In an organization's scope, a first assignment sends
none and reaches every tenant of the organization.

**Moving a role, or giving it a second scope, needs AXIAM 1.8.0 or later.**
An older server answers the new assignment with `409`: `apply` stops there and the old assignment
stays.

The same scope stated twice for one subject and role (two plain bindings included) is refused with
`ValidationError` at `plan()`/`apply()`, before any request. A **global** role bound `atOnly` (or, equivalently, any scoped
binding with `inherit: false`) is refused the same way — it has no resource to stop at.
`build()` only catches a dangling key reference; these two checks need the whole manifest and run
in `ManifestValidation`, which `plan()` and `apply()` both call first.

**Service accounts.** `serviceAccount(key, name, description)` + `bindServiceAccountRole(key,
binding)`, reconciled last (§27.6 rule 5) since their bindings can name roles and resources
declared earlier in the same manifest, and reconciled by **name** — the server does not keep it
unique (only `client_id` is indexed), so a manifest naming a name that matches more than one
existing account is refused before any write. `apply` never rotates a secret to reconcile, and the
one-time `client_secret` a `Create` returns rides on the outcome, not only on the created object,
so it survives a later step of the same `apply` failing:

```kotlin
val report = client.management().manifest().apply(manifest)
for ((action, created) in report.createdServiceAccounts()) {
    saveSecretSomewhereSafe(action.key, created.clientSecret.expose())   // shown exactly once
}
```

**Changing `inherit` is unassign-then-assign.** A binding `Update` — the same scope with another
`inherit` — first unassigns
the previous binding, then assigns the new one, carrying the previous binding's `tenant_scope`
across. If the assign half fails, the previous binding is re-assigned, and the step reports `ApplyReport.Status.BINDING_UPDATE_FAILED` with
`StepOutcome.restoreSucceeded` and, when the restore failed too, the restore's own error in
`StepOutcome.restoreError` (`message` names it as well). `copy` does not carry `restoreError` over. `inherit` reaches the wire only as `false`: an omitted or `true` value
is never sent (§27.13 S-10 rule 1).

A coroutine cancelled during that pair does not abort it: the unassign is answered first, its
answer decides what follows, and `apply` returns (by throwing the cancellation) only when the pair
has ended. A previous binding is restored only after a removal whose outcome is unknown or that
happened, and a binding that may be lost is logged once at `SEVERE`. One `plan` or `apply` of a
client runs at a time; a second one waits, and the wait can be cancelled. Another client or process
is not held back. Closing the client or signing out ends the pair too, so wait for `apply` first. If
`apply` reports that both the assign and the restore failed, look at `plan` before applying again.

Only a change of `inherit` on the same scope unassigns first. If the process ends between the two
calls, the subject holds neither until the next `apply`; losing a role with a `deny` grant widens
access. Two resources of one name under one parent are refused when the manifest is built.

AXIAM's own `404` on an unassign (its body says `"error": "not_found"`) means the assignment is
already gone (AXIAM 1.8.0 answers it for a scope the subject does not hold the role on): `apply`
counts it as removed and goes on, and restores nothing it did not remove. Any other `404`, a
gateway's for example, fails the step. When the assignment was already gone and the new one of an
`inherit` change fails, the message says that the subject holds neither. The response does not tell an unknown role or subject apart from that,
and none of them leaves anything to remove. Other errors are reported as before, and a direct
`unassignFrom*` call still throws `NotFoundError`.

#### The `network` section (§27.6.2, contract 1.62)

`ManagementManifest.network` states the tenant's `Session-Timeout` cap, its network segments and
their reply profiles. The namespace is **human-only**: an `apply` with a `network` section needs a
human caller, and a service-account token meets `401` at the first network action.

```kotlin
val manifest = ManagementManifest.builder()
    .networkPolicy(sessionTimeoutMaxSecs = 7200)                    // a singleton: the tenant's cap
    .networkSegment(
        NetworkSegmentSpec(
            key = "lab", site = "default", kind = NetworkSegmentKind.ACCESS, name = "lab",
            vlanId = 20, rank = JsonNullable.Value(1), filterIds = listOf("lab-in"),
        ),
    )
    .networkProfile(NetworkProfileSpec(segment = "lab", sessionTimeoutSecs = 1800))
    .build()
```

- **Natural keys.** A segment is keyed by **site + kind + name**, where the kind is the wire
  spelling (`NetworkSegmentKind.ACCESS` is `access`, `QUARANTINE` is `quarantine`; there is no
  `zones` value anywhere in a manifest); a profile by **its segment** (`segment` is the `key` of a
  segment of the same manifest); the policy is a singleton. A duplicate natural key, two profiles for
  one segment, a profile whose segment the manifest does not declare, and a segment that lists one
  Filter-Id twice are each refused before any request.
- **Order.** After everything else: the policy, then the segments, then the profiles in the
  segments' order, so a manifest that raises the cap and states a larger profile writes the cap
  first. A manifest with no `network` section plans exactly as before, and reads nothing of it.
- **Judged on the read.** Every stated member is compared with the value as the read returns it;
  for a profile that is the *effective* (clamped) one. `filterIds` compares as a **set**: a reorder
  is `NoChange`, and a write sends them in the order stated. A stated `sessionTimeoutSecs` above the
  tenant's cap differs from the read, so `plan` shows an `Update`, and the server refuses `apply`'s
  replace with `403 authorization_denied`: that is the action's failure, reported as given with the
  server's message — the SDK never lowers it, retries it or reads again.
- **Silence is not an assertion.** An `Update` sends the full replacement body built from the read:
  every stated member replaces the read's, every unstated one is carried from it, and a member stated
  as "none" (`JsonNullable.Null`, for `rank`, `idleTimeoutSecs`, `filterId`, `serviceType`) is left
  **out** of the body. The `version` is the one `plan` read, exactly. A profile's `segment_version`
  is the version of the `create_segment` / `replace_segment` response of the same `apply` when it
  wrote the segment. Members the server defaults (`filterIds`, `enabled`, `terminationAction`) are
  unstated when `null`; state the default to assert it.
- **A `409` is that action's failure.** `apply` stops, nothing is retried, and
  `StepOutcome.reasonCode` carries the body's `reason_code` (`stale_version`, `strands_profile`,
  `duplicate_vlan`, … or a value this SDK has not seen, verbatim); the recovery is to run `apply`
  again, which re-reads. Branch on it, never on the message.
- **No pruning.** This SDK implements §27.6 rule 4's opt-in for no namespace — the only thing
  `apply` removes is a role assignment on a scope the manifest does not list (§27.6.1) — so a segment or profile the manifest does not state is neither reported nor removed, and
  `delete_segment` / `delete_profile` are used imperatively.

**Declined: `webhooks` in the manifest (§27.6, "webhooks stays named and unspecified").** The
namespace is SHOULD-level and 1.51 does not require an SDK to cover it. `ManagementManifest` has no
`webhook(...)` builder call; use the imperative `client.management().webhooks` (§27's ordinary
CRUD — `list`/`create`/`get`/`update`/`delete`) instead.

## Network segments and reply profiles (§36)

`client.network` (contract 1.62) administers a tenant's **segments** — nodes of a reserved
`/network` subtree, each with a VLAN and a Filter-Id envelope — the **reply profile** each owns, and
the tenant's `Session-Timeout` cap. It is plain management CRUD in the shape of §30 and §31, and it
is **human-only**: a service-account token meets `401`.

```kotlin
val segment = client.network.createSegment(
    CreateNetworkSegmentRequest(
        kind = NetworkSegmentKind.ACCESS, siteKey = "default", name = "lab", vlanId = 20,
        rank = 1, filterIds = listOf("lab-in"),
    ),
)
// A profile is written against the segment AS YOU READ IT: it carries the segment's version too.
client.network.createProfile(
    CreateNetworkReplyProfileRequest(
        segmentId = segment.id, segmentVersion = segment.version,
        profile = NetworkReplyProfileInput(sessionTimeoutSecs = 1800, filterId = "lab-in"),
    ),
)
client.network.deleteSegment(segment.id, version = segment.version)   // the version is required
```

- **Every write is conditional on the version you read** and is sent exactly as given;
  `deleteSegment` and `deleteProfile` take a required `version: Long`, so they cannot be called
  without one. **No write is retried** (a `429` or `5xx` is a `NetworkError` after one request), and
  the SDK does not hide the two-version rule of a profile write behind a helper that re-reads and
  retries a `409`: another administrator wrote, and you decide (§36.9).
- **`ConflictError.reasonCode`** is the `409` body's `reason_code`, verbatim and open
  (`stale_version`, `strands_profile`, `has_children`, `site_gone`, `duplicate_name`,
  `duplicate_vlan`, `duplicate_rank`, `profile_exists`, `other`, or one this SDK has not seen); it is
  `null` when the body carries none. Branch on it, never on the message.
- **A `403` is the write gate's.** `AuthzError.action` and `.resourceId` name the permission that was
  missing and the node it was checked on; a refusal for a value rule (a timeout above the cap) names
  neither, and its message — which an SDK does not parse — is the explanation.
- **Reads clamp.** A reply profile reads as the *effective* one: `sessionTimeoutSecs` is lowered to
  the tenant's cap, and `sessionTimeoutClamped` says so. A read-modify-write of a clamped profile
  therefore **cannot restore the stored value**: it can send at most the cap, and what it sends is
  stored from then on. Raise the cap first, with the profile left alone, to restore it (§36.3 rule 6).
- **Closed bodies, open enums.** An unset optional member is absent from the request, never `null`.
  `kind`, `terminationAction` and `serviceType` decode a value this SDK does not know as `UNKNOWN`,
  which is never sent.
- **No decision method.** `POST /api/v1/network/decide` is a FreeRADIUS server's call, over mutual TLS
  with a token bound to its own certificate; no SDK client is or can hold that, so there is no method
  for it and no model for its request or answer (§36.11).

## RFC 7592 client configuration (§28.12)

A client that registered itself through `POST /oauth2/register` received, once, a
`registration_client_uri` and a `registration_access_token`. With those it can read, replace and
delete **its own** registration:

```kotlin
val token = Sensitive.of(storedRegistrationToken)
val current = client.readClientRegistration(registrationClientUri, token)

// An update is a FULL replacement: start from the read (it keeps unknown members,
// jwks / jwks_uri and the CIBA backchannel_* members included, in `extra`).
val updated = client.updateClientRegistration(
    registrationClientUri,
    token,
    current.copy(clientName = "Agent v2"),
)
// The token rotated. Persist it BEFORE doing anything else: the old one is dead.
store(updated.registrationAccessToken!!)

client.deleteClientRegistration(registrationClientUri, Sensitive.of(loadRegistrationToken()))
```

- The URI is used verbatim (query included) and **only at this client's configured origin**:
  another scheme, host or port — or `http` against a base URL that is not `http` on a loopback
  host — is a local `ValidationError` before any request, and the message names no part of the URI.
- The token travels as `Authorization: Bearer` only, on a transport that carries **none** of the
  SDK's session: no session cookie, no access token, no CSRF header, and no redirect following. A
  `401` never enters the §9 refresh guard.
- `updateClientRegistration` drops `registration_access_token`, `registration_client_uri`,
  `client_secret_expires_at`, `client_id_issued_at` and `client_secret`, and sets `client_id`.
- **Writes are never retried** (an update that lost its answer already rotated the token); the
  read is retried per §16 on a transport failure, `408`, `429` or `5xx` only.
- A body with an `error` member is an `OAuthProtocolError` at any status (`invalid_token`,
  `invalid_client_metadata`, …); `error_description` is optional.

## Directory, SAML, SSF and SCIM targets (§29 – §32)

Four §27 namespaces arrived with contract 1.54 – 1.57: `client.directory` (§30, LDAP / Active
Directory), `client.saml` (§29, SAML service-provider registry and IdP credentials),
`client.scimTargets` (§31, outbound SCIM) and `client.ssf` (§32, SSF stream registration). They are
generated like the rest of §27; the tenant in their paths defaults from the client.

```kotlin
// §30: a sparse update. Unset members are not sent; JsonNullable.Null sends `null` and CLEARS.
client.directory.update(UpdateDirectoryConfig(groupFilter = JsonNullable.Null))

// §27.15 note 8: the same for the ten clearable federation members. This clears the metadata
// signing certificate, sets the metadata URL, and leaves every other member as stored. Setting or
// clearing `appleTeamId` and `appleKeyId` needs `clientSecret` in the same request (400 otherwise).
client.federation.updateConfig(
    configId,
    UpdateFederationConfigRequest(
        idpMetadataSigningCertPem = JsonNullable.Null,
        metadataUrl = JsonNullable.Value("https://idp.example/metadata"),
    ),
)

// Moving the connection needs the bind secret again (§30.3 rule 2): the SDK keeps no copy.
client.directory.update(
    UpdateDirectoryConfig(url = "ldaps://dc2.corp.example", bindSecret = Sensitive.of(bindSecret)),
)

// §29: parse an SP's metadata into a draft (stores nothing), review it, then create.
val draft = client.saml.parseSpMetadata(ParseSamlSpMetadata.fromUrl("https://sp.example/metadata"))
client.saml.createServiceProvider(draft.serviceProvider)

// §31 / §32 updates are replacements in which an omitted member takes its DEFAULT:
// read, convert, change, write. toInput() leaves the secret absent (absent keeps it).
val target = client.scimTargets.get(targetId)
client.scimTargets.update(targetId, target.toInput().copy(enabled = false))

val stream = client.ssf.getStream(streamId)
client.ssf.updateStream(streamId, stream.toInput().copy(statusReason = "maintenance"))

// Lowering a stream's ceiling? Use the change-taking form (§32.2, contract 1.62): it sends the
// events_requested and the expected_updated_at it read, and cuts events_requested to the new ceiling.
client.ssf.updateStream(
    streamId,
    stream.toInput(SsfStreamChanges(eventsAllowed = listOf(SsfEventType.SESSION_REVOKED))),
)
```

**Map `external_id` only to an attribute that users cannot write themselves.** It decides which account a
directory entry is (§30.3 rule 11). The server answers `400` for the commonly writable ones.

On `ssf.updateStream`, `eventsRequested` has **three meanings**: absent *resets* the stream to every
event of `eventsAllowed` (widening what the receiver narrowed), `[]` is stored as the receiver's
"none", and a list is stored as given and refused `400` outside `eventsAllowed`. The plain
`toInput()` sends the stream back as read and **cannot know** you are about to lower the ceiling:
cutting `eventsRequested` to the new `eventsAllowed` is then your duty (the `copy()` above would
otherwise be refused `400`, or reset the stream if you dropped the member). `expectedUpdatedAt` is
the server's **own string** (`SsfStream.updatedAtRaw`), never the parsed `updatedAt` rendered again;
a `SsfStream` you decode with your own `Json` has no raw string, and falls back to the rendered
instant. An assigned `null` for `expectedUpdatedAt` (or for a certificate request's `userId`) is
"none": the key is omitted and `null` is never sent.

- `bind_secret`, `credential` and `authorization_header` are `Sensitive` on the inputs; no response
  type declares a secret member, and one a server (wrongly) sent is dropped on decode.
- `ParseSamlSpMetadata` takes exactly one of `metadataUrl` / `metadataXml`; both or neither is a
  local `ValidationError`.
- `ScimTargetAuth` / `ScimTargetScope` are open: an unknown `type` decodes to `.Unknown(type)`, and
  encoding that arm fails locally — it is never sent.
- Every write is single-shot (§27.4 rule 8), the `PATCH` included. The KDoc of each operation
  carries the contract's call-site warnings (secret-on-move, `link_account` signing the owner out,
  retiring the active SAML credential, …).

## SSF receiver (§32.7)

`io.axiam.sdk.ssf.SsfReceiver` is for the **relying party** that receives AXIAM's Security Event
Tokens.

```kotlin
val receiver = SsfReceiver(
    client,
    SsfReceiverConfig(
        issuer = "https://iam.example.com/t/$tenantId",
        audience = "https://rp.example.com",
        keys = SsfKeySource.JwksUri("https://iam.example.com/oauth2/jwks"),
        accessTokenProvider = { client.loginClientCredentials().accessToken }, // ssf.manage
    ),
)

// Push (RFC 8935): verify, then answer 202 — or 400 {"err": …} on a refusal.
try {
    val event = receiver.verifySet(body)
    handle(event.eventType, event.subId, event.event)
} catch (e: SetVerificationError) {
    respond(400, """{"err":"${e.failureReason.pushErrorCode()}"}""")
}

// Poll (RFC 8936): acknowledge what you processed, refuse what failed.
var ack = emptyList<String>()
var errs = emptyMap<String, SetErr>()
while (true) {
    val result = receiver.poll(streamId, SsfPollOptions(ack = ack, setErrs = errs, returnImmediately = true))
    result.events.forEach { handle(it.eventType, it.subId, it.event) }
    ack = result.events.map { it.jti }
    errs = result.refused.associate { it.jti to SetErr.fromReason(it.reason) }
    if (!result.moreAvailable && ack.isEmpty() && errs.isEmpty()) break
}
```

- Verification follows §32.7's nine steps in order and refuses at the first failure with a
  `SetVerificationError` (an `AuthError`) whose `failureReason` is `malformed`, `invalid_type`,
  `invalid_key`, `invalid_issuer`, `invalid_audience`, `invalid_request` or `replayed`.
  `pushErrorCode()` maps `malformed`, `invalid_type` and `replayed` to `invalid_request`.
- Keys come only from the configured JWKS (or a discovery document whose `issuer` matches), fetched
  over the client's TLS policy without its session; an unknown `kid` costs one refetch, at most once
  a minute. The fetched JWKS is cached for 300 s, the lifetime of §10's JWKS cache, so a key the
  transmitter removed stops verifying (§34.2 P6). A JWKS fetch failure is a `NetworkError`, not a
  verdict on the SET.
- A verified SET is **recorded** in the replay store (in memory by default; pluggable; the window is
  seven days and cannot be shorter): one you neither acknowledge nor refuse comes back as `replayed`.
- A SET has no `exp`, so its age is bounded: `iat` older than the replay window, or more than 300 s
  ahead, is `invalid_request`. **The receiver's clock must be synchronized**: one that is more than
  300 s slow refuses every new event, and the transmitter then drops it. The store is asked to keep
  a `jti` for the window plus 600 s. The default `MemoryReplayStore` forgets everything on a restart
  and is not shared between instances, so use a persistent, shared `ReplayStore` in production.
  `SsfReceiver(client, config, clock)` takes a `java.time.Clock` for tests.
- `poll` sends only the members you set and acknowledges nothing itself; it is retried per §16 on a
  transport failure or `5xx`, never on another `4xx`.
- `poll` never records a `jti` it does not return (§34.2 P1). A JWKS or discovery fetch that fails,
  or a replay store that throws, is not a verdict: that SET and the rest of the batch are left
  **unjudged** — not recorded, in neither `events` nor `refused` — so you neither acknowledge nor
  refuse them and the transmitter offers them again. If the batch had already accepted a SET, `poll`
  returns what it judged, lists the rest in `result.unjudged` and emits
  `TelemetryEvent.SsfUnjudged` (the count and `KEY_FETCH` or `REPLAY_STORE`, never a `jti`);
  otherwise it raises the failure.
- A failed JWKS fetch — the first fill, or the refresh of an expired cache — counts toward the
  once-a-minute limit: a SET inside the minute after it makes no fetch and gets no verdict
  (`NetworkError`). A fetch that succeeds is not counted.
- Cancelling a caller is not a failed fetch. A cancelled `poll` that had already accepted SETs throws
  `SsfPollCancelledException` (a `CancellationException`), whose `result` carries them: process and
  acknowledge them, because the replay store has recorded them.

## CIBA (§33)

Client-initiated backchannel authentication: authenticate a user **on another device**. The client
always authenticates — `oidcClientSecret(...)` (`client_secret_post`) or a §6.1 client certificate
(`tls_client_auth`, which sends `client_id` only and uses the `mtls_endpoint_aliases` entry).

```kotlin
// Poll mode.
val initiated = client.cibaInitiate(
    CibaInitiateParams(
        scope = "openid",
        hint = CibaUserHint.LoginHint("ada@example.com"),
        bindingMessage = "W4SCT",
    ),
)
try {
    val tokens = client.cibaAwait(initiated)          // waits `interval` before the first poll
    store(tokens)                                      // redeemed once: store before anything else
} catch (e: OAuthProtocolError) {
    when {
        e.isAccessDenied -> userRefused()
        e.isExpiredToken -> nobodyAnswered()           // also raised locally at the deadline
        else -> throw e
    }
}

// Ping mode: register a notification endpoint and send a token with the request.
val notificationToken = Sensitive.of(randomToken())
val pending = client.cibaInitiate(
    CibaInitiateParams(
        scope = "openid",
        hint = CibaUserHint.LoginHint("ada@example.com"),
        delivery = CibaDelivery.Ping(notificationToken),
    ),
)
// In the handler of POST /ciba/notify — pure, no I/O:
val authReqId = client.cibaHandlePing(request.headers, request.body, notificationToken)
respond(204)                                           // answer first, then poll once
val tokens = client.cibaPoll(CibaPollParams(authReqId))
// No ping by expiresIn / 2? Fall back to client.cibaAwait(pending).

// The signed form (§33.2), for a client registered with a signing algorithm:
val signer = CibaRequestSigner.fromPem(CibaSigningAlg.EDDSA, Sensitive.of(pkcs8Pem), kid = "key-1")
client.cibaInitiate(CibaInitiateParams(scope = "openid", hint = hint, signer = signer))
```

- `cibaInitiate` is **never retried**, on any status or transport error: each accepted call may
  notify a person. A success proves nothing about the user (§33.3 rule 4).
- `cibaPoll` surfaces `authorization_pending`, `slow_down`, `access_denied`, `expired_token` and
  `invalid_grant` as `OAuthProtocolError`; it is retried per §16 within the call on a transport
  failure, `5xx`, `408` or bodiless `429`. A `5xx` is transient whatever its body — AXIAM's own
  `500 {"error":"server_error"}` is a `NetworkError` here, never a terminal answer (§34.2 P8). `cibaAwait` adds 5 s per `slow_down` for good, treats
  `rate_limit_exceeded` and surviving transient failures as one more interval, and raises
  `expired_token` locally rather than poll past `receivedAt + expiresIn`. It does not adopt the
  token set as the client's credential.
- `cibaHandlePing` accepts exactly one `Authorization: Bearer <token>` (scheme in any case),
  compares the token with `MessageDigest.isEqual`, and returns the body's `auth_req_id` as
  `Sensitive`; it never answers the request or calls the token endpoint.
- The signer takes the key **and** the algorithm (`PS256`, `ES256` or `EdDSA`) from the caller, with
  no default, and probe-signs at construction; the signed form carries only the client
  authentication and `request` (claims: every member set, `iss` = client id, `aud` = issuer,
  `iat` = `nbf`, `exp` = +5 min, a fresh 256-bit `jti`). `auth_req_id`, the notification token, the
  key and the `request` string are `Sensitive` / never rendered.

## Building from source

```bash
./gradlew build            # compile + test
./gradlew test koverXmlReport   # tests + coverage report (build/reports/kover/report.xml)
./gradlew dokkaJavadocJar  # API docs jar
```

Targets JVM 17. CI runs on JDK 17 via `gradle/actions/setup-gradle`.

## Client quality-of-life (CONTRACT.md §16–§19)

### Retry policy (§16)

Read-only authorization checks — `checkAccess` (both overloads), `can`, `batchCheck` — retry
transient failures under the contract's normative table: **3 attempts** (1 initial + 2
retries), 200 ms base, 5 s cap, **full jitter** (uniform over `[0, backoff]`), and
`Retry-After` honored as a **floor** (a `429` or `5xx` answer's header, clamped at 60 s).

The sessionless transport (the RFC 7592 registration calls and the SSF poll) turns OkHttp's own
connection-failure retry off, so the attempt cap is the whole story there: the RFC 7592
`readClientRegistration` `GET` over a connection that drops makes 3 sends with retry on and 1 with
`retryDisabled()`. A host whose first resolved address refuses is still reached, because OkHttp 5's
fast fallback tries the next address while connecting, before anything is sent. Every write is a one-shot body and is sent exactly once per attempt: a
management write, the registration `PUT` and `DELETE`, `cibaInitiate`, and the `ssf.poll` / device / CIBA
polls (three §16 attempts in total, no OkHttp replay on top).

This SDK had no §16 policy before — only §9.3's refresh-then-retry-once, which is a different
mechanism. §11.2 rule 5 had been requiring one since it was written.

Only failures that could plausibly succeed on a second attempt are retried: transport errors,
`408`, `429`, `5xx`. A `401` or `403` is an answer, not a transport failure, and surfaces after
exactly one attempt. Nothing that changes server state is ever retried, and **coroutine
cancellation is never retried or swallowed** — it propagates immediately, because a cancelled
scope is the caller's decision rather than the server's failure.

```kotlin
// Turn it off if you own your own retry layer — you know your deadline, this SDK doesn't.
val client = AxiamClient.builder(baseUrl, tenantId).retryDisabled().build()
```

There is deliberately no builder method for the attempt cap, base delay or delay cap: §16.1
forbids raising them, and eleven SDKs agreeing on one table is the point.

### Deterministic shutdown (§18)

`close()` releases the client's local resources. It is idempotent — `compareAndSet` means even
a concurrent double-close does the work once — and any call afterwards throws `NetworkError`
naming the cause rather than silently reconnecting.

**`close()` does not log out.** It never reaches the network. The server-side session
deliberately outlives the client object — that is what lets a process restart and resume — so
a `close()` that logged out would silently end every user's session on each deploy. Call
`logout()` first if ending the session is what you want.

**`logout()` ends the session at both ends.** The client forgets it first, whatever the server answers. If
the access token has expired, or is refused, the SDK refreshes once, for this purpose alone, and logs
out with the result. Only a `204` of the logout is a success; everything else is thrown, a refused
refresh included, because the session may still be live at the server. **After a failed `logout()` do
not tell the person that they are signed out**; say that the sign-out could not be confirmed.

### Telemetry hooks (§19)

Wire metrics without this module depending on any metrics library:

```kotlin
val client = AxiamClient.builder(baseUrl, tenantId)
    .telemetryHook { event ->
        when (event) {
            is TelemetryEvent.RequestEnd ->
                histogram.record(event.duration.inWholeMilliseconds, /* labels */)
            is TelemetryEvent.Retry -> counter.increment(/* labels */)
            else -> Unit
        }
    }
    .build()
```

- **A hook that throws cannot fail the operation that fired it.** One exception: a
  `CancellationException` is re-thrown rather than swallowed — absorbing it would break
  structured concurrency, which is a correctness bug rather than a metrics one.
- **No event payload can carry a token.** `TelemetryEvent` is a **sealed** hierarchy with
  fixed property lists — no code outside the SDK can add a variant.
- **Path templates, not URLs**, so a metric label cannot become a cardinality bomb.

One `RequestStart`/`RequestEnd` pair is emitted **per attempt**, so you can count real wire
calls. See [`examples/telemetry-hook`](examples/telemetry-hook).

### Decision memo (§17) — opt-in, off by default

An optional TTL-bounded cache for `checkAccess` results. **Disabled by default**, because
§11.2 rule 6's ban on caching authorization decisions is still the default behaviour.

```kotlin
val client = AxiamClient.builder(baseUrl, tenantId)
    .decisionMemoTtl(Duration.ofSeconds(5))
    .build()
```

**What you are accepting.** The staleness bound is the TTL, in *both* directions: a grant
revoked on the server can still read as allowed for up to the TTL, and a grant just added can
still read as denied for up to the TTL.

> **Reads-your-own-writes is not guaranteed.** An admin UI that grants a role and immediately
> re-checks is the case that breaks, and it breaks silently. If that is your workload, leave
> this off.

The TTL is clamped to 5 seconds rather than rejected. Allows and denies are memoized
identically — asymmetric caching would leak which outcome occurred through latency. Failures
are never memoized: caching a transport error as a deny would turn a blip into a TTL-long
outage. The memo is cleared on `login`, `verifyMfa`, `refresh` and `logout`, since entries are
keyed by subject rather than by session. It is safe for concurrent use.
