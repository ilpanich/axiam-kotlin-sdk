# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security

- An organization or tenant id taken from the session goes out only under the credentials of that
  session: when another coroutine signs in or out in between, the call fails with `AuthError` and
  sends nothing. Management calls and `opaqueEnrollmentForSelf` (§27.4 rule 3, TA-49, R-29).
- `SECURITY.md` states how to report a vulnerability and which releases are supported.
- CI: the Gradle wrapper checks the distribution against its published SHA-256, and only
  the documentation publishing job holds `contents: write`.
- `manifest().apply` now changes a role grant whose `effect` or scopes differ from the manifest
  (revoke, then grant). Before, a stated `deny` on a grant the role held as `allow` was reported as
  `NO_CHANGE` and never applied. If the grant is refused after the revoke, the outcome says that the
  role holds neither (`roleHoldsNeither`).
- The reactor runtime checks an event over the received bytes, refuses a body over 1 MiB or nested
  more than 128 levels before anything is parsed, settles every delivery whatever it holds (a deeply
  nested body used to throw `StackOverflowError` into the consumer), and stops waiting for a handler
  after the event's `timeout_ms`. `ReactorProtocol.canonicalEventBytes` now returns the received bytes
  with the signature value replaced by `null`, and throws on a body that does not end in one; ids in
  an event are accepted in the `8-4-4-4-12` form only.
- **Breaking.** `ES384` (P-384) is accepted beside `EdDSA` for access tokens, ID tokens, logout tokens and security
  event tokens, each algorithm bound to its key type (contract 1.77). DPoP proofs are accepted with
  `PS256`, `ES256`, `ES384` or `EdDSA`, the header naming the algorithm of the embedded key: an `RS256`
  proof, which was accepted before, and a `jti` of more than 256 bytes are now refused.
- The revocation feed no longer fetches on the request path: one fetch at a time runs in the
  background with a 5 s deadline, only the first is waited for, the held set ages out after the
  document's `ttl`, and three failures in a row are logged once. `Builder.revocationFeed()` with no
  feed builds one on the client's own HTTP stack.
- `SsfReceiver`: cancelling a caller no longer counts as a failed or limited key fetch, SETs that need
  the same keys share one fetch, and a cancelled `poll` that had accepted SETs throws
  `SsfPollCancelledException` carrying them, where they were lost before.
- **Breaking.** Every address a request is sent to is `https`, or `http` on a loopback host
  (`localhost`, `127.0.0.0/8`, `[::1]`), with no opt-out (contract 1.77 §6): `JwksVerifier`,
  `RevocationFeed` and the endpoints a discovery document names were not checked before. A redirect
  from `https` to `http` is not followed. `Builder.httpClient` now documents that the base client's
  host name verifier stays in effect.
- The session (bearer token, cookies, CSRF token, tenant header) goes only to the base URL's origin:
  scheme, host and port. It was bound to the host name alone.
- With `Builder.expectedIssuer`, a discovery document naming another `issuer` is refused.
- `IntrospectionResult` carries `cnf`, `aud` and `permissions` (contract 1.77). Without `cnf` a
  service deciding on introspection could not see that a token was sender-constrained.
- A `resourceMetadataUrl` outside `/.well-known/oauth-protected-resource` no longer exempts its path
  from authentication; it is still announced.
- `InMemoryJtiStore` sweeps expired entries at intervals, not with a full scan on every claim.
- `SecondFactorRequired` (a subtype of `AuthzError`) for `403` `step_up_required` with
  `reasonCode` `second_factor`; `SecondFactorProof` and overloads that take it, and the step-up token,
  on `mfaConfirm`, `webauthnRegisterFinish`, `users().deleteMfaMethod`, `users().resetMfa` and the
  provider-link operations; `webauthnStepUpStart`; `callbackConfigId` and `iss` on `ssoComplete`,
  `ssoCompleteOauth2` and the link completions (contract 1.77). A request carrying one of these proofs
  is not sent again after a `401`.
- Protection API calls (`uma*` with a PAT) carry the PAT alone; the client's session token replaced it.
- `batchCheck` splits a longer list into requests of at most 100 and fails when a request fails or
  answers with another number of results; an `action` or `scope` over 256 bytes is refused.
- `umaReadResource`, `umaUpdateResource` and `umaDeleteResource` refuse an id that is not a UUID.
- `logout()` ends the session that is current when it is called. While a refresh of an earlier session
  was still in flight, it waited for that refresh and logged out with its result: the earlier session
  ended, and the current one stayed live at the server (contract 1.77, §9 rule 9).
- After a newer sign-in, an overtaken `loginOpaque` sends neither `login/finish` nor the password of
  its fallback; before, only a `logout()` or `close()` stopped them. `deviceLogin` overtaken during
  discovery no longer starts the grant.
- `ssoComplete`, `ssoCompleteOauth2`, `ssoCompleteHandoff`, `loginClientCredentials`,
  `loginWithProviderIdToken` and `deviceLogin` on a closed client throw `NetworkError` and send nothing;
  the three `ssoComplete*` calls signed it in again.
  So do `oidcDiscover`, `introspect`, `revoke`, `ssoStart`, `ssoStartOauth2`, `ssoProviders`,
  `deviceAuthorize`, `tokenExchange`, `logoutUrl`, `verifyLogoutToken` and the UMA calls.
- `logout()` whose session has a running refresh that fails is still sent once with the access token
  held, an expired one included (contract 1.77, §9 rule 9).
- Conformance statement: contract 1.77.

## [1.9.0] - 2026-12-31

### Added

- Take the three text path parameters as String

- Report the error of a failed role restore

### Changed

- Re-vendored `openapi.json` and `management-registry.json`. The spec gains the browser-only
  `POST /oauth2/authorize/logout`, AXIAM's own sign-out confirmation, which no SDK operation calls.
  The SDK's API is unchanged by this.
- **Contract 1.76** (§34.20). Re-vendored `CONTRACT.md`, `openapi.json`,
  `management-registry.json` and `proto/`; 216 operations in 30 namespaces. The new operations need
  AXIAM 1.9.0 or later.
  **Upgrade note:** several records gain a property, so positional construction needs it
  (`AccountLockReport` gains `addressHistory` first among them, and `WebauthnCredential` gains
  `algorithm`, which changes its constructor and `copy`); recompile code built against 1.8.0.

- State contract 1.76, the upgrade notes and that AXIAM asks before ending a session

- re-vendor contract 1.76 and regenerate the management surface

- Order the new imports

- re-vendor openapi.json and management-registry.json

- Bump com.rabbitmq:amqp-client

### Added: contract 1.76

- `emailTemplates` (8 operations) and `privacy().getOidcConsentClient`.
- `privacy().downloadExport` and `tenants().exportAudit` return the export as `ByteArray`, exactly as
  received (they threw it away before). `downloadExport` is sent once: its link works once.
  **Upgrade note:** recompile; the return type was `Unit`.
- `tokensValidAfter`, `AccountLockReport.addressHistory` (empty when the server sends none),
  `linkDeletionGraceDays` (carried by `toInput` of a directory configuration) and `algorithm` on MFA
  methods, enrolled WebAuthn credentials and compliance report entries.
- `privacy().downloadExport`, `privacy().withdrawScopeConsent` and `users().deleteMfaMethod` take
  the token, client id and method id as `String`, which is what the server takes (a TOTP method is
  `totp`, a client id can be a URL).
  **Upgrade note:** the `UUID` forms are deprecated; pass `id.toString()`. An untyped function
  reference to one of these names is now ambiguous.

### Fixed

- Path parameters that are text (an e-mail template kind among them) are generated as `String` and
  stay in their own segment: `""`, `"."` and `".."` are refused before any request, also by
  `SsfReceiver.poll` and the UMA resource calls.
- `platform().health`, `platform().ready` and `privacy().cancelDelete` need no session; they were
  refused without one, so an account marked for deletion could not be kept through the SDK. Made
  without a session, they adopt no cookie or CSRF token the answer sets.
- A transfer that breaks off is a `NetworkError` (a management `GET` is retried), no longer a raw
  `java.net.ProtocolException`.
- `serviceAccounts().rotateSecret` drops the `authenticateDevice()` token of the account it rotates.
- The OIDC callback no longer puts the token endpoint's message, the link's `error_description`, or
  an `error` that is not an RFC 6749 code into the `401` body; a failed fetch of the signing keys is
  logged as a warning.
- `AccountLockReport` and `AddressChange` leave e-mail addresses out of `toString()`.
- A management answer that does not decode no longer quotes any of itself in the error.
- `privacy().cancelDelete` is sent once: it spends a single-use token and was retried as a `GET`.
- `reactorConnectionFactory` refuses a URL whose host or port cannot be read (`my_broker`, port
  `99x`): the RabbitMQ client would have dialled `localhost` as `guest`. It names no scheme but
  `amqp`.
- A `GET` is redirected only within its origin (or `http` 80 to `https` 443 of the same host); any
  other redirect is a `NetworkError` without the `Location`, and a discovery request carries no
  bearer. **Upgrade note:** a deployment that redirects reads to another host or port must be
  addressed directly.
- The reason logged for a failed sign-in holds no control character, and an answer that does not
  parse is not quoted in the error.
- `reactorConnectionFactory` no longer puts the broker URL, which can hold a password, into an error
  or its cause.
- A manifest role rebind cancelled while the unassign was refused no longer assigns the previous
  binding again; a `409` to a restore after an unanswered unassign is logged, and a binding that may
  be lost is logged.
- `plan` and `apply` of one client now wait for each other: a second run that overlapped a role
  rebind could create the binding again without its `tenant_scope`.

- Adopt nothing from the answer to a call made without a session

- Send health, ready and cancel_delete without a session

- Report a broken-off answer as NetworkError and drop a rotated token at once

- Return exports, send single-use GETs once, follow reads within the origin

- Quote no answer in parse errors and no control character in the log

- Keep the broker URL out of errors and dial no default host

- Repeat nothing of a callback link or of a failed exchange

- Let an unassign finish, restore only when it may have removed, one run at a time

- Accept only the canonical form of a resource id

- Restore a rebind when the coroutine is cancelled

### Fixed: a resource id is accepted in its canonical form only

- `requireAccess` and `@AxiamRequireAccess` take a resource id in the 36-character UUID form only.
  A short form such as `1-1-1-1-1`, which `UUID.fromString` pads to another id, is now a
  `400 invalid_request`.

### Fixed: a coroutine cancelled during a role rebind keeps the previous assignment (CONTRACT §27.6.1)

- A manifest rebind unassigns and then assigns. Cancelling `apply` in between also cancelled the
  restore, which could leave the account without the role. The restore now runs whether or not the
  caller is cancelled, and the cancellation is rethrown afterwards. That includes a cancellation
  while the unassign is in flight.
- The restore waits at most as long as the client's timeouts allow one request (30 seconds when
  they set no limit), and is reported as failed after that.
- A cancelled `apply` now throws the cancellation instead of returning a report with a failed step.

### Added: the error of a failed role restore (CONTRACT §27.6.1)

- `ApplyReport.StepOutcome.restoreError`: when a rebind fails and restoring the previous binding
  fails too, the restore's own error. `null` otherwise; `message` and `restoreSucceeded` are
  unchanged. It is not a constructor property, so existing calls, `copy` and destructuring keep
  working; `copy`, `equals` and `toString` leave it out.

## [1.8.0] - 2026-12-28

### Fixed: an empty tenant scope is refused, not dropped (CONTRACT §5.2.3 rule 1)

- `roles.assignTo*` with `tenantScope = emptyList()` now throws `ValidationError` and sends nothing.
  Before, the member was left out and the role was assigned for every tenant.
- A role manifest refuses, before any write, to carry an empty `tenant_scope` the server holds.
- **Upgrade note:** pass `null`, not an empty list, to assign for every tenant.

### Fixed: a tenant configured as a UUID is sent as `tenant_id`

- Sign-in, the OPAQUE operations, discoverable passkey sign-in and the password reset request sent it
  as `tenant_slug`, which the server does not accept.

### Added

- `OpaqueEnrollment.toManagementModel()` gives the type `CreateUserRequest.opaque` takes.

- `axiamOidcLogin(tenantId = …)`: the tenant UUID of the code exchange (§12.8 rule 5).
- One role on several scopes in a manifest (RS-1, §27.6.1): a subject's `roles` may name a role
  once per resource, plus tenant-wide. New `ManagementPlan.Change.REMOVE` and
  `ApplyReport.Status.REMOVED` (**source break** for an exhaustive `when`).
  **Upgrade notes:** `apply` now removes assignments the manifest does not list, for each role it
  names for a subject, so run `plan` first and read the `REMOVE` entries. Moving a role, or adding a
  second scope, needs AXIAM 1.8.0 or later (an older server answers `409` and the
  old assignment stays). Manifest refusals are now `ValidationError`, a subtype of the
  `NetworkError` thrown before.
- Post-quantum key exchange (PQ-1, §6.2 rule 7): REST and AMQP list `SecP256r1MLKEM768` and
  `SecP384r1MLKEM1024` after `X25519MLKEM768` on a JDK whose JSSE has them (none of 17, 21 or 25.0.5),
  and never offer a pure ML-KEM group. `preferStrongestKex` is not offered (see the README).

- Convert an OPAQUE enrolment for user requests

- Vendor contract 1.75 and its management surface

- Expose managed on listMyProviderLinks

- Link a provider without a password, and link offers at sign-in

- Verify the v2 signature (H-131, CA-08)

- One role on several scopes in a manifest (RS-1)

- Offer SecP256r1MLKEM768 and SecP384r1MLKEM1024 where the JDK supports them (PQ-1)

### Fixed: what a sign-in sends, and what a late or an OPAQUE one answers (contract 1.75)

- **A sign-in no longer sends the previous session**: its access, refresh and CSRF cookies, bearer token and
  `X-CSRF-Token` stay behind. The provider sign-in's binding cookie is still sent.
- **A late challenge is refused**: an MFA challenge or a required MFA setup that answers a `login` or
  `loginOpaque` after a logout, or after a later sign-in was adopted, is an `AuthError`.
- **`loginOpaque` returns `mfaSetupRequired` with the `setupToken`**, as `login` does, when the tenant requires
  MFA and the account has none. It threw `AuthzError`, and the token was lost.

### Documentation

- The conformance statement is now contract 1.75 as a whole.
- Which attribute may be mapped to `external_id`; which operations take a console sign-in only; the
  permission `authz:check_as` that `requireAccess` needs.

### Added: contract 1.75 management surface, and the end user's address on a token exchange

Vendors `CONTRACT.md` 1.75 with its `openapi.json` and `management-registry.json` (207 operations).

- **`oauth2Clients.revokeRegistrationToken(tokenId)`** ends an initial access token that has not been used;
  `RegistrationTokenResponse.revokedAt`. Needs AXIAM 1.8.0 or later.
- **`TokenExchangeParams.clientIp`** sends the end user's address as `axiam_client_ip`, as given. Never taken
  from a request header, never logged. AXIAM before 1.8.0 ignores it.
- **`PrincipalScope.actingTenantName`**: the display name of the acting tenant, a label only.
- The 1.7.1 constructors and `copy` functions of both types stay for compiled callers.
- New model members: `managesAccounts` of a federation configuration; `allowedClientIds` and `singleUse` of its
  `tokenExchange` block; `secretGraceSecs` and `previousSecretExpiresAt` of a webhook; `previousStatus` of an
  account-lock report. The generated models are data classes with named parameters: a positional
  constructor call of one of them can shift.
- A federation configuration of a server up to AXIAM 1.7.1 reads `managesAccounts`, `allowedClientIds` and
  `singleUse` as `false`, an empty list and `false`.

### Fixed: a manifest `apply` treats a `404` on an unassign as removed

- AXIAM 1.8.0 answers `404` when a role is unassigned on a scope the subject does not hold it on.
  `manifest().apply` counts that as removed, for a remove and for the first half of an `inherit`
  change, and goes on; other errors are reported as before. A direct `roles().unassignFrom*` call
  still throws `NotFoundError`.
- Only AXIAM's own `404` counts: its body says `"error": "not_found"`. A `404` of a gateway, or one
  without a body, fails the step. New `AuthzError.error` and `AuthzError.reasonCode`, inherited by
  `NotFoundError` and `ConflictError`.
- When an `inherit` change finds the old assignment gone and the new one fails, the message says
  that the subject holds neither.

### Added: provider linking without a password, and link offers (CONTRACT §38, contract 1.75)

Additive; the released operations send the same requests.

- **Step-up at a linked provider**: `startProviderLinkStepUp(linkId, redirectUri)` and
  `completeProviderLinkStepUp(state, code)`. The token or the current password goes into the new type
  `LinkProof` (`LinkProof.stepUpToken`, `LinkProof.password`) for `startProviderLinkWithProof`,
  `unlinkProviderWithProof` and `linkProviderIdTokenWithProof`.
- **Native attempts that start at the server**: `startNativeProviderLink(provider)`; pass its `nonce`
  and `state` to `linkProviderIdTokenWithProof`.
- **Link offers at sign-in**: `AuthzError.linkOffer` on the `409` of `ssoComplete`,
  `ssoCompleteOauth2` and `ssoCompleteHandoff`; `getProviderLinkOffer`, `declineProviderLinkOffer` and
  `acceptProviderLinkOffer(offer, proof?)`.
- `MyProviderLinks` has `stepUp` and `firstPassword`, `LinkedProvider` has `canStepUp`; all optional.
  The 1.7.1 constructors and `copy` functions stay for compiled callers.
- **`MyProviderLinks.managed`**: a provider manages the account, so the person cannot change its links
  (`403` with `reasonCode` `managed_by_provider`) unless an administrator invited them. `false` for an
  older server. The SDK refuses nothing by itself.
- `AuthzError.serverMessage` and `AuthError.reasonCode`. New types `ProviderLinkStepUp`,
  `NativeProviderLinkStart`, `ProviderLinkOffer`.
- An answer of a link operation that is not JSON is reported without the parser's own message, which
  quotes the answer.

### Security: webhook signature v2 (CONTRACT §13, contract 1.75)

- `AxiamWebhooks.verify` checks the `v2` signature, which covers the delivery id and the event type,
  when `deliveryHeader` and `eventHeader` are given. With a `v2` present and both given, a wrong
  `v2` is refused whatever `v1` says.
- New: trailing parameter `requireV2` (off by default), `WebhookEvent.signatureVersion`, enum
  `SignatureVersion`. The 1.7.1 `verify` signature and the 4-argument `WebhookEvent` constructor
  stay, so compiled callers keep working. A header with only `v2` is accepted.
- **Behaviour changes:** `deliveryId` is no longer the unsigned header echoed back: after `v1` (every
  server older than AXIAM 1.8.0) it is `null`, and `eventType` is the body's `event` member. `eventHeader`
  is an input again, returned only after `v2`. `t` must be digits only, and a stale delivery is
  reported as stale before its signature is checked. Only ASCII hex is hex, and only spaces and tabs
  are removed around an element, a key and a value.
- An element without `=` is a key with an empty value: a second, bare `t` is refused, and a bare `v2` or
  an empty `v2=` counts as a `v2`: with both headers given it is refused, whatever `v1` says.
- After `v1`, `eventType` is `null` for AXIAM's user events, whose body has no `event`. Do not use
  the `X-Axiam-Event` header in its place.
- Deduplicate on webhook plus `deliveryId` from a `v2` result only: claim it atomically with a short
  lease before the work, and extend it to at least 24 hours after the work succeeded.
- Upgrade order: the server (AXIAM 1.8.0 or later), then the SDK, pass the two headers, then switch `requireV2` on.

### Upgrade notes

- `logout()` after `authenticateDevice()` sends nothing and succeeds: it discards the device token,
  which names no session at the server. Before, it threw "no active session".
- A sign-in that sets no access cookie now throws `AuthError`; before, it returned success and left
  the client without a session. Check that no proxy strips `Set-Cookie`.
- A sign-in that completes after a later-started one has signed in now throws `AuthError`.
- `deviceLogin`, `devicePoll`, `cibaAwait` and `cibaPoll` are abandoned with `AuthError` when the
  client signs in or out while they run, also when started without a session. A device grant used
  to sign another party in needs its own `AxiamClient`.
- `oidcExchange`, and so the Ktor login, throws `AuthError` (reason `id_token_missing`) when the
  answer has no `id_token`. AXIAM always sends one.
- A manifest with two resources of one name under one parent is refused when it is built, before
  any request. Merge them into one spec.

### Changed

- Longer timeouts and generated passwords in the session tests

- Vendor contract 1.75 with the passed empty tenant scope rule

- State conformance to contract 1.75

- Name server versions by release, and correct five notes

- Require an outcome for the waiter of a cancelled refresh caller

- Use resource UUIDs in access checks

- Name the organization by its own slug and sign the device in

### Fixed

- Send a tenant configured as a UUID as tenant_id

- Refuse an empty tenant scope instead of dropping it

- A sign-in sends nothing of the session before it

- Read the signature header as the shared vectors do

- Report every logout the server did not confirm

- Count only AXIAM's own 404 as removed; keep an empty v2

- Treat a 404 on unassign as removed (S2-R6)

- Let a public client revoke a token with its client id alone

- Follow no redirect for a request other than GET or HEAD

- Logout of a device token discards it and sends nothing

- Fail a sign-in answered without an access cookie

- Refresh and replay the account operations answered 401

- Order sign-ins by start, bind polls and the session's state to their session

- Refuse a code exchange answered without the ID token it asked for

- Refuse a manifest naming one resource twice under one parent

- Send a write or a single-use credential to the server at most once

- Refresh and replay a management call answered 401

- Stop retries and multi-request operations at a session change

- Commit a sign-in in one step and end the session at the server

- Refuse a manifest resource the server holds twice under one parent

- Hold requests, logout and refresh to the session they belong to

- Narrow settled refresh reuse and keep replay entries for the whole window

- Require a non-empty string sub in ID and logout tokens

- Hold every judged time claim to one numeric range

- Send the tenant from the Ktor callback handler

- A late refresh does not bring a session back

- Refuse two manifest specs with one natural name

- A malformed audience list does not fall back to the single value

- Guards need an audience decision and refuse permission tokens by default (H-059)

- Cover time claims near the limits of their types on every path (H-045)

- Bound a SET's age so a captured one cannot be replayed (H-116)

- Let the JWK decide the signature algorithm (CA-07)

- Refuse empty HMAC keys, tokens without a subject and unreadable times (H-045, H-046)

- Refuse a NUL in an OPAQUE password before the C call (H-054)

- Take the webhook event type from the signed body (H-080)

### Security

- `revoke` works for a public client: with no secret configured it sends `client_id` alone instead
  of failing before the request (contract 12.1 rule 4).
- No redirect is followed for any request other than `GET` or `HEAD`, the authorization checks and
  a `301`, `302` or `303` answer included.
- A sign-in answered `200` without a live `axiam_access` cookie (SSO and WebAuthn completions
  included) fails with `AuthError` and leaves the previous session as it was.
- `mfaEnroll`, `webauthnRegisterStart`, `opaqueEnrollment`, `resendVerification`,
  `resendOwnVerification`, `requestPasswordReset` and `listMyProviderLinks` are refreshed and replayed
  once after a `401`, like every other call (contract 9 rule 1). A request carrying
  `current_password` or a one-time token, code or proof is never replayed.
- A `401` that arrives for a token already replaced by a refresh is replayed with the current
  token; no second refresh is made (contract 9 rule 6(d)).
- Sign-ins are ordered by when they started: an older one that finishes late no longer replaces a
  newer session.
- A device or CIBA poll belongs to the session it was started in; after a sign-in or logout nothing
  more is sent and no answer is returned.
- The first send of a call is bound to the session it was asked in, not only its retries.
- The tenant remembered for `opaqueEnrollmentForSelf` ends with its session.
- A decision stored in the memo while `logout()` begins no longer survives it (contract 17.1).
- A code exchange answered without the ID token it asked for (a nonce is expected, or the scope
  contains `openid`) is refused and its tokens are dropped. A refresh is not affected.
- No request that changes state or spends a single-use credential is sent a second time by the HTTP
  transport (contract 34.2 P11): every sign-in, code and grant exchange, device and CIBA poll,
  account operation and write. A connection that fails before the request is written still falls
  back to the next address, and reads behave as before. **Upgrade note:** where a pooled connection
  drops after the request was written, the caller now gets `NetworkError` instead of a silent second
  attempt; whether the server acted is unknown, so check before repeating a write. Those requests
  also no longer follow a `307`/`308` redirect or repeat on `408`, or `503` with `Retry-After: 0`.
- A management call answered `401` is refreshed once and replayed once, as the authorization
  checks already were (contract 9 rules 1 and 2). The replay belongs to the session of the first
  send, and a second `401` reaches the caller, as does the `401` itself when the refresh fails. A
  call carrying `current_password` is not replayed, and a management call is no longer refused
  locally merely because the access cookie has expired.
- A retry, and an operation of several requests (`listAll`, manifest `plan`/`apply`), sends nothing
  more once a login, logout or close has happened; the caller gets `AuthError` (`apply` reports the
  step as failed and stops). A device-grant or CIBA loop sends nothing after `close()`.
- A sign-in of any kind becomes the session in one step, once its response has been read: cookies,
  CSRF token, device token, principal reach and decision memo change together. A response that cannot
  be read, or an MFA challenge, leaves the earlier session as it was, and a sign-in overtaken by
  `logout()` or `close()` signs nothing in and throws `AuthError`.
- A response that arrives after the session changed stores no cookie and no CSRF token, a refresh
  made for an earlier session is not sent, and a decision asked under one session is not remembered
  for the next. A settled refresh never answers an explicit `refresh()`.
- `logout()` clears the client before it sends. When the access token has expired, or the logout is
  answered `401`, it refreshes once for that purpose alone and logs out with the new token, so the
  session ends at the server. A refresh already in flight is waited for, not repeated; if that one
  fails, the logout is sent once with the access token held. Before, an expired access cookie made
  `logout()` throw and left the server session alive.
- Only a `204` of the logout is a success (contract 9 rule 9, contract 1.75). Everything else is thrown,
  a refresh refused with `401` included: it does not prove that the session is over. **Upgrade note:**
  catch the exception of `logout()`, and do not tell the person that they are signed out after one.
- The transport no longer re-sends a refresh or a logout on a fresh connection: a single-use refresh
  token sent twice reads as theft.
- A refresh of an earlier session that fails gives its callers `AuthError`, as a successful one does.
- Sign-in, refresh and logout have a whole-call deadline (the connect, read and write timeouts
  together, unless a call timeout is set), so a body that trickles in cannot hold callers for ever.
- Manifest `plan` and `apply` refuse, before writing anything, a resource for which the server holds
  two resources of that name under that parent; before, the first one listed was taken (§27.6 rule 2).
  **Upgrade:** rename or remove the duplicate.
- A request belongs to the session it was sent under: a `401` handled after a login, logout or close is neither refreshed nor replayed (contract 9 rule 8).
- `logout()` and `close()` clear every cookie at every path, the CSRF token and any adopted token, whatever the server answers; afterwards an authenticated call fails with `AuthError` before it is sent (contract 9 rule 9).
- Automatic refresh still works once the access cookie has expired out of the cookie jar.
- A replay entry outlasts the window it guards (a reactor nonce is still known at the last instant its message is accepted; a DPoP `jti` is kept 5 s beyond its `iat` window), and a settled refresh result is handed only to a caller that still holds the token it replaced (contract 9 rule 6(d)).
- An ID token without a non-empty string `sub` is refused (it used to yield an empty `sub`). In a
  logout token a `sub` or `sid` that is present must be a non-empty string.
- Every judged `exp`, `nbf` and `iat` (access, ID, logout, SET, DPoP, permission entry) must be a
  number in 0..253402300799; a string, `null` or a negative value is refused. A fraction is accepted
  (`exp` rounds down, `nbf` and `iat` up), in permission entries too.
- A logout token or SET whose `nbf` is in the future beyond the clock tolerance (at most 60 s, and
  300 s) is refused.
- Ktor `axiamOidcLogin`: a client built from a tenant slug that never signed in failed the code
  exchange after the user had signed in. Without any tenant UUID the routes now answer
  `500 configuration_error` before the redirect.
- A refresh still in flight when the client logs in, logs out or is closed no longer restores the
  earlier session's tokens, cookies or CSRF token; the callers waiting on it get `AuthError`
  (§9 rule 8).
- A manifest that declares two specs with one natural name (user, group, role, service account) is
  refused before any request (§27.6.1).
- A blank value in `expectedAudiences` no longer falls back to `expectedAudience`: the list counts
  as not configured and the guard refuses to start.
- **Breaking.** A guard states its audience (H-059). `install(AxiamAuthentication)` and
  `AxiamClient.verifySession` throw `ValidationError` unless exactly one of an expected audience and
  `acceptAnyTenantAudience()` is set; before, a guard with neither admitted a token issued for any
  service of the tenant. **Upgrade:** add `.expectedAudience("axiam:user")` (or `"axiam:m2m"`, or
  your resource URL) to the client the guard uses; `.acceptAnyTenantAudience()` keeps the old
  behaviour. New: `expectedAudiences(...)`, `acceptAnyTenantAudience()`.
- **Breaking.** A UMA permission token (RPT) is refused with `401` by default (§10.1 rule 14).
  **Upgrade:** a resource server that takes RPTs sets `.acceptPermissionTokens()` beside
  `.expectedAudience("axiam:user")`. An admitted RPT carries `AxiamUser.permissions`, passes
  `requireAccess` only within that list and never `requireRole`/`requireScope`. `AxiamUser` gained
  the `permissions` property, so code calling its `copy(...)` or constructor with default arguments
  must be recompiled.
- `AxiamWebhooks.verify` no longer returns `WebhookEvent.eventType` from the unsigned
  `X-Axiam-Event` header, which anyone holding one signed delivery could rewrite (H-080). It is now
  the signed body's top-level `"event"` string, or `null` when the body has none; `eventHeader` is
  not returned for a `v1` delivery (a `v2` result returns the signed value, see above). **Upgrade note:** AXIAM's current user event bodies carry no `event`
  field, so a receiver that routes on `eventType` gets `null` and must decide what to do with the
  header value itself, knowing it is unauthenticated.
- The SSF receiver refuses a SET older than the replay window or dated more than 300 s ahead
  (`invalid_request`), so that a captured SET cannot be accepted again once its `jti` is forgotten
  (H-116). **Upgrade note:** keep the receiver's clock synchronized. A `ReplayStore` is now asked to
  remember a `jti` for the replay window plus 600 s, not for the window; size its expiry from the
  value it is given. New: `SsfReceiver.MAX_IAT_AHEAD` and a constructor taking a `java.time.Clock`.
- A JWKS key whose `alg` member is present and is not `EdDSA` (`""` and `null` included), or whose
  curve is not Ed25519, verifies nothing: access token, ID token, logout token and SET alike
  (CA-07). An entry of a type the SDK does not know no longer makes the SSF receiver's JWKS
  unreadable. AXIAM's own JWKS is unaffected.
- An empty HMAC key is refused (H-046). `ReactorServeOptions`, `ReactorProtocol.verifyEvent`,
  `signedReply` and `deriveTenantKey` throw `ValidationError`; `AxiamWebhooks.verify` returns
  `Failure(SignatureMismatch)`. Before, an empty webhook secret or signing key escaped as the JDK's
  `IllegalArgumentException` from those helpers, or was accepted at construction. **Upgrade note:**
  configure the key; code that caught `IllegalArgumentException` around these calls must catch
  `ValidationError`. An infinite reactor `freshnessSkew`, which switched the freshness check off, is
  refused as well.
- A token whose `sub` is absent, empty or not a string is refused (§10.1 rule 13), by
  `verifySession` and by `JwksVerifier.assertLocalClaims` (H-045).
- A token whose `exp`, `nbf` or `iat` is too large to convert is refused. A huge `nbf` used to wrap
  into the past and admit the token. A DPoP proof with such an `iat` is an `AuthError` instead of a
  `DateTimeException`.
- An `issued_at` too far from now to count in milliseconds is stale in `ReactorProtocol.isFresh`
  instead of an `ArithmeticException`, and a DPoP `leeway` of more than 36500 days is refused.
- A manifest reads every assignment a subject holds of a role, not only the last one listed, and a
  failed restore of a binding now reports its own error.
- The UMA resource-server example never answered a request (Ktor inside `runBlocking`), named the
  tenant by slug and had no client able to ask for decisions; it now runs.
- OPAQUE: a password containing a NUL character is refused with a `NetworkError` before the native
  call, instead of being cut at the NUL by the C ABI (H-054).

## [1.7.1] - 2026-12-22

### Changed

- **The newest CI leg now runs on Kotlin 2.5.0** (was 2.4.21; 2.5.0 is the current GA).
  `SupportedVersions.NEWEST_TESTED_KOTLIN` is now `"2.5.0"`. The default build plugin stays at 2.4.21
  because CodeQL's Kotlin extractor does not support 2.5.0 yet. The published artifact is unchanged: it still
  targets the 2.2.21 floor (`kotlinFloor`), JVM 17 floor, JDK 27 newest. The 2.5.0 compiler warns that
  language version 2.2 is deprecated, so a future compiler will force the floor up.

- Monthly dependency and toolchain update (2026-12)

- Bump the minor-patch group with 3 updates

- Bump gradle/actions/setup-gradle

### Fixed

- Keep the default Kotlin plugin at 2.4.21 for CodeQL

## [1.7.0] - 2026-12-21

### Added

- **Contract 1.74 — §38, linking a sign-in provider to the signed-in account.** `listMyProviderLinks()`,
  `startProviderLink(...)`, `completeProviderLink(...)`, `unlinkProvider(...)` (browser link, row 1) and
  `linkProviderIdToken(...)` (native ID-token link, row 3, with a `ProviderNonce` overload) on `AxiamClient`, with
  the `account.LinkedProvider`, `LinkableProvider`, `MyProviderLinks`, `ProviderLinkStart` and
  `ProviderLinkResult` types. Console sign-in only (rule 9): refused locally when the client holds no `login()`
  session or holds an adopted device token. One cookie jar from start to completion; no retry or refresh on any
  status; `current_password`, `invitation_token`, `id_token`, `nonce` and `code` are `Sensitive<String>`.
- **Contract 1.74 — four `users` operations** (registry 206 operations): `listLockReports` / `listLockReportsAll`,
  `getLockReport`, `resolveLockReport` and `inviteProviderLink`, with the `AccountLockReport`,
  `AccountLockReportStatus`, `UnlockOutcome`, `UnlockRequest`, `UnlockResponse`,
  `CreateFederationLinkInvitationRequest` and `FederationLinkInvitationResponse` models (open enumerations).
- **Own-account step-up (§5.2 rule 4).** `UpdateUserRequest.currentPassword` and
  `OidcAuthorizeRequest.currentPassword` (`Sensitive<String>`); new overloads `users().deleteMfaMethod(userId,
  methodId, currentPassword)` and `users().resetMfa(userId, currentPassword)`, which send
  `{"current_password": …}` when a password is given and no body and no `Content-Type` otherwise;
  `mfaConfirm(totpCode, currentPassword)` and `webauthnRegisterFinish(stateToken, credentialName, response,
  currentPassword)`. Every pre-1.74 signature is kept as its own overload (binary compatible).
- `OidcAuthorizeResponse.state` (the server's state, to pass to `oidcCallback`) and
  `OidcCallbackResponse.externalAccount`.
- Generator: `scripts/gen_management.py` gains `STEP_UP_BODY_OPS`, the per-operation override for the registry's
  `untyped` step-up body, which the generic path dropped (the two MFA operations would otherwise have sent no body).

- Implement contract 1.74 — provider linking, lock reports, role sources, step-up

### Changed (source-breaking)

- **`users().listRoles(...)` returns `List<UserRoleAssignment>`** instead of `List<RoleAssignment>` (contract 1.74,
  §27.16 (a)). `UserRoleAssignment` carries every `RoleAssignment` member plus `source` (`UserRoleSource`, open:
  `DIRECT`, `GROUP`, `UNKNOWN`), `groupId` and `groupName`. Code that names the element type must change it.
- **`OidcAuthorizeRequest.state` is now optional** (`String? = null`) and ignored by the server, which generates the
  state and returns it; a positional constructor call shifts, because `currentPassword` was added.
- `OidcAuthorizeResponse` and `OidcCallbackResponse` gain required constructor parameters (`state`,
  `externalAccount`), which breaks code that constructs them (tests and fakes).

### Changed

- CI: the docs workflow now publishes to `gh-pages` from a job under the `docs` environment, so required reviewers and a `v*` deployment-tag rule configured in repository settings gate the force-push (O-6).
- Contract 1.72: re-vendored `CONTRACT.md`. §12.8 now binds the Go SDK's login glue; no new rule, no
  new operation.
- Contract 1.73: re-vendored `CONTRACT.md`. §6.3 (TLS 1.3 minimum, see Security) is new; no new operation.
- Contract 1.74: re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` (spec digest
  `sha256:95142398…a785`; `proto/` unchanged) and regenerated the §27 layer. Behaviour the server now has and the
  SDK only documents: `users.update` / `users.unlock` answer `409` for an account with an open lock report or a
  tombstone; `federation.update_config` answers `400` for a moved endpoint without `client_secret`; a sign-in
  refused for account status is one `401` "invalid credentials" (§34.18 (h)); the UMA `claim_token` must be a
  live user session token and the RPT is no REST credential (§20.4); token exchange re-checks subject and actor
  liveness (§15.3).

- Share ssoStart request body builder

- Leave generated code out of duplication detection

- Publish docs only from v* release tags

- Import coverage into SonarQube analysis

- Add SonarQube Cloud analysis with secretless (OIDC) authentication

- Publish docs under the protected docs environment (O-6)

- re-sync CONTRACT.md to 1.72 (SB-05)

- The PR signing gate checks PGP only (O-4, SB-26 follow-up)

### Fixed

- Enforce a TLS 1.3 minimum on every SDK-built connection (contract 1.73, §6.3)

- Gate the docs publish on main (O-1, SB-23 follow-up)

- wave-7 review follow-ups (SB-31, N26/N27)

- Load the OPAQUE library by absolute path (SB-31, N26/N27)

- Pin attestation verification to the release workflow and tag (SB-26 review, N11)

- Exact signer identity; no keyless signing on pull requests (SB-26, N11)

- Resolve origin/main unambiguously in the tag-on-main gate (SB-23, N9)

### Security

- **Contract 1.73 — TLS 1.3 minimum (§6.3).** Every TLS connection the SDK builds — REST, the JWKS fetch
  (the public `JwksVerifier` constructors included, which previously used the JVM's default HTTPS socket
  factory), the §22 AMQP reactor transport and §6.1 mTLS — now enables TLS 1.3 only. The SDK's `SSLContext`
  is a `TLSv1.3` context whose sockets and engines enable `TLSv1.3` alone, and the REST client's OkHttp
  connection spec is TLS 1.3 only, replacing any TLS spec of a base client given to `Builder.httpClient(...)`.
  A peer capped at TLS 1.2 now fails the handshake. Nothing process-wide is changed and there is no opt-out.
  Fixes SonarQube `kotlin:S4423` (`SSLContext.getInstance("TLS")`).
- **The OPAQUE library is never handed to JNA by bare or relative name on macOS or
  Windows (SB-31, audit lead N26).** With no override set, the loader called
  `Native.load("axiam_opaque_ffi")`, whose fallback is a leaf-name `dlopen` /
  `LoadLibrary`, and the JVM's default `java.library.path` on both platforms includes
  `.` — so the working directory could supply the image that later receives the
  password. On macOS and Windows `-Daxiam.opaque.library` or `AXIAM_OPAQUE_LIBRARY` is
  now required; without it OPAQUE reports unavailable. Linux keeps the base name, whose
  search reads the working directory only through an empty or relative `LD_LIBRARY_PATH`
  element (refused, see below) or a relative `jna.library.path` / `DT_RUNPATH` (the deployer's).
- **The override must be an absolute path** on every platform (on Windows,
  drive-qualified or UNC). A relative value was resolved against the working
  directory; it is now refused and OPAQUE reports unavailable.
- **Linux: an `LD_LIBRARY_PATH` with an empty or relative element is refused** when no
  override is set (wave-7 review): the loader reads such an element as the working
  directory, so the base name could find a planted library. OPAQUE then reports
  unavailable, naming the override.
- **An override that is not an existing absolute file is never handed to JNA** (wave-7
  review): JNA keeps searching after an absolute path fails, extracting a classpath
  resource of the same relative name, which can resolve against the working directory.
- **Windows:** JNA's `open-flags` is set to `LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR |
  LOAD_LIBRARY_SEARCH_DEFAULT_DIRS` so the DLL's own dependencies are not resolved from
  the working directory.
- **Upgrade note (macOS, Windows):** a library found only on `java.library.path` or
  the system search is no longer loaded; set the property or variable to its absolute
  path.

## [1.6.0] - 2026-12-16

### Changed

- Maintenance release — no notable changes since v1.5.7.

## [1.5.7] - 2026-12-15

### Changed

- re-sync CONTRACT.md, openapi.json and the management registry

- Bump the minor-patch group with 4 updates

## [1.5.6] - 2026-12-10

### Changed

- Maintenance release — no notable changes since v1.5.5.

## [1.5.5] - 2026-12-10

### Changed

- Bump the minor-patch group with 2 updates

- Bump actions/setup-go from 6.5.0 to 7.1.0

## [1.5.1] - 2026-12-07

### Added

- **Contract 1.70 — post-quantum key exchange (§6.2).** Every TLS connection the SDK opens itself — the REST
  transport (OkHttp and the JWKS fetch) and the §22 reactor's `reactorConnectionFactory` (blocking IO and NIO) —
  offers the hybrid group `X25519MLKEM768` first wherever the running JDK can (a JSSE that implements it, plus
  `SSLParameters.setNamedGroups`, JDK 20+), with the JDK's default classical groups (x25519, secp256r1, …) behind it.
  It is configured per connection through a wrapper around the SDK's own `SSLContext`; no system or security
  property, provider or default context is touched, and a caller's base `OkHttpClient` is never modified. It is
  never required: below the floor the handshake is classical and nothing fails. New
  `AxiamClient.postQuantumKexAvailable()` returns `PostQuantumKexAvailability(rest, amqp)`, derived from the stack in
  use without network I/O. JSSE cannot report the negotiated group, so no `negotiatedKeyExchangeGroup` is exposed.
  Tests run hybrid-only and X25519-only TLS 1.3 servers (a Go program under `src/test/go`, or a JDK server where the
  JDK can restrict one) for REST and AMQP, plus a no-global-state test. CI installs Go for them.

- Offer X25519MLKEM768 first on REST and AMQP (contract 1.70, §6.2)

### Changed

- re-sync CONTRACT.md at contract version 1.71

- re-sync CONTRACT.md with all eleven §6.2 posture rows

## [1.5.0] - 2026-12-06

### Added

- **Contract 1.71 — ECDSA P-384 and P-521 keys (§34.15).** `KeyAlgorithm` gains `ECDSA_P384` (`"EcdsaP384"`) and
  `ECDSA_P521` (`"EcdsaP521"`), regenerated from the re-vendored `openapi.json` / `management-registry.json`
  (`CONTRACT.md` re-vendored too). It stays an open enum: an unknown value decodes to `KeyAlgorithm.UNKNOWN`
  without failing the response and is never re-sent. A P-384 or P-521 PEM PKCS#8 §6.1 client identity loads and
  is presented, and a P-384/P-521 server chain trusted through `customCa` verifies; new tests cover both curves
  with a real mTLS handshake. Contract 1.70's §6.2 (post-quantum key exchange) is not part of this change.

- ECDSA P-384 and P-521 keys (contract 1.71, §34.15)

## [1.4.2] - 2026-12-05

### Changed

- Allow the version to equal the latest release under [Unreleased]

## [1.4.1] - 2026-12-05

### Changed

- Maintenance release — no notable changes since v1.4.0.

## [1.4.0] - 2026-11-28

### Security

- **The build now runs on Kotlin Gradle plugin 2.4.21** (was 2.2.21), which fixes GHSA-r937-wjx7-w2jp, a
  build-cache deserialization flaw in the plugin. The plugin is a build tool and the published artifact does not
  change for consumers: a new `kotlinFloor=2.2.21` property pins `apiVersion`, `languageVersion` and
  `coreLibrariesVersion`, so the `@Metadata` and the POM's `kotlin-stdlib` still ask for Kotlin 2.2.21.
  `VersionPolicyTest` reads the metadata version back from the compiled classes and checks the stdlib on the
  classpath. The minimum Kotlin for consumers is unchanged.
- **Build-tool dependency floors for Dependabot alerts.** `settings.gradle.kts` raises BouncyCastle (`bcprov`,
  `bcpkix`, `bcpg`, `bcutil`) to 1.85 (GHSA-9pwp-9qqc-pr26, GHSA-qp49-qgx5-5m26, GHSA-wg6q-6289-32hp,
  GHSA-cj8j-37rh-8475), FreeMarker to 2.3.35 (GHSA-27j2-h3m2-8237) and OpenTelemetry `api`/`context` to 1.67.0
  (GHSA-rcgg-9c38-7xpx, GHSA-ccrj-gw8r-854m), and floors jackson at 2.22.3 (GHSA-7hhh-6rmp-j9qf, GHSA-p6pp-m3f8-5c89,
  GHSA-cxp5-3px4-pw24, GHSA-wv8q-qhhj-9h54) and Netty at 4.2.21.Final on transitive classpaths (the Kotlin and Dokka
  plugins, Kover, and the Netty engine of the examples source set). None of them reaches the published POM.

- Security-audit 2026-11-14 fixes (CONTRACT.md 1.68). **Three of these are behaviour changes for integrators**
(login glue, `requireRole`, and the guard's stricter access-token checks); read the migration notes.
- **N12 — the Ktor guard applies the §3a cookie double-submit check.** When the credential it accepted was the
  `axiam_access` cookie and the method is `POST`, `PUT`, `PATCH` or `DELETE` (anything but `GET`, `HEAD`,
  `OPTIONS`), `X-CSRF-Token` must be present and equal, in constant time, to the `axiam_csrf` cookie; otherwise
  the call is `403` (`csrf_validation_failed`) before any handler or §11 helper runs. A `Bearer` credential is
  exempt. Previously a same-site page could submit a form `POST` that the guarded route executed as the victim.
- **N14 — the guard refuses non-access tokens (§10.1 rules 10–12).** `verifySession` now refuses a token whose
  header `typ` is present and is not `at+jwt` (`JWT`, `logout+jwt`, `axiam-…+jwt`), and one whose payload carries
  a `purpose` member (`null` included), so an MFA-challenge or WebAuthn-state token can no longer be admitted as
  the user it names. Rule 12 (`kid` required, no single-key fallback) was already enforced and is now pinned by a
  test. `verifyForIdToken` and the signature-only primitive are unchanged.
- **N15 — `requireRole` reads the `roles` claim only (§11.2 rule 11).** `AxiamUser.roles` was the `scope` claim
  split on whitespace, so a user signed in through a client registered for a scope named like an application
  role passed that role's guard. It is now read from the `roles` claim and `requireRole` fails closed when the
  claim is absent or malformed.
- **C7 — the Ktor login glue binds the callback to the browser that began the login (§12.8 rule 1).** The login
  route sets `__Host-axiam_oidc_bind` and stores its SHA-256 as `OidcStateEntry.bindingDigest`; the callback
  consumes the entry, then answers the uniform `401` — no code exchange, no success callback — unless the cookie
  matches. The cookie is cleared on every callback response.
- **C6 — `return_to` is followed only as a same-origin relative path (§12.8 rule 3).** Checked when stored and
  again before redirecting.
- **C5 — at most one JWKS fetch per unknown-`kid` window (§12.4 rule 2).** nimbus's `DefaultJWKSetCache` re-fetched
  on every `kid` miss; `JwksVerifier` now keeps a 60 s window, so forged `kid`s cannot drive one fetch each.
  The key set is now fetched and cached by `JwksVerifier` itself (KOT-R1-5): nimbus's `RemoteJWKSet` could still
  fetch twice for one lookup (a load or refresh, then a second fetch on the `kid` miss), so a cold cache, or the
  first miss after a window, cost two fetches. Now one fetch per window holds on a warm cache, a cold one, and
  while the endpoint is failing (a failed attempt opens the window too); the first fetch is immediate.
- **Back-channel logout tokens are selected by `kid` (contract 1.69, #880).** `verifyLogoutToken` already
  required a `kid` through the shared §12.4 verifier; new tests pin it with a server-shaped token (header exactly
  `alg`, `typ: logout+jwt`, `kid`) against a two-key JWKS whose signing key is not first, refuse a kid-less token
  and an unknown `kid` as `unknown_kid`, and show that §10.1 rules 10 and 11 stay off the logout and ID-token
  paths. No production behaviour changed. A logout token from a server before 1.69 carries no `kid` and is refused.

### Added

- `requireScope(vararg scopes)` (§11.2 rule 11d): a local check of the `scope` claim; `403` when absent.
- `@AxiamRequireScope(vararg scopes)` (KOT-R1-1), the annotation form of `requireScope`, applied by `call.enforce(...)`.
  It is repeatable: any listed scope satisfies one annotation, and every annotation must pass.
- `AxiamUser.scopes` and `AxiamUser.rolesClaimPresent` (an absent `roles` claim is distinguishable from `[]`).
- `axiamOidcLogin(..., onSuccessWithCall = { tokens, entry, call -> })`: the success callback that receives the
  Ktor `ApplicationCall` (§12.8 rule 2). `onSuccess` is unchanged and still runs.
- `axiamOidcLogin(..., allowReturnTo = { url -> })`: an integrator predicate that may widen the `return_to` rule.
- `OidcStateEntry.bindingDigest` (optional) and `MemoryOidcStateStore(maxEntries = 10_000)`, which evicts the
  oldest entry when full.

### Changed

- Vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` re-synced to contract 1.68; the §27
  surface is regenerated (`AuditLogEntry.organizationId`, the audit and privacy operation documentation).

- Monthly dependency refresh (2026-11): Gradle wrapper 9.9.1 -> 9.9.2; RabbitMQ `amqp-client` (compileOnly / tests) 5.38.0. Kotlin (2.2.21 floor, 2.4.21 newest) and JVM (17 floor, 27 newest) support unchanged.

- re-vendor CONTRACT.md 1.69 (§9 rule 7: oidc_refresh single-flight per tenant and token)

- Share A's live flight with a second caller; refresh the SingleFlight docs (#109)

- Accept an [Unreleased] change-log top between releases

- re-vendor CONTRACT.md after the server merged ilpanich/axiam#893

- re-vendor CONTRACT.md 1.69 (typed consume, BOM refusal, bounded JWKS stale-if-error; axiam#883)

- re-vendor CONTRACT.md 1.69 wire-form clarification (axiam#883)

- re-vendor CONTRACT.md for the contract 1.69 §8 correction

- Run on Kotlin Gradle plugin 2.4.21, publish against a 2.2.21 floor

- re-vendor CONTRACT.md, openapi.json and the management registry

- Floor BouncyCastle 1.85, FreeMarker 2.3.35, OpenTelemetry 1.67.0

- Give the Gradle and Kotlin daemons a 4 GB heap

- Floor jackson 2.22.3 and Netty 4.2.21 on transitive classpaths

- Bump the minor-patch group with 2 updates

- Monthly dependency and toolchain update (2026-11)

- Bump actions/setup-java

- Bump the minor-patch group across 1 directory with 8 updates

- Bump org.junit:junit-bom from 5.14.4 to 6.1.3

### Fixed

- **`oidcRefresh` with a different refresh token no longer receives another grant's token set (#109).** The
  single-flight is now keyed by a SHA-256 digest of the resolved tenant UUID and the refresh token (the raw token is never a map key; `scope` is not part of the key): the same
  token still joins an in-flight or publish-before-vacate attempt (CONTRACT §9 rules 2, 6a-6d, per key), a different
  token makes its own wire call, and a key's slot is removed once vacated. The §1 `refresh()` guard is unchanged: its
  wire call takes no token parameter.

- **The suspend OIDC verifiers no longer park the caller's thread on the JWKS fetch (#108).** `verifyLogoutToken`
  and the ID-token check inside every token-returning OIDC call (`toTokenSet`) waited on the in-flight fetch with a
  blocking `Future.get`, so a cold or stale cache and a slow endpoint stalled unrelated coroutines on a small
  dispatcher for up to the fetch deadline. Both now run the verifier on `Dispatchers.IO`, so the caller's dispatcher
  thread is never parked, and a cancellation is never turned into an `AuthError`. The fetch rules are unchanged.

- **`customCa` now reaches the JWKS fetch (#107).** `JwksVerifier` fetched the key set over a plain
  `HttpURLConnection`, so with a private CA `verifySession` and ID-token / logout-token validation failed closed
  (`unknown_kid`) while every other call worked. The fetch now uses the client's own TLS stack (CONTRACT.md §6:
  system trust store plus `customCa`, and the §6.1 identity when configured), for the session verifier and for the
  OIDC verifiers alike. Verification stays strict: only the socket factory is set (no public API accepts a TLS
  configuration), the hostname check is untouched, and a client without the CA still fails. The §6.1 client
  identity goes to the JWKS endpoint only when its origin is the base URL's; another origin gets `customCa` trust alone.

- **The JWKS cache is bounded stale-if-error (CONTRACT.md 1.69 §12.4 rule 2, D-10; axiam#883).** The held key set is
  kept through a failed refresh for exactly TTL + 300 s after the last successful fetch (it was 300 s in all), then
  every token is refused until a fetch succeeds. The TTL is 300 s, or a smaller `Cache-Control: max-age`; a larger
  one is clamped to 300 s. A known `kid` inside the TTL no longer causes a refresh. A refresh succeeds on a `200`
  with at least one key or a `304` to the `ETag` conditional request (which moves the anchor); an empty key set, a
  non-JWKS body (including `{"keys":[{}]}`), any other status or a transport error is a failure that keeps the held keys and never moves the
  anchor, and a failed unknown-`kid` refresh never opens or extends the stale window. The verifier now fetches with
  `HttpURLConnection` (no redirects, nimbus's timeouts and size limit) so it can read the headers. There is no
  caller-set TTL, so a configured TTL never competes with `max-age` and no `config_clamped` event applies.
  The fetch no longer runs under the cache lock: it is single-flight on an SDK-owned daemon thread with a 5 s total
  deadline enforced by a watchdog that closes the connection (a server dripping the status line or headers cannot hold it), a held key that is still usable is answered without waiting for it, and a caller that is interrupted
  records no failure and opens no cooldown. Every TTL-driven refresh respects the 60 s window, so `max-age=0` cannot
  mean a fetch per verification.

- **The login callback clears the binding cookie on every exit (KOT-R1-4).** The clearing `Set-Cookie` is set
  before the success hook runs, so the framework's error response for a hook (or store) that throws carries it
  too. A hook that responds itself via `onSuccessWithCall` owns the response: the glue skips its own when
  `call.response.isCommitted`, and the KDoc says the hook must not respond.
- **The callback's `Location` header is the percent-encoded form of the destination (login-glue Decision 7).** A
  `return_to` or `successRedirect` holding a space or a non-ASCII character used to reach the header raw; a CR/LF
  admitted by `allowReturnTo` now becomes `%0D%0A`. The application is never asked to encode.
- An `allowReturnTo` predicate that throws an `Error` (not only an `Exception`) accepts nothing (N4).
- `MemoryOidcStateStore` enforces its bound under the same lock that checks it, so concurrent `/login` calls can
  no longer overshoot `maxEntries`; eviction and the expiry sweep are O(1) per removed entry (KOT-R1-7).
- Binary compatibility with 1.3.1 is restored for `AxiamUser(String, String, List)`, the five-argument
  `OidcStateEntry`, `MemoryOidcStateStore(long)` and the 1.3.1 `axiamOidcLogin` signature (KOT-R1-3, N2).
- README and KDoc: the §10.1 rule table is in order, "every rule above" replaces "all seven rules", and
  `verifySession` documents rules 10-12 and the `roles` / `scopes` sources (KOT-R1-6).

- Key the oidc_refresh single-flight per refresh token (#109)

- Review follow-ups for #107/#108; deflake the refresh-scope test

- Keep the JWKS wait off the caller's dispatcher (#108)

- Fetch the key set through customCa (#107)

- OI-37 review round 2 (axiam#883)

- OI-37 review round 1 (axiam#883)

- Bounded JWKS stale-if-error (OI-37, axiam#883)

- Java-source note for the hidden OidcStateEntry constructor, failure-recording pin (OI wave B, round 2)

- Nimbus timeout properties, lock-free JWKS fast path, cache test, 1.3.1 bridge ctor, committed-response guard (OI wave B, round 1)

- Scope annotation, JWKS single-fetch window, glue clearing and encoding, 1.3.1 binary compat (OI-15, #99, axiam#880)

- Cookie CSRF check, bound login glue, safe return_to, access-token rules, roles claim (SA-25, N12/C6/C7/N14/N15)

- Hold serialization and Ktor within the Kotlin 2.2.21 floor

### Migration notes

- **`requireRole` / `@AxiamRequireRole` / `AxiamUser.roles` (N15, behaviour change).** Roles now come from the
  `roles` claim, which the server emits only when the client requested, and is allowed, the `roles` scope.
  **Add `roles` to the scope you pass to `oidcBegin`** (or `scope=roles` on a client-credentials grant) and have
  an administrator register `roles` for the client; the SDK never adds it. Until you do, every `requireRole` is a
  `403`. If you relied on a scope standing in for a role, switch those routes to `requireScope` or
  `@AxiamRequireScope`. `AxiamUser`'s constructor gained two defaulted parameters (`scopes`,
  `rolesClaimPresent`); a three-argument constructor call still compiles **and** still links (`@JvmOverloads`
  keeps the 1.3.1 JVM signature, as do the five-argument `OidcStateEntry`, `MemoryOidcStateStore(long)` and the
  1.3.1 `axiamOidcLogin`; the default-argument bridge `OidcStateEntry(…, int, DefaultConstructorMarker)` is kept too). The internal glue type `OidcLoginOutcome.Redirect(String)` is now the two-argument `Redirect(String, String?)`, and so is its `copy`. The data classes' generated `copy` and `copy$default` did change shape, so Kotlin code
  that calls `copy` on `AxiamUser` or `OidcStateEntry` must be recompiled against 1.4.0 (source is unchanged). Java source must pass `bindingDigest` (6 arguments) to `OidcStateEntry`; compiled 1.3.x jars still link.
- **Login glue (C7, C6, behaviour change).** Sign-ins in flight across the upgrade fail once and restart (their
  entries have no digest). A custom `OidcStateStore` MUST persist and return `OidcStateEntry.bindingDigest`
  unchanged, or every callback is refused. The callback must be reached by the same browser that hit the login
  route, so a front end that starts the login from one origin and completes it on another loses the cookie
  (`__Host-` cookies are host-only and `Secure`). On plain HTTP to a non-loopback host the browser drops the
  cookie and the callback fails closed; use HTTPS. An absolute or scheme-relative `return_to` is now dropped;
  pass `allowReturnTo` to accept the origins you trust. In `axiamOidcLogin` the new `allowReturnTo` and
  `onSuccessWithCall` parameters sit before the trailing `onSuccess`, so a trailing-lambda call is unaffected;
  a call that passed `onSuccess` positionally must name it in source (a jar already compiled against 1.3.1 keeps
  working). The success hook runs after the clearing `Set-Cookie` is set and must not send a response itself.
- **`JwksVerifier` (KOT-R1-2).** `verifyAccessTokenSignature` and `setClockForTesting`, new in this release,
  are `internal`: a custom guard calls `AxiamClient.verifySession`, not a signature-only primitive.
- **Guard (N12, N14).** A cookie-authenticated `POST`/`PUT`/`PATCH`/`DELETE` must now send `X-CSRF-Token`
  equal to the `axiam_csrf` cookie; a browser client that already echoes it (this SDK's `AxiamClient` does) is
  unaffected, a hand-rolled one is refused `403`. Access tokens minted by an AXIAM server before 1.67 carry
  `typ: JWT` and are refused; their holders refresh (at most one access-token lifetime).

## [1.3.1] - 2026-11-11

### Changed

- **Minimum Kotlin raised from 2.1.0 to 2.2.21.** The SDK is now published with Kotlin 2.2.21, so
  consumers need a Kotlin 2.2+ compiler. Required by OkHttp 5, whose every release depends on
  `kotlin-stdlib` 2.2.
- **OkHttp 4.12.0 → 5.5.1** (`okhttp`, `okhttp-urlconnection`, and the test-only `mockwebserver` and
  `okhttp-tls`), moved together as one family.
- **The sessionless transport turns OkHttp's connection-failure retry off** (C164-55). With it on, OkHttp 5
  replays the RFC 7592 `readClientRegistration` `GET` more than once over a dropping connection (5 sends
  against §16's 3). OkHttp 5's fast fallback reaches the next resolved address without that flag, so
  C164-50's dual-stack delivery is unchanged; the read is now 3 sends with retry on and 1 with
  `retryDisabled()`, inside the bounds `DualStackWritesTest` pins.

- Raise the Kotlin floor to 2.2.21 and move OkHttp to 5.5.1 as one family

- Hold kotlinx-coroutines and kotlinx-serialization at Kotlin 2.1 builds

- Migrate to Dokka 2 (V2 mode) task API

- Hold Ktor at 3.2.4, the last line built with Kotlin 2.1

- Bump com.squareup.okhttp3:okhttp-urlconnection

- Bump org.jetbrains.dokka from 1.9.20 to 2.3.0

- Bump ktorVersion from 2.3.13 to 3.6.1

- Bump com.squareup.okhttp3:mockwebserver

- Bump the minor-patch group with 6 updates

- Bump actions/setup-python from 5.6.0 to 7.1.0

- Bump gradle/actions/setup-gradle from 4.4.3 to 6.4.1

- Bump actions/setup-java from 4.9.1 to 6.2.0

- Bump actions/checkout from 4.4.0 to 7.0.1

- Configure Dependabot ecosystems and least-privilege workflow tokens

- Bump com.nimbusds:nimbus-jose-jwt

## [1.3.0] - 2026-11-08

### Changed

- Maintenance release — no notable changes since v1.2.5.

## [1.2.5] - 2026-11-06

### Changed

- re-vendor openapi.json and the management registry (axiam 1.2.3)

## [1.2.2] - 2026-11-04

Contract 1.65 (the platform's 1.2.0 release) and contract 1.66 (§34.10). The release number is the maintainer's.

### Added

- **Contract 1.66 re-sync** (`CONTRACT.md`, `openapi.json` 1.2.0 and `management-registry.json` re-vendored
  byte for byte from `axiam` `5f9d079`; `proto/` unchanged; spec digest `sha256:09419a6e…4656e`). **No API
  change**: the regenerated management surface is identical. A federated sign-in is now bound to the client
  that started it (§12.1 rule 12b): the start and the completion of one sign-in must go through the same
  `AxiamClient` (one §4 cookie jar). The optional `reauthenticate` start input (rule 12c) is not exposed.
- Test `the ssoStart binding cookie is presented on ssoComplete from the same client only` (§12.1 rule 12b):
  the `Set-Cookie: axiam_fed_bind=…` of an `ssoStart` response is presented on the following `ssoComplete`
  from the same client and absent from a second client's. It passes against the existing §4 jar; no code
  change was needed.

- **Native sign-in with a provider ID token (CONTRACT §37).** `AxiamClient.loginWithProviderIdToken(ProviderIdTokenLoginParams)`
  (`suspend`) posts `grant_type=urn:axiam:params:oauth:grant-type:provider-id-token` to the token endpoint
  and returns an `OidcTokenSet`. Empty `provider`, `idToken` or `nonce` and a slug-only client are refused
  before any wire call; the raw nonce is sent unchanged; no `openid` is added; it is never retried; the
  provider token and the nonce are `Sensitive` and are neither logged nor kept; the result is not adopted
  as the client's credential. `AxiamClient.nativeNonce(): ProviderNonce` (`raw` is `Sensitive`, `hashed`
  is lower-case hex SHA-256) is the optional §37.4 companion. All thirteen §37.9 tests are ported.
- **`idpHint` (CONTRACT §12.1, §26.2 rule 8).** `OidcBeginParams.idpHint` emits `axiam_idp_hint` once;
  `OidcParParams.idpHint` pushes it in the PAR body and never on the redirect URL. An empty value or one
  over 256 bytes throws `ValidationError` with no URL built or request sent. There is no `kc_idp_hint`.
- A confirmation test for the §9 paragraph: against a mocked `400 invalid_grant`, a burst of eight
  `oidcRefresh` callers makes one wire call and all receive that one error.

- Native sign-in with a provider ID token and idp_hint (contract 1.65 §37)

### Fixed

- **`/oauth2/*` form POSTs no longer follow redirects (CONTRACT §12.1 rule 3, C165-23).** Every
  `/oauth2/*` POST other than native sign-in (`oidcRefresh`, `oidcExchange`, client credentials, PAR,
  introspect, revoke, token exchange, the UMA ticket, device authorization, `cibaInitiate` and the device
  and CIBA polls)
  rode the shared OkHttp client, which re-sent the form body, `refresh_token` and `client_secret`
  included, to the host of a `307`/`308` and followed `301`-`303` as a `GET`. They now use a derived
  client with `followRedirects(false)` and `followSslRedirects(false)`, and a `3xx` is a `NetworkError`
  without the `Location`.
- **A `3xx` with an `error` body is a `NetworkError`, not an `OAuthProtocolError` (C165-25).** The status
  is checked before the body.

- Contract 1.65 review sweep 2 (C165-29, C165-31)

- Contract 1.65 review sweep 2 (C165-23, C165-25)

- Contract 1.65 review findings (C165-04, C165-08, C165-11)

### Changed

- **Server floor (D-N33).** The federation-config admin calls (`federation.create_config`, `get_config`,
  `list_configs`, `update_config`) of this 1.2-line SDK need an AXIAM server **1.2.0 or later**:
  `FederationConfigResponse.nativeLogin` is required from 1.2.0, and a response from an older server
  fails to decode (the member has no default).
- **`oidcPar` pushes the begin URL's hint (CONTRACT §26.2 rule 8, D-N36).** When `OidcParParams.idpHint`
  is `null`, the `axiam_idp_hint` that `oidcBegin` put on `request.url` is pushed in the body; when both
  are set the argument wins and one value is pushed. The redirect URL still carries neither.
- Re-vendored `CONTRACT.md` (1.65), `openapi.json` (1.2.0), `management-registry.json` and `proto/`
  from AXIAM `76d35d9`, and regenerated the §27 layer. New members: `default_idp` on
  `CreateOAuth2ClientRequest`, `UpdateOAuth2ClientRequest`, `OAuth2ClientResponse`; `native_login` on the
  federation config requests and response (`NativeLoginTrustRequest`, `NativeLoginTrustResponse`);
  `OAuth2Policy` / `RefreshReuseResponse` and `oauth2` on the settings types; `TokenRequest.provider`,
  `id_token`, `nonce`; `PushedAuthorizationRequest.axiam_idp_hint`.
- **Server behaviour to know about:** a replayed (already-rotated) refresh token now ends the session on
  the server by default (`oauth2.refresh_reuse_response = revoke_session`, 1.2.0). `invalid_grant` on
  `oidcRefresh` therefore means the session is over; do not retry it, and do not refresh one token from two
  places. No SDK request or response changed.

- re-vendor CONTRACT.md 1.66 as amended at ilpanich/axiam 5f9d079

- re-sync contract 1.66 and openapi.json; confirm the federated sign-in cookie binding (§12.1 rule 12b)

- re-vendor openapi.json and the management registry (logout/reset-mfa 500, D-N44)

- re-vendor openapi.json and the management registry (end_session 500, D-N42)

- Runtime type check in the 3xx-with-error-body test (Kotlin 2.4)

- re-vendor contract 1.65, openapi 1.2.0 and the management registry

### Source compatibility

The regenerated management data classes gained constructor parameters **in alphabetical position**, not
at the end. Positional construction, `copy` and `componentN` destructuring of these classes break, and
the change is **binary-incompatible** for code compiled against 1.1.x: use named arguments and rebuild.

- `CreateFederationConfigRequest`: `nativeLogin` before `protocol`.
- `FederationConfigResponse`: `nativeLogin` before `pkceRequired`, **with no default** (required).
- `UpdateFederationConfigRequest`: `nativeLogin` before `provider`.
- `CreateOAuth2ClientRequest`, `UpdateOAuth2ClientRequest`: `defaultIdp` before `dpopBoundAccessTokens`.
- `OAuth2ClientResponse`: `defaultIdp` before `dpopBoundAccessTokens`.
- `SecuritySettings`: `oauth2` before `oidc`.
- `SetOrgSettings`, `TenantSettingsOverride`: `refreshReuseResponse` before `refreshTokenLifetimeSecs`.

## [1.1.3] - 2026-10-29

### Changed

- **Dependencies updated within their current major versions.** These are runtime dependencies,
  so a consumer resolves them transitively: `kotlinx-coroutines-core` 1.9.0 → 1.10.2,
  `kotlinx-serialization-json` 1.7.3 → 1.8.1, `nimbus-jose-jwt` 9.40 → 9.48 and `tink`
  1.15.0 → 1.24.0. The optional `compileOnly` integrations move as well: Ktor 2.3.12 → 2.3.13
  (the README's install snippet follows) and `amqp-client` 5.25.0 → 5.37.0. JNA stays at 5.19.1,
  which is already the latest. The kotlinx versions are the newest ones built against Kotlin 2.1.
  `kotlinx-coroutines` 1.11 is built with Kotlin 2.2.20, and `kotlinx-serialization` 1.9 and later
  is built with 2.2 or newer, so either one would raise the Kotlin floor below. They wait for a
  deliberate floor raise.
- **The newest CI leg is now JDK 27 and Kotlin 2.4.21** (it was JDK 25 and Kotlin 2.4.10).
  `SupportedVersions.NEWEST_TESTED_JVM` is now `27` and `NEWEST_TESTED_KOTLIN` is now `"2.4.21"`.
  **The floors are unchanged:** the SDK still emits JVM 17 bytecode and is still published from
  Kotlin 2.1.0, so no consumer is cut off.
- **Build tooling:** the Gradle wrapper moves from 8.10.2 to 9.8.2, Kover from 0.9.9 to 0.9.11,
  the Sigstore signing plugin from 2.2.0 to 2.4.0 and the JUnit BOM from 5.11.3 to 5.14.4.
  Gradle still runs on JDK 17 in CI, and the tests still fork on the leg's JDK. The build
  scripts no longer use the Kotlin DSL property-delegate forms (`by tasks.registering`,
  `by sourceSets.creating`, `by settings`), which Gradle 9 deprecates for removal in Gradle 10.
  Task names are unchanged.

- Newest leg is JDK 27 and Kotlin 2.4.21; floors unchanged

- Gradle wrapper 8.10.2 -> 9.8.2

- Update libraries and build plugins within their majors

## [1.1.2] - 2026-10-23

Contract 1.64 (accompanying the AXIAM 1.1.2 release): `CONTRACT.md` re-vendored byte for byte from
`ilpanich/axiam` `b3f8687` (1.64 as amended twice on 2026-10-23, sha256 `a221f1bf…de39`), `openapi.json`,
`management-registry.json` and `proto/` from `356a6da` (platform PR #793 merge) (`proto/` and `opaque-test-vectors.json` are unchanged; the §27 surface regenerates to 202
operations across 29 namespaces, none added), and the README states conformance at contract 1.64.
Closes ilpanich/axiam-kotlin-sdk#79. This is a **patch** release: nothing below removes or retypes
a public member. The refusal that changes type is now a `ValidationError`, which is a
`NetworkError` by subtype (§27.4 rule 7), so no `catch` written for 1.1.1 stops matching, and the
one model addition is a pair of trailing members with a default.

### Changed

- **A `429 rate_limit_exceeded` on a device poll is waited out** (§14.2 rule 9, contract 1.64
  item (b)). `deviceLogin` no longer treats it as a failure to retry at the next tick: it waits the
  `Retry-After` as a minimum (never below the interval, and counted as that one interval), does
  **not** raise the interval for it, and polls again; a `Retry-After` past the `expires_in`
  deadline ends in the typed `expired_token` outcome without sending anything after the deadline.
  A single `devicePoll` raises the `429` as an `OAuthProtocolError` with
  `error == "rate_limit_exceeded"` (§14.2 rule 9, contract 1.63) — before, it surfaced as a bare
  `NetworkError`. Only the `400 slow_down` raises the interval.
- **The refusal at `plan` of an unknown open-enum value is a `ValidationError`** (C163-07, §27.6.2
  item 4): `ValidationError.fields` names the member (`termination_action` or `service_type`), as
  1.1.0's apply-time refusal did, and it quotes the value (C163-10, below). It is still a
  `NetworkError` by subtype, and nothing is written.
- **The `/oauth2/*` exclusion follows the endpoints discovery advertises** (C163-19, §12.1 rule 3).
  The session bearer, the cookies and the CSRF header were withheld only under the base URL's own
  `/oauth2/` prefix; the token, device-authorization, PAR, revocation, introspection, JWKS and
  backchannel endpoints (and their `mtls_endpoint_aliases`) of the discovery document are now
  matched by origin and path as well, so a deployment that serves them elsewhere gets the same
  treatment. The conventional prefix still applies before discovery has run.
- **The status decides on a poll** (§14.2 rules 6 and 9, contract 1.64 amended; C164-04, C164-17):
  any `429` on a device poll is the rate-limit wait, whatever its body names, and a `429` whose body
  says `slow_down` (a server before 1.1.2, or an intermediary) no longer raises the interval — only
  the `400` does. A bodiless `429` honours its `Retry-After` as the floor of the wait. A `500`
  whose body is `{"error":"server_error"}` is a transport failure and does not end the flow.
- **The `expires_in` deadline is an instant on the clock** (§14.2 rule 4, C164-05): taken when the
  authorization arrives, so request time and slow answers count against it; before, only the waits
  slept were subtracted and a slow server could be polled past the deadline.
- **The device poll is §16-retried inside the attempt** (§14.2 rule 6, §16.2, contract 1.64 amended;
  C164-25): a `5xx` or a transport failure on `devicePoll` is retried under §16 (three attempts in
  total, `Retry-After` as the floor, see below) before the loop takes its next interval; a `429` and any other
  `4xx` are not. With retry disabled it is one request per poll.
- **A single `devicePoll` raises every `429` as `OAuthProtocolError("rate_limit_exceeded")`** (C164-32),
  a bodiless or proxy one included and a `429` whose body says `slow_down` too; 1.1.1 raised those as
  `NetworkError`, so a hand-rolled loop whose `catch (e: NetworkError)` handled a proxy's `429` must
  also handle `OAuthProtocolError` (an `AuthError`).
- **The deadline is taken before the user-code callback** (C164-28), so the callback's time counts
  against `expires_in`.
- **`Retry-After` is now the floor of every §16 retry's wait** (§16.1, C164-37). Until now no
  `NetworkError` built from a response carried it, so the entry above and the README claimed a floor
  that was only in `delayFor`'s unit test: a `503` with `Retry-After: 120` was retried within
  milliseconds. A `429` or `5xx` answer's `Retry-After` (delta-seconds or an HTTP date) is parsed onto
  the `NetworkError` and the runner waits `max(jittered backoff, Retry-After)`, with the value clamped at
  60 s (§16.1 sets no upper clamp; a hostile header must not park the caller). It reaches `checkAccess`,
  the management transport, SSF and client registration as well as the device and CIBA polls.
- **The in-poll retry honours the device-login deadline** (§14.2 rule 4, C164-36): a §16 retry whose wait
  would end at or past the `expires_in` deadline is not sent; the failure is surfaced and the loop raises
  `expired_token`. A bare `devicePoll` keeps the plain §16 behaviour. Landed with C164-37, as a floor
  without the bound would sleep past the deadline.
- **OkHttp's own resend after a dropped connection is switched off for the device poll and the CIBA poll**
  (§16.1 cap of three attempts in total, C164-39): three disconnects then `200` made four requests; now
  three attempts are counted by §16 alone, as for `cibaInitiate`. **Done with a one-shot request body, not with
  `retryOnConnectionFailure(false)`** (C164-44): on OkHttp 4.12 that setting also switches off the fallback to the
  next resolved address, so a host whose first address refuses (an AAAA record on an IPv4-only path, a
  dual-stack `localhost`) failed every poll once the connection pool was empty and `deviceLogin`/`cibaAwait`
  could only end in `expired_token`. A one-shot body keeps the fallback (a connect failure is not a send) and
  refuses what must not be repeated: the replay of a request that was written, OkHttp's follow-ups of a `408` and
  of a `503` + `Retry-After: 0` (a §16.1 cap and §33.7 rule 1 fix in itself), and a `307`/`308` re-POST (a token
  endpoint that redirects a POST is not a supported deployment, and credentials are not re-sent to a `Location`).
  `cibaInitiate` uses the same body.
- **Management writes and the sessionless transport keep route fallback too** (C164-50, same root cause; the
  transports date from 1.0): `ManagementTransport`'s dedicated write client and `Sessionless.of` (RFC 7592
  client registration, the SSF receiver) were built with `retryOnConnectionFailure(false)`, so a management
  `DELETE` on a host whose first address refuses reached the server 0 times once the pool was empty. They now
  use the ordinary client with a one-shot body on every write (a bodiless `DELETE` sends an empty one, so it
  carries `Content-Length: 0`); §34.2 P11 still holds (no replay after a drop on a pooled connection).
- **The CIBA in-poll retry honours the deadline** (§33.7 rule 5, §34.2 P10, C164-43): `cibaAwait` hands its
  deadline and clock to the poll, and a §16 retry whose wait would end at or past `received_at + expires_in` is
  not sent; before round 3's `Retry-After` floor this was jitter only, with it a `503` + `Retry-After: 120`
  would have been served up to 60 s twice past the deadline.
- **The in-poll waits sleep on the injected clock, and a 5xx's `Retry-After` that outlived the retry stays the
  floor of the next interval** (C164-48), as a 429's does. The 60 s clamp on `Retry-After` is kept (README states
  it); a longer value is waited at 60 s rather than refusing the retry.
- **The value quoted by the refusal at `plan` is JSON-escaped and capped at 64 characters**
  (C164-21): a quote or a newline in server text no longer reaches the message verbatim.

### Added

- **`NetworkReplyProfile.terminationActionRaw` and `serviceTypeRaw`** (C163-10, D-15; §27.6.2 item 4
  as relaxed by contract 1.64 §34.8 (c)): trailing `String? = null` members that keep the server's
  own text next to the open enumeration, which decodes a value this SDK does not know to `UNKNOWN`.
  The refusal at `plan` quotes it (`termination_action "future"`). Read-only diagnostics, never
  sent; the same mechanism as `updatedAtRaw`, generalised from timestamps to any member the
  generator lists (`RAW_VALUE_MEMBERS`).

### Fixed

- **README and change log text** (C163-18): the 1.60 list said a read's `toInput()` carries its
  `updatedAt` where 1.63 made it the raw string (`updatedAtRaw`), and the 1.1.1 entry below labelled
  the unknown-value refusal "contract 1.63 item (ab)", a 1.62 item letter (§34.6 (ab)); corrected.

### Tests

- **§14.6, contract 1.64** — a mock answers one poll with `429` and `Retry-After`: the loop waits at
  least the `Retry-After` (a recorded clock, not a wall-clock sleep), polls again, completes with
  the token set, and the poll after it is scheduled at the unchanged interval; a second case caps a
  `Retry-After` past `expires_in` at the deadline. The 1.63 §14.6 tests are unchanged.
- **§27.9 C162-07, C163-09** — a stated `serviceType` (a value, and `null`) resolves the unknown one
  and the `PUT` carries the stated value; the refusals assert `ValidationError` with the member in
  `fields`, and the quoted value.
- **C163-19, C164-13** — a discovery document that relocates the token, device-authorization and
  revocation endpoints gets no session bearer, cookie or CSRF header on them (revoke is called
  through the client after a cookie login, so only the discovery wiring protects it), the next
  management `POST` carries both as the control, and an unadvertised path still does.
- **`readClientRegistration` may reach the server once more in total** (C164-55, documented; OkHttp replays it
  once on a stale pooled connection, C164-59): with
  OkHttp's connection retry back on in `Sessionless`, OkHttp 4.12 recovers the idempotent RFC 7592 `GET` once on
  a stale pooled connection, so over a connection that drops it makes at most 4 sends with retry on (the §16 cap
  is 3 attempts) and at most 2 with `retryDisabled()`; round 4 gave 3 and 1. The read changes no state; every
  write stays exactly-once through its one-shot body. Moving to OkHttp 5.x (route fallback independent of the
  flag) is a follow-up, not part of 1.1.2. Stated in the README §16 section and pinned by a test.
- **Round 7 — C164-59:** wording only: the read's extra send is one replay in total, not one per §16 attempt (README §16
  section and the entry above); the bounds (4 with retry on, 2 with it off) are unchanged.
- **Round 6 — C164-55, -56:** `DualStackWritesTest` adds the read-and-drop case on each sessionless write over a
  pooled connection (`deleteClientRegistration` 1 request, `updateClientRegistration` 1, `ssf.poll` exactly 3), and
  pins the read at 3..4 sends with retry on and 1..2 without. Mutants killed: a plain body on the registration `PUT`,
  on the `DELETE` and on the `ssf.poll` body.
- **Round 5 — C164-50, -53, -54:** a management `DELETE`, a management `POST` and a sessionless
  `deleteClientRegistration` on a host whose first address refuses (custom `Dns` `[127.0.0.2, 127.0.0.1]`, pool
  evicted) reach the server once; a management write after a drop on a pooled connection is still sent once
  (P11); `cibaInitiate` is sent once over a pooled connection that drops, on `503` + `Retry-After: 0` and on
  `408`, and reaches `bc-authorize` on the dual-stack host (t04b, t04c); the poll's replay test drops on a
  pooled connection; the CIBA in-poll waits are recorded on the clock; a retry whose wait ends exactly at the
  deadline is not sent (device and CIBA).
- **Round 4 — C164-43, -44, -48:** a host whose first address refuses (custom `Dns` `[127.0.0.2, 127.0.0.1]`,
  pool evicted) still reaches the server for `devicePoll` and `cibaPoll` in one request; a drop after the body was
  sent is not replayed (three attempts, not four, route fallback on); the CIBA P10 case (`expires_in` 30, every poll
  `503` + `Retry-After: 120`: five polls, all before the deadline) and a poll answered at 5.95 s of 6 s is not
  retried; the in-poll waits are recorded on the clock; the exhausted poll's `Retry-After` is the next wait. The
  exact-count tests are back on `localhost`.
- **Round 3 — C164-36, -37, -38, -39, -41:** 503 + `Retry-After: 120` sends nothing at or after the deadline
  and does not sleep the floor; a 500 answered at 5.95 s of a 6 s grant is not retried; `checkAccess` waits a
  `503`'s `Retry-After: 2`; the clamp; transport failures retried inside the poll (twice then tokens, three
  exhaust the cap at exactly three requests, retry off makes one) and the same for `cibaPoll`.
- **C164-25, C164-28, C164-29, C164-33** — the in-poll §16 retry (two `500`s then `200`: three requests, one
  interval; a third `500` exhausts the cap; a `429` and retry-disabled make one request), a 25 s callback
  against a 30 s grant, the 429 mock with the server's exact body, and a distinct refresh token in
  `OidcRefreshTest` (it flaked under load).
- **Contract 1.64 amended** — a `500 {"error":"server_error"}` mid-poll, a `429 slow_down`, a
  bodiless `429` with `Retry-After`, and a deadline that counts request time.

### Notes

- This SDK generates no DPoP proofs (§21.9) and ships no AMQP, as in 1.1.1. Item (c) of contract
  1.64 needed no port beyond the optional raw value above.

## [1.1.1] - 2026-10-21

### Changed

- re-vendor contract 1.63 from AXIAM d919ba0cc (version 1.1.1, spec digest 443c9d39…)

- Correct the plan-refusal and bare-decode assertions

- re-vendor contract 1.63 from AXIAM a6cd10eba

### Fixed

- Contract 1.63 follow-ups — SCIM updatedAtRaw (C162-10), unknown open enum refused at plan (C162-07), /oauth2 cookie test

### Contract 1.63 notes (prepared as 1.2.0, released as 1.1.1)

**1.1.1 contains a source-breaking change despite its patch number** (`ScimTargetInput.expectedUpdatedAt` is a `String?`, below): the version was set to 1.1.1 and tagged `v1.1.1`; no 1.2.0 was ever released. The text below was written for it under that name.

Contract 1.63 (accompanying the AXIAM 1.1.1 release): `CONTRACT.md`, `openapi.json` and
`management-registry.json` re-vendored byte for byte from `ilpanich/axiam` `d919ba0cc`
(`openapi.json` digest `sha256:443c9d39…8098`; `proto/` is unchanged), the §27 surface regenerated
(202 operations across 29 namespaces, none added), and the README states conformance at contract
1.63. Closes ilpanich/axiam-kotlin-sdk#77. This was to be a **minor** release, because the SCIM
change below is source-breaking; it shipped as 1.1.1.

#### Source-breaking changes

- **`ScimTargetInput.expectedUpdatedAt` is a `String?`, no longer an `Instant?`** (§31.3 rule 4,
  contract 1.63 item (b), C162-10). `ScimTargetResponse` keeps the response's own `updated_at`
  string in a new trailing `updatedAtRaw: String? = null` (the same mechanism as
  `SsfStream.updatedAtRaw`), and `ScimTargetResponse.toInput()` sends it byte for byte, so a
  `+00:00` offset or a trailing-zero fraction is not re-rendered by `Instant.toString()`. A value
  built by hand has no raw string, and `toInput()` then renders `updatedAt`. *Migration:* pass the
  string (`target.updatedAtRaw`), not an `Instant`; an assigned `null` is still "none" and the key
  is omitted.

#### Fixed

- **An unknown open-enum value on an unstated member is refused at `plan`** (§27.6.2 item 4,
  contract 1.62 item (ab), §34.6, C162-07). A profile read with a `termination_action` or `service_type`
  this SDK does not know, in a manifest that changes another member and does not state the unknown
  one, now fails `plan` (and `apply`, which plans first) with a `NetworkError` naming the member,
  with no non-`GET` request; before, `apply` reached the `PUT` step and the serializer refused it
  there. A manifest that states the member resolves it, and an unchanged profile is `NoChange`.

#### Tests

- **No session cookie and no `X-CSRF-Token` on `/oauth2/*`** (§6.1 rule 11, §12.1 rule 3, §14.6
  contract 1.63): this SDK already withholds them; the new test signs in with a cookie login that
  sets `axiam_*` and `axiam_csrf`, runs `deviceAuthorize`, `devicePoll`, a token request and
  introspect/revoke, and asserts neither header, with the control that the next `POST` management
  request carries both.

#### Notes

- `DeviceAuthorizationRequest.client_id` is no longer required in `openapi.json`; this SDK models no
  such request type (the device operations take parameter objects), so nothing changes.
- This SDK generates no DPoP proofs (§21.9), so the §21.7.4 key-retention rule does not apply; it
  ships no AMQP, so item (c) does not apply.

## [1.1.0] - 2026-10-16

Contract 1.62 (accompanying the AXIAM 1.1.0 release): `CONTRACT.md`
re-vendored byte for byte from `ilpanich/axiam` `d25413506`, `openapi.json` and
`management-registry.json` from `e8722b668` (spec digest `sha256:7c3a5091…c8a1`; `proto/` is
unchanged), the §27 surface regenerated (202 operations across 29 namespaces: the new `network`
namespace has twelve), and the README states conformance at contract 1.62. **1.0.1 was never
tagged**, so the contract-1.61 entries that were written for it (re-vendored from `058d8e0`: the
1.0.1 fields) are part of this release and are kept below, under "Contract 1.61". The README's
SemVer promise now says that a contract record may add a member or widen a type in a minor release
and that a removal waits for 2.0.0.

### Source-breaking changes

Named in the order of the contract's items; each is a minor-release change under that promise.

- **The request `userId` is a `String?`, no longer a `UUID?`** (§27.11 rule 5, contract 1.62 item
  (i)). `CreateCertificateRequest.userId` and `SignCertificateCsrRequest.userId` take the text of a
  UUID and send it exactly as given, so a value that is not a UUID reaches the server and its `400`
  is surfaced (a `UUID`-typed member made it unrepresentable). `Certificate.userId` and
  `GeneratedCertificate.userId` — the response — stay `UUID?`. *Migration:* pass `userId.toString()`.
  An assigned `null` is "none": the key is omitted and `null` is never sent.
- **A required query parameter is a required argument.** The generator typed every query parameter
  `String?`, optional. `privacy.cancelDelete(token)` now takes a `String` (the route's `token` is
  required), and the new `network.deleteSegment` / `deleteProfile` take a `version: Long` (§36.8
  test 2: they cannot be called without one). *Migration:* a caller that passed `null` to
  `cancelDelete` was sending a request the server refuses; pass the token.
- **`ManagementManifest` has a seventh, defaulted component, `network`** (§27.6.2), and
  **`ManagementPlan.Target` has three more entries** (`NETWORK_POLICY`, `NETWORK_SEGMENT`,
  `NETWORK_PROFILE`). Construction by name is unaffected; a `when` over `Target` used as an
  expression needs branches for them (or an `else`). `ApplyReport.StepOutcome` gains a trailing
  `reasonCode`.
- **`ConflictError` has a `reasonCode`** (§36.4): `ConflictError(message, reasonCode = null)`, with
  `@JvmOverloads` so the one-argument constructor still exists.
- **`SsfStream` has a trailing `updatedAtRaw: String? = null`** (§32.2, item (g)), the server's own
  `updated_at` string next to the parsed `updatedAt`. Positional construction of a `SsfStream` by
  hand still compiles; one decoded with a bare `Json` rather than by the client has `null` there.

### Added

- **The `network` namespace** (§36, §27.1, contract 1.62 item (l)): `client.network` /
  `client.management().network()`, twelve operations — `listSegments`, `listSegmentsAll`,
  `createSegment`, `getSegment`, `replaceSegment`, `deleteSegment`, `listProfiles`,
  `listProfilesAll`, `createProfile`, `getProfile`, `replaceProfile`, `deleteProfile`, `getPolicy`,
  `replacePolicy` — with the models `NetworkSegmentResponse`, `NetworkReplyProfile`,
  `NetworkReplyProfileInput`, `NetworkPolicyResponse`, `CreateNetworkSegmentRequest`,
  `ReplaceNetworkSegmentRequest`, `CreateNetworkReplyProfileRequest`,
  `ReplaceNetworkReplyProfileRequest`, `ReplaceNetworkPolicyRequest` and the open enums
  `NetworkSegmentKind`, `RadiusTerminationAction`, `RadiusServiceType`. Every write is
  version-conditional and never retried. `POST /api/v1/network/decide` is not SDK work (§36.11, item
  (p)) and has no method; the registry excludes it by name.
- **`ConflictError.reasonCode`** (§36.4): a `409`'s `reason_code`, verbatim (the vocabulary is
  open), `null` when absent; never parsed from the message.
- **`network` in a manifest** (§27.6.2, item (n), with (u), (v), (w)): `ManagementManifest.network`
  (`NetworkSpec`, `NetworkSegmentSpec`, `NetworkProfileSpec`, `NetworkPolicySpec`) and the builder
  calls `networkPolicy`, `networkSegment`, `networkProfile`. Natural keys: a segment by site + kind
  (the wire spelling `access` | `quarantine`) + name, a profile by its segment, the policy a
  singleton; the order is the policy, the segments, then the profiles. `filter_ids` compare as a
  **set** and a duplicate within a segment is refused at `plan` with zero wire calls; every stated
  member is judged on the value as read (a stated `sessionTimeoutSecs` above the cap is an `Update`
  whose `apply` the server refuses with `403`: reported, `apply` stops). An `Update` sends the full
  replacement body built from the read, `version` exactly as read, and a profile's `segment_version`
  from the segment write of the same `apply`. A `409` is the action's failure and
  `StepOutcome.reasonCode` carries its `reason_code`. This SDK implements no pruning, so there is no
  network `Delete` action.
- **The change-taking read-modify-write form for a stream** (§32.2, item (e)):
  `SsfStream.toInput(SsfStreamChanges(...))` applies the changes over the read, sends the
  `eventsRequested` and `expectedUpdatedAt` as read (an `[]` stays `[]`), and cuts `eventsRequested`
  to a lowered `eventsAllowed`. The plain `toInput()` remains and its KDoc names the caller's duty.
- **`SsfStream.updatedAtRaw`** (§32.2, item (g)): the server's own string for `updated_at`, kept
  next to the parsed `updatedAt`; both converters send it as `expectedUpdatedAt`.
- **`AxiamClient.network`**, the direct property for the new namespace (§27.3).

### Changed

- **`deviceAuthorize` and `devicePoll` authenticate the client** (§14.1 rules 1 – 4, §14.6; items
  (m) and (t)). A client built with `oidcClientSecret` sends it as `client_secret` **in the form
  body** at both and on every poll — never `Authorization: Basic`, whatever the client is registered
  for (§12.1 rule 3 stands); a certificate client presents its certificate; a **public** client
  sends none and is not refused client-side. `devicePoll` sends `client_id` on every poll. Neither
  request carries a session credential (no `Authorization` header, no cookie), so the one credential
  that reaches the server is the client's. A `401 invalid_client` from either is an
  `OAuthProtocolError`, sent once, never refreshed. *Behaviour change:* 1.0.0 and 1.0.1 sent no
  secret at the device endpoints; a confidential client against a 1.1.0 server needed this, and a
  public client sees no difference. Not applicable here: `private_key_jwt` (no client-assertion role)
  and a DPoP proof per poll (this SDK generates no proof; a DPoP-bound client's poll is refused `401
  invalid_client` and that surfaces as above).
- **The `ssf.updateStream` documentation states the three meanings of `events_requested` at the call
  site** (§32.2, item (h)): absent resets to every allowed event, `[]` is none, a list is stored as
  given and refused `400` outside `events_allowed`; the omitted members take their defaults.
- **`SsfStream.toInput()` sends the server's own `updated_at` string** (§32.2, item (g)), not
  `updatedAt.toString()`: a `+00:00` offset and nine fraction digits come back byte for byte.
- **The generated `network`, certificate, CA and OAuth2-client KDoc follows the 1.62 `openapi.json`.**
  The generated `CreateCaCertificateRequest`, `CreateCertificateRequest`, `GeneratedCaCertificate`,
  `GeneratedCertificate`, `SignCertificateCsrRequest`, `UpdateOAuth2ClientRequest` and
  `CaCertificatesApi` gain no property: their documentation is corrected to what the server does.
- **No session or adopted credential on any `/oauth2/*` request** (§12.1 rule 3, §6.1 rule 11, §14.6;
  C162-05): the auth interceptor withholds the session bearer, the adopted device token, the CSRF
  header and the jar's cookies from every request under the base URL's `/oauth2/`, not only the two
  device operations (token, refresh, client-credentials, exchange, introspect, revoke, PAR, CIBA,
  JWKS and the revocation feed). A credential the caller sets on that one request, such as the
  RFC 7591 / 7592 registration token, is untouched. Contract 1.62 corrections re-vendored from
  `ilpanich/axiam` (`CONTRACT.md` at `d25413506`, `openapi.json` and `management-registry.json` at
  `e8722b668`, spec digest `sha256:7c3a5091…c8a1`; §34.6 items x to ae); the README names §36 in its conformance
  sentence and states that manifest pruning is not offered in any namespace (§27.10).

### Fixed

- **A management `403` carries the server's message** beside `action` and `resourceId` (§36.3 rule
  1): a refusal that names no permission — the write gate's refusal of a value above the tenant's
  cap — used to read only "`<operation>` failed", and `apply` reported nothing to act on.
- **An assigned `null` is "none"** (§27.11 rule 5, item (f)): for `userId` on the two certificate
  requests and `expectedUpdatedAt` on `ssf.updateStream` and `scimTargets.update` the key is omitted
  and `null` is never sent. Kotlin cannot tell an assigned `null` from an unset member, so this
  already held; it is now pinned by a test for all four.

### Tests

- `NetworkManagementTest` — §36.8's five tests (surface, versions, closed bodies, open decoding and
  pagination, errors), the `409` `reason_code` and the one-request rule for each write.
- `ManifestNetworkTest` — §27.9's "Manifest, `network`" tests: GET-only `plan`, create order and the
  profile's `segment_id` / `segment_version`, the full replacement body with no `kind`/`site_key`/
  `name`, the segment write's version, `409` and `403` as the action's failure, the refusals made
  with zero wire calls, the wire `kind`, the `filter_ids` set and the clamped profile.
- `Contract162ModelsTest` — §32.8 test 7 (the change-taking form, the raw `updated_at`, an assigned
  `null`), the `update_stream` documentation check, and the untyped request `user_id`.
- `OidcDeviceClientAuthTest` — §14.6's contract 1.62 tests at both endpoints, for a confidential, a
  certificate and a public client, and the `401 invalid_client` cases.
- `ManagementClientAccessorsTest` pins 29 namespaces.
- `Oauth2NoSessionCredentialTest` — §14.6's contract 1.62 test: after a password login and after a
  device login, `deviceAuthorize`, `devicePoll` and a token request (`loginClientCredentials`,
  `oidcRefresh`) carry no `Authorization` header and no cookie, the next management request carries
  the credential (control), and an explicit `Authorization` header on a `/oauth2/` request survives.

### Contract 1.61 (folded in from the never-tagged 1.0.1)

Contract 1.61 (accompanying the AXIAM 1.0.1 release), additive and clarifying: `CONTRACT.md`,
`openapi.json` and `management-registry.json` re-vendored byte for byte from `ilpanich/axiam`
`058d8e0` (branch `claude/release-1.0.1`; `proto/` is unchanged), the §27 surface regenerated
(190 operations across 28 namespaces), and the README states conformance at contract 1.61.

#### Added

- **`Certificate.userId` (§27.11 rule 5).** On `Certificate` and `GeneratedCertificate`
  (`UUID? = null`): `null` and an absent member both decode as "no account named" (a server before
  1.0.1 omits it); never required, coalesced or synthesised from `metadata` or the subject.
  `CreateCertificateRequest.userId` and `SignCertificateCsrRequest.userId` are sent exactly as
  given; the key is omitted, never `null`, when the caller names no account. *(They were `UUID?`;
  contract 1.62 made them `String?`, see "Source-breaking changes" above.)*
- **`SsfStreamInput.expectedUpdatedAt` (§32.2, §32.3 rule 4).** A `String?`, the `updated_at` of
  the stream as read, sent on `ssf.updateStream` exactly as given (an `Instant` would re-render it)
  and omitted when unset; a `409` is a `ConflictError` and is not retried. An `eventsRequested` of
  `[]` is sent as `[]` and an unset one is omitted (the three meanings of §32.2).
  `SsfStream.toInput()` now sends the `eventsRequested` and the `updated_at` it read. This answers
  ilpanich/axiam#631.
- `CibaPendingList.total_pending` / `truncated` (§33.3 rule 16) are not modelled: no registry
  operation returns the type and the generator emits only the models its operations carry.

#### Changed

- The generated `Certificate`, `GeneratedCertificate`, `CreateCertificateRequest`,
  `SignCertificateCsrRequest` and `SsfStreamInput` gain a property (in the generator's
  alphabetical order; all are named-argument data classes with a default, so source compatibility
  holds for named arguments). KDoc follows the 1.61 `openapi.json`.

#### Tests

- `Contract161ModelsTest`: §27.11 rule 5's required test; §32.8 test 1's additions
  (`expected_updated_at` as given and absent, `[]` as `[]`), the `409`, and `toInput()`.

## [1.0.0] - 2026-10-10

`axiam-sdk-kotlin` 1.0.0 is the first stable release: from here on it follows Semantic Versioning.
It is a coroutine-first, plain-JVM client (OkHttp, kotlinx.serialization; Kotlin 2.1.0 and JVM 17
minimum) for AXIAM's **REST** surface, with an optional Ktor route guard, plus the §22 reactor
runtime over **AMQP** (`amqps://` only). It ships no gRPC transport. It conforms to **contract
1.60** — vendored byte for byte from `axiam` `8df0e11` — for §1–§7 (with §6.1 mTLS; §1.1's
`getUserInfo` and §1.1.1's `validateToken` / `introspectToken` are gRPC-only and declined), §9–§13
and §12.7, §14, §15, §17, §19, §20, §21, §22, §23, §24, §25, §26, §27, §28 and §28.12, §29, §30,
§31, §32 (with the §32.7 receiver) and §33 (with the §33.2 signed request form). The §27
management API is generated from the vendored registry and spec: 190 operations across 28
namespaces.

### Breaking changes

Since `v1.0.0-beta17`:

- **`UpdateFederationConfigRequest`: ten members are `JsonNullable<String>`** (contract 1.60,
  §27.15 note 8). `metadataUrl`, `idpSigningCertPem`, `idpMetadataSigningCertPem`, `providerSlug`,
  `authorizationEndpoint`, `tokenEndpoint`, `userinfoEndpoint`, `appleTeamId`, `appleKeyId` and
  `buttonIcon` used to be `String?`, where `null` could only mean "leave it", so none of them could
  be cleared. Now an omitted member (`JsonNullable.Absent`, the default) is kept, `JsonNullable.Null`
  is sent as `null` and clears it, and `JsonNullable.Value(x)` sets it. *Migration:* wrap a value
  you set — `metadataUrl = JsonNullable.Value(url)`, or `JsonNullable.of(maybeNull)` to clear when
  you hold nothing; drop any `= null` you passed to mean "unchanged".
- **`ScimTargetResponse.toInput()` carries the read's version** (§31.3 rule 4, contract 1.60). The
  body it builds now sets `expectedUpdatedAt = updatedAt`, so a replacement overtaken by another
  administrator's write is answered `409` instead of silently overwriting it. *Migration:* reload
  and retry on `ConflictError`; `toInput().copy(expectedUpdatedAt = null)` restores
  last-writer-wins.
- **`TelemetryEvent` has a sixth variant, `SsfUnjudged`** (§19.1, contract 1.60). A `when` over
  `TelemetryEvent` used as an expression needs a branch for it (or an `else`).
- **`SsfReceiver.verifySet` raises `NetworkError` when the `ReplayStore` throws** (§34.2 P4, B1).
  The store's own exception used to escape unwrapped. *Migration:* catch `NetworkError`; the
  store's exception is its `cause`.
- **`SsfEventType` is a string type, not an enum** (§32.2, §34.2 P12.2). It has `wire`, `isKnown`,
  `KNOWN` and the six URIs as named constants; `UNKNOWN`, `entries` and `valueOf` are gone, and a
  `when` over it compares values instead of enum constants. An event-type URI this SDK has not
  seen decodes with its value and is sent back unchanged on `ssf.updateStream`, where the server
  judges it. A typed URI outside the six is no longer refused locally.
- **A generated open enum's `UNKNOWN` refuses to encode** (§29.2, §31.2, §34.2 P12.2). Writing
  back a value this SDK does not know fails locally, before any request, with a `ValidationError`
  rather than reaching the server as `""`. *Migration:* replace the unknown value before a
  read-modify-write; rendering one for a log still works.
- **`ManagementTransport.WIRE` is no longer public** (§7 rules 2 – 3). It serialized every
  `Sensitive` in the clear and was documented as unsupported plumbing. *Migration:* encode a
  management model with your own `Json`, which refuses a `Sensitive`, or call `expose()` where you
  mean to handle the secret.

### Added

- **Contract 1.60 model members** (§27.15, §31). `windowMinutes` on `CreateNotificationRuleRequest`,
  `UpdateNotificationRuleRequest` and `NotificationRuleResponse` (1 – 1440; passed through, never
  clamped — the server answers `400` outside that range). `allowSha1Signatures` and
  `idpMetadataSigningCertPem` on `CreateFederationConfigRequest`, `UpdateFederationConfigRequest`
  and `FederationConfigResponse`, each sent only when set; `allowSha1Signatures` absent from an
  older server's response reads `false`. `ScimTargetInput.expectedUpdatedAt`, sent exactly as set
  and only when set.
- **`TelemetryEvent.SsfUnjudged`** (§19.1, contract 1.60): emitted when `SsfReceiver.poll` returns
  leaving SETs unjudged, with the count and the cause (`KEY_FETCH` or `REPLAY_STORE`) — never a
  `jti` or a SET — so a JWKS or replay-store outage is visible rather than a quietly shorter batch.
- **`SsfPollResult.unjudged`** (§34.2 P1): the keys of the SETs a `poll` could not judge.
- **§28.12 — RFC 7592 client configuration.** `AxiamClient.readClientRegistration` /
  `updateClientRegistration` / `deleteClientRegistration` and `io.axiam.sdk.oidc.ClientRegistration`
  (tolerant decoding: unknown and mistyped members are kept in `extra`, so a read passed to an
  update round-trips; `registrationAccessToken` and `clientSecret` are `Sensitive`). The URI is
  checked against the client's own origin before any I/O (a local `ValidationError` naming no part
  of it); the token is sent as `Authorization: Bearer` on a transport carrying none of the
  session — no cookie, no access token, no CSRF header, no redirect; writes are never retried, the
  read only on a transport failure, `408`, `429` or `5xx`.
- **Four §27 namespaces: `directory` (§30), `saml` (§29), `scimTargets` (§31) and `ssf` (§32)**,
  each a client property (`client.directory`, …) and behind `management()`. With them:
  `JsonNullable<T>` (`Absent` / `Null` / `Value`) wherever an explicit `null` differs from absence —
  `UpdateDirectoryConfig.groupBaseDn` / `groupFilter`, `SamlIdpInfo.activeCredentialId` /
  `nextCredentialId` and the federation members above; `ParseSamlSpMetadata.fromUrl` / `fromXml`,
  with both-or-neither refused locally; the read-modify-write helpers `DirectoryConfig.toInput()`,
  `SamlServiceProvider.toInput()`, `ScimTargetResponse.toInput()` and `SsfStream.toInput()` (secret
  absent); the contract's call-site warnings in the generated KDoc of the operations that carry
  one. `ScimTargetAuth` / `ScimTargetScope` are open: an unknown `type` decodes to `.Unknown` and is
  refused locally on encode.
- **§32.7 — the SSF receiver helper** (`io.axiam.sdk.ssf`): `SsfReceiver.verifySet` (the nine
  steps in order; Ed25519 keys only from the configured JWKS — or a discovery document whose
  `issuer` matches — fetched over the client's TLS policy without its session), `SsfReceiver.poll`
  (only the members set, nothing acknowledged on the caller's behalf, §16 on transport/`5xx`/
  `408`/`429` only), `SetVerificationError` + `SetFailureReason` (`pushErrorCode()`),
  `SetErr.fromReason`, pluggable `ReplayStore` / `MemoryReplayStore`, the seven-day replay window
  as default and floor, `SsfEventTypes`.
- **§33 — CIBA.** `AxiamClient.cibaInitiate` (never retried — OkHttp's own connection-failure
  retry is off for it too), `cibaPoll` (§16 within the call), `cibaAwait` (injectable
  `CibaClock`; `slow_down` +5 s for good; client-side `expired_token` at the deadline, anchored at
  `CibaInitiateResponse.receivedAt`), `cibaHandlePing` (no I/O, `MessageDigest.isEqual`). Client
  authentication is mandatory (`client_secret_post`, or the §6.1 certificate as
  `tls_client_auth`); `tenant_id` rides in the query. `CibaUserHint` is a single hint; ping mode
  without a token is a local `ValidationError`. `OAuthProtocolError.isAccessDenied` /
  `isExpiredToken`.
- **§33.2 — the signed request form.** `CibaRequestSigner.fromPem` / `of` for `PS256`, `ES256` and
  `EdDSA`, probe-signed at construction; the form then carries only the client authentication and
  `request`.
- **§21.3.1 — the seventh alias.** `MtlsEndpointAliases.backchannel_authentication_endpoint`, and
  the four CIBA discovery members on `OidcConfiguration`.

- The ssf_unjudged telemetry event; P6 expiry refresh and the §12.1 / §21.5 verify rows (contract 1.60)

- Contract 1.60 model rows — expected_updated_at, window_minutes, the federation null rule

- CIBA initiation, polling and ping helpers, signed form (CONTRACT §33, §21.3.1)

- SSF stream management tests and the receiver helper (CONTRACT §32, §32.7)

- Directory namespace semantics and generator infrastructure (CONTRACT §30)

- RFC 7592 client configuration operations (CONTRACT §28.12)

### Changed

- **Contract 1.60.** `CONTRACT.md`, `openapi.json`, `management-registry.json` and `proto/` are
  re-vendored from `axiam` `8df0e11` and the §27 surface regenerated (190 operations, 28
  namespaces; the spec's new §35 `pki` route is excluded from the registry and has no SDK surface).
  The README states conformance at 1.60.
- **A local refusal is a `ValidationError`** (§34.2 P12.2 (a), B5). Encoding a body that carries an
  open enum's `UNKNOWN` or a union's `Unknown` arm used to fail with a bare
  `NetworkError("could not encode the request body")`. `ValidationError` is still a `NetworkError`
  by subtype (§27.4 rule 7), so existing `catch` blocks keep working, and nothing is sent.
- **The SSF receiver's JWKS fetches** (§32.7 step 4, §34.2 P6). The cache expires 300 s after the
  fetch that filled it (`SsfReceiver.JWKS_CACHE_LIFETIME`, inside P6's 10-minute bound), so a key
  the transmitter removed stops verifying. A failed fill and a failed refresh of the expired cache
  count toward the once-a-minute limit, so a JWKS outage costs one fetch a minute rather than one
  per SET: a SET inside the minute after a failure makes no fetch and gets no verdict (a
  `NetworkError`; `poll` raises it or lists the SET in `unjudged`). A fetch that succeeds is not
  counted, so an unknown `kid` right after it is refetched once.
- **§15.2 rule 9.** The `tokenExchange` / `TokenExchangeParams.actorToken` KDoc, the README and
  `examples/token-exchange` obtain the actor token with `loginClientCredentials()` on the same
  client; the server refuses an actor token issued to another client with `400 invalid_request`,
  which surfaces unchanged. The SDK still supplies no default.
- `OAuthProtocolError.errorDescription` defaults to `""`: RFC 6749 §5.2 makes it optional, and the
  §28.12 / §33 endpoints may omit it. A missing description no longer turns an error object into a
  generic error; the message is then just the code.
- `ErrorMapper.fromOAuth2ResponseAtAnyStatus` — §2's `/oauth2` row at any status (§28.12.3,
  §33.4) — is used by the new operations; the existing §12 callers keep their 400/401 scope.

- re-vendor at axiam 8df0e11 (the R1W1 tls_client_auth note, the spec digest)

- The not-a-verdict assertions are checked at run time

- README at contract 1.60; the 1.0.0 changelog

- re-vendor contract 1.60, the spec and the registry (axiam 3ed6547)

- README and CHANGELOG for the contract 1.60 phase-1 rows

- The token-exchange actor token is the client's own client_credentials token (contract 1.60 15.2 rule 9)

- re-vendor CONTRACT.md at contract 1.60

- Contract 1.59 conformance statement and changelog (F-59-08)

- re-vendor CONTRACT.md at contract 1.59 (axiam fe369eb)

- Contract 1.58 conformance statement, usage and changelog

- scim_targets namespace required tests (CONTRACT §31)

- Saml namespace required tests (CONTRACT §29)

- re-vendor contract 1.58 artifacts and regenerate §27 surface

- re-vendor openapi.json + management-registry.json after utoipa 6

### Fixed

- **`SsfReceiver.poll` never keeps a `jti` it does not return** (§32.7, §34.2 P1, P3). A JWKS or
  discovery fetch, or a `ReplayStore`, that failed partway through a batch used to escape `poll`
  with the earlier SETs already recorded — offered again, they read `replayed` and were lost. Now
  `poll` returns what it judged and leaves the rest unrecorded, listed in `unjudged`; when nothing
  in the batch had been accepted yet, it raises the failure with nothing recorded.
- **A `5xx` on `cibaPoll` is transient whatever its body** (§33.4, §33.7 rule 5, §34.2 P8). AXIAM's
  `500 {"error":"server_error"}` (and a `503 temporarily_unavailable`) is a `NetworkError`, retried
  under §16, and never ends `cibaAwait`; it used to be a terminal `OAuthProtocolError`.
- **An unseen event-type URI survives a read-modify-write of an SSF stream** (§32.2, §34.2 P12.2
  (b)): 1.59's `SsfEventType` decoded any URI but refused to encode one outside the six, so
  updating a stream that carried a newer URI raised before the request.
- **`oidcRefresh` reports the refresh response's `scope`** (§12.1, contract 1.60), which is
  narrower than the grant's when the client's registration was narrowed since — never the original
  grant's, and never the scope the caller asked for. Verified, with a test; no code change.
- **Discovery documents from 1.0.0 servers** (§21.5): a document carrying the four revocation and
  introspection auth members decodes as one without them does. Verified, with a test.

- An unseen event-type URI is sent back unchanged; a local refusal is a ValidationError (contract 1.60 B4, B5)

- A failed JWKS fill counts toward the refetch limit; a store that cannot answer gives no verdict (contract 1.60 A3, B1)

- Unknown values are refused locally; SSF event types are strings (R-22, F-KT-05, F-KT-06)

- The clear-text Sensitive writer is not public (R-19, F-KT-04)

- The receiver's JWKS cache expires (R-8, F-KT-10)

- A 5xx on cibaPoll is transient whatever its body (R-11, F-KT-01)

- Poll never keeps a jti it does not return (R-1, F-KT-02)

- Writes never ride OkHttp's transparent re-send (R-17, F-KT-03)

### Security

- **Management writes are never re-sent by OkHttp** (§29.7, §30.7, §31.7, §32's writes; §34.2
  P11). Every management `POST`, `PUT`, `PATCH` and `DELETE` goes out with
  `retryOnConnectionFailure(false)`; before, a write whose pooled connection dropped after the
  server read it was silently sent a second time.
- **A `ReplayStore` that cannot answer is never read as `replayed`** (§34.2 P4, B1): that would
  have had the caller acknowledge a SET it never processed. It is no verdict — a `NetworkError`
  with no reason code, the `jti` unrecorded.
- **The clear-text `Sensitive` writer is internal** (§7 rules 2 – 3): only the management request
  path can serialize a secret, and `expose()` is the one public path to a raw value.
- **A SCIM target replacement can be made conditional on the version read** (§31.3 rule 4, T-416):
  with `expectedUpdatedAt` set — as `toInput()` now sets it — two administrators who opened the
  same version cannot silently overwrite each other.
- **Federation configurations can opt out of SHA-1 and pin the IdP's metadata signer** (§27.15
  notes 6 – 8): `allowSha1Signatures` stays `false` unless set, and `idpMetadataSigningCertPem` can
  now be cleared as well as set.

## [1.0.0-beta17] - 2026-09-25

### Added

- Manifest additions — metadata, two-shape bindings, service accounts (CONTRACT §27.6.1, contract 1.51)

- Authenticate_device(), the mTLS device login (CONTRACT §6.1 rules 6-10)

- Acting tenant, X-Axiam-Tenant (CONTRACT §5.2 rule 1, contract 1.51)

- Re-vendor contract 1.51 and regenerate the §27 surface

- **Contract 1.51.** Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json`
  from `axiam` `56fbe44` (merge of #497); `CONTRACT.md` sha256 `0ac7fd75f83c…`, matching the
  reference (Rust) port byte for byte. `proto/` was already identical. `scripts/gen_management.py`
  regenerated the §27 surface (still 162 operations, 24 namespaces) and picked up two generator
  defects the re-vendor exposed — the same pair the Rust reference found:
  - `SubjectAltName`, an externally-tagged `oneOf` (`{"dns": …}` | `{"ip": …}`, no shared
    discriminator), fell through to a zero-property class and serialized as `{}`. A new
    `externally_tagged()` detector + `emit_externally_tagged()` emitter now generate a sealed
    interface with a hand-written `KSerializer` for the single-key wire shape.
  - `inherit` is required on the three role-side assignment listings
    (`RoleUserAssignment`/`RoleGroupAssignment`/`RoleServiceAccountAssignment`); a server older
    than 1.51 omits it, which used to fail decoding the whole listing. A `DEFAULT_TRUE_FIELDS`
    name list in the generator now defaults a required-but-absent `inherit` to `true`.

  Pinned by `Contract151ModelsTest.kt` (8 tests, real `kotlinx.serialization` round-trips against
  a mocked server, including the SAN shape through an actual `certificates.generate()` call).

- **Acting tenant (`AxiamClient.actingTenant`/`clearActingTenant`/`Builder.withActingTenant`,
  CONTRACT.md §5.2 rule 1).** An organization-level principal can now say which tenant of its
  organization a given request is about; `X-Axiam-Tenant` is sent on every REST request a handle
  derived this way makes, gated client-side against the session's own reported reach with zero
  wire calls when it is refused. See the README's
  [Acting tenant](README.md#acting-tenant-52-rule-1-contract-151) section. Tests:
  `ActingTenantTest.kt` (11).

- **Device login (`AxiamClient.authenticateDevice()`, CONTRACT.md §6.1 rules 6–10).** A client
  built with `clientCertificate(...)` can exchange the certificate it presents for a bearer
  session with no password — `POST /api/v1/auth/device`. The adopted token replaces any cookie
  session on the client and is sent as `Authorization: Bearer …`, cookie-free. See the README's
  [Device login](README.md#device-login-61-rules-610-contract-151) section. Tests:
  `DeviceAuthTest.kt` (9).

- **Manifest additions (`ManagementManifest`, CONTRACT.md §27.6.1).** Resource `metadata`,
  two-shape (`RoleBinding.Plain` / `RoleBinding.Scoped`) role bindings with `inherit`, and service
  accounts, reconciled by `manifest().plan()`/`apply()`. See the README's
  [Manifest additions](README.md#manifest-additions-2761-contract-151) section. Tests:
  `ManifestAdditionsTest.kt` (14, against a stateful fake tenant).

### Changed

- Re-vendor CONTRACT.md at contract 1.52

- Pin the SSO call site of the N4.4 device-credential fix

- Correct and complete the C-12 conformance documentation

- What the acting-tenant gate records, as the code does

- Contract 1.51 conformance, README and CHANGELOG (C-8)

- **CONTRACT.md re-vendored at contract 1.52.** Copied byte for byte from axiam `80bc7aa`
  (sha256 `c7954eec…`), the merge of the C-12 cross-SDK conformance review
  (ilpanich/axiam#500). 1.52 changes no wire behaviour: it writes rules N1–N6, which
  this SDK's C-12 fixes (#69) already implement. The README's conformance line
  moves to 1.52.

### Fixed

- Release the device credential on a later session-establishing call

- VerifySession enforces §10.1 rule 9 (contract 1.51)

- **The device credential now survives a later login (CONTRACT 1.52 N4.4, C-12).**
  `onCredentialChange()` only ever cleared the §17 decision memo; nothing released
  `SessionState.deviceToken`, so `AuthHeaderInterceptor` kept preferring an
  `authenticateDevice()`-adopted bearer token — and kept withholding `Cookie` — after a later
  `login`, `verifyMfa`, an OPAQUE finish, the MFA-setup and WebAuthn-setup completions, a plain
  WebAuthn authentication, or an SSO/federation completion. A cookie session established after a
  device login was silently shadowed by the stale device token on every following request.
  `SessionState.clearDeviceToken()` is now called from each of those calls' own success path
  (`loginScopeOf`, `webauthnFinish`, and the `onSessionEstablishedWithUnknownScope` federation
  hook) — never proactively before the wire call, so a *refused* later call leaves a
  previously-adopted device token exactly as it was. `refresh()` is unaffected: CONTRACT 1.52
  N4.4 point 4 is explicit that refresh must not clear the device credential, and it does not.
  Tests: `DeviceAuthTest.kt` — one pair per call site, each with its own I4 twin, since the three
  call sites are independent and a mutation of any one alone must be caught: `a later login
  replaces the device credential` / `a refused later login leaves the device credential in
  place`; `a webauthn authentication also replaces the device credential` / (the login refusal
  twin covers this path too, `webauthnFinish` reaching no success branch on a refusal); `an sso
  completion also replaces the device credential` / `a refused sso completion leaves the device
  credential in place` (5 new; 14 total in the file).

### Breaking

- **`AxiamClient.verifySession` now enforces CONTRACT.md §10.1 rule 9 (sender-constrained
  tokens), where before it silently ignored `cnf` (security fix, contract 1.51).**
  `verifySession` — the entry point `AxiamUser`, the §11 guard helpers, and the Ktor
  `AxiamAuthentication` plugin all reach — applied rules 1–7 of the minimum local-verification set
  and never checked a token's `cnf` claim. A device-login token (§6.1, `cnf.x5t#S256` bound to a
  client certificate) lifted off a device and replayed as an ordinary bearer credential verified
  successfully; it no longer does.

  `verifySession` gains a second parameter, `presentedProofs: PresentedProofs =
  PresentedProofs.none()`. The default is the safe reading of rule 9's own first row — an
  **unbound** token (`cnf` absent, every token before §6.1 existed) verifies exactly as before. A
  **bound** token is now refused unless the caller supplies what it proved on this connection:

  ```kotlin
  // before (1.50 and earlier) — accepted a device-login token as an ordinary bearer credential
  val user = client.verifySession(token)

  // after (1.51) — a bound token needs the caller's own evidence for THIS connection
  val user = client.verifySession(token, PresentedProofs.certificate(peerCertificateThumbprintS256))
  ```

  A caller that never presents device-login tokens for verification is unaffected. A caller that
  does, and cannot supply `PresentedProofs`, will see those tokens refused with `AuthError` where
  they used to be accepted — this is the fix, not a regression, and no `alg` pin or TLS policy
  changed. The Ktor `AxiamAuthentication` plugin still calls the zero-argument form (this SDK ships
  no HTTP server framework of its own to source peer-certificate evidence from), so a device token
  presented to a Ktor route is now refused rather than silently accepted — the correct, safe side
  to be on. See the README's
  [Rule 9 — sender-constrained tokens](README.md#rule-9--sender-constrained-tokens-contract-151-breaking-fix)
  section. Tests: four new cases in `LocalVerificationSetTest.kt`.

### Declined

- **The gRPC transport, including `validateToken`/`introspectToken` (CONTRACT.md §1.1.1, new in
  contract 1.51).** This SDK has never shipped gRPC; the contract does not list Kotlin among the
  SDKs implementing it. `validateToken`/`introspectToken` wrap
  `axiam.v1.TokenService/ValidateToken` and `/IntrospectToken`, which have no REST equivalent —
  adopting them without the transport that carries them is not possible. Tracked as a future
  addition alongside the gRPC-only `getUserInfo` operation already deferred.

- **CONTRACT.md §8 rule 7's "gRPC wrappers read `cnf`" test — not applicable**, for the same
  reason: this SDK ships no gRPC transport for such a wrapper to exist on.

- **`webhooks` in the §27.6 manifest (§27.6, "webhooks stays named and unspecified").** The
  namespace is SHOULD-level and, per §27.6, nothing in contract 1.51 requires an SDK to cover it —
  a webhook's `secret` is caller-supplied rather than minted, so nothing forbids it, but no
  consumer has asked for it. `ManagementManifest` has no `webhook(...)` builder call and no
  `webhooks` field; only the imperative `WebhooksApi` (`client.management().webhooks`, §27's
  ordinary CRUD) is available. (C-12 — this was previously undocumented; the other SDKs that
  decline it say so.)

## [1.0.0-beta16] - 2026-09-19

### Added

- §28 MCP resource-server helpers (Ktor plugin + route)

- **MCP resource-server helpers (`io.axiam.sdk.mcp`, CONTRACT.md §28, contract 1.48) — opt-in and
  off by default.** The resource-server half of the Model Context Protocol authorization handshake:
  `Mcp.protectedResourceMetadata` builds and validates the RFC 9728 protected-resource metadata
  document an MCP server publishes about itself, and `Mcp.bearerChallenge` builds the
  `WWW-Authenticate` value that starts a client's discovery. Neither performs network I/O, so §16's
  retry policy and §9's single-flight refresh do not apply, and neither is ever consulted when
  deciding whether a request is authorized — that stays §10.1's and §11's decision, unchanged.
  `BearerChallengeError` is an enum of exactly RFC 6750 §3.1's three codes, so an invalid one is
  unrepresentable rather than a runtime refusal.

  `AxiamAuthConfig.resourceMetadataUrl` (new, `null` by default) is the one middleware option: set
  it and `AxiamAuthentication` validates the configuration at install time — refusing unless
  `AxiamClient.expectedAudience()` is also set (§28.5 rule 2 forbids a second audience option) — then
  carries the matching `WWW-Authenticate` challenge on every 401 it and the §11 helpers
  (`requireAuth`, `requireAccess`) emit, and on a `requireAccess` 403 whose route named a `scope` and
  whose decision's `reasonCode` is `no_grant` (never on `denied_by_rule`, an absent/unknown reason
  code, `requireRole`, or a scope-less `requireAccess`). A successfully-minted UMA (§20.3) ticket
  wins over the §28 hint where both apply. The plugin also exempts the metadata document's own
  `GET`/`HEAD` path from its credential check, so `io.axiam.sdk.ktor.serveProtectedResourceMetadata`
  — a new `Route` extension registering the document at its derived (never chosen) path, `200`,
  unauthenticated, `Cache-Control: public, max-age=3600`, `Access-Control-Allow-Origin: *` — answers
  it regardless of registration order. `AxiamClient` gains a public `expectedAudience()` accessor for
  this wiring.

  With `resourceMetadataUrl` unset, every response is byte-for-byte what it was before §28
  existed — asserted by a regression test that checks the header's absence explicitly rather than the
  response status.

  **Spring Boot reuses the Java SDK's own `io.axiam.sdk.mcp.Mcp` and its `io.axiam.sdk.spring`
  collaborators** (`AxiamAuthenticationFilter`, `AxiamMcpAuthenticationEntryPoint`,
  `AxiamAuthorizationInterceptor`, `AxiamProtectedResourceMetadataController`) rather than a parallel
  Kotlin implementation — this SDK's own §28 surface is REST/Ktor only.

  Neither gRPC nor AMQP is affected: this SDK implements neither transport's inbound guard, so
  §28.5 rule 8's optional gRPC `www-authenticate` trailer and its AMQP prohibition both have nothing
  to attach to or forbid here.

  `CONTRACT.md`, `openapi.json` and `proto/` re-vendored from the `axiam` repository's
  `claude_dev/mcp-authorization-server-plan.md` branch (contract 1.48) — ahead of `axiam` `main`
  until that phase lands. `proto/` is byte-identical to the previous vendored copy.

  **Picked up incidentally: contract 1.47's `none` client auth method.** This SDK's previous
  `CONTRACT.md` predated 1.47 (public-client OAuth2 registration, `token_endpoint_auth_method:
  none`), so re-vendoring past it to reach 1.48 regenerated the §27 management surface with it —
  `ClientAuthMethod` gains a `NONE` constant, and `OAuth2ClientCreatedResponse.clientSecret`
  becomes nullable (absent for a public-client registration, present exactly as before for every
  confidential one). `python3 scripts/gen_management.py` regenerated the affected files
  mechanically from the re-vendored `openapi.json`; nothing here was hand-edited.
  **Superseded in part by F-28-01 below**: re-syncing from a phase branch is what
  contract 1.49 now forbids, and both artefacts are re-synced once, from `main`, after
  Phase 21 lands.

### Changed

- Re-sync CONTRACT.md 1.50 and management-registry.json from axiam main @ da94e1d04

- F-28-01 — re-sync CONTRACT.md 1.49, openapi.json and management-registry.json from axiam main @ e4c62180e

- Record F-28-01 and two review notes (T21.9 T9d)

- **F-28-01 — `CONTRACT.md`, `openapi.json` and `management-registry.json` re-synced from
  `ilpanich/axiam` `main` @ `e4c62180e`, with the §27 management surface regenerated in the
  same commit.** This resolves the F-28-01 follow-up previously recorded under *Deferred*: the
  copies re-synced above came from a **phase branch** (CONTRACT.md §28.11 row R-1), and
  contract 1.49 requires a vendored artefact to be re-synced from a **merged** `main`, never a
  phase branch. The three artefacts are now byte-identical to that commit:

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract **1.49**) | `2493348c32852fd1972696d3c1672021cb8f878c` |
  | `openapi.json` | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |
  | `management-registry.json` | `4619f441aac0b1f4ed18da7ad45178ca14a3f449` |

  `proto/` was already byte-identical to `main` and is untouched. Contract 1.49 is clarifying
  only, so no hand-written SDK behaviour changes with it; the README's conformance statement
  now names *contract 1.49*, and its two §27 operation counts read 162.

  `python3 scripts/gen_management.py` regenerated the §27 surface from the new registry; the
  operation count moves **160 → 162** across the same 24 namespaces:

  - `ManagementApi.oauth2Clients()` gains `createRegistrationToken`
    (`POST /api/v1/oauth2-clients/registration-tokens`, 201 →
    `CreateRegistrationTokenResponse`) and `listRegistrationTokens` (`GET` on the same path →
    `List<RegistrationTokenResponse>`) — the T21.4 initial-access-token routes for RFC 7591
    dynamic client registration, already present in the previously vendored `openapi.json`
    but absent from the previously vendored registry.
  - New model `CimdPolicy` (T21.5 client ID metadata documents), and a `cimd: CimdPolicy? =
    null` property on `OidcPolicy`, `SetOrgSettings` and `TenantSettingsOverride`.
  - The `dcrMaxClients` / `dcrUnusedClientTtlDays` KDoc carries the T21.8 wording (each
    counted and swept once per mechanism, `dcr` and `cimd`).
  - `ManagementSurfaceGeneratedTest` and `ManagementSparseBodiesGeneratedTest` regenerated
    with the surface; nothing was hand-edited.

- Two smaller notes from the T21.9 T9d cross-SDK review, neither of which changes any code or
  any claim this SDK makes about itself. This port's pull-request description cites the Java port as
  `ilpanich/axiam-java-sdk` PR **#123**; it is PR **#98**. Nothing in this repository
  repeats the wrong number — the README's Spring Boot pointer names the Java classes
  (`Mcp`, `AxiamAuthenticationFilter`'s three-argument overload,
  `AxiamMcpAuthenticationEntryPoint`, `AxiamAuthorizationInterceptor`,
  `AxiamProtectedResourceMetadataController`) rather than a PR, and all five exist and are
  correctly described. And this port's `BearerChallengeError` enum, which discharges §28.9
  test 2's `invalid_grant` vector structurally because the value is unrepresentable, is
  conformant: contract 1.49's §28.4 and §28.9 test 2 now state that the typing is the SDK's
  own choice and that a comment naming the vector at the test site is the required artefact
  where it cannot be written — which `McpTest` already carries.

### Breaking

- **`CreateRegistrationTokenResponse.initialAccessToken` is now `Sensitive<String>`, not `String`
  (CONTRACT.md §27.5, contract 1.50, security fix).** The RFC 7591 §1.2 initial access token
  returned by `ManagementApi.oauth2Clients.createRegistrationToken(...)` is a plaintext one-time
  credential — shown once, never retrievable — but contract 1.49's `management-registry.json`
  published `sensitive_response_fields: []` for that operation, so the generated data class carried
  it as a bare `String` and it appeared verbatim in the class's `toString()` rendering. That is
  exactly the leak §7 rule 1 and §27.5 exist to prevent. Contract 1.50 adds the
  `(CreateRegistrationTokenResponse, initial_access_token)` pair to the registry's curated table,
  which now names **fifteen** operations rather than fourteen.

  | | Before (1.49) | After (1.50) |
  |---|---|---|
  | Property type | `val initialAccessToken: String` | `val initialAccessToken: @Contextual Sensitive<String>` |
  | `toString()` | prints the token | prints the redacted placeholder |

  **Migration.** Reading the value now takes the explicit §7 rule 3 reveal:

  ```kotlin
  // before
  val token = response.initialAccessToken
  // after
  val token = response.initialAccessToken.expose()
  ```

  No plain-string accessor is kept alongside it: contract 1.50 forbids one, since the plain
  accessor is precisely the leak. The wire shape is unchanged — `openapi.json` and `proto/` do not
  move — so only source compatibility breaks, and only for a caller that reads this one field.

  Vendored from `ilpanich/axiam` `main` @ `da94e1d04` (merge of #480, the contract-1.50 change; the
  1.49 merged-`main`-only rule holds):

  | Artefact | Git blob |
  |----------|----------|
  | `CONTRACT.md` (contract **1.50**) | `28c163e32d253edca01f3040540e01212c5460f2` |
  | `management-registry.json` | `aab87fd799101457ebd92223643cb2ad10a6bbe7` |
  | `openapi.json` (unchanged) | `b75e30eaa3597d2e1063bb50e7c0e469634ba60b` |

  `proto/` was already byte-identical to that commit and is untouched. `scripts/gen_management.py`
  regenerated the §27 surface in the same commit; the operation count stays **162** across the same
  24 namespaces, and this one property's type is the only generated movement. The README's
  conformance statement now names *contract 1.50*.

## [1.0.0-beta15] - 2026-09-15

### Added

- Sign-csr certificates and passkey-first-login setup (F-1) (#63)

- **`certificates().signCsr(...)`** (`POST /api/v1/certificates/sign-csr`, CONTRACT.md
  §27.1/§27.5, contract 1.45) — issue an end-entity certificate for a key AXIAM never
  sees. The subscriber's private key is generated by whoever built the CSR — an
  offline ceremony, an HSM, a device's secure element — and crosses the wire in
  neither direction; the server verifies proof of possession, keeps the CSR's
  subject, and decides every extension itself (a requested `subjectAltName`,
  `keyUsage` or `extendedKeyUsage` is refused with `400` rather than silently
  dropped). Uses `certificates:generate`, the same permission `generate` already
  needs — this path is strictly the less powerful of the two, since no key
  material is produced.

  The response is the existing `Certificate`, generated fresh by
  `scripts/gen_management.py` — **not** `GeneratedCertificate`, whose
  `private_key_pem` is mandatory and would always be absent here. A model
  round-trip test in `ManagementSemanticsTest` asserts by reflection that the
  decoded type carries no private-key field at all, and contrasts it against
  `GeneratedCertificate`, which still does. The management surface moves from
  159 to 160 operations across the same 24 namespaces; the generated surface
  test's count is updated with it.

- **`webauthnSetupRegisterStart`/`Finish`** (`POST /api/v1/auth/webauthn/setup/register/{start,finish}`,
  CONTRACT.md §24.1/§24.3/§24.8, §25.1/§25.2, contract 1.45) — the WebAuthn twin
  of `mfaSetupEnroll`/`mfaSetupConfirm`: a passkey or security key as the
  **first** factor at forced first-login enrolment, from the same `setupToken`
  a `login()` answering `mfaSetupRequired` hands back. A tenant whose
  authenticator policy is built around security keys no longer has to hand a
  new user a TOTP app to get in.

  There is no session either side of this pair, and — unlike
  `webauthnRegisterStart`/`Finish` — the SDK actively withholds its own session
  credentials from both calls even when one is configured. `AuthHeaderInterceptor`
  gained a request marker that skips the bearer token for these two paths, but
  the `Cookie` half needed a second interceptor: OkHttp's `BridgeInterceptor`
  applies the shared cookie jar to a request's `Cookie` header *unconditionally*
  whenever the jar holds any, overwriting anything set upstream — including an
  explicit empty value — so a new `NoSessionCredentialsNetworkInterceptor`,
  registered as an OkHttp **network** interceptor, strips `Cookie` (and the
  marker itself) after `BridgeInterceptor` has run, immediately before the
  request reaches the wire. A dedicated `WebauthnTest` asserts on the
  transport, with a session configured, that neither call sends the prior
  session's `Authorization` header or cookies — it caught the first
  (request-only) attempt at this red before the fix landed.

  `webauthnSetupRegisterFinish` adopts credentials exactly as `mfaSetupConfirm`
  does — it *is* the completion of the interrupted login, cookies, CSRF token
  and decision-memo clear included — and a test asserts the same adoption
  assertions §24.3 already requires of `webauthnAuthenticateFinish`. A `403`
  from either call surfaces the tenant's attestation-policy message verbatim,
  the same discipline `register/finish` already has (§24.4 rule 1); `400`
  refuses an account that already has a factor, the same answer
  `mfa_setup_enroll` gives for the same reason.

  The README's Credential Manager example gains the setup-token pair, so an
  Android reader following it does not come away thinking WebAuthn enrolment
  requires a session.

### Changed

- Re-vendor CONTRACT.md at 1.46

- Re-vendored `CONTRACT.md` (1.45), `openapi.json`, `management-registry.json`
  and `proto/` from `axiam` at `3d5b279` (`proto/` is byte-identical to the
  1.44 vendoring — this round's additions are both REST-only).

## [1.0.0-beta14] - 2026-09-13

### Added

- §10.4 revocation feed, §21.3.1 alias refusal, §16 T-262 tests

- **CONTRACT.md §10.4 — an optional session-revocation feed poller (contract
  1.44).** `io.axiam.sdk.internal.RevocationFeed`, attached with
  `AxiamClient.Builder.revocationFeed(...)`.

  Local verification proves a token was issued and has not expired, never that
  the session behind it still exists — so a logout or a role removal does not
  reach a token already in a caller's hands until it expires, up to fifteen
  minutes. A deployment that publishes `GET /oauth2/revocations` lets
  `verifySession` close that to **one poll interval**, for one cacheable fetch
  per interval rather than the round trip per request gRPC introspection costs.

  Nothing changes unless you attach one: unset is the default and the client is
  exactly the one it was. It never fetches on the request path after the first
  call, and a feed that is down is not retried on every request (the interval
  runs from the last *attempt*). And it never fails closed: an unreachable feed,
  a non-`200`, an unparseable body or an unknown `alg` all behave exactly as no
  feed at all, and specifically not as an empty list, which would assert that
  nothing has been revoked. A token with no `sid` is never matched against it —
  it asks the feed no question at all — and there is no fallback to `jti`.
  `RevocationFeed` is thread-safe, so one instance can serve several guards.

- Two tests pinning CONTRACT.md §16 against the server's new answer for a
  contended write — `503` with `Retry-After: 1` (AXIAM T-262). No behaviour
  changed: §16.3 already retried `5xx` on an eligible operation and §16.1
  already honoured `Retry-After` as a floor. Both halves are asserted through
  the public surface with a wire count, because a retry policy nobody exercises
  that way is the failure §16.7 exists for.

### Changed

- **A malformed `mtls_endpoint_aliases` entry now throws instead of falling
  back to the top-level endpoint** (CONTRACT.md §21.3.1 vector C, contract
  1.43).

  Falling back looks like the safe answer and is the dangerous one: the caller
  asked to authenticate with a certificate, the operator published something
  unusable, and sending the certificate to the front-channel host authenticates
  nothing while appearing to work.

  "Malformed" means not an absolute URL, or a scheme weaker than the top-level
  endpoint the alias replaces — comparing like with like, so an `http` alias for
  an `http` endpoint (a development deployment) is still accepted.

  The refusal is an `AuthError`, not a `NetworkError`: nothing failed in
  transport, and §16.3 retries `NetworkError` and only `NetworkError`, so the
  other choice would have retried a permanent misconfiguration three times and
  reported it as a transient one. It sits in `preferredEndpoint`, the single
  place every §12 helper resolves an alias through, so no call site changed; it
  is per endpoint, and a client built without `clientCertificate(...)` never
  reads the member at all.

- Re-vendored `CONTRACT.md` (1.44), `openapi.json`, `management-registry.json`
  and `proto/` from `axiam`, and regenerated the §27 management surface. The
  surface gains `SessionResponse`, whose T-254 replay fields were published
  server-side at 1.0.0-beta13.

## [1.0.0-beta13] - 2026-09-12

### Added

- Prefer RFC 8705 §5 mtls_endpoint_aliases on mTLS calls

- **`OidcConfiguration.code_challenge_methods_supported` and
  `token_endpoint_auth_signing_alg_values_supported`** (contract 1.42,
  CONTRACT.md §21.5). Both are modelled `List<String>?` defaulting to `null`
  even though `openapi.json` marks them **required**, and that is deliberate:
  RFC 8414 §2 defines no default for either, so an absent
  `code_challenge_methods_supported` does not mean `S256` — it means the
  document said nothing. This struct must keep parsing a discovery document
  from a non-AXIAM OP, and every neighbouring member is already nullable for
  the same reason; making them required would reject documents this SDK
  accepts today. `null` is "the document said nothing", `[]` is "the document
  said none".

  Informational only. §12.1 rule 5 pins `oidcBegin` to `S256` unconditionally,
  and §21.5's standing rule is that an advertised capability is a statement
  about the deployment, not an instruction to the client. The three other
  members that became required in 1.41 — `acr_values_supported`,
  `claims_parameter_supported`, `request_parameter_supported` — are **not**
  added: this struct models a curated subset (it does not model
  `dpop_signing_alg_values_supported` either), and widening it further would
  be new surface rather than a re-sync.

- **`OidcParParams.dpopJkt`** (RFC 9449 §10.1, contract 1.42) — an optional
  `String` emitted in the `POST /oauth2/par` form only when set. Pushing the
  thumbprint binds the eventual authorization code to that key at push time,
  which closes §10's authorization-code-injection window.

  **Caller-supplied.** This SDK implements the resource-server half of
  §21.7.2: it verifies DPoP proofs and ships no proof generator, so it never
  holds the client key whose thumbprint this is. No generator was added.

  The other ten members `PushedAuthorizationRequest` gained upstream are
  deliberately **not** added. Nine of them (`acr_values`, `claims`,
  `claims_locales`, `display`, `id_token_hint`, `login_hint`, `max_age`,
  `prompt`, `ui_locales`) are 1.41 additive optional surface — a feature, not
  a re-sync. The tenth is `request_uri`, and that one is a refusal: RFC 9126
  §2.1 makes it the one authorization parameter a client MUST NOT push, and
  upstream modelled it *so the server can refuse it*. A client that can send
  it is a client that can build the chained-request attack.

- **RFC 8705 §5 `mtls_endpoint_aliases` (SDK contract 1.40, CONTRACT.md §21.3
  rule 2).** `OidcConfiguration` gains an optional `mtls_endpoint_aliases`
  property (the new `MtlsEndpointAliases` data class), and the §12 helpers now
  prefer an alias over the top-level entry of the same name on any call made
  over mutual TLS — that is, from a client built with `clientCertificate(...)`.
  Six operations reach the token endpoint (`oidcExchange`, `oidcRefresh`,
  `loginClientCredentials`, `devicePoll`, `tokenExchange`,
  `umaExchangeTicket`), plus `introspect`, `revoke`, `deviceAuthorize` and
  `oidcPar`.

  A null property means "this deployment terminates mutual TLS on the issuer's
  own host", never "mTLS is unsupported": a client without it keeps using the
  conventional endpoints instead of failing. Every property of
  `MtlsEndpointAliases` is nullable, so an endpoint a partial object does not
  name falls back rather than failing the whole document. No alias is
  synthesised for `authorization_endpoint`, `end_session_endpoint` or
  `jwks_uri`, which are front-channel or public. `issuer` does not move, and
  §12.4 rule 3 still compares a token's `iss` against it by exact string —
  including for a token minted at an alias endpoint.

### Changed

- Re-sync to SDK contract 1.42 (1.40 → 1.42), fix tenant_id doubling and the stripped PAR tenant (#61)

- Re-vendored `CONTRACT.md`, `openapi.json` and `management-registry.json` from
  `ilpanich/axiam` at SDK contract 1.40. `openapi.json` gained the
  `MtlsEndpointAliases` schema and one optional property on
  `OidcDiscoveryDocument`.

  Additive and server-side: no deployment publishes `mtls_endpoint_aliases`
  until an operator sets `AXIAM__AUTH__OAUTH2_MTLS_BASE_URL`, so every existing
  consumer keeps working unchanged against every existing deployment. No public
  API was removed or renamed.

- **Re-vendored again at SDK contract 1.42**, from `ilpanich/axiam@cdedf33`.
  This absorbs **two** revisions, 1.40 → 1.42. `proto/` is byte-identical
  upstream and was not touched.

  The §27 registry grows from **155 to 158 operations** across the same 24
  namespaces: `privacy.list_consents`, `privacy.grant_scope_consent` and
  `privacy.withdraw_scope_consent` (`/api/v1/account/consents` and the two
  `oidc-scopes` paths). Six schemas are new (`Address`,
  `AuthnRequestParamsMode`, `ConsentView`, `GrantScopeConsent`, `OidcPolicy`,
  `UserInfoPostForm`) and twelve changed; everything reachable from the
  registry came out of `scripts/gen_management.py` rather than by hand —
  `ClientAuthMethod` gains `client_secret_basic`, the three OAuth2-client
  models gain `authn_request_params` and `browser_sso`, `SecuritySettings`
  gains a required `oidc` policy, and `SetOrgSettings` /
  `TenantSettingsOverride` gain `default_locale` and
  `sensitive_scopes_enabled`.

  `Address` and the `User` / `UpdateUser` additions reach no generated model
  because neither schema is referenced by any path in `openapi.json` — they
  are server-internal domain types, and the §27 user surface is
  `UserResponse` / `UpdateUserRequest`.

  The README's contract-conformance statement now names **contract 1.42** and
  the §27 operation count is corrected to 158 (it still said 147).

### Fixed

- **`tenant_id` is REPLACED on a discovered endpoint, never appended**
  (contract 1.42). The server's discovery document now publishes the tenant
  inside the endpoints it advertises — `tenant_scoped()` appends
  `?tenant_id=<uuid>` to the token, revocation, introspection,
  device-authorization, PAR and end-session URLs whenever the discovery
  request named a tenant or the deployment sets `oauth2_default_tenant_id`.
  OkHttp's `HttpUrl.Builder.addQueryParameter` **appends**, so this SDK was
  producing `?tenant_id=A&tenant_id=B` — two values for the parameter that
  selects a tenant, resolved by whichever end of the query string the server's
  extractor reads.

  `OidcSupport.endpointUrl` now calls `removeAllQueryParameters("tenant_id")`
  before adding exactly one. Every *other* query parameter the endpoint
  carried is still preserved: RFC 6749 §3.1/§3.2 require a client to retain
  the endpoint's own query component, and only `tenant_id` is the SDK's to
  own. The **resolved** value wins on a disagreement with the published one —
  it is what this caller or session authenticated against (§12.3 rule 4), and
  a deterministic mismatch is a better failure than one that depends on
  parser order. `userinfo_endpoint` and `jwks_uri` are never tenant-scoped by
  the server and this SDK never adds a tenant to either.

- **`oidcPar` no longer strips the tenant out of the redirect URL.** The
  §26.2 rule 2 construction cleared the discovered `authorization_endpoint`'s
  query entirely before adding `client_id` and `request_uri`. As of contract
  1.42 that query is where the server publishes `tenant_id`, and
  `/oauth2/authorize` reads it — **only** when the request carries no
  authenticated principal, which is exactly the browser being redirected
  here. Stripping it turned a login page into a `401`.

  The redirect now carries `tenant_id`, `client_id` and `request_uri`, and
  nothing else. `tenant_id` is not one of the inline *authorization*
  parameters rule 2 forbids beside a `request_uri`; it is the server's own
  tenant-routing parameter, and it must be the **same** tenant the push used,
  because the handle is consumed with `(tenant_id, client_id, request_uri)` —
  a redirect naming a different tenant looks it up in a store that does not
  hold it. So the resolved tenant is carried through, matching the push. Every
  other pre-existing query parameter is still dropped.

  Two existing `OidcParTest` assertions that pinned the redirect at exactly
  `{client_id, request_uri}` are re-pointed at the new shape rather than
  deleted: they encoded behaviour this change replaces, and the property they
  protect — no inline authorization parameter beside a `request_uri` — is
  still asserted.

## [1.0.0-beta12] - 2026-09-06

### Changed

- Make the §27 drift-check gate the release

## [1.0.0-beta11] - 2026-09-04

### Fixed

- Regenerate the §27 surface for the WebAuthn policy fields

- Regenerated the §27 management surface from the vendored
  `management-registry.json` / `openapi.json`. The v1.0.0-beta09 re-vendor
  carried the WebAuthn user-verification policy — `SecuritySettings.webauthn`,
  and `webauthn_user_verification` on the organization and tenant settings
  requests — without regenerating the code emitted from it. This SDK's
  drift-check runs on pull requests only, so beta09 and beta10 both published a
  surface in which the new policy could be neither read nor set.
  `python3 scripts/gen_management.py --check` is green again.

## [1.0.0-beta10] - 2026-09-03

### Changed

- Maintenance release — no notable changes since v1.0.0-beta09.

## [1.0.0-beta09] - 2026-09-02

### Changed

- Maintenance release — no notable changes since v1.0.0-beta08.

## [1.0.0-beta08] - 2026-09-02

### Added

- Contract 1.38 — the four public "Sign in with X" operations (#57)

- **Contract 1.38: the four public "Sign in with X" operations.** `ssoProviders`,
  `ssoStartOauth2`, `ssoCompleteOauth2` and `ssoCompleteHandoff`, under the exact
  CONTRACT.md §12.2 Kotlin names, as `suspend` functions on the same `AxiamClient`
  as the nine §12 operations that came before — camelCase identical to the
  TypeScript column, and still no `*Async` twins. New data classes
  `FederationProvider` and `FederationProviderList`, matching the §12.1 SDK-type
  table, plus the `PROTOCOL_*` discriminants and the
  `HANDOFF_QUERY_PARAM`/`HANDOFF_CODE_TTL_SECONDS` constants. Upstream:
  ilpanich/axiam#398.

  Four rules an implementation can satisfy by accident and break by accident, so
  each is stated in the code and carries a test:

  - **An empty provider list is a success** (§12.1 note 9). An unknown
    organization, a known one with nothing configured, and a request naming no
    workspace at all all answer `200 []`. `ssoProviders` returns each as an
    ordinary result and never throws: the endpoint is shaped so it cannot
    enumerate organization or tenant slugs, and distinguishing the three
    client-side would rebuild that oracle. It is therefore also the one
    federation operation that does *not* throw when no workspace resolves — a
    client-side refusal would be that same two-valued answer by another route.
  - **`protocol` selects the start operation** (§12.1 note 10), never
    `providerKind`. It is the wire string rather than an enum, so a value added
    server-side cannot become a parse failure for the whole list.
  - **PKCE on the OAuth2 variant is server-side** (§12.1 note 11). Nothing here
    computes a verifier or sends a challenge, and a test asserts the absence
    rather than leaving it to be noticed.
  - **A `400` from a start call is a configuration refusal** (§12.1 rule 12a,
    new at 1.38): the deployment rejecting a `redirectUri` whose origin is
    neither its own issuer nor listed in `AXIAM__AUTH__SSO_SPA_ORIGINS`. It
    surfaces as `NetworkError` — §2's `400` row, the taxonomy's
    configuration/programming-error member, distinct from the `AuthError` a
    `401` gets — and is not retried.

  A handoff `401` is terminal: `ssoCompleteHandoff` makes exactly one wire call,
  so it cannot become a retry by accident.

- `OidcLoginProvidersTest` — 17 tests. The wire-shape half reads the vendored
  `openapi.json` and asserts method, path, media type, the success schema names,
  that the `ssoProviders` identifiers are declared `in: query`, and that neither
  OAuth2 start schema carries PKCE material; the SDK half asserts what actually
  reaches the wire matches. The rule half covers note 9 (all three empty-list
  cases, plus that a workspace-less request is still *sent* while `ssoStart` on
  the same client refuses), note 10 (all three dispatch branches, with a `Saml`
  fixture whose `provider_kind` is `google` so a kind-based dispatch fails), note
  12 (terminal `401`, exactly one request) and rule 12a (a `400` from either
  start operation is `NetworkError` and unretried; a `401` from the same endpoint
  stays `AuthError`).

### Changed

- Re-vendored `CONTRACT.md` (1.29 → 1.38), `openapi.json` and
  `management-registry.json` byte-for-byte from `ilpanich/axiam@1c457f6`.
  `proto/axiam/v1/` and `opaque-test-vectors.json` did not change upstream and
  were re-verified as already identical rather than re-copied.
  `management-registry.json` moves only its `spec_digest`: `operation_count`
  stays at 155, so no §27 operation was added or removed.

- Regenerated the §27 management surface (`python3 scripts/gen_management.py`),
  as §27.8 requires whenever the vendored artifacts move. `openapi.json` gains
  ten fields on the federation-config schemas (`allow_tenant_inheritance`,
  `allowed_issuer_tenants`, the two Apple identifiers, the OAuth2 endpoint trio,
  `provider_kind`/`provider_slug`, `button_icon`, `scopes`/`effective_scopes`,
  `has_bundled_mark`, `mints_client_secret`, `pkce_required`), so the three
  federation-config models and the two generated tests move with it. The
  operation surface itself is unchanged.

- The README's contract-conformance statement names **contract 1.38** and §12's
  thirteen operations, and its §12 section documents the four new ones, the
  protocol-dispatch table, the faithful `FederationProvider` shape, and the
  rule-12a taxonomy mapping.

## [1.0.0-beta07] - 2026-08-30

### Changed

- Re-vendor AXIAM contract 1.36

- **Documented contract 1.36, which this SDK already vendors.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` were re-vendored from the
  `sdks/` sources in [`ilpanich/axiam`](https://github.com/ilpanich/axiam)
  (ilpanich/axiam#396) as part of the 1.0.0-beta06 release, whose note recorded
  only "no notable changes". That understated it — the contract moved in that
  release — and v1.0.0-beta06 is tagged, so the correction is recorded here
  rather than by editing a released section. No SDK code changed with the
  artifacts; the three entries below are why not.

- **§5.2.2 rule 4 is new, and is an errata rather than a wire change.** The
  server now scopes every *self-service* endpoint to `principal_tenant_id`
  rather than to the acting tenant — `GET`/`PUT /users/{own id}`, that user's
  `mfa-methods`, `POST /users/{own id}/reset-mfa`, `POST /auth/mfa/enroll` and
  `/confirm`, `POST /auth/webauthn/register/start` and `/finish`, `POST
  /users/me/resend-verification`, the §25 account export and erasure for the
  caller's own id, and `GET /oauth2/userinfo`. Each of those answered `404` for
  an organization-level caller that had switched to another tenant and now
  succeeds. No request or response field is added, so nothing here is a wire
  change.

  The rule also forbids the obvious workaround: an SDK MUST NOT clear or rewrite
  the acting-tenant header for those calls, because that header is what makes
  the **administrative** form of the same endpoints reach the tenant the caller
  asked for — stripping it would break reading another tenant's user in order to
  fix reading your own. This SDK was audited for such a workaround and has none:
  `X-Tenant-ID` is set in one place, `internal/AuthHeaderInterceptor.kt`,
  unconditionally for every same-origin request; no endpoint is special-cased.

- **Issue #395 is settled: the acting-tenant header is `X-Axiam-Tenant`**, and
  §5.2, §5.2.2 and §5.2.3 now name it. The note under 1.0.0-beta05 below
  recorded the contract and the server disagreeing on it; they no longer do, and
  the name this SDK documents was already the server's. §5 rule 2's
  *unconditional* `X-Tenant-ID` is deliberately **not** renamed, and the
  contract now carries a note saying why it must not be: it names the client's
  *constructor* tenant, so folding it into `X-Axiam-Tenant` would override the
  acting tenant on every request an organization-level principal made after a
  switch. Every existing §5 rule 2 send is left exactly as it was.

- **`openapi.json` gained `/api/v1/auth/me`, `/api/v1/auth/password/change` and
  `/api/v1/admin/bootstrap`.** All three were always served and always normative
  in `CONTRACT.md`; they were missing from the generated document only because
  their handlers were never listed in its `paths(…)`. `management-registry.json`
  keeps `operation_count` at **155** — bootstrap is excluded on the §27.0
  boundary — so §27 code generation is unaffected and the generated surface is
  unchanged.

## [1.0.0-beta06] - 2026-08-30

### Changed

- Maintenance release — no notable changes since v1.0.0-beta05.

## [1.0.0-beta05] - 2026-08-30

### Added

- Contract 1.35 (carrying 1.34) — principal tenant, tenant_scope, service-account RBAC

- **Contract 1.35, which carries contract 1.34 with it.** Nothing had been fanned
  out since 1.33, so this re-vendors `CONTRACT.md`, `openapi.json` and
  `management-registry.json` across both revisions. The registry still holds 155
  operations across 24 namespaces — 1.35 changed only its `spec_digest` — so the
  eight §27 operations below arrived with 1.34 and are new here regardless.

- **§27: service accounts as RBAC principals** (contract 1.34) — eight generated
  operations across `RolesApi`, `GroupsApi` and `ServiceAccountsApi`, with the
  `RoleServiceAccountAssignment` and `AddServiceAccountMemberRequest` models they
  need. `RolesApi.unassignFromServiceAccount` takes the same optional `resourceId`
  query parameter as the user and group unassign calls: omitting it removes the
  *global* grant specifically, not every grant of that role.

- **§5.2.2: the acting tenant and the principal tenant are different things**
  (contract 1.34). `LoginResult` gains a `scope` property — a new `PrincipalScope`
  carrying `actingTenantId`, `principalTenantId`, `principalTenantSlug`, `orgId`
  and (from §5.2.3) `reachableTenantIds`.

  Grouped into one type rather than five more properties on `LoginResult` because
  they are read together and grow together; a class that gains a property per
  contract revision is one whose shape churns every time. `LoginResult`'s existing
  properties are untouched and `scope` defaults, so every call site written before
  this still compiles.

  `principalTenantId` is filled from `actingTenantId` when the server omits it.
  Absent means *equal*, not unknown: a server older than 1.34 cannot switch the
  acting tenant either, so the fallback is the only value the field could have
  had. Read `orgId` from the session instead of resolving a slug through
  `GET /api/v1/organizations`, which is `super-admin`-only and returns only the
  caller's own organization.

- **§5.2.3: tenant-scoped role assignments** (contract 1.35). `tenantScope`
  appears on the three assignment request bodies and on the assignment objects the
  read paths return. Omitted means unrestricted, which is what every assignment
  written before the field existed already meant.

  `PrincipalScope.reachableTenantIds` pairs with it: a narrowed organization-level
  principal still reports `LoginResult.organizationLevel = true`, so an
  application gating a tenant switcher on that flag alone offers tenants the
  server refuses at the header.

### Changed

- `loginScopeOf` replaces `organizationLevelOf`, reading the §5.2 flag and the
  §5.2.2/§5.2.3 scope in a single pass. `readJson` consumes the OkHttp response
  body, so a second `...Of(response)` pass would have found an empty stream and
  answered `false` for every login — a bug two separate readers would have shipped
  with.

### Fixed

- **A registration record for your own password was sealed against the wrong
  tenant.** CONTRACT.md §5.2.2 rule 2: the caller's credentials live in the tenant
  the *account* lives in, not whichever tenant the client is currently pointed at,
  and a record sealed against the acting tenant is refused with "the OPAQUE session
  was issued for a different tenant".

  `opaqueEnrollment` had one behaviour for a method documented for three callers —
  user creation, change-password and reset completion — and only the first of those
  wants the acting tenant. It keeps that behaviour; the new
  `opaqueEnrollmentForSelf` seals against the principal tenant captured at login
  (naming it by id and sending no `tenant_slug`, which would otherwise out-vote the
  id server-side) and is what a self-service password change must call. It throws a
  `NetworkError` before any login has completed, because there is nothing to seal
  against then and falling back to the acting tenant is the bug itself.

  The two collapse to the same request for every ordinary principal, so this only
  bit an organization-level account that had switched tenant.

- **`tenant_scope: []` no longer reaches the wire** (§5.2.3 rule 1, refused with
  `400`). `encodeDefaults = false` — what gives §27.4 rule 5 its teeth — omits a
  property still holding its `null` default, but a list explicitly set to empty is
  not its default. And an empty list is exactly what building the field from a
  filtered collection produces for "no tenants named".

  `ManagementSupport.encodeBody` now drops it: the single choke point every
  generated write goes through, so no namespace handle can be written that skips
  the rule. The allowlist is one field wide on purpose — elsewhere `[]` is
  meaningful, a replacement body clearing a list, and `Contract135Test` pins that
  `UpdateWebhookRequest(events = emptyList())` still sends `"events":[]`.

### Note on `X-Tenant-ID` vs `X-Axiam-Tenant`

CONTRACT.md §5.2.2 and §5.2.3 name the acting-tenant header `X-Tenant-ID`, but the
AXIAM server reads **`X-Axiam-Tenant`** (`ACTIVE_TENANT_HEADER` in
`crates/axiam-api-rest/src/extractors/auth.rs`), as do its own tests, the admin UI,
and the `openapi.json` vendored alongside that contract. The server never reads
`X-Tenant-ID` at all.

Documentation updated here names `X-Axiam-Tenant`, because a tenant switch sent
under the other name is not refused — it is ignored, and the request quietly acts on
the principal's own tenant instead. The discrepancy has been reported upstream; this
SDK's existing `X-Tenant-ID` sends (`AuthHeaderInterceptor`) are left as they are,
being out of scope for a contract re-vendor.

## [1.0.0-beta04] - 2026-08-28

### Added

- Sigstore signature bundles on the Maven Central release path (H-1)

### Changed

- Pin actions by digest, attest the published jars, document the Maven Central posture

- **CONTRACT 1.32 — signing in an organization-level principal (§5.2.1).**
  `CONTRACT.md`, `openapi.json` and `management-registry.json` re-vendored from
  the AXIAM server, where the same bug class had made an organization-level
  administrator unable to sign in at all (ilpanich/axiam#388).

  Naming no tenant now resolves the organization's own reserved scope on
  `/auth/login`, `/auth/opaque/login/start`, `/auth/opaque/register/start` and
  `/auth/webauthn/authenticate/discoverable/start`. That reserved tenant's slug
  is `organization`, so this SDK reaches it through the ordinary factory:

  ```kotlin
  AxiamClient.builder(baseUrl, "organization").orgSlug("globex").build()
  ```

  Prefer that over omitting the tenant: §5 rule 2 still requires one on the
  `X-Tenant-ID` header of every request after the login.

### Fixed

- Reject a blank orgSlug instead of sending it as ""

- **`Builder.orgSlug` now rejects a blank slug** (CONTRACT.md §5.1, §5.2.1
  rule 2). `builder(baseUrl, tenantId)` already refused a blank tenant via
  `isNullOrBlank()`; `orgSlug` accepted `""` and put it on the wire.

  An SDK MUST NOT send an empty-string slug. Nothing can carry one, so the
  server resolves nothing — and on `/auth/opaque/login/start` it fails on the
  workspace *before* the tenant's OPAQUE mode is read, so the `404` of §23.4
  rule 10 never arrives, this SDK has no fallback to take, and sign-in fails
  even against a tenant with OPAQUE **disabled**.

## [1.0.0-beta02] - 2026-08-28

### Added

- Contract 1.31 — list search, the truthful resend, organization scope

- **CONTRACT 1.31 — the AXIAM server PR #383 surface.** `CONTRACT.md`,
  `openapi.json` and `management-registry.json` re-vendored, and the six things
  they describe implemented.

  - **`search` on all twenty paginated management operations** (§27.4 rule 4).
    A third property on `PageRequest`, not a third argument on twenty generated
    `list` functions, reached through a new `PageRequest.matching(limit, term)`
    factory beside `of(limit)`:

    ```kotlin
    val page = client.users.list(PageRequest.matching(50, "ada"))
    val all  = client.users.listAll(PageRequest.matching(200, "ada"))
    ```

    Putting it on the page request is what makes `Page.nextPage` — and so
    `listAll` — carry the term across the whole walk. A walk that filtered its
    first request and not the rest returns the matches followed by the
    unfiltered tail, which from the caller's side looks like a server bug.

    The server applies it **before** `offset`/`limit`, so `Page.total` counts
    matches rather than rows. A blank or whitespace-only term is treated as
    unset and sends no `search` parameter, so a box that fires on every
    keystroke does not ask a different question once it is cleared. The server's
    length cap is deliberately **not** copied here: a client-side truncation the
    server would not have made is a silently different query.

    `PageRequest` is a data class with defaults, so the new property is
    source-compatible with every existing call site.

  - **`AxiamClient.resendOwnVerification()`** (§25.1, §25.7) —
    `POST /api/v1/users/me/resend-verification`, for a caller signed in to the
    account it is asking about. It takes no address, and reports what happened:
    returns for enqueued, `AuthzError` for already-verified-or-ineligible,
    `NetworkError` for the daily limit.

    `resendVerification` still exists and still returns normally whatever
    happens, because it takes an address from an anonymous caller and a truthful
    answer there is an enumeration oracle. Use the new one whenever there is a
    session — a profile page wired to the old one reports success while doing
    nothing, which is the defect the pair exists to separate. This SDK does not
    fall back from one to the other in either direction (§25.7 rule 2).

  - **`LoginResult.organizationLevel`** (§5.2) — whether the account holds
    grants that apply in every tenant of its organization. Check it before
    offering a tenant switch: an ordinary tenant principal changing
    `X-Tenant-ID` gets a `403`. `false` against a server older than contract
    1.31, which is the safe reading of absent. It defaults, so every call site
    written before this release still compiles.

  - **`Tenant.kind` and `TenantKind`** (§27.11) — ordinary tenant or the
    organization's own scope. `null` on a row written before that scope existed.
    Read-only: it is not on `CreateTenantRequest` or `UpdateTenantRequest`.

  - **`MtlsTrustAnchorResponse.trustedAnchors`** (§27.11) — how many CAs the
    live listener now trusts, when it was reloaded. `null` is **not** zero: it
    means there was no listener to ask, which is the case
    `restartRequired == true` already reports.

  - **`Certificate.boundServiceAccountId`** (§27.11) — the service account a
    certificate authenticates, resolved for a whole page in one query by
    `certificates().list()` and `null` on `certificates().get()`. The SDK does
    not issue a second request to fill it in there.

- **The §27 namespace handles now sit directly on the client**, as properties —
  `client.roles`, `client.serviceAccounts.rotateSecret(id)` — which is the form §27.3's
  Kotlin row specifies (property, `camelCase`, `suspend`). `client.management()` still
  reaches the same 24 handles behind one accessor; §27.2 rule 4 makes that the *additional*
  form ("SHOULD **additionally** be reachable behind one accessor"), so shipping only it had
  the two the wrong way round: the optional form present and the one the naming map
  specifies absent.

  Each direct property delegates to `management()` through a `get()` rather than being a
  stored `val` — §27.2 rule 1 says acquiring a handle performs no I/O, and a stored property
  would build all 24 of them, and a `ManagementTransport` apiece, at client construction.
  The delegation makes rule 4's "where an SDK offers both, the two MUST return equivalent
  handles" structural rather than a promise two code paths have to keep.

  `ManagementClientAccessorsTest` asserts it by comparing the method, path and query each
  form actually puts on the wire — a forwarding property that built its own handle with a
  default scope would return the right type and address the wrong organization, which is the
  failure the rule exists to prevent.

- **CONTRACT.md §27 Management API** — `client.management()`, 146 operations across 24
  namespaces (users, groups, roles, permissions, resources, scopes, service accounts,
  certificates, CA certificates, PGP keys, webhooks, OAuth2 clients, federation, notification
  rules, e-mail config, settings, SCIM tokens, reactors, WebAuthn policy, audit, privacy,
  organizations, tenants, platform).

  The models and namespace handles are **generated** by `scripts/gen_management.py` from the
  vendored `management-registry.json` and `openapi.json`, and the generated output is committed.
  A new CI job runs the generator with `--check` on every pull request, so the committed surface
  and the vendored contract cannot drift apart. §27.8 requires the generated layer to sit on the
  SDK's existing request path, and it does: all 146 operations funnel through one
  `ManagementTransport`, inheriting §3 CSRF, the §4 cookie jar, the §5 tenant header, §6 TLS,
  §16 retry and §19 telemetry by construction rather than by 146 opportunities to forget one.

  **No builders.** §27.4 rule 5 ("an unset field is absent, not null") is satisfied by Kotlin's
  own defaults plus `encodeDefaults = false` on the request writer, rather than by a generated
  builder per sparse body. `Sensitive` is `@Contextual` and registered on exactly two `Json`
  instances — the request writer exposes it, the response reader redacts it, and a caller's own
  `Json` throws rather than quietly emitting either the secret or a placeholder the server would
  reject.

- **The §27.6 declarative layer** — `client.management().manifest()`, with `plan` (reads only),
  `apply` (stops at the first failure, does not roll back), derived ordering, and
  back-reference checking at `build()` that reports every problem at once.

- **`AxiamClient.resolvedOrgId()` / `resolvedTenantId()`** — the organization and tenant UUIDs
  §27.4 rule 3 interpolates into implicit paths. Public because §27 also has routes where
  `{org_id}` / `{tenant_id}` name the entity being administered rather than the calling context
  (`tenants`, and the signing CAs under `caCertificates`); those take the identifier as an
  ordinary argument, and without these a caller had no way to pass the same one the implicit
  routes use. Distinct from `tenantId()`, which is the identifier the client was built with and
  is a slug as often as a UUID.

- Three runnable examples, compile-checked by `check` like every other example:
  `examples/management-basics`, `examples/management-manifest`, and
  `examples/device-mtls-provisioning` — the last being a full operator/device split, minting a
  Device certificate from the tenant's signing CA and then authenticating with it over §6.1
  mutual TLS.

### Changed

- Re-vendor openapi.json and management-registry.json from axiam main (#51)

- Re-vendor the contract artifacts: spec digest + §27.10 posture (#49)

- Put the §27 namespace handles directly on the client, per §27.2/§27.3

- Implement CONTRACT.md §27 Management API

- Re-vendor CONTRACT.md, openapi.json and the §27 registry

- **Generated management enums are open, decoded through a hand-rolled
  `KSerializer`** (§27.11 rule 1). kotlinx.serialization's generated enum
  serializer *throws* on a value outside the constants, which fails the **whole**
  response — taking down every record on the page over one field of one of them,
  including the records the caller was after. An unrecognised value now decodes
  to `UNKNOWN`, and a `when` over these constants needs an `UNKNOWN` branch.

  Each constant carries its wire spelling as a `wire` property, and
  `UNKNOWN.wire` is the empty string, which no server value is. Fifteen of these
  enums appear in request bodies, and that is what makes carrying an
  unrecognised value back into an update a `400` from the server rather than a
  silent rewrite into a spelling it never used.

- **`AuthzError` and `NetworkError` are now `open`.** §27.4 rule 7 classifies three statuses
  *inside* the existing §2 taxonomy rather than beside it: `NotFoundError` (404) and
  `ConflictError` (409) extend `AuthzError`; `ValidationError` (400/422) extends `NetworkError`.
  Each keeps the parent §2 already gave its status. Both are indirect subclasses of the sealed
  `AxiamException`, so they live in their own file, and every existing `catch` for the base types
  keeps catching the new ones — which is the property the rule is asking for.

- **`Retry.withRetry` takes an optional `retryable` predicate**, defaulting to the previous
  behaviour. §27.4 rule 7 puts `ValidationError` under `NetworkError`, which would otherwise make
  a rejected request body retry-eligible; the bytes are wrong, and sending them again earns the
  same refusal three times as slowly.

- **Kover now excludes `io.axiam.sdk.management.models.*` from the coverage ratio.** Not an
  exemption from testing: every generated model is constructed, sent or decoded by
  `ManagementSurfaceGeneratedTest`, which additionally asserts that every field `openapi.json`
  declares survives the decode — a stronger claim than line coverage. What is excluded is the
  per-property arithmetic Kotlin synthesises for a `data class` (`componentN`, `copy`, `equals`,
  `hashCode`), which reaching would mean calling `copy()` on 145 generated types to no purpose.
  Line coverage of everything else rose from 98.1% to 98.7%; the floor stays at 98 because this
  DSL's `minBound` is integer-valued and 99 is above what the SDK achieves.

### Fixed

- **`scripts/gen_management.py` no longer drops a projected list element.** The
  server answers `GET /api/v1/certificates` with `Certificate` plus one resolved
  graph edge, expressed as an `allOf` of the `$ref` and an anonymous object.
  Read as a whole, that composition has no name, so the registry carried a page
  with no element type and the added field reached no data class. The generator
  now takes the base name through the `allOf` and folds the projection's added
  fields onto the base type as optional properties. (The registry-side half of
  this is AXIAM PR #386.)

## [1.0.0-alpha44] - 2026-08-25

### Changed

- Re-vendor openapi.json at alpha43 for tenant signing CAs (axiam#379)

- **Re-vendor `openapi.json` at 1.0.0-alpha43** for AXIAM server PR #379, which
  adds **tenant signing CAs**: an intermediate CA created beneath one of the
  organization's CAs and scoped to a single tenant, so a tenant's user, service
  and device certificates chain through a CA that can be revoked, rotated or
  handed to a different operator without redistributing the anchor the rest of
  the estate trusts. `CONTRACT.md` and `proto/` were untouched by that PR and are
  already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto any `/api/v1/organizations/{org_id}/...` CA route — and this SDK
  models none of the schemas below, so nothing here gains, loses, or changes a
  symbol. The spec is vendored so what this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - **`POST /api/v1/organizations/{org_id}/tenants/{tenant_id}/signing-cas`**
    (`generate_intermediate`) — create a tenant signing CA under an organization
    CA, with AXIAM generating the key. Returns `GeneratedCaCertificate`; the
    private key comes back exactly once, and not at all under `vault_pki`, where
    it was born inside Vault and no API exports it.
  - **`GET .../signing-cas`** (`list_intermediates`) — a paginated list of one
    tenant's signing CAs.
  - **`POST .../signing-cas/sign-csr`** (`sign_intermediate_csr`) — the BYOK
    counterpart: sign a PKCS#10 CSR produced elsewhere, so the private key never
    reaches AXIAM at all. The response carries no `private_key_pem` because there
    is none to carry.
  - **`CaCertificate` gains two nullable fields** — `tenant_id`, the tenant a CA
    signs for, and `parent_ca_id`, the CA in the organization that signed it.
    Both are absent for an organization-level CA, which is the trust anchor and
    the only kind that existed before this change.
  - **Four new schemas**: `CreateIntermediateCa`, `CreateIntermediateCaRequest`,
    `SignIntermediateCsr` and `SignIntermediateCsrRequest`.

  The spec version moves from **1.0.0-alpha40** to **1.0.0-alpha43**; the
  intervening alpha41 and alpha42 releases changed nothing in it but that string.

## [1.0.0-alpha43] - 2026-08-24

### Added

- Gate on both ends of both version axes (JDK 17/25, Kotlin 2.1/2.4) (#44)

- **JDK 25 and Kotlin 2.4.10 are now CI-built.** The gating matrix runs two
  legs pinning both ends of both version axes: `floor` (JDK 17, Kotlin 2.1.0)
  and `newest` (JDK 25, Kotlin 2.4.10). Previously CI ran one JDK and one
  Kotlin, so the upper half of both compatibility claims was untested —
  including a claim the build file made in a comment ("a strict toolchain(17)
  is intentionally NOT pinned so the build runs on either JDK 17 or a newer
  JDK") which was true but had nothing keeping it true.

- **`io.axiam.sdk.SupportedVersions`** — `MIN_JVM_TARGET`, `NEWEST_TESTED_JVM`,
  `MIN_KOTLIN_VERSION` and `NEWEST_TESTED_KOTLIN`. Each floor enforces itself
  downward (an old JVM cannot load the class files; an old compiler cannot read
  the metadata) and neither enforces itself upward, so the upper values are the
  ones nothing else records.

- **`VersionPolicyTest`** — binds `jvmTarget`, `gradle.properties`'
  `kotlinVersion`, the CI matrix and all four constants together, failing the
  build when they disagree.

- **`examples/version-compatibility`** — a runnable preflight reporting the
  running JVM and the compiling Kotlin against both ranges. Compile-checked by
  the existing `examples` source set and runnable via
  `./gradlew runVersionCompatibilityExample`.

- **A "Supported Kotlin and JVM versions" section in the README**, including why
  the published compiler deliberately stays at the floor.

### Changed

- **The Kotlin plugin version is now the `kotlinVersion` Gradle property**
  (default `2.1.0`, unchanged), so the same sources can be compiled with a
  newer compiler without changing what is published:
  `./gradlew test -PkotlinVersion=2.4.10`. The published artifact and its
  metadata are byte-for-byte the same compiler as before.

  It stays at 2.1.0 deliberately. Kotlin metadata is forward-compatible, so
  publishing from 2.4 would not widen support — it would lock out every
  consumer still on 2.1-2.3.

- **The `newest` leg forks its test JVM via a Gradle toolchain
  (`-PtestJavaVersion`) rather than running Gradle itself on JDK 25.** Gradle
  8.10.2 cannot run on Java 25 — it aborts with a bare, unrecognised `25.0.4`
  before configuring anything — so pointing `JAVA_HOME` at 25 does not test the
  SDK on Java 25, it kills the build. The claim being made is that the SDK's
  JVM 17 bytecode *runs* on a modern JVM, which is a property of the test
  process, not of Gradle's runtime. `VersionPolicyTest` asserts the fork
  actually happened, so a silent fallback to Gradle's own JVM cannot leave the
  leg green while testing nothing.

- **Kover 0.8.3 → 0.9.9.** 0.8.3 cannot configure a build compiled by Kotlin
  2.4: `koverGenerateArtifactJvm` fails to resolve `compileKotlinTask` for the
  `examples` compilation. 0.9.9 works on both legs with the existing DSL
  unchanged. Surfaced by the new `newest` leg, which is what it is for.

- **`tasks.test` now declares `gradle.properties`, `build.gradle.kts` and the CI
  workflow as inputs.** Without this the new policy test was unenforceable in
  practice: the test task's declared inputs are sources and classpath, so with
  `org.gradle.caching=true` a change to the workflow alone left `:test`
  `FROM-CACHE` and Gradle served the previous PASS — the exact drift the test
  exists to catch would have sailed through green. Confirmed by observation
  before the fix, and by the mutation going red after it.

### Fixed

- **Two tests failed to compile under Kotlin 2.4.** `OidcCoverageGapsTest` and
  `OidcExchangeTest` each asserted `ex !is OAuthProtocolError` on a value
  already typed `NetworkError` by `assertThrows`. The two types are unrelated
  (`OAuthProtocolError` extends `AuthError`), so the check was a tautology —
  a warning under Kotlin 2.1, a hard error under 2.4. Replaced with
  `assertEquals(NetworkError::class.java, ex.javaClass)`, which carries the same
  intent and can actually fail. Found by the new `newest` CI leg.

## [1.0.0-alpha41] - 2026-08-24

### Added

- Honour `mode` after a failed KE2 (CONTRACT §23.4 rule 7)

- `mode` in the `POST /api/v1/auth/opaque/login/start` response is now read: an optional string
  carrying the tenant's `opaque_mode` (`optional` or `required`), absent on a server older than
  the field.

### Changed

- Re-vendor openapi.json for the vault_pki CA custodian (axiam#368)

- Re-vendor CONTRACT.md at 1.29 and openapi.json at alpha40

- **Re-vendor `openapi.json`** for AXIAM server PR #368, which adds a third CA
  key custodian, `vault_pki`, having HashiCorp Vault's PKI secrets engine
  generate the CA key inside Vault and sign on AXIAM's behalf. The spec version
  is unchanged at **1.0.0-alpha40**; `CONTRACT.md` and `proto/` are untouched by
  that PR and are already current.

  This is a specification re-sync with **no SDK surface change**. CA-certificate
  administration is not part of the SDK contract — `CONTRACT.md` §1 maps no
  method onto `/api/v1/organizations/{org_id}/ca-certificates`, and this SDK
  models none of the five schemas below — so nothing here gains, loses, or
  changes a symbol. It is vendored so the spec this SDK is written against keeps
  describing the server it talks to.

  What moved in the spec:

  - `CaCertificate` gains a nullable `chain_pem`: the issuers above
    `public_cert_pem`, concatenated PEM, nearest issuer first and the root last.
    Absent for a CA that is its own root, which is every CA AXIAM generated
    before this. Present for a `vault_pki` CA, where it is the only copy of the
    root certificate anything outside Vault will ever see.
  - `CaCertificate.public_cert_pem` is now documented as the certificate that
    *signs*, which under `vault_pki` custody is the intermediate rather than the
    root beneath which it was created. The field itself is unchanged.
  - `GeneratedCaCertificate.private_key_pem` is **no longer required**. Under
    `vault_pki` custody the key is born inside Vault and no API exports it, so
    there is nothing to return. The field is omitted rather than sent as `null`,
    which keeps a client that has always read it working unchanged against every
    custodian that does produce a key.
  - `GeneratedCertificate` gains a nullable `chain_pem`, present only when the
    signer returned one — the `vault_pki` case, where the root's certificate
    exists nowhere a client could fetch it from.
  - `CreateCaCertificate` and `CreateCaCertificateRequest` gain the optional
    `issue_from_root`, `intermediate_subject` and `intermediate_validity_days`.
    All three are `vault_pki`-only and ignored by every other custodian.
    `issue_from_root` defaults to off: a root that signs only one intermediate
    can have that intermediate revoked and replaced without redistributing the
    trust anchor, and a root that signs leaves directly cannot.

- Re-vendor CONTRACT.md at 1.29 and openapi.json at 1.0.0-alpha40.

- **CONTRACT §23.4 rule 7 — a failed `KE2` no longer always ends the login.** `loginOpaque` still
  never sends `KE3` after the OPAQUE AKE check fails, but what it does next is now decided by
  `mode` and by nothing else: under `optional` it retries over `POST /api/v1/auth/login` with the
  same credentials and returns that call's outcome (its `LoginResult`, or its exception), because
  an account with no registration record is the ordinary mid-migration case and treating the
  failed exchange as final locks out every user of the tenant; under `required`, an unrecognised
  value, or **no `mode` field at all**, it raises `AuthError` as before and never touches
  `/auth/login`. `mode` is not downgrade protection — a hostile server wanting the plaintext could
  answer `404` — and is not documented as such.

- `404` handling is unchanged: a tenant with OPAQUE disabled is still the distinguishable
  `NetworkError`, not a credential failure.

## [1.0.0-alpha40] - 2026-08-23

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha39.

## [1.0.0-alpha39] - 2026-08-23

### Changed

- Re-vendor CONTRACT.md for the §14.1 anchor repair
- Re-vendor openapi.json at 1.0.0-alpha38

## [1.0.0-alpha38] - 2026-08-22

### Changed

- Re-vendor CONTRACT.md at 1.28
- Add WebAuthn, account lifecycle and PAR (CONTRACT §24–§26)

## [1.0.0-alpha37] - 2026-08-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha34.

## [1.0.0-alpha34] - 2026-08-21

### Added

- Replace SRP-6a with OPAQUE (RFC 9807), CONTRACT §23

- CONTRACT.md §24 — WebAuthn / passkeys relying-party layer
  (`io.axiam.sdk.webauthn`): the six wire operations, the two distinct
  authentication ceremonies, and §24.6a's JSON bridge. `WebauthnChallenge.requestJson`
  is what an Android app hands to `CreatePublicKeyCredentialRequest`, and
  `registrationResponseJson` goes straight back into `webauthnRegisterFinish` —
  so the same plain-JVM artifact serves a desktop or server JVM and an Android
  app unchanged, with no AAR and no Android dependency. `WebauthnFailure`
  classifies a caught platform exception into the five §24.6b rule 5 outcomes
  without linking `androidx.credentials`.

  §24.6b's linked-API helper is deliberately absent: the JVM has no
  authenticator, and rule 2 forbids emulating one in software.

- CONTRACT.md §25 — account lifecycle and MFA enrolment
  (`io.axiam.sdk.account`): voluntary and forced TOTP enrolment, email
  verification, and the password-reset triple including the `reset/context`
  call a tenant with §23 enabled requires before a new password can be built.

- CONTRACT.md §26 — Pushed Authorization Requests, RFC 9126 (`oidcPar`,
  `OidcParParams`, `PushedAuthorizationRequest`). Required for a FAPI 2.0
  client, which cannot authorize any other way (§21.1).

- `examples/webauthn-passkeys`, `examples/account-lifecycle` and
  `examples/par-login`, with `./gradlew run*Example` tasks for each.

- OPAQUE (RFC 9807) login and enrolment (CONTRACT §23): `loginOpaque`,
  `opaqueEnrollment` and `opaqueAvailable` on `AxiamClient`, plus the new
  `io.axiam.sdk.opaque` package.

- `examples/opaque-login`, run with `./gradlew runOpaqueLoginExample`.

- `net.java.dev.jna:jna` as a **`compileOnly`** dependency, the same posture
  this SDK already takes for Ktor and the RabbitMQ client. It binds
  `libaxiam_opaque_ffi`; a consumer whose tenant does not use OPAQUE does not
  receive it and does not need it. OPAQUE users add it themselves.

### Changed

- Link to the AXIAM platform documentation site

- Re-vendor openapi.json at alpha32 (#37)

- Re-vendor `CONTRACT.md`. Repairs §14.1's link to the `device_login` heading,
  which dropped a hyphen the em dash leaves behind and so rendered as a link
  that went nowhere; the same heading's other two links were already correct.
  Link target only — no normative change and no contract-version bump.

- Re-vendor `openapi.json` at **1.0.0-alpha38**. The server registered the four
  GDPR data-subject endpoints (`POST /api/v1/account/export`,
  `GET /api/v1/account/export/{token}`, `POST /api/v1/account/delete`,
  `GET /api/v1/auth/account/delete/cancel`), taking the document to 181
  operations across 121 paths. Purely additive, and no SDK surface changes with
  it: nothing in this repo is generated from the spec, so the cross-repo
  artifact-drift gate was the only thing reporting `STALE`.

- `LoginResult` gained `mfaSetupRequired` and `setupToken` for §25.2 rule 1's
  third login outcome. Both default, so every existing construction still
  compiles and reads `false`. Callers that branch only on `mfaRequired` should
  still add the new branch — a tenant that turns on required MFA will start
  returning it, and ignoring it reports a successful login that has no session.

- `OidcConfiguration` gained `pushed_authorization_request_endpoint`, defaulted
  to `null` and parsed from discovery.

- Re-vendored `CONTRACT.md` and `openapi.json` at contract 1.28.

- Re-vendor `openapi.json` at **1.0.0-alpha32**, matching the server. The
  content was already byte-identical in every path and schema; only
  `info.version` differed, which is what the cross-repo artifact-drift gate
  reports as `STALE`.

- **BREAKING** — the OPAQUE protocol is NOT implemented in this SDK. CONTRACT
  §23.1 forbids it, so the client half is a JNA binding to
  `libaxiam_opaque_ffi` — the same implementation the AXIAM server links,
  published as a per-platform asset on the axiam release page rather than on
  Maven Central. Put it on `java.library.path` or set
  `-Daxiam.opaque.library=` / `AXIAM_OPAQUE_LIBRARY`.

- **BREAKING** — `opaqueAvailable()` can genuinely return `false`, where
  `srpAvailable()` was hard-coded `true` on the JVM. Both JNA and the shared
  library are optional and independently absent-able. Code that ignored
  `srpAvailable()` must not ignore this one.

- `opaqueEnrollment` performs network I/O, where `srpEnrollment` did not:
  OPAQUE's envelope is sealed under the server's oblivious PRF, so there is no
  offline computation that produces a valid record. It also drops the
  `identity`, `group` and KDF parameters — a record binds to a credential
  identifier the server chooses, and the key-stretching parameters are the
  server's. As a consequence, **renaming a user no longer invalidates their
  credential**.

- Failure taxonomy for the OPAQUE path: a tenant with OPAQUE disabled, an absent
  library, and a key-stretching function this build cannot perform are all
  `NetworkError` (a caller can fall back, or an operator can act); everything
  else is `AuthError` and must NOT be retried over `login()` (§23.4 rule 7).

### Removed

- **BREAKING** — SRP-6a. `loginSrp`, `srpEnrollment`, `srpAvailable`, the whole
  `io.axiam.sdk.srp` package, `srp-test-vectors.json` and `examples/srp-login`
  are all gone. AXIAM's server-side SRP endpoints are removed in the same
  release, so keeping the client would leave methods that only ever return 404.

- **BREAKING** — `org.bouncycastle:bcprov-jdk18on` is no longer a dependency. It
  was here for the SRP client's Argon2id and nothing else in `src/main` imported
  it. Applications relying on it transitively must declare it themselves.

### Fixed

- Build the KSF before spending the exchange's state handle

- OPAQUE: a refused key-stretching function no longer strands the exchange's
  native state handle. `finish()` spent the handle before building the KSF, so
  an unrecognised function or an out-of-band cost left it out of its one-shot
  slot and unreachable by `close()` or the `Cleaner` — a leaked Rust allocation
  once per login attempt against a misconfigured tenant. The KSF is now built
  first, so a refusal leaves the exchange intact: it is released normally, and a
  caller who fixes the parameters can retry.

## [1.0.0-alpha31] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha30.

## [1.0.0-alpha30] - 2026-08-20

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha29.

## [1.0.0-alpha29] - 2026-08-20

### Added

- SRP-6a login client (CONTRACT §23) (#34)

## [1.0.0-alpha28] - 2026-08-19

### Changed

- Re-vendor openapi.json at 1.0.0-alpha27 (#33)

## [1.0.0-alpha27] - 2026-08-17

### Added

- §22.14 declarative reactor handler binding — reactorHandlers { }

### Changed

- Re-vendor CONTRACT.md 1.23 (§8b rules 7 and 8)
- Re-vendor openapi.json for the SCIM provisioning-token endpoints
- Re-vendor CONTRACT.md 1.22 from the server repo

## [1.0.0-alpha25] - 2026-08-16

### Added

- Ship the §22 reactor runtime (R2.5) (#30)
- Extend §10.1 rule 9 for DPoP and implement §21.7.2 (#27)
- SubjectTokenType is required (contract 1.13)
- §15.7 — external-IdP subject tokens at the exchange (X4)
- §20.3 — emit a UMA challenge from the §11 guard (#21)
- §20 — UMA 2.0 Protection API and ticket grant
- Report a clamped decision-memo TTL (contract 1.9, §19.2 rule 6)
- §16 retry, §17 memo, §18 close(), §19 telemetry (D5)
- Device grant, token exchange, logout helpers; re-vendor (D6)
- **CONTRACT.md §22 — the reactor runtime (`io.axiam.sdk.reactor`).** A reactor is an
  external process subscribed to named hook events on the AMQP bus, answering
  allow / deny / mutate inside a timeout the server declared. `reactorServe(options)`
  consumes the **server-declared** queue, verifies each event under §8 v2 (key
  version, MAC, freshness, nonce, in that order) before the handler sees it, and
  signs the reply with the same tenant subkey.

  **This closes half of Kotlin's §8 gap rather than working around it.** §22.10 is
  explicit that a reactor runtime *is* an AMQP consumer and that there is no
  reactor-shaped subset of §8 that would let one arrive without the other, so the
  §8 v2 verification set (HKDF-derived tenant subkey via
  `ReactorProtocol.deriveTenantKey`, constant-time `HMAC-SHA256`, the `key_version`
  floor of 2, the ±300 s two-sided freshness window, a bounded nonce seen-set) and
  §8b's transport rules arrive with it. `reactorConnectionFactory` **enforces** §8b:
  `amqps://` only, a supplied CA bundle for a privately-issued broker certificate,
  hostname verification with no switch to disable it, half a client identity
  failing closed, and no plaintext fallback. §8's other two message types
  (`AuthzRequest`, `AuditEventMessage`) remain out of scope.

  The canonicalization difference that costs a day if it is not stated: a reactor
  body is signed with `hmac_signature` **present and set to `null`**, where §8's own
  two message types omit it. `ReactorProtocol` is the only place that rule lives,
  and `ReactorVectorTest` proves it byte-for-byte against the server-generated
  §22.13 vectors — canonical bytes, MAC, the omission of `reason`/`patch` when
  absent and of `require_mfa` when false, the `nonce_binding` pair, the
  `correlation_replay` refusal, the stale/future pair, and the topology strings.
  Both fixtures ship on the test classpath under the same master key, tenant and
  derived subkey, so one loader serves both and the §8-vs-§22 difference is a test
  rather than a paragraph to remember.

  Four rules are structural rather than documented. The runtime declares no
  exchange, queue or binding — `ReactorTransport` has no method that could, and a
  proxy-recorded `Channel` proves the bundled RabbitMQ transport never reaches past
  it; a handler that throws produces **no reply** rather than a synthesized
  `allow`, so the operator's `failure_policy` still decides; a patch is sent
  **unfiltered**, because dropping a forbidden key would leave the author believing
  it was set; and a reply is abandoned rather than published after `timeout_ms` has
  elapsed. `ReactorDecision` is a sealed hierarchy in which `allow` cannot carry a
  patch and `mutate` cannot be empty, and `ReactorListener` returns `Unit`, so a
  listener cannot publish a reply at all.

  §22.7 is honoured as the MUST NOT it is: `authz.check`, `authz.check_batch` and
  `token.introspect` are absent from `ReactorEvents.REGISTRY` and from every
  constant this SDK exposes, asserted against the list rather than a comment, and
  no interceptor equivalent is offered for them anywhere.

  Interacts with the existing surfaces as they already work: `close()` is
  §18-deterministic (cancel, drain, idempotent), §19 emits one
  `RequestStart`/`RequestEnd` pair per dispatch with the event name as the path
  template, the signing key is wrapped in `Sensitive` per §22.12 and asserted absent
  from every log line, and §16 retry deliberately does **not** apply to a reply — a
  correlation is single-use, so a resend could only add load to a server that has
  already moved on.

  `com.rabbitmq:amqp-client` is a **`compileOnly`** dependency, exactly as Ktor is:
  the core compiles and runs without it, and a consumer who writes no reactor never
  carries it. Adds `examples/reactor` (a token enricher plus a login screen) and a
  README chapter.

- **CONTRACT.md §10.1 rule 9 extended for DPoP, and §21.7.2 proof verification
  implemented (contract 1.16/1.17).**

  `JwksVerifier.verifyTokenBinding(claims, PresentedProofs)` applies the full
  ten-row rule against a certificate thumbprint, a verified DPoP key thumbprint,
  or **both**. A `cnf` naming both methods is a **conjunction** — satisfying only
  the more convenient one is not compliance — and a `cnf` naming nothing this SDK
  can check (including an *empty* one, which is how proto3 delivers an empty
  `CnfClaim`) is refused rather than read as unbound. `verifyCertificateBinding`
  remains for certificate-only transports and now **refuses** a DPoP-bound or
  both-bound token rather than ignoring the half it cannot check.

  New `DpopVerifier` implements all ten §21.7.2 checks and returns the proof
  key's RFC 7638 thumbprint, so a value passed to `PresentedProofs` could only
  have come from a proof that verified. `DpopVerifier.InMemoryJtiStore` covers
  check 8 for a single JVM; the `JtiStore` argument is required, not optional,
  because there is no safe default that skips replay tracking.

  Two design points: the JWS verifier is chosen from the embedded key's own type
  so an HMAC verifier is never reachable (the test runs the real
  public-key-as-HMAC-secret forgery), and the `jti` is claimed **last**, so a
  stream of invalid proofs cannot burn `jti` values out of the store and deny
  service to valid ones.

  Not a breaking change: an unbound token is still accepted with no certificate
  and no proof, asserted directly by the first test in the new group.

- **CONTRACT.md §10.1 rule 9 — sender-constrained (certificate-bound) access tokens**
  (contract 1.15, RFC 8705 §3 / RFC 7800). A token carrying `cnf` is **not** a bearer
  token; accepting one without proving the caller holds the named key converts it back
  into one.
  - `JwksVerifier.verifyCertificateBinding(claims, presentedThumbprint)` — the rule.
  - `JwksVerifier.certificateThumbprintS256(der)` — RFC 8705 §3.1 `x5t#S256`: base64url,
    **unpadded**, SHA-256 over the DER certificate (`X509Certificate.encoded`).

  **Not a breaking change, and it does not make certificates mandatory.** An *unbound*
  token is still accepted with or without a certificate.

  `assertLocalClaims` deliberately does **not** apply rule 9: it has no transport to ask
  for a peer certificate. The thumbprint must come from the transport, never from a
  caller-settable header. A `cnf` naming an unimplemented method is **rejected**, never
  read as "unconstrained".

- **CONTRACT.md §21** — the FAPI 2.0 posture as an SDK sees it. Only rule 9 is normative
  for this SDK.
- **§15.7 external-IdP subject tokens (X4).** `tokenExchange` can now exchange a token minted by a
  trusted external IdP — a partner's Entra, Okta or Keycloak — for an AXIAM token scoped to what
  the resolved AXIAM user may actually do. No new operation: the same method, plus
  `TokenExchangeParams.subjectTokenType` and the new `JWT_TOKEN_TYPE` constant
  alongside the existing `ACCESS_TOKEN_TYPE`.

  **The type is the caller's to name, never the SDK's to guess.** §15.7 forbids inspecting the
  subject token to pick it, because which kind of token you hold is something only you know and a
  wrong guess is the difference between a request that is refused and one that is silently
  reinterpreted. A JWT-shaped subject token does **not** change what is sent, which is asserted by
  a test. (This shipped as `String? = null` with an `…:access_token` default; contract 1.13 made
  it non-null and required — see *Changed* above.)

  The property sits second in `TokenExchangeParams`, next to the `subjectToken` it describes and
  matching the other SDKs.

  Also asserted: an `actorToken` alongside an external subject token surfaces `invalid_request`
  with no retry and no request rewriting; a refused refresh or ID token type is never retried as a
  different type; the one normative description — `the subject token's issuer is not configured
  for token exchange`, meaning *fix the AXIAM trust config* rather than *fix your token* — reaches
  the caller intact; and nothing re-exchanges an exchanged token, which both server paths refuse
  because exchanges do not compose.

  `CONTRACT.md` and `openapi.json` re-synced from `ilpanich/axiam@main` (contract 1.10 → 1.12 plus
  §15.7), which also brings contract 1.11's lifted §12.6 deferral, contract 1.12's `/oauth2/*`
  error rows dispatching on the `error` field at any status, and the `TokenExchangeTrust` schemas
  behind the X4 provider configuration.

- **§20.3 challenge emission from the §11 guard.** `AxiamAuthConfig.umaChallenge` takes a
  `UmaChallenger` (realm, `as_uri`, PAT, client); with one configured, a `requireAccess` denial
  mints a permission ticket for the action that was refused and returns it as
  `WWW-Authenticate: UMA` alongside the unchanged 403 body.

  It is **opt-in** because emitting a challenge means minting a credential: a guard that did it
  by default would turn every unauthorized request into a Protection API call, which is a
  denial-of-service amplifier pointed at your own authorization server. An allow mints nothing.
  And a **minting failure is not an escalation** — an expired PAT or an unreachable Protection
  API still yields the plain 403, never a 503 and never an allow. Both are asserted by counting
  Protection API calls. The requested scope is the AXIAM *action*, so the ticket asks for
  exactly the authority just refused and the engine's deny rules keep applying to whatever RPT
  comes back.

  Paired with the new `examples/uma-resource-server` and `examples/uma-client` (and their
  `runUmaResourceServerExample` / `runUmaClientExample` tasks), which run both halves —
  including the trust decision §20.3 keeps in the caller's hands rather than auto-exchanging
  against whatever host a 403 named.

- **§20 UMA 2.0 — Protection API and ticket grant (contract 1.10).** New suspending methods on
  `AxiamClient`: `umaRegisterResource` / `umaReadResource` / `umaUpdateResource` /
  `umaDeleteResource` / `umaListResources`, `umaRequestTicket`, `umaExchangeTicket`, plus the
  top-level `umaParseChallenge` / `umaChallengeHeader` helpers and the `ResourceSet` /
  `RequestedPermission` / `RptPermission` / `RequestingPartyToken` / `UmaChallenge` types.

  Two behaviours are load-bearing rather than incidental, and both are asserted by counting
  requests. **`umaExchangeTicket` never retries** — the one documented exception to the §16
  retry policy, because a ticket is consumed before the request is evaluated, so a retry
  cannot succeed and under concurrency is exactly the second redemption that
  ilpanich/axiam#302's measured residual describes. And **`umaParseChallenge` does not
  exchange the ticket it parsed**: the `as_uri` names an authorization server the caller has
  not chosen to trust.

  The PAT is an explicit first argument on every Protection API call rather than being taken
  from the client's session, because that session is usually a *user* session and a ticket
  binds to a `client_id`.

  `access_denied` on the ticket grant arrives as **403** (UMA 2.0 §3.3.6), unlike RFC 8628's,
  which is a 400. It is mapped to `OAuthProtocolError` by a mapper local to this grant rather
  than by widening the shared 400/401 rows — an ordinary REST 403 still maps to `AuthzError`.

- **§16 bounded read-only retry policy** (`internal/Retry.kt`), wired into `checkAccess`/`can`/
  `batchCheck`: 3 attempts, 200 ms base, 5 s cap, **full jitter** over `[0, backoff]`,
  `Retry-After` honored as a floor. This SDK had no §16 policy before — only §9.3's
  refresh-then-retry-once, a different mechanism — so §11.2 rule 5's requirement had gone
  unmet since it was written. `CancellationException` is re-thrown rather than retried:
  a cancelled scope is the caller's decision, not the server's failure.
- **§18 `close()` semantics** — idempotent via `compareAndSet`, clears the memo, and
  use-after-close throws `NetworkError` rather than silently reconnecting. It does **not** log
  out and never reaches the network.
- **§19 telemetry hooks** — `Builder.telemetryHook(...)`, the **sealed** `TelemetryEvent`
  hierarchy and `examples/telemetry-hook`. A throwing hook cannot fail the operation that
  fired it (except `CancellationException`, which must propagate), and no event payload can
  carry a token. One request pair per *attempt*.
- **§17 decision memo — opt-in, off by default** — `Builder.decisionMemoTtl(...)`, clamped to
  5 s, safe for concurrent use. Allows and denies memoized identically, failures never
  memoized, cleared on any credential change. **Reads-your-own-writes is not guaranteed.**
- `Builder.retryDisabled()` (§16.6). No builder method for the attempt cap, base or delay cap.
- `NetworkError.retryAfter`, a parsed `kotlin.time.Duration` rather than the raw header text,
  so the class's redaction discipline is untouched.

### Changed

- Re-vendor CONTRACT.md 1.19, openapi.json and proto/ from main (R5.8) (#29)
- Contract 1.15 — §10.1 rule 9, sender-constrained access tokens (#26)
- Add the §20.7 required timeout assertion
- Retire the "measured residual" justification (contract 1.14)
- Re-sync to contract 1.14 (#302 closed)
- Re-vendor `openapi.json` at 1.0.0-alpha27 — the copy was pinned at alpha26 and
  failing the cross-repo artifact-drift gate
- **Re-sync vendored `CONTRACT.md` / `openapi.json` to contract 1.15.**
- **Re-sync vendored `CONTRACT.md` to contract 1.14** — documentation only, no code change.
  §20.2 rule 6 (a permission ticket MUST NOT be retried) cited a "measured residual
  (ilpanich/axiam#302) … roughly 1 in 640" as its second reason. That residual is closed: the
  server now decides the ticket race with a transaction its storage engine arbitrates plus a
  redemption nonce read back after the commit. **The rule is unchanged, and this SDK's
  behaviour is unchanged** — `uma_exchange_ticket` stays excluded from every automatic retry
  path. What changed is the reasoning: the first reason (a spent ticket makes the retry
  useless) always stood alone, and the second now rests on what an SDK can actually know —
  it is talking to a server whose storage engine it cannot attest, and the guarantee is
  conditional on that engine being persistent.
- **BREAKING (contract 1.13): `TokenExchangeParams.subjectTokenType` is now required**, and its
  type narrows from `String?` to `String` with no default.

  It shipped as `String? = null`, defaulting to `ACCESS_TOKEN_TYPE` — which satisfied §15.7's
  "never inspect the subject token" while leaving the rule it serves unenforced: an optional
  property with a default *is* a default the SDK applies whenever the caller says nothing. §15.1
  now makes it required.

  **`ACCESS_TOKEN_TYPE` and `JWT_TOKEN_TYPE` are now public top-level constants** in
  `io.axiam.sdk.oidc`, rather than members of the `internal` `OidcSupport`. They were
  unreachable from outside the module — survivable while the type was optional and defaulted,
  and not once naming it is mandatory: a caller could not have named it at all without retyping
  the URN. `OidcSupport`'s copies now delegate to them, so there is one source of truth. This
  was caught by `compileExamplesKotlin`, which the example could not compile against.

  **Dropping the nullability is the point rather than a side effect.** A property that can hold
  "no answer" forces the SDK to have one ready, and any answer it picks is the guess §15.7
  forbids. `String` cannot represent "the caller declined to say", so the compiler carries the
  rule: omitting the argument does not compile.

  **Migration** — one line, naming what you were previously getting by silence:

  ```kotlin
  val exchanged = client.tokenExchange(
      TokenExchangeParams(
          subjectToken = Sensitive.of(userToken),
          subjectTokenType = ACCESS_TOKEN_TYPE, // <- add this
          scopes = listOf("orders:read"),
      ),
  )
  ```

  This closes a gap rather than opening one: `subject_token_type` has always been required *on
  the wire*, and the SDK was covering for that with a constant which stopped being the only legal
  value when X4 landed. For a caller who actually held a refresh token, the old default traded
  the `invalid_request` that names the type for a generic `invalid_grant`.
- Re-vendored `CONTRACT.md` at **1.8.2**. `openapi.json` unchanged — docs-only contract revs.
- `login`, `verifyMfa`, `refresh` and `logout` clear the decision memo (§17.1 rule 9) and
  reject after close (§18.1 rule 4).
- **Test update:** `AuthzTest."500 maps to NetworkError and redacts non-allowlisted headers"`
  now enqueues three 500s rather than one. That is a direct consequence of §16 — the call now
  makes three attempts, and the assertion is about the error the caller finally sees.

### Fixed

- R5.7 remediation — F-13, F-14 (F-03 already fixed) (#28)
- Make the token-type constants public
- **F-13: the §12.4 rule 7 (all-or-nothing discard) test only asserted that `oidcExchange`
  throws, not that the same response's sentinel access/refresh token is absent from the
  outcome or the exception.** `OidcCoverageGapsTest`'s clock-skew test now uses a
  `"should-never-be-returned"` sentinel and positively asserts it appears in neither
  `AuthError.message` nor `AuthError.toString()`, matching the five sibling SDKs that
  already did.
- **F-14: `OidcSupport.executeRequest()` (the transport seam every §12 wire call goes
  through) now documents, in a doc comment, the structural invariant that keeps a `401`
  from `/oauth2/*` out of the §9 single-flight refresh guard — no OkHttp `Authenticator`
  or response interceptor reacts to a `401` on this `httpClient`.** The prior regression
  test polled the mock server's request queue with a fixed 200ms timeout; it is replaced
  with a deterministic dispatcher-registered call counter for `POST /api/v1/auth/refresh`,
  so `OidcIntrospectRevokeTest` now asserts `refreshCallCount == 0` rather than draining a
  queue against a timeout.

## [1.0.0-alpha24] - 2026-08-04

### Added

- Apply the full CONTRACT §10.1 local-verification set
- **Webhook value-semantics and header-parsing tests (§12.6.4).** Coverage sat
  at 98.19% against a 98% floor — a 0.19-point margin, so the next unrelated
  addition would have tripped the gate. The untested surface was
  `WebhookEvent`'s hand-written `equals`/`hashCode`/`toString` and the remaining
  fail-closed branches of the signature-header parser, which is worth testing on
  its own merits rather than as coverage padding: `WebhookEvent` holds a
  `ByteArray`, so a compiler-generated `equals` would compare it by **reference**
  and two events carrying identical bytes would compare unequal. The new tests
  pin content-based equality, the hash-code contract, that `toString` reports the
  body's size rather than the body (a delivery body may carry sensitive data),
  and that a duplicate `t=`, a non-numeric `t=` and an odd-length `v1=` each fail
  closed. Coverage is now 98.94%.
- **`iss` and `aud` verification, conditional on configuration (§10.1 rules 5 and 6).** New
  builder options `expectedIssuer(...)` and `expectedAudience(...)`, both optional and unset by
  default: unset means the claim is not checked, exactly as §10.1 specifies. When one is set,
  `verifySession` rejects a token whose claim is absent or does not match — an absent claim is
  never treated as "nothing to check". A resource server guarding a user-facing API SHOULD set
  `expectedAudience("axiam:user")`.
- **`JwksVerifier.CLOCK_SKEW_SECONDS` (§10.1 rule 7)** — the single named, bounded 60 s leeway
  applied to the `exp` and `nbf` comparisons. It is a constant, not an inline literal, and
  deliberately has no setter: the contract forbids an operator raising it to an unbounded value.
- **`JwksVerifier.assertLocalClaims(...)`** — §10.1 rules 2-7 over an already-signature-verified
  claim set, the companion to `verifySignatureOnlyUnchecked` (rule 1). Together the two are the
  whole guard; neither is sufficient alone.
- Algorithm pinning in the §10 path now reads `alg` from the **raw** header before
  `SignedJWT.parse`, matching the §12.4 id-token path. An `alg: none` token is therefore refused
  on its algorithm (nimbus would otherwise surface it as a generic parse error), and neither it
  nor an HS-signed token bearing an EdDSA `kid` reaches the JWKS.
- The full §10.1 negative-test set (`LocalVerificationSetTest`): expired; no `exp`; non-numeric
  `exp`; future `nbf`; different tenant; no `tenant_id`; `alg: none`; an HS-signed token bearing
  an EdDSA key id; and issuer/audience mismatch and absent-claim cases. The `alg: none` and
  HS-confusion cases additionally assert that the JWKS endpoint was never contacted, pinning
  "rejected without consulting a key".
- Vendored `CONTRACT.md` re-synced to add §10.1.

- Webhook signature verification (CONTRACT.md §13, `T-145`): `io.axiam.sdk.webhook.AxiamWebhooks.verify(...)`
  verifies AXIAM's signed-timestamp webhook scheme (`X-Axiam-Signature: t=<unix>,v1=<hex>` =
  HMAC-SHA256 over `"<timestamp>.<raw_body>"`) against the raw request body bytes, with a
  two-sided freshness window (default 300 s, `now` injection seam for tests) and a
  constant-time comparison (`MessageDigest.isEqual`) over the decoded MAC bytes. Returns a
  sealed `WebhookVerifyResult` (`Success(WebhookEvent)` / `Failure(WebhookVerifyError)`) rather
  than throwing; every `WebhookVerifyError` message is fixed and generic — the expected
  signature and the secret are never surfaced. `X-Axiam-Event`/`X-Axiam-Delivery` are accepted
  as optional parameters and echoed onto `WebhookEvent` for the receiver's own dedup handling.
  New `io.axiam.sdk.webhook` package: `AxiamWebhooks`, `WebhookEvent`, `WebhookVerifyResult`,
  `WebhookVerifyError`. Vendored `CONTRACT.md` re-synced to add §13.

### Changed

- Add the §10.1 rule-8 guardrail regression tests (#16)
- Device (mTLS) tokens now carry aud=axiam:m2m (#15)
- Service accounts can use login_client_credentials (#14)
- Reject a failed token in the Ktor plugin (§15.3.3) (#13)
- Close the coverage margin with real value-semantics tests (§12.6.4) (#12)

### Changed — BREAKING

- **`AxiamClient.verifySession` now applies the full CONTRACT.md §10.1 "minimum
  local-verification set", which tightens what it accepts.** Two rules change acceptance for
  tokens that used to pass:

  1. **An absent `exp` is now rejected.** The check was `if (exp != null && exp.time <= now)`, so
     a token carrying **no** `exp` claim skipped the comparison entirely and was accepted with no
     expiry ever applied — the `SEC-080` defect, found independently in a sibling SDK. An absent
     `exp` is a *permanent* credential, not a token without an expiry constraint.
  2. **`nbf` is now honoured.** It was not read at all; a token whose not-before instant is in
     the future was accepted. It is now rejected.

  **A token minted by the AXIAM server is unaffected** — it always carries `exp` and never a
  future `nbf`. The break is real for a guard fed tokens from *another* signer that shares the
  organization JWKS: such a guard may start rejecting tokens it used to accept. That is the
  intent of the change. The Ktor plugin (`AxiamAuthentication`) inherits the tightening, since it
  injects its identity via `verifySession`.

- **`JwksVerifier.verify` is renamed `JwksVerifier.verifySignatureOnlyUnchecked`.** It is the raw
  signature primitive §10.1 permits, and its name now says at the call site that it checks no
  claims at all — not `exp`, not `nbf`, not `tenant_id`, not `iss`, not `aud`. It MUST NOT be
  used as a guard; `AxiamClient.verifySession` is the guard entry point and routes through it.

- **`JwksVerifier.assertTenant` now fails closed when the configured tenant is blank**, rather
  than comparing against an empty expectation (§10.1 rule 4: "no configured tenant to compare
  against MUST fail closed"). `AxiamClient.builder` already rejects a blank `tenantId`, so this
  affects only direct callers of the assertion.

### Fixed

- Reject plaintext base URL, pin discovery jwks_uri origin, add webhook verifier

### Security

- **SEC-073 [MEDIUM]** — `AxiamClient.builder(...)` now rejects a plaintext `http://` `baseUrl`
  at construction time (`AuthError`), with a loopback exception (`localhost`/`127.0.0.1`/`::1`)
  for local development — matching the Rust SDK's `ensure_secure_scheme`. Previously a
  misconfigured `http://` base URL was accepted silently, so login credentials, the bearer
  session cookie, CSRF token, and tenant header could be sent in cleartext with no error.
- **SEC-075 [LOW/MEDIUM]** — the OIDC discovery document's `jwks_uri` is now constrained to the
  configured base URL's origin: it must be an absolute `https` URL with the same host and port
  as `baseUrl`, or the SDK falls back to the conventional `{baseUrl}/oauth2/jwks` instead of
  following it. Matches the PHP SDK's `isSameOriginHttps` fix for the same `SDK-19` class.
  Previously a compromised/misconfigured discovery response could point EdDSA key resolution at
  an attacker-chosen host.

### Security — BREAKING (behavioural)

- **The Ktor plugin now rejects a token that fails verification (§15.3.3).**
  `AxiamAuthentication` swallowed the `AuthError` and left the user attribute
  absent, deferring the decision to the per-route helpers. A route that forgot
  `requireAuth()` therefore ran **unauthenticated** for a caller who had
  presented an expired, foreign-tenant or forged token — fail-open by omission.
  The Java and C# SDKs make the same leave-it-absent choice deliberately, but
  they sit behind Spring Security and ASP.NET Core authorization respectively;
  Ktor has no equivalent layer behind this plugin, so nothing else caught it.

  A presented-but-invalid credential now yields `401` from the plugin itself.
  **A call carrying no token at all is unaffected** — that is not a failed
  authentication, and public routes must keep working. The distinction is the
  point: reject a bad credential, ignore an absent one.

  Verified by falsification: reverting the plugin fails the two new
  invalid-token tests while the public-route test keeps passing.

## [1.0.0-alpha23] - 2026-08-02

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha21.

## [1.0.0-alpha21] - 2026-07-30

### Added

- Add OIDC/SSO relying-party helpers (CONTRACT.md §12)
- OIDC / SSO relying-party helpers (CONTRACT.md §12, contract 1.4): the nine canonical
  operations as `suspend` functions directly on `AxiamClient` — `oidcDiscover`, `oidcBegin`
  (deliberately NOT `suspend`: pure local computation, no network I/O), `oidcExchange`,
  `oidcRefresh`, `loginClientCredentials`, `introspect`, `revoke`, `ssoStart`, `ssoComplete`. No
  `*Async` twins, matching the contract's Kotlin naming column.
- New `io.axiam.sdk.oidc` package: `OidcConfiguration`, `AuthorizationRequest`, `OidcTokenSet`,
  `IdTokenClaims`, `IntrospectionResult`, `SsoStartResult`, `SsoCompleteResult`, and the
  per-operation parameter types; `OidcStateStore` + an in-memory `MemoryOidcStateStore`
  reference implementation (10-minute TTL, single-use `consume`, no background thread).
- PKCE/CSPRNG primitives (`java.security.SecureRandom` + `MessageDigest`, S256-only, RFC 7636
  Appendix B verified) and the full §12.4 ID-token validation checklist (algorithm pinning,
  JWKS signature verification via an extended `JwksVerifier`, issuer/audience/time/nonce),
  raising `AuthError` with one of the seven stable reason codes
  (`invalid_alg`/`unknown_kid`/`invalid_signature`/`invalid_issuer`/`invalid_audience`/
  `token_expired`/`nonce_mismatch`) on any failure — the whole token set is discarded, never
  partially trusted.
- `OAuthProtocolError`, a subclass of the existing `AuthError` (not a fourth peer error type,
  so `catch (e: AuthError)` keeps matching it), for an `OAuth2ErrorResponse` body from
  `/oauth2/token` (400) or `/oauth2/introspect`/`/oauth2/revoke` (401); message is exactly
  `"<error>: <error_description>"`. `AuthError` itself gained an additive, optional `reason`
  field for the §12.4 codes above — fully backward compatible with every existing construction
  site.
- `AxiamClient.Builder.oidcClientId(...)`, `.oidcClientSecret(...)`, `.oidcDiscoveryTtlMillis(...)`,
  and `.oidcClockSkewSeconds(...)` — the relying party's OAuth2 identity is configured at
  construction time (needed by §12.4 rule 4 audience matching), never as a per-call argument.
- Ktor glue: `Route.axiamOidcLogin(client, redirectUri, ...)` installing a login-redirect and
  callback route pair, `compileOnly`-safe exactly like the existing `AxiamAuthentication`
  plugin — the SDK core compiles and passes tests with Ktor entirely absent.
- `examples/oidc-login/OidcLoginExample.kt` and a README section documenting all nine
  operations and the caller-owns-login-state rule (§12.3 rule 1).
- No new runtime dependency: PKCE/CSPRNG uses the JDK standard library; JWKS/ID-token
  verification reuses the existing `nimbus-jose-jwt` dependency.

### Changed

- Re-sync vendored CONTRACT.md to contract 1.6
- Re-sync vendored CONTRACT.md to contract 1.5

### Fixed

- §9 rule 6 — never let a caller's cancellation own the shared refresh
- Widen Sensitive.expose() to public (F-03, CONTRACT §7 rule 3)
- **Single-flight refresh: a cancelled caller could strand the rest of its burst and, in a
  narrow race, poison the guard permanently (CONTRACT.md §9 rule 6, contract 1.6).** Both
  refresh coalescers (`AxiamClient.refresh()`'s `RefreshGuard`, §1; `oidcRefresh`'s dedicated
  guard, §12) ran the wire call *in the coroutine of whichever caller happened to be elected
  leader*, and published that leader's own `CancellationException` into the shared `Deferred`.
  Consequences, all fixed:
  - Cancelling the leader's caller (`withTimeout`, a cancelled parent scope, a client
    disconnect) made every *other* caller coalesced into that refresh resume with a foreign
    `CancellationException` — silently cancelling coroutines that were never cancelled, and
    uncatchable as `AxiamException`. Because OkHttp's `Call.execute()` is a blocking,
    non-interruptible call, the refresh had in fact already **succeeded on the wire** and the
    server had already rotated the single-use `refresh_token`: the burst threw away a valid
    rotated token and left the session unrecoverable (§9 rule 2 — "all N callers receive that
    one call's outcome" — was not met under cancellation).
  - The slot was vacated by an unconditional `finally { mutex.withLock { slot = null } }`.
    Acquiring a `Mutex` is a *cancellable* suspension point, so a cancelled leader that found
    the mutex contended threw before clearing, parking a settled outcome in the slot forever;
    every later caller was then handed that previous burst's outcome with no wire call ever
    happening again (§9 rule 6c/6d).
  Both guards — plus the §12.1 discovery fetch, which had the same shape — now share one
  documented coalescer, `internal SingleFlight`: the work block runs in the guard's own
  `SupervisorJob` scope so no caller's `Job` owns the shared attempt, the outcome is carried as
  a `Result` by a `Deferred` that is only ever completed *successfully* (so no caller can ever
  be handed another coroutine's cancellation), and the vacate is identity-checked and
  `NonCancellable`. Publish-before-vacate ordering (6a) and "no retry on failure" (§9.3,
  original throwable instance, unwrapped) are unchanged. Cancelling any single caller now
  cancels only that caller's `await`.
- `Sensitive.expose()` widened from `internal` to `public` (CONTRACT.md §7 rule 3, contract
  1.5): CONTRACT.md §12 hands `accessToken`/`refreshToken`/`idToken` on `OidcTokenSet` to the
  calling application in the `/oauth2/token` response body, not via a `Set-Cookie` the SDK
  captures on the caller's behalf, so a §12 caller had no supported way to read the tokens it
  was handed. Additive and non-breaking: `toString()` redaction is unaffected, and there is
  still exactly one accessor and no implicit reachability path.

## [1.0.0-alpha18] - 2026-07-24

### Changed

- Kotlin SDK 91.3% → 99.1% + enforce Kover gate (Phase D2) (#6)

## [1.0.0-alpha16] - 2026-07-22

### Changed

- Adopt CONTRACT 1.3; defer gRPC get_user_info
- Adopt CONTRACT.md 1.3: the new gRPC-only `getUserInfo` operation (CONTRACT §1.1) is
  documented as a deferred follow-up (this SDK ships no gRPC transport in v1) and the
  vendored contract/proto copies are re-synced. Per §1.1 the REST `/oauth2/userinfo` endpoint is not substituted.

## [1.0.0-alpha15] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha14.

## [1.0.0-alpha14] - 2026-07-21

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha13.

## [1.0.0-alpha13] - 2026-07-19

### Fixed

- Close & forward OSSRH staging repo to Central Portal

## [1.0.0-alpha12] - 2026-07-19

### Changed

- Add Kotlin examples and sync CONTRACT §5.1 org context (#3)

### Fixed

- Deploy via OSSRH Staging API compat endpoint, not Portal upload URL

## [1.0.0-alpha11] - 2026-07-18

### Changed

- Maintenance release — no notable changes since v1.0.0-alpha10.

## [1.0.0-alpha10] - 2026-07-18

### Added

- Initial greenfield Kotlin client SDK for AXIAM (`io.github.ilpanich:axiam-sdk-kotlin`).
  Conforms to CONTRACT.md §1–§7, §9–§11 (including §6.1 mTLS).
- Coroutine (`suspend`) REST client (`AxiamClient`, built via
  `AxiamClient.builder(baseUrl, tenantId)`): `login`, `verifyMfa`, `refresh`, `logout`,
  `checkAccess`, `can`, `batchCheck` — canonical camelCase names, no `*Async` twins (§1). A
  tenant identifier is required at construction (§5); there is no default tenant.
- §2 error taxonomy as a sealed `AxiamException` hierarchy (`AuthError`, `AuthzError`,
  `NetworkError`), with HTTP-status mapping and header-redacting summaries; no raw token in any
  message.
- §3 CSRF capture-and-echo on state-changing requests and §5 `X-Tenant-ID` on every request,
  via an OkHttp application interceptor with host isolation.
- §4 per-client cookie jar (`JavaNetCookieJar` over a private `CookieManager`).
- §6 strict TLS with a `customCa(pem)` escape hatch (system trust store composed with a PEM CA;
  no verification-bypass surface exists) and §6.1 mTLS client certificates
  (`clientCertificate(certPem, keyPem)`) installed as an OkHttp `KeyManager`; the private key is
  held behind `Sensitive`.
- §7 `Sensitive<T>` wrapper (`toString()` → `"[SENSITIVE]"`, not a `data class`) around token
  material and the mTLS private key.
- §9 single-flight refresh guard (`kotlinx.coroutines.Mutex` + a shared `CompletableDeferred`);
  N concurrent 401s trigger exactly one refresh.
- EdDSA/Ed25519 JWKS session verification via nimbus-jose-jwt (algorithm-pinned, 300s cache, no
  expiry check in the verifier) with an org-wide tenant carry-forward assertion.
- §10 / §11 Ktor integration: the `AxiamAuthentication` plugin injecting `AxiamUser`, the
  `requireAuth` / `requireAccess` / `requireRole` helpers, an annotation-driven `enforce`, and
  the framework-free `@AxiamRequireAuth` / `@AxiamRequireAccess` / `@AxiamRequireRole`
  annotations. Ktor is an optional (`compileOnly`) dependency — the core compiles without it.
  Spring Boot users reuse the Java SDK's Spring interceptor.
- Gradle (Kotlin DSL) build with Dokka javadoc jar, Kover coverage, and a GPG-signed Sonatype
  Central Portal `publish` task; CI (`sdk-ci-kotlin.yml`, `coverage.yml`) with a TLS-bypass grep
  gate, a committed-private-key scan, a `verify-tag-on-main` gate, and Coveralls upload.

### Changed

- Publish API docs to gh-pages branch
- Drop configure-pages step, mirror C SDK template
- Auto-enable GitHub Pages (enablement: true)
- Add docs publish workflow to GitHub Pages

### Deferred (follow-ups, not in this release)

- gRPC transport (the contract's gRPC error/mTLS/single-flight surfaces).
- §8 AMQP HMAC message consumption — the contract does not require AMQP of the Kotlin SDK.
