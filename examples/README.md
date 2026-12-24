# AXIAM Kotlin SDK — examples

Self-contained, compiling samples for the AXIAM Kotlin SDK. They import **only**
public entry points (`io.axiam.sdk.*`, never `io.axiam.sdk.internal.*`) and read
all connection details from the environment, with safe defaults.

| Example | File | Shows |
| --- | --- | --- |
| Login + MFA | [`login-mfa/LoginMfaExample.kt`](login-mfa/LoginMfaExample.kt) | The two-phase `login()` / `verifyMfa()` flow (CONTRACT.md §1, §5, §5.1) |
| REST authz | [`rest-authz/RestAuthzExample.kt`](rest-authz/RestAuthzExample.kt) | `can()`, `checkAccess()`, and order-preserving `batchCheck()` (§1) |
| OIDC / SSO login | [`oidc-login/OidcLoginExample.kt`](oidc-login/OidcLoginExample.kt) | The nine §12 operations: `oidcDiscover`/`oidcBegin`/`oidcExchange`, `loginClientCredentials`, `introspect`/`revoke` |
| Reactor | [`reactor/ReactorExample.kt`](reactor/ReactorExample.kt) | The §22 AMQP extension actor: `reactorServe`, a signed allow/deny/mutate reply, and the `ext.` allow-list |
| OPAQUE login | [`opaque-login/OpaqueLoginExample.kt`](opaque-login/OpaqueLoginExample.kt) | The §23 OPAQUE (RFC 9807) exchange: `opaqueAvailable`, `loginOpaque`, the disabled-tenant fallback, and `opaqueEnrollment` |
| Manifest | [`management-manifest/ManagementManifestExample.kt`](management-manifest/ManagementManifestExample.kt) | §27.6: `plan` then `apply`, one role on two resources, the `REMOVE` entries |
| UMA resource server | [`uma-resource-server/UmaResourceServerExample.kt`](uma-resource-server/UmaResourceServerExample.kt) | §20: the permission-ticket challenge, and a guard that opts in to permission tokens |
| UMA client | [`uma-client/UmaClientExample.kt`](uma-client/UmaClientExample.kt) | §20: answering the challenge above |

## Organization context (§5.1)

`login` and `refresh` require **organization context in addition to the tenant** —
a tenant slug is only unique within an organization. The password examples construct the
client with a tenant slug **and** an org slug:

```kotlin
AxiamClient.builder(baseUrl, tenantSlug).orgSlug(orgSlug).build()
```

Omitting the org identifier makes the server reject login with
`400 Bad Request — "must provide org_id or org_slug"`. Use `.orgId(UUID)` instead
of `.orgSlug(...)` if you have the organization UUID.

## Configuration (environment variables)

| Variable | Default | Meaning |
| --- | --- | --- |
| `AXIAM_BASE_URL` | `https://localhost:8443` | AXIAM server base URL |
| `AXIAM_TENANT_SLUG` | `acme` | Tenant slug (§5) |
| `AXIAM_ORG_SLUG` | `acme` | Organization slug (§5.1) |
| `AXIAM_EMAIL` | `user@example.com` | Login username/email |
| `AXIAM_PASSWORD` | `changeme` | Login password |
| `AXIAM_RESOURCE_ID` | nil UUID | Resource **UUID** to check (the `id` from `management().resources()`): REST authz and the device example |
| `AXIAM_ORG_SLUG` | the tenant | Organization slug for the account-lifecycle and management examples |
| `AXIAM_SERVICE_ACCOUNT_CERT_PATH`, `AXIAM_SERVICE_ACCOUNT_KEY_PATH` | _(required)_ | PEM certificate and key of the service account that asks for the UMA resource server's decisions; its role grants `authz:check_as` |
| `AXIAM_TOTP_CODE` | `000000` | TOTP code (login-mfa only) |
| `AXIAM_AMQP_URI` | _(required)_ | Broker URI, **`amqps://` only** (§8b) — reactor only |
| `AXIAM_AMQP_CA_PEM` | _(unset)_ | Path to a PEM CA for a privately-issued broker certificate — reactor only |
| `AXIAM_TENANT_ID` | _(required)_ | Tenant **UUID** (not the slug): reactor, OIDC, PAR, device and UMA examples |
| `AXIAM_REACTOR_ID` | _(required)_ | This reactor's own registration id (§22.1) — reactor only |
| `AXIAM_AMQP_SUBKEY_HEX` | _(required)_ | The tenant's derived AMQP subkey, hex. A credential (§22.12) — reactor only |

The defaults let the examples **compile and start** offline; running them
end-to-end needs a reachable AXIAM server at `AXIAM_BASE_URL`.

## Build & run

The examples live in a dedicated `examples` Gradle source set that compiles
against the SDK's main output (so they can never drift from the public API).

```bash
# Compile-check the examples (also runs as part of `./gradlew check`)
./gradlew compileExamplesKotlin

# Run against a live server
AXIAM_BASE_URL=https://localhost:8443 \
AXIAM_TENANT_SLUG=acme AXIAM_ORG_SLUG=acme \
AXIAM_EMAIL=you@example.com AXIAM_PASSWORD=secret \
  ./gradlew runLoginMfaExample

AXIAM_BASE_URL=https://localhost:8443 \
AXIAM_TENANT_SLUG=acme AXIAM_ORG_SLUG=acme \
AXIAM_EMAIL=you@example.com AXIAM_PASSWORD=secret \
  ./gradlew runRestAuthzExample

AXIAM_BASE_URL=https://localhost:8443 AXIAM_TENANT_ID=<uuid> \
AXIAM_OIDC_CLIENT_ID=my-app AXIAM_OIDC_CLIENT_SECRET=secret \
AXIAM_OIDC_REDIRECT_URI=http://127.0.0.1:8081/auth/callback \
  ./gradlew runOidcLoginExample
```

The reactor example (§22) talks to the AMQP broker rather than the REST API, and
needs a reactor registered through `POST /api/v1/reactors` first — the queue it
consumes is declared by the **server**, never by the actor:

```bash
AXIAM_AMQP_URI=amqps://broker.internal:5671 \
AXIAM_AMQP_CA_PEM=/etc/axiam/broker-ca.pem \
AXIAM_TENANT_ID=<tenant-uuid> AXIAM_REACTOR_ID=<reactor-uuid> \
AXIAM_AMQP_SUBKEY_HEX=<derived-subkey-hex> \
  ./gradlew runReactorExample
```

Every SDK auth/authz operation is a `suspend` function (§1); each example's
`main` wraps the calls in `runBlocking`.
