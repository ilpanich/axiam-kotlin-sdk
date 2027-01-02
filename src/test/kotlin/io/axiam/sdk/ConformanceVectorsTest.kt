package io.axiam.sdk

import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonArray
import io.axiam.sdk.oidc.IntrospectParams
import io.axiam.sdk.errors.AxiamException
import io.axiam.sdk.internal.DpopVerifier
import io.axiam.sdk.internal.JwksVerifier
import io.axiam.sdk.internal.RevocationFeed
import io.axiam.sdk.management.ApplyReport
import io.axiam.sdk.management.ManagementManifest
import io.axiam.sdk.management.ManagementPlan
import io.axiam.sdk.reactor.ReactorDecision
import io.axiam.sdk.reactor.ReactorDelivery
import io.axiam.sdk.reactor.ReactorHandler
import io.axiam.sdk.reactor.ReactorProtocol
import io.axiam.sdk.reactor.ReactorServeOptions
import io.axiam.sdk.reactor.ReactorTransport
import io.axiam.sdk.reactor.reactorServe
import io.axiam.sdk.oidc.OidcExchangeParams
import io.axiam.sdk.ssf.SetVerificationError
import io.axiam.sdk.ssf.SsfKeySource
import io.axiam.sdk.ssf.SsfReceiver
import io.axiam.sdk.ssf.SsfReceiverConfig
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.OkHttpClient
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.io.File
import java.time.Clock
import java.time.Instant
import java.time.ZoneOffset
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger

/**
 * `sdks/conformance-vectors.json` (contract 1.77), vendored byte for byte: every case of every
 * group that binds this SDK, run through the SDK's public entry points. An unknown group or
 * `expect` value fails the run.
 */
class ConformanceVectorsTest {

    private val vectors: JsonObject = Json.parseToJsonElement(
        File("src/test/resources/conformance-vectors.json").readText(),
    ).obj()

    private fun group(name: String): JsonObject = vectors.getValue("groups").obj().getValue(name).obj()

    private fun cases(name: String): List<JsonObject> = group(name).getValue("cases").arr().map { it.obj() }

    /** Runs every case of a group and reports all that failed. */
    private fun each(name: String, run: (JsonObject) -> Unit) {
        val failures = cases(name).mapNotNull { case ->
            runCatching { run(case) }.exceptionOrNull()?.let { "${case.textOrNull("name") ?: case["url"]}: $it" }
        }
        assertEquals(emptyList<String>(), failures, "group $name")
    }

    @Test
    fun `every group is known`() {
        val bound = setOf(
            "jws", "dpop_algorithms", "url_policy", "authz_limits", "manifest_grants", "management_ids",
            "second_factor", "introspection", "revocation_feed", "guard_input", "mailed_links", "reactor_events",
        )
        // §10.4 rule 5 binds a helper that answers whether a token is possessed; this SDK has none
        // that takes a server verdict (no gRPC transport, no public possession helper).
        val notBinding = setOf("possession")
        assertEquals(bound + notBinding, vectors.getValue("groups").obj().keys)
    }

    // ------------------------------------------------------------------ manifest_grants (TA-41)

    @Test
    fun `manifest_grants`() {
        val shared = group("manifest_grants")
        val roleId = shared.text("role_id")
        val permissionId = shared.text("permission_id")
        val scopeIds = shared.getValue("scopes").obj().mapValues { it.value.text() }
        each("manifest_grants") { case ->
            val needs = case.textOrNull("needs")
            // `GrantSpec.scopes` defaults to an empty list: it cannot differ from none.
            if (needs == "an empty list that differs from none") return@each
            check(needs == null || needs == "scopes") { "unknown needs: $needs" }
            manifestGrantCase(case, roleId, permissionId, scopeIds)
        }
    }

    private fun manifestGrantCase(
        case: JsonObject,
        roleId: String,
        permissionId: String,
        scopeIds: Map<String, String>,
    ) {
        val resourceId = "55555555-5555-4555-8555-555555555555"
        val tenant = TestSupport.TENANT_UUID
        val stamps = """"tenant_id":"$tenant","created_at":"2027-01-01T00:00:00Z","updated_at":"2027-01-01T00:00:00Z""""
        val permission = """{"id":"$permissionId","action":"documents:read","description":"Read",$stamps}"""
        fun page(item: String) = """{"items":[$item],"total":1,"offset":0,"limit":200}"""
        val empty = """{"items":[],"total":0,"offset":0,"limit":200}"""

        val held = case.getValue("held").takeUnless { it is JsonNull }?.obj()
        val heldBody = if (held == null) {
            "[]"
        } else {
            """[{"effect":"${held.text("effect")}","permission":$permission,""" +
                """"scope_ids":${held.getValue("scope_ids")},"scopes":[]}]"""
        }
        val requests = case.getValue("requests").arr().map { it.obj() }
        val writes = mutableListOf<Pair<String, String>>()

        val server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.path!!.substringBefore('?')
                if (path == "/api/v1/auth/login") return TestSupport.loginOkResponse()
                if (request.method != "GET") {
                    writes += "${request.method} $path" to request.body.readUtf8()
                    val answer = requests[(writes.size - 1).coerceAtMost(requests.size - 1)]
                    val status = answer.text("answer").toInt()
                    return TestSupport.json(
                        status,
                        if (status < 300) "" else """{"error":"${if (status == 404) "not_found" else "authorization_denied"}","message":"m"}""",
                    )
                }
                val body = when (path) {
                    "/api/v1/resources" -> page(
                        """{"id":"$resourceId","name":"docs","resource_type":"folder","metadata":{},$stamps}""",
                    )
                    "/api/v1/resources/$resourceId/scopes" -> scopeIds.entries.joinToString(",", "[", "]") { (k, v) ->
                        """{"id":"$v","name":"$k","description":"$k","resource_id":"$resourceId",$stamps}"""
                    }
                    "/api/v1/permissions" -> page(permission)
                    "/api/v1/roles" -> page(
                        """{"id":"$roleId","name":"editor","description":"Edits","is_global":false,$stamps}""",
                    )
                    "/api/v1/roles/$roleId/permissions" -> heldBody
                    "/api/v1/roles/$roleId/users", "/api/v1/roles/$roleId/groups" -> "[]"
                    else -> empty
                }
                return TestSupport.json(200, body)
            }
        }
        server.start()
        val client = TestSupport.clientFor(server)
        try {
            runBlocking {
                client.login("admin@example.test", "hunter2hunter2")
                val stated = case.getValue("stated").obj()
                val manifest = ManagementManifest(
                    resources = listOf(
                        ManagementManifest.ResourceSpec(
                            "docs", "docs", "folder",
                            scopes = scopeIds.keys.map { ManagementManifest.ScopeSpec(it, it, it) },
                        ),
                    ),
                    permissions = listOf(ManagementManifest.PermissionSpec("p", "documents:read", "Read")),
                    roles = listOf(
                        ManagementManifest.RoleSpec(
                            "editor", "editor", "Edits",
                            grants = listOf(
                                ManagementManifest.GrantSpec(
                                    "p",
                                    stated.textOrNull("effect"),
                                    stated["scopes"]?.arr()?.map { it.text() }.orEmpty(),
                                ),
                            ),
                        ),
                    ),
                )
                val api = client.management().manifest()
                val change = api.plan(manifest).actions
                    .single { it.target == ManagementPlan.Target.ROLE_GRANT }.change
                val expected = when (val plan = case.text("plan")) {
                    "NoChange" -> ManagementPlan.Change.NO_CHANGE
                    "Update" -> ManagementPlan.Change.UPDATE
                    "Create" -> ManagementPlan.Change.CREATE
                    else -> error("unknown plan: $plan")
                }
                assertEquals(expected, change, "plan")

                val report = api.apply(manifest)
                assertEquals(
                    requests.map { "${it.text("method")} ${it.text("path")}" },
                    writes.map { it.first },
                    "requests",
                )
                requests.zip(writes).forEach { (want, got) ->
                    val body = want["body"] ?: return@forEach
                    assertEquals(grantBody(body.obj()), grantBody(Json.parseToJsonElement(got.second).obj()), "body")
                }
                val outcome = report.steps.single { it.action.target == ManagementPlan.Target.ROLE_GRANT }.outcome
                when (val holds = case.text("role_holds")) {
                    "stated" -> assertEquals(null, report.failure, "the apply succeeds")
                    "held" -> {
                        // Nothing to do is also "held".
                        if (requests.isNotEmpty()) assertEquals(ApplyReport.Status.FAILED, outcome.status)
                        assertEquals(false, outcome.roleHoldsNeither)
                    }
                    "neither" -> assertEquals(true, outcome.roleHoldsNeither)
                    else -> error("unknown role_holds: $holds")
                }
            }
        } finally {
            client.close()
            server.shutdown()
        }
    }

    // ------------------------------------------------------------------ reactor_events (TA-42)

    @Test
    fun `reactor_events`() {
        val shared = group("reactor_events")
        val tenant = UUID.fromString(shared.text("tenant_id"))
        val subkey = ReactorProtocol.deriveTenantKey(hex(shared.text("master_key_hex")), tenant)
        assertEquals(shared.text("subkey_hex"), subkey.joinToString("") { "%02x".format(it) })
        val handled = AtomicInteger()
        var deliver: (ReactorDelivery) -> Unit = {}
        val replies = mutableListOf<ByteArray>()
        val settled = mutableListOf<String>()
        val transport = object : ReactorTransport {
            override fun consume(queue: String, onDelivery: (ReactorDelivery) -> Unit): String {
                deliver = onDelivery
                return "tag"
            }
            override fun publishReply(replyTo: String, correlationId: String, body: ByteArray) {
                replies += body
            }
            override fun ack(deliveryTag: Long) {
                settled += "ack"
            }
            override fun nack(deliveryTag: Long, requeue: Boolean) {
                settled += "nack requeue=$requeue"
            }
            override fun cancel(consumerTag: String) = Unit
        }
        reactorServe(
            ReactorServeOptions(
                transport = transport,
                tenantId = tenant,
                signingKey = Sensitive.of(subkey),
                handler = ReactorHandler {
                    handled.incrementAndGet()
                    ReactorDecision.allow()
                },
                reactorId = UUID.randomUUID(),
                clock = Clock.fixed(Instant.ofEpochSecond(shared.text("now").toLong()), ZoneOffset.UTC),
            ),
        ).use {
            var tag = 0L
            each("reactor_events") { case ->
                val body = java.io.ByteArrayOutputStream()
                case.getValue("body_parts").arr().map { it.obj() }.forEach { part ->
                    val bytes = Base64.getDecoder().decode(part.text("b64"))
                    repeat(part.textOrNull("repeat")?.toInt() ?: 1) { body.write(bytes) }
                }
                handled.set(0)
                replies.clear()
                settled.clear()
                deliver(ReactorDelivery(++tag, "key", "reply-queue", body.toByteArray()))
                when (val expect = case.text("expect")) {
                    "handle" -> {
                        assertEquals(1, handled.get(), "handler calls")
                        assertEquals(1, replies.size, "replies")
                        assertEquals(listOf("ack"), settled)
                    }
                    "refuse" -> {
                        assertEquals(0, handled.get(), "handler calls")
                        assertEquals(0, replies.size, "replies")
                        assertEquals(listOf("nack requeue=false"), settled)
                    }
                    else -> error("unknown expect: $expect")
                }
            }
        }
    }

    // ------------------------------------------------------------------ jws (TA-45)

    @Test
    fun `jws`() {
        val shared = group("jws")
        val now = shared.text("now").toLong()
        val issuer = shared.text("issuer")
        val tenant = shared.text("tenant_id")
        val audience = shared.getValue("audience").obj()
        each("jws") { case ->
            val token = case.text("token")
            val server = MockWebServer()
            server.dispatcher = object : Dispatcher() {
                override fun dispatch(request: RecordedRequest): MockResponse =
                    when (request.path!!.substringBefore('?')) {
                        "/oauth2/jwks" -> TestSupport.json(200, case.getValue("jwks").toString())
                        "/.well-known/openid-configuration" -> TestSupport.json(
                            200, discoveryDocument(issuer, server.url("/").toString().trimEnd('/')),
                        )
                        "/oauth2/token" -> TestSupport.json(
                            200,
                            """{"access_token":"a","token_type":"Bearer","expires_in":900,"id_token":"$token"}""",
                        )
                        else -> MockResponse().setResponseCode(404)
                    }
            }
            server.start()
            val builder = AxiamClient.builder(server.url("/").toString(), tenant)
                .expectedIssuer(issuer)
                .expectedAudience(audience.text("access_token"))
                .oidcClientId(audience.text("id_token"))
            builder.epochSeconds = { now }
            builder.build().use { client ->
                try {
                    val verify: () -> Unit = when (val kind = case.text("kind")) {
                        "access_token" -> ({ client.verifySession(token) })
                        "id_token" -> ({
                            runBlocking {
                                client.oidcExchange(
                                    OidcExchangeParams(
                                        "code", Sensitive.of("verifier"), "https://app.example.test/cb",
                                        shared.text("nonce"),
                                    ),
                                )
                            }
                        })
                        "logout_token" -> ({ runBlocking { client.verifyLogoutToken(token) } })
                        "set" -> ({
                            val receiver = SsfReceiver(
                                client,
                                SsfReceiverConfig(
                                    issuer = issuer,
                                    audience = audience.text("set"),
                                    keys = SsfKeySource.JwksUri(server.url("/oauth2/jwks").toString()),
                                ),
                                Clock.fixed(Instant.ofEpochSecond(now), ZoneOffset.UTC),
                            )
                            runBlocking { receiver.verifySet(token) }
                        })
                        else -> error("unknown kind: $kind")
                    }
                    expectOutcome(case.text("expect"), verify)
                } finally {
                    server.shutdown()
                }
            }
        }
    }

    private fun discoveryDocument(issuer: String, base: String): String =
        """{"issuer":"$issuer","authorization_endpoint":"$base/oauth2/authorize",""" +
            """"token_endpoint":"$base/oauth2/token","userinfo_endpoint":"$base/oauth2/userinfo",""" +
            """"jwks_uri":"$base/oauth2/jwks","revocation_endpoint":"$base/oauth2/revoke",""" +
            """"introspection_endpoint":"$base/oauth2/introspect","response_types_supported":["code"],""" +
            """"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["EdDSA"],""" +
            """"scopes_supported":["openid"],"token_endpoint_auth_methods_supported":["client_secret_post"],""" +
            """"claims_supported":["sub"],"grant_types_supported":["authorization_code"]}"""

    /** `accept` must return; `refuse` must end in one of the SDK's own errors. */
    private fun expectOutcome(expect: String, run: () -> Unit) {
        when (expect) {
            "accept" -> run()
            "refuse" -> assertThrows(RuntimeException::class.java) { run() }.let {
                assertTrue(it is AxiamException || it is SetVerificationError, "refused with $it")
            }
            else -> error("unknown expect: $expect")
        }
    }

    // ------------------------------------------------------------------ dpop_algorithms (TA-45)

    @Test
    fun `dpop_algorithms`() {
        val shared = group("dpop_algorithms")
        each("dpop_algorithms") { case ->
            val request = DpopVerifier.DpopRequest(
                httpMethod = shared.text("method"),
                httpUri = shared.text("url"),
                accessToken = shared.text("access_token"),
                now = Instant.ofEpochSecond(shared.text("now").toLong()),
            )
            expectOutcome(case.text("expect")) {
                val jkt = DpopVerifier.verifyProof(case.text("proof"), request) { _, _ -> true }
                case.textOrNull("jkt")?.let { assertEquals(it, jkt) }
            }
        }
    }

    // ------------------------------------------------------------------ revocation_feed (TA-43)

    @Test
    fun `revocation_feed`() {
        val heldSid = group("revocation_feed").text("held_sid")
        val first = """{"alg":"SHA-256","ttl":900,"revoked":["${RevocationFeed.entryFor(heldSid)}"]}"""
        each("revocation_feed") { case ->
            val server = MockWebServer()
            server.enqueue(TestSupport.json(200, first))
            server.enqueue(TestSupport.json(case.text("status").toInt(), case.text("body")))
            server.start()
            try {
                val feed = RevocationFeed(OkHttpClient(), server.url("/").toString())
                assertTrue(feed.isRevoked(heldSid))
                feed.refresh()
                case.getValue("revoked").arr().map { it.text() }.forEach {
                    assertTrue(feed.isRevoked(it), "$it is revoked")
                }
                case.getValue("admitted").arr().map { it.text() }.forEach {
                    assertTrue(!feed.isRevoked(it), "$it is admitted")
                }
                when (val set = case.text("set")) {
                    "replaced" -> assertTrue(case.getValue("revoked").arr().none { it.text() == heldSid })
                    "kept" -> assertTrue(feed.isRevoked(heldSid))
                    else -> error("unknown set: $set")
                }
            } finally {
                server.shutdown()
            }
        }
    }

    // ------------------------------------------------------------------ url_policy (TA-47)

    @Test
    fun `url_policy`() {
        val tenant = TestSupport.TENANT_UUID.toString()
        AxiamClient.builder("https://iam.example.test", tenant).build().use { client ->
            fun receiver(keys: SsfKeySource) = SsfReceiver(
                client, SsfReceiverConfig("https://iam.example.test", "https://rp.example.test", keys),
            )
            each("url_policy") { case ->
                val url = case.text("url")
                val options: Map<String, () -> Any> = mapOf(
                    "builder" to { AxiamClient.builder(url, tenant) },
                    "JwksVerifier" to { JwksVerifier(url) },
                    "forJwksUri" to { JwksVerifier.forJwksUri(url) },
                    "RevocationFeed" to { RevocationFeed(OkHttpClient(), url) },
                    "SsfKeySource.JwksUri" to { receiver(SsfKeySource.JwksUri(url)) },
                    "SsfKeySource.DiscoveryUrl" to { receiver(SsfKeySource.DiscoveryUrl(url)) },
                )
                val expected = when (val expect = case.text("expect")) {
                    "accept" -> true
                    "refuse" -> false
                    else -> error("unknown expect: $expect")
                }
                val wrong = options.filterValues { runCatching { it() }.isSuccess != expected }.keys
                assertEquals(emptySet<String>(), wrong, "$url (expected accept=$expected)")
            }
        }
    }

    // ------------------------------------------------------------------ introspection (TA-54, CV-1)

    @Test
    fun `introspection`() {
        each("introspection") { case ->
            MockWebServer().use { server ->
                server.start()
                val base = server.url("").toString().trimEnd('/')
                server.enqueue(TestSupport.json(200, discoveryDocument("https://iam.example.test", base)))
                server.enqueue(TestSupport.json(200, case.getValue("body").toString()))
                val result = AxiamClient.builder(base, TestSupport.TENANT_UUID.toString())
                    .oidcClientId("portal").oidcClientSecret("secret").build()
                    .use { runBlocking { it.introspect(IntrospectParams(Sensitive.of("token"))) } }
                val present = case.getValue("present").jsonObject
                val absent = case.getValue("absent").jsonArray.map { (it as JsonPrimitive).content }.toSet()
                assertEquals(
                    absent,
                    listOfNotNull(
                        "cnf".takeIf { result.cnf == null },
                        "aud".takeIf { result.aud == null },
                        "permissions".takeIf { result.permissions == null },
                    ).toSet(),
                )
                present["aud"]?.let { assertEquals((it as JsonPrimitive).content, result.aud) }
                present["cnf"]?.jsonObject?.let {
                    assertEquals(it.textOrNull("x5t#S256"), result.cnf?.x5tS256)
                    assertEquals(it.textOrNull("jkt"), result.cnf?.jkt)
                }
                present["permissions"]?.jsonArray?.let { entries ->
                    assertEquals(entries.size, result.permissions?.size)
                    entries.zip(result.permissions.orEmpty()).forEach { (wire, read) ->
                        assertEquals(wire.jsonObject.text("resource_id"), read.resourceId)
                        assertEquals(wire.jsonObject.text("exp"), read.exp.toString())
                        assertEquals(
                            wire.jsonObject.getValue("resource_scopes").jsonArray.map { (it as JsonPrimitive).content },
                            read.resourceScopes,
                        )
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------ second_factor (TA-48b)

    @Test
    fun `second_factor`() {
        each("second_factor") { case ->
            MockWebServer().use { server ->
                server.enqueue(TestSupport.loginOkResponse())
                server.enqueue(TestSupport.json(case.text("status").toInt(), case.getValue("body").toString()))
                server.enqueue(TestSupport.json(200, """{"mfa_enabled":true}"""))
                server.start()
                TestSupport.clientFor(server).use { client ->
                    runBlocking { client.login("a@example.test", "hunter2hunter2") }
                    val refused = assertThrows(AxiamException::class.java) {
                        runBlocking { client.mfaConfirm("123456") }
                    }
                    assertEquals(case.text("expect"), refused.javaClass.simpleName)
                    assertEquals(2, server.requestCount, "one request, no refresh")
                    server.takeRequest()
                    server.takeRequest()
                    // The sign-in is kept: the next call still carries the session.
                    runBlocking { client.mfaConfirm("123456") }
                    assertTrue(server.takeRequest().getHeader("Authorization") != null)
                }
            }
        }
    }

    // ------------------------------------------------------------------ authz_limits (TA-48b)

    @Test
    fun `authz_limits`() {
        val resource = "77777777-7777-4777-8777-777777777777"
        each("authz_limits") { case ->
            val value = case.text("value")
            MockWebServer().use { server ->
                server.start()
                TestSupport.clientFor(server).use { client ->
                    server.enqueue(TestSupport.json(200, """{"allowed":true}"""))
                    server.enqueue(TestSupport.json(200, """{"results":[{"allowed":true}]}"""))
                    val calls: List<() -> Unit> = listOf(
                        { runBlocking { client.checkAccess(value, resource) } },
                        { runBlocking { client.batchCheck(listOf(AccessCheck("read", resource, value))) } },
                    )
                    calls.forEach { expectOutcome(case.text("expect"), it) }
                    assertEquals(if (case.text("expect") == "accept") 2 else 0, server.requestCount)
                }
            }
        }
    }

    @Test
    fun `a long batch is split into requests of at most 100 in order`() {
        MockWebServer().use { server ->
            server.start()
            fun answer(n: Int) = TestSupport.json(
                200, """{"results":[${List(n) { "{\"allowed\":true,\"reason\":\"$n\"}" }.joinToString(",")}]}""",
            )
            val checks = List(150) { AccessCheck("a$it", "77777777-7777-4777-8777-777777777777") }
            TestSupport.clientFor(server).use { client ->
                server.enqueue(answer(100))
                server.enqueue(answer(50))
                val results = runBlocking { client.batchCheck(checks) }
                assertEquals(150, results.size)
                assertEquals("50", results.last().reason)
                assertTrue("\"a99\"" in server.takeRequest().body.readUtf8())
                assertTrue("\"a100\"" in server.takeRequest().body.readUtf8())
                // One of several requests failing fails the whole call, and so does a short list.
                server.enqueue(answer(100))
                server.enqueue(TestSupport.json(400, "{}"))
                assertThrows(AxiamException::class.java) { runBlocking { client.batchCheck(checks) } }
                server.enqueue(answer(1))
                assertThrows(AxiamException::class.java) { runBlocking { client.batchCheck(checks.take(2)) } }
            }
        }
    }

    // ------------------------------------------------------------------ management_ids (TA-48b)

    /** The management operations take `UUID`; the resource sets of §20 are where an id is text. */
    @Test
    fun `management_ids`() {
        val pat = Sensitive.of("pat")
        each("management_ids") { case ->
            val value = case.text("value")
            MockWebServer().use { server ->
                server.start()
                TestSupport.clientFor(server).use { client ->
                    val set = """{"_id":"x","name":"n","resource_scopes":[]}"""
                    repeat(2) { server.enqueue(TestSupport.json(200, set)) }
                    val calls: List<() -> Unit> = listOf(
                        { runBlocking { client.umaReadResource(pat, value) } },
                        { runBlocking { client.umaDeleteResource(pat, value) } },
                    )
                    calls.forEach { expectOutcome(case.text("expect"), it) }
                    assertEquals(if (case.text("expect") == "accept") 2 else 0, server.requestCount)
                }
            }
        }
    }

    private fun hex(value: String): ByteArray =
        ByteArray(value.length / 2) { value.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    /** A grant body with its scopes as a set, an omitted list empty and an omitted effect `allow`. */
    private fun grantBody(body: JsonObject): Triple<String, String, Set<String>> = Triple(
        body.text("permission_id"),
        body.textOrNull("effect") ?: "allow",
        body["scope_ids"]?.arr()?.map { it.text() }?.toSet().orEmpty(),
    )

    private fun JsonElement.obj(): JsonObject = this as JsonObject

    private fun JsonElement.arr(): JsonArray = this as JsonArray

    private fun JsonElement.text(): String = (this as JsonPrimitive).content

    private fun JsonObject.text(key: String): String = getValue(key).text()

    private fun JsonObject.textOrNull(key: String): String? =
        this[key]?.takeUnless { it is JsonNull }?.text()
}
