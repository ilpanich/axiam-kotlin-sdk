package io.axiam.sdk.management

import kotlinx.coroutines.withTimeoutOrNull
import kotlinx.coroutines.async
import org.junit.jupiter.api.function.ThrowingSupplier
import org.junit.jupiter.api.Assertions.assertTimeoutPreemptively
import okhttp3.mockwebserver.SocketPolicy
import kotlinx.coroutines.launch
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.CoroutineStart
import java.time.Duration
import io.axiam.sdk.AxiamClient
import io.axiam.sdk.Sensitive
import io.axiam.sdk.TestSupport
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertNotNull
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.UUID

/** AXIAM's own answer to an unassign of something the subject does not hold. */
private const val OWN_404 = """{"error":"not_found","message":"role_assignment not found"}"""

/**
 * CONTRACT.md §27.9 "Manifest additions" (contract 1.51, §27.6.1).
 *
 * These run against a small **stateful** fake of the tenant rather than canned
 * responses, because the property that matters — `apply(m)` then `plan(m)` is
 * all `NoChange` (§27.6 rule 6) — only means something when the second read
 * sees what the first write did. The fake keeps the server's rules the
 * manifest depends on: one assignment per (subject, role, resource), a resource's
 * metadata replaced whole, `{}` for a resource created without any, and a
 * `client_secret` returned by `create` and never again. Mirrors the reference
 * (Rust) `tests/manifest_additions_test.rs`.
 */
class ManifestAdditionsTest {

    private lateinit var server: MockWebServer
    private lateinit var tenant: FakeTenant
    private lateinit var client: AxiamClient
    private val seen = mutableListOf<RecordedRequest>()

    // ---- the fake tenant --------------------------------------------------

    private data class FakeResource(
        val id: UUID,
        var name: String,
        val parentId: UUID?,
        var metadata: JsonObject,
        var resourceType: String = "site",
    )
    private data class FakeRole(val id: UUID, var name: String, var description: String, val isGlobal: Boolean)
    private data class FakeUser(val id: UUID, val username: String)
    private data class FakeGroup(val id: UUID, var name: String, var description: String)
    private data class FakeServiceAccount(val id: UUID, var name: String, var description: String?)
    private data class FakeAssignment(
        val kind: String, // "users" | "groups" | "service-accounts"
        val role: UUID,
        val subject: UUID,
        val resourceId: UUID?,
        val inherit: Boolean,
        val tenantScope: List<UUID>?,
    )

    private class FakeTenant {
        val resources = mutableListOf<FakeResource>()
        val roles = mutableListOf<FakeRole>()
        val groups = mutableListOf<FakeGroup>()
        val users = mutableListOf<FakeUser>()
        val serviceAccounts = mutableListOf<FakeServiceAccount>()
        val assignments = mutableListOf<FakeAssignment>()
        /** Refuse an assign naming this resource, with a 400 — the fault the restore test needs. */
        var refuseAssignAt: UUID? = null
        /** Refuse this many assigns with a 400, whatever they name. */
        var refuseAssigns = 0
        /** Refuse every unassign. */
        var refuseUnassign = false
        /** Somebody else removes the row first: every unassign then finds nothing and answers 404. */
        var unassignGone = false
        /** The body of that 404; the server's own by default. */
        var goneBody = OWN_404
        /** AXIAM 1.7.1 and earlier: one assignment per (subject, role). */
        var oneScopePerRole = false
        /** Sees each role write before it is applied; a non-null answer replaces the fake's, which then applies nothing. */
        @Volatile
        var onRoleWrite: ((String) -> MockResponse?)? = null

        fun seedResource(name: String, metadata: JsonObject = JsonObject(emptyMap()), resourceType: String = "site"): UUID {
            val id = UUID.randomUUID()
            resources += FakeResource(id, name, null, metadata, resourceType)
            return id
        }

        fun seedRole(name: String, isGlobal: Boolean = false, description: String = name): UUID {
            val id = UUID.randomUUID()
            roles += FakeRole(id, name, description, isGlobal)
            return id
        }

        fun seedUser(username: String): UUID {
            val id = UUID.randomUUID()
            users += FakeUser(id, username)
            return id
        }

        fun seedGroup(name: String, description: String = name): UUID {
            val id = UUID.randomUUID()
            groups += FakeGroup(id, name, description)
            return id
        }

        fun seedServiceAccount(name: String): UUID {
            val id = UUID.randomUUID()
            serviceAccounts += FakeServiceAccount(id, name, null)
            return id
        }

        fun seedAssignment(a: FakeAssignment) {
            assignments += a
        }
    }

    private val now = "2026-09-24T00:00:00Z"

    private fun stamp() = """"created_at":"$now","updated_at":"$now""""

    private fun resourceJson(r: FakeResource): JsonObject = buildJsonObject {
        put("id", r.id.toString())
        put("tenant_id", TestSupport.TENANT_UUID.toString())
        put("name", r.name)
        put("resource_type", r.resourceType)
        put("parent_id", r.parentId?.toString())
        put("metadata", r.metadata)
        put("created_at", now)
        put("updated_at", now)
    }

    private fun roleJson(r: FakeRole): JsonObject = buildJsonObject {
        put("id", r.id.toString())
        put("tenant_id", TestSupport.TENANT_UUID.toString())
        put("name", r.name)
        put("description", r.description)
        put("is_global", r.isGlobal)
        put("created_at", now)
        put("updated_at", now)
    }

    private fun userJson(u: FakeUser): JsonObject = buildJsonObject {
        put("id", u.id.toString())
        put("tenant_id", TestSupport.TENANT_UUID.toString())
        put("username", u.username)
        put("email", "${u.username}@example.com")
        put("status", "Active")
        put("mfa_enabled", false)
        put("email_verified", true)
        put("metadata", JsonObject(emptyMap()))
        put("created_at", now)
        put("updated_at", now)
        put("failed_login_attempts", 0)
        put("is_locked", false)
    }

    private fun groupJson(g: FakeGroup): JsonObject = buildJsonObject {
        put("id", g.id.toString())
        put("tenant_id", TestSupport.TENANT_UUID.toString())
        put("name", g.name)
        put("description", g.description)
        put("metadata", JsonObject(emptyMap()))
        put("created_at", now)
        put("updated_at", now)
    }

    private fun serviceAccountJson(a: FakeServiceAccount, withSecret: Boolean = false): JsonObject = buildJsonObject {
        put("id", a.id.toString())
        put("tenant_id", TestSupport.TENANT_UUID.toString())
        put("name", a.name)
        put("description", a.description)
        put("client_id", "client-${a.id}")
        put("status", "Active")
        put("created_at", now)
        put("updated_at", now)
        if (withSecret) put("client_secret", "secret-of-${a.id}")
    }

    private fun assignmentJson(a: FakeAssignment): JsonObject {
        val subjectField: String
        val subjectJson: JsonObject
        when (a.kind) {
            "users" -> {
                subjectField = "user"
                subjectJson = userJson(tenant.users.first { it.id == a.subject })
            }
            "groups" -> {
                subjectField = "group"
                subjectJson = groupJson(tenant.groups.first { it.id == a.subject })
            }
            else -> {
                subjectField = "service_account"
                subjectJson = serviceAccountJson(tenant.serviceAccounts.first { it.id == a.subject })
            }
        }
        return buildJsonObject {
            put(subjectField, subjectJson)
            put("resource_id", a.resourceId?.toString())
            put("inherit", a.inherit)
            a.tenantScope?.let { scope ->
                put(
                    "tenant_scope",
                    kotlinx.serialization.json.buildJsonArray {
                        scope.forEach { add(kotlinx.serialization.json.JsonPrimitive(it.toString())) }
                    },
                )
            }
        }
    }

    private fun page(items: List<JsonObject>): String {
        val arr = kotlinx.serialization.json.buildJsonArray { items.forEach { add(it) } }
        return buildJsonObject { put("items", arr); put("total", items.size); put("offset", 0); put("limit", 200) }.toString()
    }

    // `RecordedRequest.body` is a live `Buffer`: reading it CONSUMES the
    // bytes. `respond()` reads it once per request to build the fake's
    // response, and test assertions read the SAME `RecordedRequest` again
    // afterward from `seen` -- so every read here is on a `.clone()`, never
    // the original, or the second read finds nothing left.
    private fun body(r: RecordedRequest): JsonObject =
        Json.parseToJsonElement(r.body.clone().readUtf8()).jsonObject

    /** Requests since [mark], excluding GETs and auth. */
    private fun writesSince(mark: Int): List<RecordedRequest> =
        seen.drop(mark).filter { it.method != "GET" && it.path?.startsWith("/api/v1/auth/") != true }

    private fun mark(): Int = seen.size

    @BeforeEach
    fun setUp() {
        tenant = FakeTenant()
        server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                when (request.requestUrl!!.encodedPath) {
                    "/api/v1/auth/login", "/api/v1/auth/refresh" -> return TestSupport.loginOkResponse()
                }
                if (request.method != "GET" && request.requestUrl!!.encodedPath.startsWith("/api/v1/roles/")) {
                    tenant.onRoleWrite?.invoke(request.method!!)?.let { return it }
                }
                val path = request.path.orEmpty().substringBefore('?')
                if (path == "/api/v1/auth/login") {
                    return TestSupport.loginOkResponse()
                }
                seen += request
                return respond(request, path)
            }
        }
        server.start()
        client = TestSupport.clientFor(server)
        runBlocking { client.login("admin@example.test", "hunter2hunter2") }
    }

    @AfterEach
    fun tearDown() {
        client.close()
        server.shutdown()
    }

    private fun respond(request: RecordedRequest, path: String): MockResponse {
        val segments = path.removePrefix("/api/v1/").trim('/').split('/')
        val method = request.method
        fun json(code: Int, body: String) = TestSupport.json(code, body)

        return when {
            method == "GET" && segments == listOf("resources") -> json(200, page(tenant.resources.map(::resourceJson)))
            method == "GET" && segments.size == 3 && segments[0] == "resources" && segments[2] == "scopes" ->
                json(200, "[]")
            method == "POST" && segments == listOf("resources") -> {
                val b = body(request)
                val id = UUID.randomUUID()
                val metadata = (b["metadata"] as? JsonObject) ?: JsonObject(emptyMap())
                val parentId = b["parent_id"]?.jsonPrimitive?.contentOrNullSafe()?.let { UUID.fromString(it) }
                val name = b["name"]!!.jsonPrimitive.content
                val resourceType = b["resource_type"]!!.jsonPrimitive.content
                val r = FakeResource(id, name, parentId, metadata, resourceType)
                tenant.resources += r
                json(201, resourceJson(r).toString())
            }
            method == "PUT" && segments.size == 2 && segments[0] == "resources" -> {
                val id = UUID.fromString(segments[1])
                val r = tenant.resources.first { it.id == id }
                val b = body(request)
                (b["metadata"] as? JsonObject)?.let { r.metadata = it }
                b["resource_type"]?.jsonPrimitive?.contentOrNullSafe()?.let { r.resourceType = it }
                json(200, resourceJson(r).toString())
            }
            method == "GET" && segments == listOf("permissions") -> json(200, page(emptyList()))
            method == "GET" && segments == listOf("roles") -> json(200, page(tenant.roles.map(::roleJson)))
            method == "POST" && segments == listOf("roles") -> {
                val b = body(request)
                val id = UUID.randomUUID()
                val role = FakeRole(
                    id,
                    b["name"]!!.jsonPrimitive.content,
                    b["description"]?.jsonPrimitive?.contentOrNullSafe() ?: "",
                    b["is_global"]?.jsonPrimitive?.content?.toBoolean() ?: false,
                )
                tenant.roles += role
                json(201, roleJson(role).toString())
            }
            method == "PUT" && segments.size == 2 && segments[0] == "roles" -> {
                val id = UUID.fromString(segments[1])
                val r = tenant.roles.first { it.id == id }
                val b = body(request)
                b["description"]?.jsonPrimitive?.contentOrNullSafe()?.let { r.description = it }
                json(200, roleJson(r).toString())
            }
            method == "GET" && segments.size == 3 && segments[0] == "roles" && segments[2] == "permissions" ->
                json(200, "[]")
            method == "GET" && segments.size == 3 && segments[0] == "roles" &&
                segments[2] in listOf("users", "groups", "service-accounts") -> {
                val roleId = UUID.fromString(segments[1])
                val kind = segments[2]
                val rows = tenant.assignments.filter { it.role == roleId && it.kind == kind }.map(::assignmentJson)
                json(200, rows.let { kotlinx.serialization.json.buildJsonArray { it.forEach { e -> add(e) } } }.toString())
            }
            method == "POST" && segments.size == 3 && segments[0] == "roles" &&
                segments[2] in listOf("users", "groups", "service-accounts") -> {
                val roleId = UUID.fromString(segments[1])
                val kind = segments[2]
                val b = body(request)
                val subjectField = when (kind) {
                    "users" -> "user_id"
                    "groups" -> "group_id"
                    else -> "service_account_id"
                }
                val subject = UUID.fromString(b[subjectField]!!.jsonPrimitive.content)
                val resourceId = b["resource_id"]?.jsonPrimitive?.contentOrNullSafe()?.let { UUID.fromString(it) }
                if (resourceId != null && resourceId == tenant.refuseAssignAt) {
                    return json(400, "resource refuses this assignment")
                }
                if (tenant.refuseAssigns > 0) {
                    tenant.refuseAssigns--
                    return json(400, "assignment refused, ${tenant.refuseAssigns} more to refuse")
                }
                if (tenant.assignments.any {
                        it.role == roleId && it.subject == subject &&
                            (tenant.oneScopePerRole || it.resourceId == resourceId)
                    }
                ) {
                    return json(409, "already assigned")
                }
                val inherit = b["inherit"]?.jsonPrimitive?.content?.toBoolean() ?: true
                val tenantScope = (b["tenant_scope"] as? kotlinx.serialization.json.JsonArray)
                    ?.map { UUID.fromString(it.jsonPrimitive.content) }
                tenant.seedAssignment(FakeAssignment(kind, roleId, subject, resourceId, inherit, tenantScope))
                MockResponse().setResponseCode(204)
            }
            method == "DELETE" && segments.size == 4 && segments[0] == "roles" &&
                segments[2] in listOf("users", "groups", "service-accounts") -> {
                val roleId = UUID.fromString(segments[1])
                val kind = segments[2]
                val subject = UUID.fromString(segments[3])
                val resourceParam = request.requestUrl?.queryParameter("resource_id")?.let { UUID.fromString(it) }
                if (tenant.refuseUnassign) return json(400, "unassign refused")
                val before = tenant.assignments.size
                tenant.assignments.removeAll {
                    it.role == roleId && it.kind == kind && it.subject == subject && it.resourceId == resourceParam
                }
                if (tenant.unassignGone || tenant.assignments.size == before) {
                    MockResponse().setResponseCode(404).setBody(tenant.goneBody)
                } else {
                    MockResponse().setResponseCode(204)
                }
            }
            method == "GET" && segments == listOf("groups") -> json(200, page(tenant.groups.map(::groupJson)))
            method == "GET" && segments.size == 3 && segments[0] == "groups" && segments[2] == "members" ->
                json(200, page(emptyList()))
            method == "POST" && segments == listOf("groups") -> {
                val b = body(request)
                val id = UUID.randomUUID()
                val g = FakeGroup(
                    id,
                    b["name"]!!.jsonPrimitive.content,
                    b["description"]?.jsonPrimitive?.contentOrNullSafe() ?: "",
                )
                tenant.groups += g
                json(201, groupJson(g).toString())
            }
            method == "PUT" && segments.size == 2 && segments[0] == "groups" -> {
                val id = UUID.fromString(segments[1])
                val g = tenant.groups.first { it.id == id }
                val b = body(request)
                b["description"]?.jsonPrimitive?.contentOrNullSafe()?.let { g.description = it }
                json(200, groupJson(g).toString())
            }
            method == "GET" && segments == listOf("users") -> json(200, page(tenant.users.map(::userJson)))
            method == "POST" && segments == listOf("users") -> {
                val b = body(request)
                val id = UUID.randomUUID()
                val u = FakeUser(id, b["username"]!!.jsonPrimitive.content)
                tenant.users += u
                json(201, userJson(u).toString())
            }
            method == "GET" && segments == listOf("service-accounts") ->
                json(200, page(tenant.serviceAccounts.map { serviceAccountJson(it) }))
            method == "POST" && segments == listOf("service-accounts") -> {
                val b = body(request)
                val id = UUID.randomUUID()
                val a = FakeServiceAccount(id, b["name"]!!.jsonPrimitive.content, b["description"]?.jsonPrimitive?.contentOrNullSafe())
                tenant.serviceAccounts += a
                json(201, serviceAccountJson(a, withSecret = true).toString())
            }
            method == "PUT" && segments.size == 2 && segments[0] == "service-accounts" -> {
                val id = UUID.fromString(segments[1])
                val a = tenant.serviceAccounts.first { it.id == id }
                val b = body(request)
                b["description"]?.jsonPrimitive?.contentOrNullSafe()?.let { a.description = it }
                json(200, serviceAccountJson(a).toString())
            }
            else -> MockResponse().setResponseCode(599).setBody("fake: unhandled $method $path")
        }
    }

    private fun kotlinx.serialization.json.JsonPrimitive.contentOrNullSafe(): String? =
        if (this is kotlinx.serialization.json.JsonNull) null else content

    private fun keys(v: JsonObject): List<String> = v.keys.sorted()

    // -------------------------------------------------------------------
    // §27.6.1 item 1 — metadata
    // -------------------------------------------------------------------

    @Test
    fun `metadata round trips and an update sends the whole object`() = runBlocking {
        val first = buildJsonObject { put("region", "eu"); put("floor", 3) }
        val manifest = ManagementManifest(
            resources = listOf(ManagementManifest.ResourceSpec("site", "site-1", "site", metadata = first)),
        )

        val report = client.management().manifest().apply(manifest)
        assertTrue(report.isComplete, "${report.failure}")
        val created = writesSince(0)
        assertEquals(first, body(created[0])["metadata"], "sent on Create")
        assertTrue(client.management().manifest().plan(manifest).isConverged, "§27.6 rule 6")

        val second = buildJsonObject { put("region", "eu"); put("floor", 4) }
        val changed = ManagementManifest(
            resources = listOf(ManagementManifest.ResourceSpec("site", "site-1", "site", metadata = second)),
        )
        val plan = client.management().manifest().plan(changed)
        assertEquals(ManagementPlan.Change.UPDATE, plan.actions[0].change)

        val at = mark()
        client.management().manifest().apply(changed)
        val update = writesSince(at).first { it.method == "PUT" }
        val sent = body(update)
        assertEquals(listOf("metadata"), keys(sent), "sparse: only the drifted field")
        assertEquals(second, sent["metadata"], "the whole object, never a merge")
        assertTrue(client.management().manifest().plan(changed).isConverged)
    }

    @Test
    fun `an empty or unstated metadata is not drift`() = runBlocking {
        tenant.seedResource("bare", JsonObject(emptyMap()))
        tenant.seedResource("rich", buildJsonObject { put("hand", "made") })

        val plan = client.management().manifest().plan(
            ManagementManifest(
                resources = listOf(
                    ManagementManifest.ResourceSpec("a", "bare", "site", metadata = JsonObject(emptyMap())),
                    ManagementManifest.ResourceSpec("b", "rich", "site"),
                ),
            ),
        )
        assertTrue(plan.isConverged, "a stated {} and an unstated metadata are not drift")
    }

    // -------------------------------------------------------------------
    // §27.6.1 item 2 — two-shape bindings
    // -------------------------------------------------------------------

    @Test
    fun `a scoped binding sends inherit only when false`() = runBlocking {
        val manifest = ManagementManifest(
            resources = listOf(ManagementManifest.ResourceSpec("site", "site-1", "site")),
            roles = listOf(
                ManagementManifest.RoleSpec("resident", "Resident", "Lives here"),
                ManagementManifest.RoleSpec("guest", "Guest", "Visits"),
            ),
            groups = listOf(
                ManagementManifest.GroupSpec(
                    "g", "Residents", "All residents",
                    roles = listOf(
                        ManagementManifest.RoleBinding.atOnly("resident", "site"),
                        ManagementManifest.RoleBinding.at("guest", "site"),
                    ),
                ),
            ),
        )

        val report = client.management().manifest().apply(manifest)
        assertTrue(report.isComplete, "${report.failure}")

        val assigns = writesSince(0).filter { it.path!!.endsWith("/groups") && it.path!!.startsWith("/api/v1/roles/") }
            .map(::body)
        assertEquals(2, assigns.size)
        assertEquals(false, assigns[0]["inherit"]?.jsonPrimitive?.content?.toBoolean())
        assertNotNull(assigns[0]["resource_id"])
        assertEquals(listOf("group_id", "resource_id"), keys(assigns[1]), "an inheriting binding carries no inherit key")
        assertTrue(client.management().manifest().plan(manifest).isConverged)
    }

    @Test
    fun `a changed inherit is unassign then assign and keeps tenant_scope`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        val scope = UUID.randomUUID()
        tenant.seedAssignment(FakeAssignment("users", role, user, site, true, listOf(scope)))
        val manifest = binding("users", ManagementManifest.RoleBinding.atOnly("concierge", "s1"))

        assertEquals(listOf(ManagementPlan.Change.UPDATE), bindingChanges(manifest))

        val at = mark()
        val report = client.management().manifest().apply(manifest)
        assertTrue(report.isComplete, "${report.failure}")
        val sent = writesSince(at).filter { it.method != "GET" }
        assertEquals(listOf("DELETE", "POST"), sent.map { it.method }, "unassign then assign")
        assertEquals(site.toString(), sent[0].requestUrl!!.queryParameter("resource_id"))
        assertEquals(listOf(scope), tenant.assignments.single().tenantScope, "tenant_scope is carried across")
        assertTrue(client.management().manifest().plan(manifest).isConverged)
    }

    @Test
    fun `a failed reassignment restores the previous binding`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        val scope = UUID.randomUUID()
        tenant.seedAssignment(FakeAssignment("users", role, user, site, false, listOf(scope)))
        tenant.refuseAssigns = 1

        val report = client.management().manifest()
            .apply(binding("users", ManagementManifest.RoleBinding.at("concierge", "s1")))

        val outcome = report.steps.first { it.action.target == ManagementPlan.Target.USER_ROLE }.outcome
        assertEquals(ApplyReport.Status.BINDING_UPDATE_FAILED, outcome.status)
        assertTrue(outcome.message!!.contains("refused"), outcome.message!!)
        assertEquals(true, outcome.restoreSucceeded, "the previous binding is back")
        assertNull(outcome.restoreError)
        assertFalse(report.isComplete)
        val held = tenant.assignments.single()
        assertEquals(site, held.resourceId)
        assertFalse(held.inherit, "same inherit")
        assertEquals(listOf(scope), held.tenantScope, "same tenant_scope")
    }

    @Test
    fun `a failed restore reports its own error`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        tenant.seedAssignment(FakeAssignment("users", role, tenant.seedUser("ann"), site, false, null))
        tenant.refuseAssigns = 2

        val outcome = client.management().manifest()
            .apply(binding("users", ManagementManifest.RoleBinding.at("concierge", "s1"))).failure!!.outcome

        assertEquals(false, outcome.restoreSucceeded)
        assertTrue(outcome.message!!.contains("restoring it also failed"), outcome.message!!)
        // §27.6.1: the restore's own error, as data, and not the failed assign's.
        val restoreError = outcome.restoreError!!.message!!
        assertTrue(restoreError.contains("0 more to refuse"), restoreError)
        assertFalse(restoreError.contains("1 more to refuse"), restoreError)
    }

    // -------------------------------------------------------------------
    // §27.6.1, a caller cancelled during a rebind
    // -------------------------------------------------------------------

    /** `ann` holds `concierge` at `site-1`, not inherited; the manifest wants it inherited, so a rebind. */
    private fun seedRebind(): ManagementManifest {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        tenant.seedAssignment(FakeAssignment("users", role, tenant.seedUser("ann"), site, false, null))
        return binding("users", ManagementManifest.RoleBinding.at("concierge", "s1"))
    }

    /**
     * Applies [manifest] through [using] and cancels the applying coroutine when [onWrite] says so,
     * as the server receives that role write. Returns whether the apply ended as cancelled.
     */
    private fun applyCancelledAt(
        manifest: ManagementManifest,
        using: AxiamClient = client,
        onWrite: (method: String, seenBefore: Int) -> Pair<Boolean, MockResponse?>,
    ): Boolean = runBlocking {
        var returned = false
        val count = java.util.concurrent.ConcurrentHashMap<String, Int>()
        val job = launch(Dispatchers.Default, start = CoroutineStart.LAZY) {
            using.management().manifest().apply(manifest)
            returned = true
        }
        tenant.onRoleWrite = { method ->
            val before = count.merge(method, 1, Int::plus)!! - 1
            val (cancel, answer) = onWrite(method, before)
            if (cancel) job.cancel()
            heldDelete?.also { heldDelete = null }?.invoke()
            answer
        }
        job.join()
        job.isCancelled && !returned
    }

    /** Run after the cancellation, while the DELETE is still unanswered. */
    private var heldDelete: (() -> Unit)? = null

    private fun assertStillHeld() {
        val held = tenant.assignments.map { it.inherit }
        assertEquals(listOf(false), held, "the previous assignment, and only it, must be held")
    }

    @Test
    fun `cancelled while the removal is in flight restores the previous binding`() {
        val manifest = seedRebind()
        val cancelled = applyCancelledAt(manifest) { method, _ -> (method == "DELETE") to null }
        assertStillHeld()
        assertTrue(cancelled, "the cancellation is rethrown")
    }

    @Test
    fun `cancelled after the removal restores the previous binding`() {
        val manifest = seedRebind()
        tenant.refuseAssigns = 1 // the new assignment is never applied
        val cancelled = applyCancelledAt(manifest) { method, before -> (method == "POST" && before == 0) to null }
        assertStillHeld()
        assertTrue(cancelled, "the cancellation is rethrown")
    }

    @Test
    fun `cancelled while the restore runs still restores the previous binding`() {
        val manifest = seedRebind()
        tenant.refuseAssigns = 1
        runBlocking { client.login("ann@example.com", java.util.UUID.randomUUID().toString()) }
        var restoreSent = false
        // The first restore is answered 401, so the restore still has a refresh and a replay to do
        // when the cancellation lands.
        val cancelled = applyCancelledAt(manifest) { method, before ->
            if (method == "POST" && before == 1) {
                restoreSent = true
                true to TestSupport.json(401, "{}")
            } else {
                false to null
            }
        }
        assertTrue(restoreSent, "the restore was sent")
        assertStillHeld()
        assertTrue(cancelled, "the cancellation is rethrown")
    }

    @Test
    fun `a restore that a dead server never answers is given up`() {
        val manifest = seedRebind()
        tenant.refuseAssigns = 1
        // No read timeout: the call itself would wait for ever, so only the restore's own limit ends it.
        val patient = AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID)
            .orgId(TestSupport.ORG_ID)
            .acceptAnyTenantAudience()
            .connectTimeout(Duration.ofMillis(500))
            .writeTimeout(Duration.ofMillis(500))
            .readTimeout(Duration.ZERO)
            .build()
        runBlocking { patient.login("ann@example.com", java.util.UUID.randomUUID().toString()) }
        var posts = 0
        tenant.onRoleWrite = { method ->
            if (method == "POST" && posts++ == 1) MockResponse().setSocketPolicy(SocketPolicy.NO_RESPONSE) else null
        }

        val outcome = assertTimeoutPreemptively(Duration.ofSeconds(15), ThrowingSupplier {
            runBlocking { patient.management().manifest().apply(manifest) }
        }).failure!!.outcome

        assertEquals(ApplyReport.Status.BINDING_UPDATE_FAILED, outcome.status)
        assertEquals(false, outcome.restoreSucceeded)
        assertTrue(outcome.restoreError!!.message!!.contains("did not answer"), outcome.restoreError!!.message!!)
    }

    /** What `ManifestApi` logs while [block] runs. */
    private fun logged(block: () -> Unit): List<String> {
        val logger = java.util.logging.Logger.getLogger(ManifestApi::class.java.name)
        val records = java.util.concurrent.CopyOnWriteArrayList<String>()
        val handler = object : java.util.logging.Handler() {
            override fun publish(record: java.util.logging.LogRecord) {
                records += record.message
            }
            override fun flush() = Unit
            override fun close() = Unit
        }
        logger.addHandler(handler)
        try {
            block()
        } finally {
            logger.removeHandler(handler)
        }
        return records
    }

    @Test
    fun `a cancelled caller whose unassign was refused assigns nothing`() {
        for (status in listOf(400, 403, 409, 429)) {
            resetTenant()
            val manifest = seedRebind()
            var posts = 0
            val cancelled = applyCancelledAt(manifest) { method, _ ->
                if (method == "POST") posts++
                (method == "DELETE") to if (method == "DELETE") TestSupport.json(status, "{}") else null
            }
            assertEquals(0, posts, "no assign follows a refused unassign ($status)")
            assertTrue(cancelled, "the cancellation is rethrown")
        }
    }

    @Test
    fun `a cancelled caller whose unassign has an unknown outcome gets the binding back`() {
        for (status in listOf(408, 500, 503)) {
            resetTenant()
            val manifest = seedRebind()
            var posts = 0
            applyCancelledAt(manifest) { method, _ ->
                if (method == "POST") posts++
                (method == "DELETE") to if (method == "DELETE") TestSupport.json(status, "{}") else null
            }
            assertEquals(1, posts, "the restore is sent ($status)")
        }
    }

    /** The server goes on with a request it has received: nothing may overtake it. */
    @Test
    fun `nothing is sent until the held unassign is answered`() {
        val manifest = seedRebind()
        val posts = java.util.concurrent.atomic.AtomicInteger()
        var postsDuringHold = -1
        val cancelled = applyCancelledAt(manifest) { method, _ ->
            if (method == "POST") posts.incrementAndGet()
            if (method == "DELETE") {
                // applyCancelledAt cancels after this returns, so cancel and hold on a second thread.
                (true to null).also { heldDelete = { Thread.sleep(500); postsDuringHold = posts.get() } }
            } else {
                false to null
            }
        }
        assertEquals(0, postsDuringHold, "no request before the unassign is answered")
        assertEquals(1, posts.get(), "then the pair goes on")
        assertStillHeld()
        assertTrue(cancelled, "the cancellation is rethrown")
    }

    /** A 409 to a restore made without knowing says the binding was there then, not that it stays. */
    @Test
    fun `a conflict to a restore made without knowing is logged`() {
        val manifest = seedRebind()
        val records = logged {
            applyCancelledAt(manifest) { method, _ ->
                (method == "DELETE") to TestSupport.json(if (method == "DELETE") 500 else 409, "{}")
            }
        }
        assertEquals(1, records.size, records.toString())
    }

    /** A coroutine timeout returns only after the pair has ended. */
    @Test
    fun `a timed out apply returns after the binding is back`() = runBlocking {
        val manifest = seedRebind()
        tenant.onRoleWrite = { method ->
            if (method == "DELETE") Thread.sleep(600)
            null
        }
        assertNull(withTimeoutOrNull(300) { client.management().manifest().apply(manifest) })
        assertStillHeld()
    }

    /** §27.6.1, two runs on one client: the second reads nothing while the first is running. */
    @Test
    fun `a second run waits for the whole first one`() = runBlocking {
        val manifest = seedRebind()
        val entered = java.util.concurrent.CountDownLatch(1)
        val answer = java.util.concurrent.CountDownLatch(1)
        val order = java.util.concurrent.CopyOnWriteArrayList<String>()
        tenant.onRoleWrite = { method ->
            if (method == "DELETE") {
                entered.countDown()
                answer.await(10, java.util.concurrent.TimeUnit.SECONDS)
            }
            null
        }
        val first = async(Dispatchers.Default) {
            client.management().manifest().apply(manifest).also { order += "apply" }
        }
        assertTrue(entered.await(10, java.util.concurrent.TimeUnit.SECONDS))
        val second = async(Dispatchers.Default) {
            client.management().manifest().plan(manifest).also { order += "plan" }
        }
        kotlinx.coroutines.delay(500)
        assertEquals(emptyList<String>(), order.toList(), "the second run waits")
        answer.countDown()
        first.await()
        assertTrue(second.await().isConverged)
        assertEquals(listOf("apply", "plan"), order.toList())
    }

    @Test
    fun `every subject kind is restored when cancelled during the removal`() {
        for (kind in kinds) {
            resetTenant()
            val site = tenant.seedResource("site-1")
            val role = tenant.seedRole("Concierge")
            tenant.seedAssignment(FakeAssignment(kind, role, seedSubject(kind), site, false, null))
            applyCancelledAt(binding(kind, ManagementManifest.RoleBinding.at("concierge", "s1"))) { method, _ ->
                (method == "DELETE") to null
            }
            assertEquals(listOf(false), tenant.assignments.map { it.inherit }, kind)
        }
    }

    @Test
    fun `a client closed during the removal sends nothing more and logs the loss once`() {
        val manifest = seedRebind()
        val closing = AxiamClient.builder(server.url("/").toString(), TestSupport.TENANT_ID)
            .orgId(TestSupport.ORG_ID)
            .acceptAnyTenantAudience()
            .build()
        runBlocking { closing.login("ann@example.com", java.util.UUID.randomUUID().toString()) }
        var posts = 0
        tenant.onRoleWrite = { method ->
            if (method == "DELETE") closing.close() else posts++
            null
        }
        val records = logged { runBlocking { runCatching { closing.management().manifest().apply(manifest) } } }
        assertEquals(0, posts)
        assertEquals(1, records.size, records.toString())
        assertTrue(records.single().contains("user ") && records.single().contains("resource "), records.single())
    }

    @Test
    fun `a failed restore is logged once`() {
        val manifest = seedRebind()
        tenant.refuseAssigns = 2
        val records = logged { runBlocking { client.management().manifest().apply(manifest) } }
        assertEquals(1, records.size, records.toString())
    }

    // -------------------------------------------------------------------
    // §27.9, one role on several scopes (contract 1.75)
    // -------------------------------------------------------------------

    private val kinds = listOf("users", "groups", "service-accounts")

    /** One subject of [kind] holding [bindings] of role `concierge`; `s1`/`s2` are `site-1`/`site-2`. */
    private fun binding(kind: String, vararg bindings: ManagementManifest.RoleBinding): ManagementManifest {
        val roles = bindings.toList()
        val used = roles.filterIsInstance<ManagementManifest.RoleBinding.Scoped>().map { it.resource }.toSet()
        return ManagementManifest(
            resources = listOf("s1" to "site-1", "s2" to "site-2")
                .filter { it.first in used }
                .map { ManagementManifest.ResourceSpec(it.first, it.second, "site") },
            roles = listOf(ManagementManifest.RoleSpec("concierge", "Concierge", "Concierge")),
            users = if (kind == "users") {
                listOf(ManagementManifest.UserSpec("ann", "ann", "ann@example.com", roles = roles))
            } else {
                emptyList()
            },
            groups = if (kind == "groups") {
                listOf(ManagementManifest.GroupSpec("staff", "Staff", "Staff", roles = roles))
            } else {
                emptyList()
            },
            serviceAccounts = if (kind == "service-accounts") {
                listOf(ManagementManifest.ServiceAccountSpec("gate", "gate-controller", roles = roles))
            } else {
                emptyList()
            },
        )
    }

    private fun seedSubject(kind: String): UUID = when (kind) {
        "users" -> tenant.seedUser("ann")
        "groups" -> tenant.seedGroup("Staff")
        else -> tenant.seedServiceAccount("gate-controller")
    }

    private fun resetTenant() {
        with(tenant) {
            listOf(resources, roles, groups, users, serviceAccounts, assignments).forEach { it.clear() }
            refuseAssignAt = null
            refuseUnassign = false
        }
    }

    private fun bindingActions(manifest: ManagementManifest) = runBlocking {
        client.management().manifest().plan(manifest).actions.filter { it.target.name.endsWith("_ROLE") }
    }

    private fun bindingChanges(manifest: ManagementManifest) = bindingActions(manifest).map { it.change }

    private fun bindingWrites(from: Int) =
        writesSince(from).filter { it.method != "GET" && it.requestUrl!!.encodedPath.startsWith("/api/v1/roles/") }

    private fun resourceNamed(write: RecordedRequest): UUID? =
        if (write.method == "DELETE") {
            write.requestUrl!!.queryParameter("resource_id")?.let(UUID::fromString)
        } else {
            body(write)["resource_id"]?.jsonPrimitive?.content?.let(UUID::fromString)
        }

    @Test
    fun `one role at two resources and tenant-wide is three creates and then converges`() = runBlocking {
        for (kind in kinds) {
            resetTenant()
            tenant.seedResource("site-1")
            tenant.seedResource("site-2")
            tenant.seedRole("Concierge")
            seedSubject(kind)
            val manifest = binding(
                kind,
                ManagementManifest.RoleBinding.at("concierge", "s1"),
                ManagementManifest.RoleBinding.at("concierge", "s2"),
                ManagementManifest.RoleBinding.of("concierge"),
            )
            assertEquals(List(3) { ManagementPlan.Change.CREATE }, bindingChanges(manifest), kind)
            val at = mark()
            val report = client.management().manifest().apply(manifest)
            assertTrue(report.isComplete, "${report.failure}")
            val assigns = bindingWrites(at)
            assertEquals(3, assigns.size, kind)
            assertTrue(assigns.none { "tenant_scope" in body(it) }, "a first assignment sends none")
            assertTrue(client.management().manifest().plan(manifest).isConverged, kind)
        }
    }

    @Test
    fun `a move assigns the new scope first and then removes the old one`() = runBlocking {
        for (kind in kinds) {
            resetTenant()
            val a = tenant.seedResource("site-1")
            val b = tenant.seedResource("site-2")
            val role = tenant.seedRole("Concierge")
            val subject = seedSubject(kind)
            tenant.seedAssignment(FakeAssignment(kind, role, subject, a, true, null))
            val manifest = binding(kind, ManagementManifest.RoleBinding.at("concierge", "s2"))

            val before = mark()
            val actions = bindingActions(manifest)
            assertEquals(
                listOf(ManagementPlan.Change.CREATE, ManagementPlan.Change.REMOVE),
                actions.map { it.change },
                kind,
            )
            assertTrue(actions[1].summary.contains("$a"), "an undeclared resource is named by id: ${actions[1]}")
            assertTrue(writesSince(before).all { it.method == "GET" }, "plan writes nothing")

            // A refused assign: nothing is unassigned.
            tenant.refuseAssignAt = b
            var at = mark()
            val refused = client.management().manifest().apply(manifest)
            assertFalse(refused.isComplete)
            assertEquals(listOf("POST"), bindingWrites(at).map { it.method }, kind)
            assertEquals(listOf(a), tenant.assignments.map { it.resourceId })

            // A refused unassign: the outcome says what remains, and nothing else follows.
            tenant.refuseAssignAt = null
            tenant.refuseUnassign = true
            at = mark()
            val kept = client.management().manifest().apply(manifest)
            val failure = kept.failure!!
            assertEquals(ApplyReport.Status.FAILED, failure.outcome.status)
            assertTrue(failure.outcome.message!!.contains("remains"), failure.outcome.message!!)
            assertEquals(listOf("POST", "DELETE"), bindingWrites(at).map { it.method }, kind)

            // Run again: only the removal is left.
            tenant.refuseUnassign = false
            at = mark()
            val report = client.management().manifest().apply(manifest)
            assertTrue(report.isComplete, "${report.failure}")
            assertEquals(listOf(a), bindingWrites(at).map(::resourceNamed))
            assertTrue(report.steps.any { it.outcome.status == ApplyReport.Status.REMOVED })
            assertEquals(1, report.changedCount)
            assertEquals(listOf(b), tenant.assignments.map { it.resourceId })
        }
    }

    @Test
    fun `the listed scopes are the complete list and the tenant-wide one is removed first`() = runBlocking {
        for (kind in kinds) {
            resetTenant()
            val a = tenant.seedResource("site-1")
            val b = tenant.seedResource("site-2")
            val c = tenant.seedResource("site-3")
            val role = tenant.seedRole("Concierge")
            val other = tenant.seedRole("Gardener")
            val subject = seedSubject(kind)
            val bystander = when (kind) {
                "users" -> tenant.seedUser("bob")
                "groups" -> tenant.seedGroup("Visitors")
                else -> tenant.seedServiceAccount("lift-controller")
            }
            for (resource in listOf(c, a, b, null)) {
                tenant.seedAssignment(FakeAssignment(kind, role, subject, resource, true, null))
            }
            tenant.seedAssignment(FakeAssignment(kind, other, subject, a, true, null))
            tenant.seedAssignment(FakeAssignment(kind, role, bystander, a, true, null))
            val manifest = binding(kind, ManagementManifest.RoleBinding.at("concierge", "s2"))

            assertEquals(
                listOf(ManagementPlan.Change.NO_CHANGE) + List(3) { ManagementPlan.Change.REMOVE },
                bindingChanges(manifest),
                kind,
            )
            val at = mark()
            assertTrue(client.management().manifest().apply(manifest).isComplete)
            val removed = bindingWrites(at)
            assertTrue(removed.all { it.method == "DELETE" && "$subject" in it.requestUrl!!.encodedPath })
            assertEquals(listOf<UUID?>(null) + listOf(a, c).sortedBy { it.toString() }, removed.map(::resourceNamed))
            assertEquals(
                setOf(role to b, other to a, role to a),
                tenant.assignments.map { it.role to it.resourceId }.toSet(),
                "another role and another subject are untouched",
            )
        }
        // A subject that names no role loses nothing.
        resetTenant()
        val role = tenant.seedRole("Concierge")
        tenant.seedAssignment(FakeAssignment("users", role, tenant.seedUser("ann"), null, true, null))
        assertEquals(emptyList<ManagementPlan.Change>(), bindingChanges(binding("users")))
    }

    @Test
    fun `both held scopes are read and a flipped inherit on one is the only update`() = runBlocking {
        val a = tenant.seedResource("site-1")
        val b = tenant.seedResource("site-2")
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        tenant.seedAssignment(FakeAssignment("users", role, user, a, true, null))
        tenant.seedAssignment(FakeAssignment("users", role, user, b, true, null))
        val s1 = ManagementManifest.RoleBinding.at("concierge", "s1")

        assertEquals(
            List(2) { ManagementPlan.Change.NO_CHANGE },
            bindingChanges(binding("users", s1, ManagementManifest.RoleBinding.at("concierge", "s2"))),
        )
        assertEquals(
            listOf(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Change.UPDATE),
            bindingChanges(binding("users", s1, ManagementManifest.RoleBinding.atOnly("concierge", "s2"))),
        )
    }

    @Test
    fun `a new assignment carries the tenant_scope the others share and plan refuses when they differ`() =
        runBlocking {
            val a = tenant.seedResource("site-1")
            val b = tenant.seedResource("site-2")
            val role = tenant.seedRole("Concierge")
            val user = tenant.seedUser("ann")
            val tenants = listOf(UUID.randomUUID(), UUID.randomUUID())
            tenant.seedAssignment(FakeAssignment("users", role, user, a, true, tenants))
            tenant.seedAssignment(FakeAssignment("users", role, user, null, true, tenants.reversed()))
            val manifest = binding(
                "users",
                ManagementManifest.RoleBinding.of("concierge"),
                ManagementManifest.RoleBinding.at("concierge", "s1"),
                ManagementManifest.RoleBinding.at("concierge", "s2"),
            )
            val created = bindingActions(manifest).first { it.change == ManagementPlan.Change.CREATE }
            assertTrue(created.summary.contains("tenant_scope"), created.summary)
            assertTrue(client.management().manifest().apply(manifest).isComplete)
            assertEquals(tenants.toSet(), tenant.assignments.first { it.resourceId == b }.tenantScope!!.toSet())

            // Different values: nothing to carry.
            tenant.assignments.removeAll { it.resourceId != a }
            tenant.seedAssignment(FakeAssignment("users", role, user, null, true, listOf(tenants[0])))
            val before = mark()
            val error = assertThrows(io.axiam.sdk.errors.ValidationError::class.java) {
                runBlocking { client.management().manifest().apply(manifest) }
            }
            assertTrue(error.message!!.contains("'ann'") && error.message!!.contains("'concierge'"), error.message)
            assertTrue(writesSince(before).all { it.method == "GET" })

            // Removing one needs no choice.
            assertEquals(
                listOf(ManagementPlan.Change.NO_CHANGE, ManagementPlan.Change.REMOVE),
                bindingChanges(binding("users", ManagementManifest.RoleBinding.at("concierge", "s1"))),
            )
        }

    @Test
    fun `an empty tenant_scope the server holds is never carried as absent`() = runBlocking {
        tenant.seedResource("site-1")
        val site = tenant.resources.single().id
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        // A new assignment would carry it, and a changed `inherit` would re-make it.
        val cases = mapOf(
            null to ManagementManifest.RoleBinding.at("concierge", "s1"),
            site to ManagementManifest.RoleBinding.atOnly("concierge", "s1"),
        )
        for ((held, wanted) in cases) {
            tenant.assignments.clear()
            tenant.seedAssignment(FakeAssignment("users", role, user, held, true, emptyList()))
            val before = mark()
            val error = assertThrows(io.axiam.sdk.errors.ValidationError::class.java) {
                runBlocking { client.management().manifest().apply(binding("users", wanted)) }
            }
            assertTrue(error.message!!.contains("tenant_scope"), error.message)
            assertTrue(writesSince(before).all { it.method == "GET" })
        }
    }

    @Test
    fun `a resource the manifest is about to create matches no assignment`() = runBlocking {
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        tenant.seedAssignment(FakeAssignment("users", role, user, null, true, null))
        val manifest = binding("users", ManagementManifest.RoleBinding.at("concierge", "s1"))

        assertEquals(listOf(ManagementPlan.Change.CREATE, ManagementPlan.Change.REMOVE), bindingChanges(manifest))
        val report = client.management().manifest().apply(manifest)
        assertTrue(report.isComplete, "${report.failure}")
        assertEquals(listOf(tenant.resources.single().id), tenant.assignments.map { it.resourceId })
    }

    @Test
    fun `an older server's conflict stops the move with the old assignment in place`() = runBlocking {
        val a = tenant.seedResource("site-1")
        tenant.seedResource("site-2")
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        tenant.seedAssignment(FakeAssignment("users", role, user, a, true, null))
        tenant.oneScopePerRole = true
        val manifest = binding("users", ManagementManifest.RoleBinding.at("concierge", "s2"))

        val at = mark()
        val report = client.management().manifest().apply(manifest)

        assertTrue(report.failure!!.outcome.message!!.contains("AXIAM 1.8.0 or later"), report.failure!!.outcome.message!!)
        assertEquals(listOf("POST"), bindingWrites(at).map { it.method }, "no unassign")
        assertEquals(listOf(a), tenant.assignments.map { it.resourceId })
    }

    // S2-R6: AXIAM 1.8.0 answers 404 for a role the subject does not hold on that scope. For
    // apply that is "already removed": the step is done and the run goes on.

    @Test
    fun `a 404 on a remove counts as removed and the run goes on`() = runBlocking {
        for (kind in kinds) {
            resetTenant()
            val a = tenant.seedResource("site-1")
            val b = tenant.seedResource("site-2")
            val role = tenant.seedRole("Concierge")
            val subject = seedSubject(kind)
            for (resource in listOf(a, b, null)) {
                tenant.seedAssignment(FakeAssignment(kind, role, subject, resource, true, null))
            }
            tenant.unassignGone = true

            val at = mark()
            val report = client.management().manifest()
                .apply(binding(kind, ManagementManifest.RoleBinding.at("concierge", "s2")))

            assertTrue(report.isComplete, "$kind ${report.failure}")
            assertEquals(listOf("DELETE", "DELETE"), bindingWrites(at).map { it.method }, kind)
            tenant.unassignGone = false
        }
    }

    @Test
    fun `a 404 on the unassign of a changed inherit goes on to assign`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        tenant.seedAssignment(FakeAssignment("users", role, tenant.seedUser("ann"), site, true, null))
        tenant.unassignGone = true

        val at = mark()
        val report = client.management().manifest()
            .apply(binding("users", ManagementManifest.RoleBinding.atOnly("concierge", "s1")))

        assertTrue(report.isComplete, "${report.failure}")
        assertEquals(listOf("DELETE", "POST"), bindingWrites(at).map { it.method })
    }

    @Test
    fun `a failed assign after a 404 restores nothing`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        tenant.seedAssignment(FakeAssignment("users", role, tenant.seedUser("ann"), site, true, null))
        tenant.unassignGone = true
        tenant.refuseAssigns = 1

        val at = mark()
        val outcome = client.management().manifest()
            .apply(binding("users", ManagementManifest.RoleBinding.atOnly("concierge", "s1"))).failure!!.outcome

        assertEquals(ApplyReport.Status.FAILED, outcome.status)
        assertEquals(listOf("DELETE", "POST"), bindingWrites(at).map { it.method }, "nothing was removed")
        assertTrue(
            outcome.message!!.endsWith("the previous assignment was already gone; the subject holds no such binding"),
            outcome.message,
        )
    }

    @Test
    fun `a 404 that is not the server's own fails the step`() = runBlocking {
        for (body in listOf("", "<html>default backend - 404</html>", """{"error":"no_route"}""", """["not_found"]""")) {
            // A remove, then the unassign of a changed inherit.
            for ((desired, inherited) in listOf("s2" to false, "s1" to true)) {
                resetTenant()
                val a = tenant.seedResource("site-1")
                val b = tenant.seedResource("site-2")
                val role = tenant.seedRole("Concierge")
                val user = tenant.seedUser("ann")
                tenant.seedAssignment(FakeAssignment("users", role, user, a, true, null))
                if (!inherited) tenant.seedAssignment(FakeAssignment("users", role, user, b, true, null))
                tenant.unassignGone = true
                tenant.goneBody = body
                val wanted = if (inherited) {
                    ManagementManifest.RoleBinding.atOnly("concierge", desired)
                } else {
                    ManagementManifest.RoleBinding.at("concierge", desired)
                }

                val at = mark()
                val report = client.management().manifest().apply(binding("users", wanted))

                assertEquals(ApplyReport.Status.FAILED, report.failure?.outcome?.status, "$desired '$body'")
                assertEquals(listOf("DELETE"), bindingWrites(at).map { it.method }, "$desired '$body'")
            }
        }
        tenant.goneBody = OWN_404
        tenant.unassignGone = false
    }

    @Test
    fun `a direct unassign still reports a 404`() = runBlocking {
        tenant.unassignGone = true
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")

        val thrown = runCatching { client.management().roles().unassignFromUser(role, user, null) }

        assertTrue(thrown.exceptionOrNull() is io.axiam.sdk.errors.NotFoundError, "$thrown")
    }

    @Test
    fun `one role bound twice on one scope is refused with no wire call`() = runBlocking {
        val before = mark()
        for ((place, bindings) in listOf(
            "resource 's1'" to listOf(
                ManagementManifest.RoleBinding.at("concierge", "s1"),
                ManagementManifest.RoleBinding.atOnly("concierge", "s1"),
            ),
            "tenant-wide" to List(2) { ManagementManifest.RoleBinding.of("concierge") },
        )) {
            for (kind in kinds) {
                val error = assertThrows(io.axiam.sdk.errors.ValidationError::class.java) {
                    runBlocking { client.management().manifest().plan(binding(kind, *bindings.toTypedArray())) }
                }
                assertTrue(error.message!!.contains("'concierge' "), error.message)
                assertTrue(error.message!!.contains(place), error.message)
            }
        }
        assertEquals(before, mark(), "zero wire calls")
    }

    @Test
    fun `a global role bound here only is refused client side`() = runBlocking {
        val before = mark()
        val manifest = ManagementManifest(
            resources = listOf(ManagementManifest.ResourceSpec("s1", "site-1", "site")),
            roles = listOf(ManagementManifest.RoleSpec("admin", "Admin", "Everything", global = true)),
            groups = listOf(
                ManagementManifest.GroupSpec(
                    "g", "G", "G",
                    roles = listOf(ManagementManifest.RoleBinding.atOnly("admin", "s1")),
                ),
            ),
        )
        assertThrows(io.axiam.sdk.errors.NetworkError::class.java) {
            runBlocking { client.management().manifest().plan(manifest) }
        }
        assertEquals(before, mark())
    }

    @Test
    fun `a plain binding over a scoped assignment is a create and a remove`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        val user = tenant.seedUser("ann")
        tenant.seedAssignment(FakeAssignment("users", role, user, site, true, null))

        assertEquals(
            listOf(ManagementPlan.Change.CREATE, ManagementPlan.Change.REMOVE),
            bindingChanges(binding("users", ManagementManifest.RoleBinding.of("concierge"))),
        )
    }

    // -------------------------------------------------------------------
    // §27.6.1 item 3 and §27.5 rule 5 — service accounts
    // -------------------------------------------------------------------

    @Test
    fun `a created service accounts secret survives a later failure and is never rotated`() = runBlocking {
        val site = tenant.seedResource("site-1")
        tenant.refuseAssignAt = site
        val manifest = ManagementManifest(
            resources = listOf(ManagementManifest.ResourceSpec("s1", "site-1", "site")),
            roles = listOf(ManagementManifest.RoleSpec("gate", "Gate", "Opens the gate")),
            serviceAccounts = listOf(
                ManagementManifest.ServiceAccountSpec(
                    "ctl", "gate-controller", description = "Opens the gate",
                    roles = listOf(ManagementManifest.RoleBinding.at("gate", "s1")),
                ),
            ),
        )

        val report = client.management().manifest().apply(manifest)

        assertFalse(report.isComplete, "the binding after the account failed")
        val (action, created) = report.createdServiceAccounts().first()
        assertEquals(ManagementPlan.Target.SERVICE_ACCOUNT, action.target)
        assertTrue(created.clientSecret.expose().startsWith("secret-of-"))
        val rendered = report.toString()
        assertFalse(rendered.contains("secret-of-"), "§7: the secret must never reach toString")
        val accountAt = report.steps.indexOfFirst { it.action.target == ManagementPlan.Target.SERVICE_ACCOUNT }
        val bindingAt = report.steps.indexOfFirst { it.action.target == ManagementPlan.Target.SERVICE_ACCOUNT_ROLE }
        assertTrue(accountAt < bindingAt, "§27.6 rule 5: the account before its binding")

        tenant.refuseAssignAt = null
        val report2 = client.management().manifest().apply(manifest)
        assertTrue(report2.isComplete, "${report2.failure}")
        val account = report2.steps.first { it.action.target == ManagementPlan.Target.SERVICE_ACCOUNT }
        assertEquals(ApplyReport.Status.UNCHANGED, account.outcome.status)
        assertTrue(report2.createdServiceAccounts().none())
        assertTrue(seen.none { it.path?.endsWith("/rotate-secret") == true }, "apply never rotates a secret")
        assertTrue(client.management().manifest().plan(manifest).isConverged)
    }

    @Test
    fun `an ambiguous service account name fails plan before any write`() = runBlocking {
        tenant.seedServiceAccount("gate-controller")
        tenant.seedServiceAccount("gate-controller")
        val manifest = ManagementManifest(
            serviceAccounts = listOf(ManagementManifest.ServiceAccountSpec("ctl", "gate-controller")),
        )

        val err = assertThrows(io.axiam.sdk.errors.NetworkError::class.java) {
            runBlocking { client.management().manifest().apply(manifest) }
        }
        assertTrue(err.message!!.contains("ambiguous"), err.message!!)
        assertTrue(writesSince(0).isEmpty(), "nothing written")
    }

    @Test
    fun `only a stated description is reconciled`() = runBlocking {
        tenant.seedServiceAccount("gate-controller")

        val silent = ManagementManifest(
            serviceAccounts = listOf(ManagementManifest.ServiceAccountSpec("ctl", "gate-controller")),
        )
        assertTrue(client.management().manifest().plan(silent).isConverged)

        val stated = ManagementManifest(
            serviceAccounts = listOf(
                ManagementManifest.ServiceAccountSpec("ctl", "gate-controller", description = "Opens the gate"),
            ),
        )
        client.management().manifest().apply(stated)
        val update = writesSince(0).first { it.method == "PUT" }
        assertEquals(listOf("description"), keys(body(update)))
        assertTrue(client.management().manifest().plan(stated).isConverged)
    }

    @Test
    fun `apply then plan converges with every addition`() = runBlocking {
        val manifest = ManagementManifest(
            resources = listOf(
                ManagementManifest.ResourceSpec("site", "site-1", "site", metadata = buildJsonObject { put("k", 1) }),
                ManagementManifest.ResourceSpec("flat", "flat-7", "apartment", parent = "site"),
            ),
            roles = listOf(
                ManagementManifest.RoleSpec("resident", "Resident", "Lives here"),
                ManagementManifest.RoleSpec("concierge", "Concierge", "Runs the site"),
            ),
            groups = listOf(
                ManagementManifest.GroupSpec("staff", "Staff", "Staff", roles = listOf(ManagementManifest.RoleBinding.of("concierge"))),
            ),
            users = listOf(
                ManagementManifest.UserSpec(
                    "ann", "ann", "ann@example.com",
                    initialPassword = Sensitive.of(UUID.randomUUID().toString()),
                    roles = listOf(ManagementManifest.RoleBinding.atOnly("resident", "flat")),
                ),
            ),
            serviceAccounts = listOf(
                ManagementManifest.ServiceAccountSpec(
                    "ctl", "gate-controller",
                    roles = listOf(ManagementManifest.RoleBinding.atOnly("concierge", "site")),
                ),
            ),
        )

        val report = client.management().manifest().apply(manifest)
        assertTrue(report.isComplete, "${report.failure}")
        val plan = client.management().manifest().plan(manifest)
        assertTrue(plan.isConverged, "apply then plan must converge (§27.6 rule 6)")
    }

    /** A guard that the fake itself enforces UNIQUE(subject, role, resource), so the tests above are not passing against a fake more permissive than the server. */
    @Test
    fun `the fake enforces one assignment per subject, role and resource`() = runBlocking {
        val role = tenant.seedRole("R")
        val user = tenant.seedUser("u")
        val url = server.url("/api/v1/roles/$role/users")
        val mediaType = "application/json; charset=utf-8".toMediaType()
        val okhttpClient = okhttp3.OkHttpClient()
        val statuses = (0 until 2).map {
            val req = okhttp3.Request.Builder().url(url)
                .post("""{"user_id":"$user"}""".toRequestBody(mediaType))
                .build()
            okhttpClient.newCall(req).execute().use { it.code }
        }
        assertEquals(listOf(204, 409), statuses)
    }

    @Test
    fun `a flipped inherit rebinds groups and service accounts too`() = runBlocking {
        val site = tenant.seedResource("site-1")
        val role = tenant.seedRole("Concierge")
        val sa = tenant.seedServiceAccount("gate-controller")
        val group = tenant.seedGroup("Staff")
        for ((kind, subject) in listOf("groups" to group, "service-accounts" to sa)) {
            tenant.seedAssignment(FakeAssignment(kind, role, subject, site, true, null))
        }
        val manifest = ManagementManifest(
            resources = listOf(ManagementManifest.ResourceSpec("site", "site-1", "site")),
            roles = listOf(ManagementManifest.RoleSpec("concierge", "Concierge", "Concierge")),
            groups = listOf(
                ManagementManifest.GroupSpec(
                    "staff", "Staff", "Staff",
                    roles = listOf(ManagementManifest.RoleBinding.atOnly("concierge", "site")),
                ),
            ),
            serviceAccounts = listOf(
                ManagementManifest.ServiceAccountSpec(
                    "gate", "gate-controller",
                    roles = listOf(ManagementManifest.RoleBinding.atOnly("concierge", "site")),
                ),
            ),
        )

        val at = mark()
        val report = client.management().manifest().apply(manifest)
        assertTrue(report.isComplete, "${report.failure}")

        val deletes = writesSince(at).filter { it.method == "DELETE" }.map { it.requestUrl!!.encodedPath }
        assertEquals(
            listOf("/api/v1/roles/$role/groups/$group", "/api/v1/roles/$role/service-accounts/$sa"),
            deletes,
        )
        assertTrue(tenant.assignments.all { !it.inherit }, "both now stop at the resource")
        assertTrue(client.management().manifest().plan(manifest).isConverged)
    }
}
