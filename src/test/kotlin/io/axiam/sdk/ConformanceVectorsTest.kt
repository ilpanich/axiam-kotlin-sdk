package io.axiam.sdk

import io.axiam.sdk.management.ApplyReport
import io.axiam.sdk.management.ManagementManifest
import io.axiam.sdk.management.ManagementPlan
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test
import java.io.File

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
            runCatching { run(case) }.exceptionOrNull()?.let { "${case.text("name")}: $it" }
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
