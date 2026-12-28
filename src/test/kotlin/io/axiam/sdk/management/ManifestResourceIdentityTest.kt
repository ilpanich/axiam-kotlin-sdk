package io.axiam.sdk.management

import io.axiam.sdk.AxiamClient
import io.axiam.sdk.TestSupport
import io.axiam.sdk.errors.NetworkError
import kotlinx.coroutines.runBlocking
import okhttp3.mockwebserver.Dispatcher
import okhttp3.mockwebserver.MockResponse
import okhttp3.mockwebserver.MockWebServer
import okhttp3.mockwebserver.RecordedRequest
import org.junit.jupiter.api.AfterEach
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.BeforeEach
import org.junit.jupiter.api.Test
import java.util.concurrent.CopyOnWriteArrayList

/** CONTRACT.md §27.6 rule 2: a manifest resource is identified by its name within its parent. */
class ManifestResourceIdentityTest {

    private val parent = "aaaaaaaa-0000-0000-0000-000000000001"
    private val child = "aaaaaaaa-0000-0000-0000-000000000002"
    private val other = "aaaaaaaa-0000-0000-0000-000000000003"

    private val methods = CopyOnWriteArrayList<String>()

    @Volatile private var held: List<String> = emptyList()
    private lateinit var server: MockWebServer
    private lateinit var client: AxiamClient

    private fun resource(id: String, name: String, parentId: String?) =
        """{"id":"$id","tenant_id":"${TestSupport.TENANT_UUID}","name":"$name","resource_type":"folder",""" +
            (parentId?.let { """"parent_id":"$it",""" } ?: "") +
            """"metadata":{},"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-01T00:00:00Z"}"""

    private fun page(items: List<String>) = TestSupport.json(
        200, """{"items":[${items.joinToString(",")}],"total":${items.size},"offset":0,"limit":200}""",
    )

    @BeforeEach
    fun start() {
        server = MockWebServer()
        server.dispatcher = object : Dispatcher() {
            override fun dispatch(request: RecordedRequest): MockResponse {
                val path = request.requestUrl!!.encodedPath
                if (path == "/api/v1/auth/login") return TestSupport.loginOkResponse()
                methods += request.method!!
                return when {
                    path.endsWith("/scopes") -> page(emptyList())
                    path == "/api/v1/resources" -> page(held)
                    else -> page(emptyList())
                }
            }
        }
        server.start()
        client = TestSupport.clientFor(server)
        runBlocking { client.login("a@example.com", "pw") }
    }

    @AfterEach
    fun stop() {
        client.close()
        server.shutdown()
    }

    private fun manifest(vararg specs: ManagementManifest.ResourceSpec) =
        ManagementManifest(resources = specs.toList())

    private fun spec(key: String, name: String, parentKey: String? = null) =
        ManagementManifest.ResourceSpec(key, name, "folder", parentKey)

    private fun changes(manifest: ManagementManifest) =
        runBlocking { client.management().manifest().plan(manifest) }.actions.map { it.key to it.change }

    @Test
    fun `a name under another parent is not the resource meant`() {
        held = listOf(resource(parent, "projects", null), resource(child, "docs", parent))
        assertEquals(
            listOf("docs" to ManagementPlan.Change.CREATE),
            changes(manifest(spec("docs", "docs"))),
        )
        held = listOf(resource(parent, "projects", null), resource(child, "docs", null))
        assertEquals(
            listOf("p" to ManagementPlan.Change.NO_CHANGE, "docs" to ManagementPlan.Change.CREATE),
            changes(manifest(spec("p", "projects"), spec("docs", "docs", "p"))),
        )
    }

    @Test
    fun `a child of a resource that does not exist yet is a create`() {
        held = listOf(resource(child, "docs", null))
        assertEquals(
            listOf("p" to ManagementPlan.Change.CREATE, "docs" to ManagementPlan.Change.CREATE),
            changes(manifest(spec("p", "projects"), spec("docs", "docs", "p"))),
        )
    }

    @Test
    fun `two resources of one name under one parent are refused before any write`() {
        for ((parentId, wanted) in listOf(
            null to manifest(spec("docs", "docs")),
            parent to manifest(spec("p", "projects"), spec("docs", "docs", "p")),
        )) {
            held = listOfNotNull(
                parentId?.let { resource(parent, "projects", null) },
                resource(child, "docs", parentId),
                resource(other, "docs", parentId),
            )
            methods.clear()
            val planned = assertThrows(NetworkError::class.java) {
                runBlocking { client.management().manifest().plan(wanted) }
            }
            assertTrue(planned.message!!.contains("docs"), planned.message)
            assertThrows(NetworkError::class.java) {
                runBlocking { client.management().manifest().apply(wanted) }
            }
            assertTrue(methods.all { it == "GET" }, "$methods")
        }
    }
}
