package io.axiam.sdk.management

import io.axiam.sdk.internal.OperationPin
import io.axiam.sdk.errors.ConflictError
import io.axiam.sdk.errors.FieldError
import io.axiam.sdk.errors.NetworkError
import io.axiam.sdk.errors.NotFoundError
import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.management.models.AddMemberRequest
import io.axiam.sdk.management.models.AssignRoleToGroupRequest
import io.axiam.sdk.management.models.AssignRoleToServiceAccountRequest
import io.axiam.sdk.management.models.AssignRoleToUserRequest
import io.axiam.sdk.management.models.CreateGroupRequest
import io.axiam.sdk.management.models.CreateNetworkReplyProfileRequest
import io.axiam.sdk.management.models.CreateNetworkSegmentRequest
import io.axiam.sdk.management.models.CreatePermissionRequest
import io.axiam.sdk.management.models.CreateResourceRequest
import io.axiam.sdk.management.models.CreateRoleRequest
import io.axiam.sdk.management.models.CreateScopeRequest
import io.axiam.sdk.management.models.CreateServiceAccountRequest
import io.axiam.sdk.management.models.CreateUserRequest
import io.axiam.sdk.management.models.Group
import io.axiam.sdk.management.models.GrantPermissionRequest
import io.axiam.sdk.management.models.NetworkPolicyResponse
import io.axiam.sdk.management.models.NetworkReplyProfile
import io.axiam.sdk.management.models.NetworkReplyProfileInput
import io.axiam.sdk.management.models.NetworkSegmentResponse
import io.axiam.sdk.management.models.Permission
import io.axiam.sdk.management.models.PermissionEffect
import io.axiam.sdk.management.models.ReplaceNetworkPolicyRequest
import io.axiam.sdk.management.models.RadiusServiceType
import io.axiam.sdk.management.models.RadiusTerminationAction
import io.axiam.sdk.management.models.ReplaceNetworkReplyProfileRequest
import io.axiam.sdk.management.models.ReplaceNetworkSegmentRequest
import io.axiam.sdk.management.models.ResolvedPermissionGrant
import io.axiam.sdk.management.models.Resource
import io.axiam.sdk.management.models.Role
import io.axiam.sdk.management.models.ServiceAccountResponse
import io.axiam.sdk.management.models.UpdateGroup
import io.axiam.sdk.management.models.UpdatePermissionRequest
import io.axiam.sdk.management.models.UpdateResourceRequest
import io.axiam.sdk.management.models.UpdateRole
import io.axiam.sdk.management.models.UpdateServiceAccount
import io.axiam.sdk.management.models.UpdateUserRequest
import io.axiam.sdk.management.models.UserResponse
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.isActive
import java.io.IOException
import java.util.concurrent.TimeoutException
import java.util.logging.Level
import java.util.logging.Logger
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID

/**
 * The CONTRACT.md §27.6 declarative layer: describe the tenant you want, then
 * reconcile toward it. §27.6.1 (contract 1.51) adds resource `metadata`,
 * resource-scoped role bindings with `inherit`, and service accounts; §27.6.2
 * (contract 1.62) adds the `network` namespace — the tenant's cap, segments and
 * reply profiles — whose writes are version-conditional and never retried.
 *
 * [apply] removes role assignments the manifest does not list for a role it names (§27.6.1), so
 * run [plan] first and read its `REMOVE` entries.
 *
 * Two operations, and the difference between them is the whole design.
 * [plan] issues reads and nothing else, so it can be run against production to
 * find out what an [apply] would do. [apply] performs the writes, stops at the
 * first failure, and does not roll back.
 *
 * A view over the management API, not a connection: constructing one performs
 * no I/O (§27.2 rule 1).
 */
class ManifestApi internal constructor(
    private val api: ManagementApi,
    /** How long a rebind waits for its restore. */
    private val restoreLimitMillis: Long,
    /** Held by the plan or apply of this client that is running (§27.6.1). */
    private val gate: Mutex,
) {

    /** What the server holds today for one role-side subject binding. */
    private data class ExistingBinding(
        val resourceId: UUID?,
        val inherit: Boolean,
        val tenantScope: List<UUID>?,
    )

    /** Which of the three subject kinds a binding step is about. */
    private enum class SubjectKind { GROUP, USER, SERVICE_ACCOUNT }

    /** Everything the reconciler read, in one snapshot. */
    private class Snapshot {
        var resources: List<Resource> = emptyList()
        var permissions: List<Permission> = emptyList()
        var roles: List<Role> = emptyList()
        var groups: List<Group> = emptyList()
        var users: List<UserResponse> = emptyList()
        var serviceAccounts: List<ServiceAccountResponse> = emptyList()
        val scopes = mutableMapOf<UUID, List<io.axiam.sdk.management.models.Scope>>()
        val roleGrants = mutableMapOf<UUID, List<ResolvedPermissionGrant>>()
        /** Role id to subject id to **every** assignment the listing returned for the pair. */
        val roleGroupBindings = mutableMapOf<UUID, Map<UUID, List<ExistingBinding>>>()
        val roleUserBindings = mutableMapOf<UUID, Map<UUID, List<ExistingBinding>>>()
        val roleServiceAccountBindings = mutableMapOf<UUID, Map<UUID, List<ExistingBinding>>>()
        val groupMembers = mutableMapOf<UUID, List<UUID>>()
        var networkPolicy: NetworkPolicyResponse? = null
        var networkSegments: List<NetworkSegmentResponse> = emptyList()
        var networkProfiles: List<NetworkReplyProfile> = emptyList()
    }

    /** Manifest keys resolved to the server identifiers they name. */
    private class Resolved {
        val resources = mutableMapOf<String, UUID>()
        val scopes = mutableMapOf<String, UUID>()
        val permissions = mutableMapOf<String, UUID>()
        val roles = mutableMapOf<String, UUID>()
        val groups = mutableMapOf<String, UUID>()
        val users = mutableMapOf<String, UUID>()
        val serviceAccounts = mutableMapOf<String, UUID>()

        /** §27.6.2 item 4: a segment's id, from the read or from the write that made it. */
        val networkSegmentIds = mutableMapOf<String, UUID>()

        /**
         * §27.6.2 item 4: a segment's `version` — the read's, replaced by the
         * response of this `apply`'s own write of the segment, because a profile's
         * `segment_version` must be the one the segment write moved it to.
         */
        val networkSegmentVersions = mutableMapOf<String, Long>()
    }

    /** What a step will actually do, kept separate from how it is described. */
    private enum class Kind {
        NOOP,
        CREATE_RESOURCE, UPDATE_RESOURCE, CREATE_SCOPE,
        CREATE_PERMISSION, UPDATE_PERMISSION,
        CREATE_ROLE, UPDATE_ROLE, GRANT_PERMISSION, UPDATE_GRANT,
        CREATE_GROUP, UPDATE_GROUP, BIND_GROUP_ROLE,
        CREATE_USER, UPDATE_USER, BIND_USER_ROLE, ADD_GROUP_MEMBER,
        CREATE_SERVICE_ACCOUNT, UPDATE_SERVICE_ACCOUNT, BIND_SERVICE_ACCOUNT_ROLE,
        UPDATE_NETWORK_POLICY,
        CREATE_NETWORK_SEGMENT, UPDATE_NETWORK_SEGMENT,
        CREATE_NETWORK_PROFILE, UPDATE_NETWORK_PROFILE,
    }

    /** One executable step, carrying manifest keys rather than identifiers. */
    private data class Step(
        val action: ManagementPlan.PlannedAction,
        val kind: Kind,
        val key: String,
        val spec: Any? = null,
        val related: String? = null,
    )

    /**
     * The payload of a `BIND_*_ROLE` step: one assignment, keyed by (subject, role, resource).
     * The step's `Change` says what to do with it.
     *
     * @property resourceKey the scope of a `Create` or `Update`; `null` is tenant-wide
     * @property existing the assignment an `Update` replaces or a `Remove` takes away
     * @property tenantScope what the assignment being made carries
     * @property label the role and resource, for a failure message
     * @property holdsRole whether the subject already held the role when a `Create` was planned
     */
    private data class BindingOp(
        val subjectKey: String,
        val label: String,
        val resourceKey: String? = null,
        val inherit: Boolean = true,
        val existing: ExistingBinding? = null,
        val tenantScope: List<UUID>? = null,
        val holdsRole: Boolean = false,
    )

    /** The payload of an `UPDATE_GRANT` step: what is stated, and the grant as read. */
    private data class GrantOp(val spec: ManagementManifest.GrantSpec, val held: ResolvedPermissionGrant)

    /** The payload of a segment step: the spec, and the read an `Update` replaces. */
    private data class SegmentOp(
        val spec: ManagementManifest.NetworkSegmentSpec,
        val read: NetworkSegmentResponse?,
    )

    /** The payload of a profile step: the spec, and the read an `Update` replaces. */
    private data class ProfileOp(
        val spec: ManagementManifest.NetworkProfileSpec,
        val segmentKey: String,
        val read: NetworkReplyProfile?,
    )

    /** The payload of the policy step: the cap stated, and the policy as read. */
    private data class PolicyOp(
        val spec: ManagementManifest.NetworkPolicySpec,
        val read: NetworkPolicyResponse,
    )

    /**
     * The payload of an `UPDATE_RESOURCE` step: which field(s) actually
     * drifted, tracked separately so the request sent is truly sparse — a
     * resource whose `metadata` alone drifted must not also carry
     * `resource_type`, or a byte-for-byte-unchanged type would be resent on
     * every metadata edit for no reason (§27.6.1 item 1).
     */
    private data class ResourceUpdateOp(
        val spec: ManagementManifest.ResourceSpec,
        val resourceTypeDrifted: Boolean,
        val metadataDrifted: Boolean,
    )

    /**
     * Reports what reconciling [manifest] would change, writing nothing.
     *
     * Every request this issues is a read (§27.6 rule 1), and the plan is
     * stable: running it twice against an unchanged tenant produces the same
     * actions in the same order.
     *
     * @param manifest the tenant description to compare against
     * One `plan` or `apply` of a client runs at a time (§27.6.1): a second one waits, and the
     * wait can be cancelled. A run that read while another was inside a rebind would see the gap.
     *
     * @return the plan, including the steps that would change nothing
     * @throws ValidationError if the manifest is unreconcilable, including an
     *   ambiguous service-account name (§27.6.1 item 3)
     */
    suspend fun plan(manifest: ManagementManifest): ManagementPlan =
        // §9 rule 8: the whole operation belongs to the session that started it.
        OperationPin.pinned { gate.withLock { planPinned(manifest) } }

    private suspend fun planPinned(manifest: ManagementManifest): ManagementPlan {
        ManifestValidation.validate(manifest)
        val steps = derive(manifest, read(manifest), Resolved())
        return ManagementPlan(steps.map { it.action })
    }

    /**
     * Reconciles the tenant toward [manifest].
     *
     * Stops at the first failure and does **not** roll back (§27.6 rule 7):
     * everything before the failure stands, and everything after it is reported
     * as [ApplyReport.Status.NOT_ATTEMPTED]. An automatic rollback would be a
     * second unreviewed batch of writes issued at exactly the moment the tenant
     * is in a state nobody has looked at.
     *
     * @param manifest the tenant description to converge on
     * @return what every step did
     * @throws ValidationError if the manifest is unreconcilable, or would create a
     *   user with no password
     */
    suspend fun apply(manifest: ManagementManifest): ApplyReport =
        OperationPin.pinned { gate.withLock { applyPinned(manifest) } }

    private suspend fun applyPinned(manifest: ManagementManifest): ApplyReport {
        ManifestValidation.validate(manifest)
        val resolved = Resolved()
        val steps = derive(manifest, read(manifest), resolved)
        requirePasswords(steps)
        return execute(steps, resolved)
    }

    /** The page size a plan's reads use; large enough that most tenants take one round. */
    private val planPage = PageRequest.of(200)

    private suspend fun read(manifest: ManagementManifest): Snapshot {
        val snapshot = Snapshot()
        snapshot.resources = api.resources().listAll(planPage)
        snapshot.permissions = api.permissions().listAll(planPage)
        snapshot.roles = api.roles().listAll(planPage)
        snapshot.groups = api.groups().listAll(planPage)
        snapshot.users = api.users().listAll(planPage)
        // §27.6.1 item 3, matching the reference: read only when the manifest
        // actually names a service account. A manifest with none makes no new
        // request beyond what §27.6 already reads for resources/permissions/
        // roles/groups/users.
        if (manifest.serviceAccounts.isNotEmpty()) {
            snapshot.serviceAccounts = api.serviceAccounts().listAll(planPage)
        }

        // Only the resources, roles and groups the manifest could match: a
        // tenant with a thousand resources should not cost a thousand scope
        // reads to plan five.
        val wantedResources = manifest.resources.map { it.name }.toSet()
        for (resource in snapshot.resources) {
            if (resource.name in wantedResources) {
                snapshot.scopes[resource.id] = api.scopes().list(resource.id)
            }
        }
        val wantedRoles = manifest.roles.map { it.name }.toSet()
        for (role in snapshot.roles) {
            if (role.name !in wantedRoles) continue
            snapshot.roleGrants[role.id] = api.roles().listPermissions(role.id)
            snapshot.roleUserBindings[role.id] = api.roles().listUsers(role.id).groupBy(
                { it.user.id },
                { ExistingBinding(it.resourceId, it.inherit, it.tenantScope) },
            )
            snapshot.roleGroupBindings[role.id] = api.roles().listGroups(role.id).groupBy(
                { it.group.id },
                { ExistingBinding(it.resourceId, it.inherit, it.tenantScope) },
            )
            // Only when the manifest actually names a service account —
            // matching the top-level list read's own guard above, and for
            // the same reason: a manifest with none makes no new request.
            if (manifest.serviceAccounts.isNotEmpty()) {
                snapshot.roleServiceAccountBindings[role.id] = api.roles().listServiceAccounts(role.id).groupBy(
                    { it.serviceAccount.id },
                    { ExistingBinding(it.resourceId, it.inherit, it.tenantScope) },
                )
            }
        }
        val wantedGroups = manifest.groups.map { it.name }.toSet()
        for (group in snapshot.groups) {
            if (group.name in wantedGroups) {
                snapshot.groupMembers[group.id] =
                    api.groups().listMembersAll(group.id, planPage).map { it.id }
            }
        }
        readNetwork(manifest, snapshot)
        return snapshot
    }

    /**
     * §27.6.2 item 3: `get_policy`, `list_segments` and `list_profiles`, each
     * walked to exhaustion, and only for what the manifest states — a manifest
     * with no `network` section makes no new request, so it plans exactly as it
     * did before contract 1.62. GETs only (§27.6 rule 1).
     */
    private suspend fun readNetwork(manifest: ManagementManifest, snapshot: Snapshot) {
        val network = manifest.network
        if (network.isEmpty) return
        if (network.policy != null) snapshot.networkPolicy = api.network().getPolicy()
        if (network.segments.isNotEmpty()) {
            snapshot.networkSegments = api.network().listSegmentsAll(null, planPage)
        }
        if (network.profiles.isNotEmpty()) {
            snapshot.networkProfiles = api.network().listProfilesAll(planPage)
        }
    }

    private fun derive(
        manifest: ManagementManifest,
        snap: Snapshot,
        res: Resolved,
    ): List<Step> {
        val out = mutableListOf<Step>()
        val specs = manifest.resources.associateBy { it.key }

        for (key in ManifestValidation.topologicalOrder(manifest)) {
            val spec = specs.getValue(key)
            val parentPending = spec.parent != null && spec.parent !in res.resources
            val parentId = spec.parent?.let { res.resources[it] }
            // A child whose parent is itself pending cannot already exist, so
            // matching it against a root of the same name would be wrong.
            val matches = if (parentPending) emptyList() else snap.resources.filter {
                it.name == spec.name && it.parentId == parentId
            }
            if (matches.size > 1) {
                // §27.6 rule 2: the identity is the name within the parent; picking one of two
                // would change, or bind a role on, a resource the manifest may not mean.
                throw NetworkError(
                    "manifest resource '$key' matches ${matches.size} resources named '${spec.name}' " +
                        "under the same parent: ${matches.map { it.id.toString() }.sorted()}; " +
                        "rename or remove all but one",
                )
            }
            val existing = matches.firstOrNull()
            val summary = "resource '${spec.name}' (${spec.resourceType})"
            if (existing != null) {
                res.resources[key] = existing.id
                // §27.6.1 item 1: drift is JSON equality of the WHOLE object,
                // never a merge; an UNSTATED metadata (null) is silent no
                // matter what the server holds.
                val metadataDrifted = spec.metadata != null && spec.metadata != existing.metadata
                val resourceTypeDrifted = existing.resourceType != spec.resourceType
                val drifted = resourceTypeDrifted || metadataDrifted
                out += step(
                    if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.RESOURCE, key, summary,
                    if (drifted) Kind.UPDATE_RESOURCE else Kind.NOOP,
                    if (drifted) ResourceUpdateOp(spec, resourceTypeDrifted, metadataDrifted) else spec,
                )
            } else {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.RESOURCE, key, summary,
                    Kind.CREATE_RESOURCE, spec,
                )
            }
        }

        for (spec in manifest.resources) {
            val resourceId = res.resources[spec.key]
            val current = resourceId?.let { snap.scopes[it] }.orEmpty()
            for (scope in spec.scopes) {
                val summary = "scope '${scope.name}' under resource '${spec.name}'"
                val found = current.firstOrNull { it.name == scope.name }
                if (found != null) {
                    res.scopes[scope.key] = found.id
                    out += step(
                        ManagementPlan.Change.NO_CHANGE, ManagementPlan.Target.SCOPE, scope.key,
                        summary, Kind.NOOP, scope, spec.key,
                    )
                } else {
                    out += step(
                        ManagementPlan.Change.CREATE, ManagementPlan.Target.SCOPE, scope.key,
                        summary, Kind.CREATE_SCOPE, scope, spec.key,
                    )
                }
            }
        }

        for (spec in manifest.permissions) {
            val summary = "permission '${spec.action}'"
            val found = snap.permissions.firstOrNull { it.action == spec.action }
            if (found != null) {
                res.permissions[spec.key] = found.id
                val drifted = found.description != spec.description
                out += step(
                    if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.PERMISSION, spec.key, summary,
                    if (drifted) Kind.UPDATE_PERMISSION else Kind.NOOP, spec,
                )
            } else {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.PERMISSION, spec.key,
                    summary, Kind.CREATE_PERMISSION, spec,
                )
            }
        }

        for (spec in manifest.roles) {
            val summary = "role '${spec.name}'"
            val found = snap.roles.firstOrNull { it.name == spec.name }
            if (found != null) {
                res.roles[spec.key] = found.id
                val drifted = found.description != spec.description || found.isGlobal != spec.global
                out += step(
                    if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.ROLE, spec.key, summary,
                    if (drifted) Kind.UPDATE_ROLE else Kind.NOOP, spec,
                )
            } else {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.ROLE, spec.key, summary,
                    Kind.CREATE_ROLE, spec,
                )
            }
        }

        for (role in manifest.roles) {
            val granted = res.roles[role.key]?.let { snap.roleGrants[it] }.orEmpty()
            for (grant in role.grants) {
                val summary = "grant '${grant.permission}' to role '${role.name}'"
                val permissionId = res.permissions[grant.permission]
                val held = granted.firstOrNull { it.permission.id == permissionId }
                val drift = held?.let { grantDrift(grant, it, res) }.orEmpty()
                out += when {
                    held == null -> step(
                        ManagementPlan.Change.CREATE, ManagementPlan.Target.ROLE_GRANT, role.key, summary,
                        Kind.GRANT_PERMISSION, grant, role.key,
                    )
                    drift.isEmpty() -> step(
                        ManagementPlan.Change.NO_CHANGE, ManagementPlan.Target.ROLE_GRANT, role.key, summary,
                        Kind.NOOP, grant, role.key,
                    )
                    else -> step(
                        ManagementPlan.Change.UPDATE, ManagementPlan.Target.ROLE_GRANT, role.key,
                        "$summary: ${drift.joinToString("; ")}", Kind.UPDATE_GRANT, GrantOp(grant, held), role.key,
                    )
                }
            }
        }

        for (spec in manifest.groups) {
            val summary = "group '${spec.name}'"
            val found = snap.groups.firstOrNull { it.name == spec.name }
            if (found != null) {
                res.groups[spec.key] = found.id
                val drifted = found.description != spec.description
                out += step(
                    if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.GROUP, spec.key, summary,
                    if (drifted) Kind.UPDATE_GROUP else Kind.NOOP, spec,
                )
            } else {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.GROUP, spec.key, summary,
                    Kind.CREATE_GROUP, spec,
                )
            }
        }

        for (group in manifest.groups) {
            bindingSteps(
                out, SubjectKind.GROUP, group.key, group.roles,
                subjectId = res.groups[group.key], subjectName = group.name,
                res = res, heldBy = snap.roleGroupBindings,
                target = ManagementPlan.Target.GROUP_ROLE,
            )
        }

        for (spec in manifest.users) {
            val summary = "user '${spec.username}'"
            val found = snap.users.firstOrNull { it.username == spec.username }
            if (found != null) {
                res.users[spec.key] = found.id
                val drifted = found.email != spec.email
                out += step(
                    if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.USER, spec.key, summary,
                    if (drifted) Kind.UPDATE_USER else Kind.NOOP, spec,
                )
            } else {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.USER, spec.key, summary,
                    Kind.CREATE_USER, spec,
                )
            }
        }

        for (user in manifest.users) {
            bindingSteps(
                out, SubjectKind.USER, user.key, user.roles,
                subjectId = res.users[user.key], subjectName = user.username,
                res = res, heldBy = snap.roleUserBindings,
                target = ManagementPlan.Target.USER_ROLE,
            )
        }

        for (user in manifest.users) {
            for (groupKey in user.groups) {
                val summary = "user '${user.username}' in group '$groupKey'"
                val groupId = res.groups[groupKey]
                val userId = res.users[user.key]
                val already = groupId != null && userId != null &&
                    userId in snap.groupMembers[groupId].orEmpty()
                out += step(
                    if (already) ManagementPlan.Change.NO_CHANGE else ManagementPlan.Change.CREATE,
                    ManagementPlan.Target.GROUP_MEMBER, user.key, summary,
                    if (already) Kind.NOOP else Kind.ADD_GROUP_MEMBER, groupKey, user.key,
                )
            }
        }

        // §27.6 rule 5: service accounts and their bindings come next.
        deriveServiceAccounts(out, manifest, snap, res)

        // §27.6 rule 5 (contract 1.62): the `network` namespace is appended last, so
        // that a manifest without one plans exactly as it did before 1.62.
        deriveNetwork(out, manifest, snap, res)

        return out
    }

    /**
     * §27.6.1 item 5: how [held] differs from what [grant] states. An omitted effect is silent, and
     * so is an empty scope list, which [ManagementManifest.GrantSpec] cannot tell from an omitted one.
     */
    private fun grantDrift(
        grant: ManagementManifest.GrantSpec,
        held: ResolvedPermissionGrant,
        res: Resolved,
    ): List<String> = buildList {
        grant.effect?.let { stated ->
            if (effectOf(stated) != held.effect) {
                add("effect ${held.effect.wire} -> $stated")
            }
        }
        // A scope that is still to be created resolves to no id, and so differs.
        if (grant.scopes.isNotEmpty() && grant.scopes.map { res.scopes[it] }.toSet() != held.scopeIds.toSet()) {
            add("scopes ${held.scopeIds} -> ${grant.scopes}")
        }
    }

    private fun effectOf(stated: String): PermissionEffect =
        if (stated == "deny") PermissionEffect.DENY else PermissionEffect.ALLOW

    /**
     * Revoke, then grant (§27.6.1 item 5). Both requests are sent where the caller's cancellation
     * does not reach: a role left between them may have lost a `deny`.
     */
    private suspend fun regrant(s: Step, res: Resolved): ApplyReport.StepOutcome {
        val op = s.spec as GrantOp
        val roleId = res.roles.getValue(s.related!!)
        val permissionId = res.permissions.getValue(op.spec.permission)
        // An effect this SDK does not know cannot be carried over, and is found out before the revoke.
        if (op.spec.effect == null && op.held.effect == PermissionEffect.UNKNOWN) {
            return ApplyReport.StepOutcome(
                ApplyReport.Status.FAILED,
                "the held grant has an effect this SDK does not know; state the effect -- the held grant remains",
            )
        }
        currentCoroutineContext().ensureActive()
        val refusal = uncancelled { api.roles().revokePermission(roleId, permissionId) }
        if (refusal != null && (refusal as? NotFoundError)?.error != "not_found") {
            currentCoroutineContext().ensureActive()
            val unknown = outcomeUnknown(refusal)
            return ApplyReport.StepOutcome(
                ApplyReport.Status.FAILED,
                "${refusal.message} -- " +
                    if (unknown) "the held grant may or may not remain" else "the held grant remains",
                reasonCode = (refusal as? ConflictError)?.reasonCode,
            )
        }
        val scopeIds = if (op.spec.scopes.isEmpty()) op.held.scopeIds else op.spec.scopes.mapNotNull { res.scopes[it] }
        val error = uncancelled {
            api.roles().grantPermission(
                roleId,
                GrantPermissionRequest(
                    effect = op.spec.effect?.let(::effectOf) ?: op.held.effect,
                    permissionId = permissionId,
                    scopeIds = scopeIds.ifEmpty { null },
                ),
            )
        }
        if (error != null) {
            LOG.log(
                Level.SEVERE,
                "axiam_sdk.manifest: a changed grant was revoked and not granted again: " +
                    "role $roleId, permission $permissionId",
            )
        }
        currentCoroutineContext().ensureActive()
        if (error == null) return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
        return ApplyReport.StepOutcome(
            ApplyReport.Status.FAILED,
            "${error.message} -- the role holds neither the old nor the new grant of this permission",
            reasonCode = (error as? ConflictError)?.reasonCode,
        ).also { it.roleHoldsNeither = true }
    }

    /**
     * §27.6.2: the policy, then the segments, then the profiles — and the
     * profiles in the segments' order, so that `plan` is stable (rule 8).
     *
     * Every stated member is compared with the value **as the read returns it**
     * (item 3): for a profile that is the effective, clamped one, so a stated
     * `session_timeout_secs` above the cap is an `Update` here and the server's
     * refusal at `apply`; no hidden or stored value is compared. A segment's
     * `kind`, `site` and `name` are the key and never drift (§36.3 rule 4).
     */
    private fun deriveNetwork(
        out: MutableList<Step>,
        manifest: ManagementManifest,
        snap: Snapshot,
        res: Resolved,
    ) {
        val network = manifest.network

        network.policy?.let { spec ->
            val read = snap.networkPolicy ?: error("the policy was not read")
            val drifted = spec.sessionTimeoutMaxSecs != read.sessionTimeoutMaxSecs
            out += step(
                if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                ManagementPlan.Target.NETWORK_POLICY, NETWORK_POLICY_KEY,
                "network policy (Session-Timeout cap ${spec.sessionTimeoutMaxSecs}s)",
                if (drifted) Kind.UPDATE_NETWORK_POLICY else Kind.NOOP, PolicyOp(spec, read),
            )
        }

        for (spec in network.segments) {
            val summary = "network segment '${spec.site}/${spec.kind.wire}/${spec.name}'"
            val found = snap.networkSegments.firstOrNull {
                it.siteKey == spec.site && it.kind == spec.kind && it.name == spec.name
            }
            if (found == null) {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.NETWORK_SEGMENT, spec.key, summary,
                    Kind.CREATE_NETWORK_SEGMENT, SegmentOp(spec, null),
                )
                continue
            }
            res.networkSegmentIds[spec.key] = found.id
            res.networkSegmentVersions[spec.key] = found.version
            val drifted = found.vlanId != spec.vlanId ||
                !spec.rank.matches(found.rank) ||
                (spec.filterIds != null && spec.filterIds.toSet() != found.filterIds.toSet()) ||
                (spec.enabled != null && spec.enabled != found.enabled)
            out += step(
                if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                ManagementPlan.Target.NETWORK_SEGMENT, spec.key, summary,
                if (drifted) Kind.UPDATE_NETWORK_SEGMENT else Kind.NOOP, SegmentOp(spec, found),
            )
        }

        val bySegment = network.profiles.associateBy { it.segment }
        for (segment in network.segments) {
            val spec = bySegment[segment.key] ?: continue
            val summary = "network profile of segment '${segment.site}/${segment.kind.wire}/${segment.name}'"
            val segmentId = res.networkSegmentIds[segment.key]
            val found = segmentId?.let { id -> snap.networkProfiles.firstOrNull { it.segmentId == id } }
            if (found == null) {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.NETWORK_PROFILE, segment.key, summary,
                    Kind.CREATE_NETWORK_PROFILE, ProfileOp(spec, segment.key, null),
                )
                continue
            }
            val drifted = found.sessionTimeoutSecs != spec.sessionTimeoutSecs ||
                (spec.terminationAction != null && spec.terminationAction != found.terminationAction) ||
                !spec.idleTimeoutSecs.matches(found.idleTimeoutSecs) ||
                !spec.filterId.matches(found.filterId) ||
                !spec.serviceType.matches(found.serviceType)
            // §27.6.2 item 4 (contract 1.62 (ab), §34.6): an Update would carry the read's value for a
            // member the manifest does not state, and a value this SDK does not know is never sent.
            // Refused here, before any write, rather than half-way through an apply.
            if (drifted) {
                if (spec.terminationAction == null && found.terminationAction == RadiusTerminationAction.UNKNOWN) {
                    throw unknownCarried(summary, "termination_action", found.terminationActionRaw)
                }
                if (spec.serviceType === JsonNullable.Absent && found.serviceType == RadiusServiceType.UNKNOWN) {
                    throw unknownCarried(summary, "service_type", found.serviceTypeRaw)
                }
            }
            out += step(
                if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                ManagementPlan.Target.NETWORK_PROFILE, segment.key, summary,
                if (drifted) Kind.UPDATE_NETWORK_PROFILE else Kind.NOOP, ProfileOp(spec, segment.key, found),
            )
        }
    }

    /**
     * The local refusal of §27.6.2 item 4: a [ValidationError] (as 1.1.0's apply-time refusal
     * was; still a [NetworkError] by subtype, §27.4 rule 7) naming the member in its
     * [FieldError]. The value is quoted where the decoded type kept it ([raw], C163-10, contract
     * 1.64); an SDK that did not keep it says the value is unknown.
     */
    private fun unknownCarried(summary: String, member: String, raw: String?): ValidationError {
        val value = if (raw != null) {
            // JSON-escaped and quoted: the text is the server's, and a quote or a newline in it
            // must not reach the message or the log verbatim (C164-21).
            "$member " + kotlinx.serialization.json.JsonPrimitive(raw.take(MAX_QUOTED_VALUE))
        } else "a $member (the value is unknown)"
        val msg = "$summary: the server returned $value this SDK does not know, the manifest does not " +
            "state $member, and the profile would be updated; an unknown value is never sent " +
            "(§34.2 P12.2). Nothing was sent: state $member in the manifest (§27.6.2 item 4)."
        return ValidationError(msg, listOf(FieldError(member, msg)))
    }

    /**
     * Whether a stated optional member agrees with the read: unstated
     * ([JsonNullable.Absent]) is silent and always agrees; "none"
     * ([JsonNullable.Null]) agrees with a read that has none.
     */
    private fun <T> JsonNullable<T>.matches(read: T?): Boolean =
        this === JsonNullable.Absent ||
            (this === JsonNullable.Null && read == null) ||
            (this is JsonNullable.Value && value == read)

    /** The member's value in a body built from [read]: stated, none, or carried from the read. */
    private fun <T> JsonNullable<T>.orRead(read: T?): T? = when (this) {
        JsonNullable.Absent -> read
        JsonNullable.Null -> null
        is JsonNullable.Value -> value
    }

    /**
     * §27.6.1 item 3. Reconciled by NAME: the server does not keep it unique
     * (only `client_id` is indexed), so a manifest naming a name that matches
     * more than one existing account is refused here — before any write —
     * rather than picking one arbitrarily.
     */
    private fun deriveServiceAccounts(
        out: MutableList<Step>,
        manifest: ManagementManifest,
        snap: Snapshot,
        res: Resolved,
    ) {
        for (spec in manifest.serviceAccounts) {
            val summary = "service account '${spec.name}'"
            val matches = snap.serviceAccounts.filter { it.name == spec.name }
            if (matches.size > 1) {
                throw ValidationError(
                    "manifest names service account '${spec.name}' (key '${spec.key}'), which is " +
                        "ambiguous: ${matches.size} existing accounts share that name, and the " +
                        "server does not keep names unique (only client_id is indexed). Nothing " +
                        "was sent (§27.6 rule 1) — rename the account or disambiguate by hand.",
                )
            }
            val found = matches.firstOrNull()
            if (found != null) {
                res.serviceAccounts[spec.key] = found.id
                // §27.6.1 item 3: description is the ONLY field an Update
                // reconciles. name is the reconciliation key and status is
                // left alone (apply never suspends/reactivates an account).
                val drifted = spec.description != null && spec.description != found.description
                out += step(
                    if (drifted) ManagementPlan.Change.UPDATE else ManagementPlan.Change.NO_CHANGE,
                    ManagementPlan.Target.SERVICE_ACCOUNT, spec.key, summary,
                    if (drifted) Kind.UPDATE_SERVICE_ACCOUNT else Kind.NOOP, spec,
                )
            } else {
                out += step(
                    ManagementPlan.Change.CREATE, ManagementPlan.Target.SERVICE_ACCOUNT, spec.key,
                    summary, Kind.CREATE_SERVICE_ACCOUNT, spec,
                )
            }
        }

        for (sa in manifest.serviceAccounts) {
            bindingSteps(
                out, SubjectKind.SERVICE_ACCOUNT, sa.key, sa.roles,
                subjectId = res.serviceAccounts[sa.key], subjectName = sa.name,
                res = res,
                heldBy = snap.roleServiceAccountBindings,
                target = ManagementPlan.Target.SERVICE_ACCOUNT_ROLE,
            )
        }
    }

    /**
     * Shared role-binding reconciliation for groups, users and service accounts alike
     * (§27.6.1, contract 1.75). The key is (subject, role, resource): for each role the
     * subject's `roles` names, the scopes listed are the complete list, compared with **all**
     * of the subject's direct assignments of that role. Within one role the creates come first,
     * then the updates, then the removes, so a moved role is assigned at its new place before it
     * is unassigned from the old one.
     */
    private fun bindingSteps(
        out: MutableList<Step>,
        kind: SubjectKind,
        subjectKey: String,
        roleBindings: List<ManagementManifest.RoleBinding>,
        subjectId: UUID?,
        subjectName: String,
        res: Resolved,
        heldBy: Map<UUID, Map<UUID, List<ExistingBinding>>>,
        target: ManagementPlan.Target,
    ) {
        val subject = "${kind.name.lowercase()} '$subjectName'"
        for ((roleKey, stated) in roleBindings.groupBy { it.role }) {
            fun bindingStep(change: ManagementPlan.Change, summary: String, op: BindingOp): Step {
                val stepKind = if (change == ManagementPlan.Change.NO_CHANGE) Kind.NOOP else bindKindFor(kind)
                return step(change, target, subjectKey, summary, stepKind, op, related = roleKey)
            }

            val held = heldBy[res.roles[roleKey]]?.get(subjectId).orEmpty()
            val unlisted = held.toMutableList()
            val creates = mutableListOf<Step>()
            val others = mutableListOf<Step>()
            for (binding in stated) {
                val scoped = binding as? ManagementManifest.RoleBinding.Scoped
                val resourceId = scoped?.let { res.resources[it.resource] }
                // A resource not created yet has no id, and matches no assignment at all.
                val existing = if (scoped != null && resourceId == null) {
                    null
                } else {
                    held.firstOrNull { it.resourceId == resourceId }
                }
                val place = scoped?.let { "at resource '${it.resource}'" } ?: "tenant-wide"
                val summary = "role '$roleKey' on $subject $place"
                val op = BindingOp(
                    subjectKey,
                    label = "role '$roleKey' $place",
                    resourceKey = scoped?.resource,
                    inherit = scoped?.inherit ?: true,
                )
                if (existing == null) {
                    val carried = commonTenantScope(held, subject, roleKey)
                    refuseEmptyScope(carried, subject, roleKey)
                    creates += bindingStep(
                        ManagementPlan.Change.CREATE,
                        if (carried == null) summary else "$summary (tenant_scope $carried)",
                        op.copy(tenantScope = carried, holdsRole = held.isNotEmpty()),
                    )
                } else {
                    unlisted -= existing
                    if (existing.inherit != op.inherit) refuseEmptyScope(existing.tenantScope, subject, roleKey)
                    others += bindingStep(
                        if (existing.inherit == op.inherit) {
                            ManagementPlan.Change.NO_CHANGE
                        } else {
                            ManagementPlan.Change.UPDATE
                        },
                        summary,
                        op.copy(existing = existing, tenantScope = existing.tenantScope),
                    )
                }
            }
            out += creates
            out += others
            // Tenant-wide first, then ascending resource id, so that `plan` is stable (§27.6 rule 8).
            for (extra in unlisted.sortedBy { it.resourceId?.toString().orEmpty() }) {
                val place = extra.resourceId?.let { id ->
                    "at resource '${res.resources.entries.firstOrNull { it.value == id }?.key ?: id}'"
                } ?: "tenant-wide"
                out += bindingStep(
                    ManagementPlan.Change.REMOVE,
                    "remove role '$roleKey' from $subject $place",
                    BindingOp(subjectKey, label = "role '$roleKey' $place", existing = extra),
                )
            }
        }
    }

    /** An empty `tenant_scope` cannot be sent, and leaving it out would widen the assignment. */
    private fun refuseEmptyScope(tenantScope: List<UUID>?, subject: String, roleKey: String) {
        if (tenantScope?.isEmpty() == true) {
            throw ValidationError(
                "an assignment of role '$roleKey' on $subject has an empty tenant_scope, which cannot be " +
                    "carried to a new one. Nothing was sent (§27.6.1): make that assignment with " +
                    "roles().assignTo*, stating tenantScope.",
            )
        }
    }

    /**
     * The `tenant_scope` a new assignment of a role carries: the one all of the subject's
     * assignments of it share, `null` when it holds none. A manifest cannot state one, so when
     * they differ there is nothing right to send and the plan is refused before any write.
     */
    private fun commonTenantScope(held: List<ExistingBinding>, subject: String, roleKey: String): List<UUID>? {
        if (held.distinctBy { it.tenantScope?.toSet() }.size > 1) {
            throw ValidationError(
                "the assignments of role '$roleKey' on $subject have different tenant_scope values, so " +
                    "none can be carried to a new one. Nothing was sent (§27.6.1): make that assignment " +
                    "with roles().assignTo*, stating tenantScope.",
            )
        }
        return held.firstOrNull()?.tenantScope
    }

    private fun bindKindFor(kind: SubjectKind): Kind = when (kind) {
        SubjectKind.GROUP -> Kind.BIND_GROUP_ROLE
        SubjectKind.USER -> Kind.BIND_USER_ROLE
        SubjectKind.SERVICE_ACCOUNT -> Kind.BIND_SERVICE_ACCOUNT_ROLE
    }

    private fun step(
        change: ManagementPlan.Change,
        target: ManagementPlan.Target,
        key: String,
        summary: String,
        kind: Kind,
        spec: Any?,
        related: String? = null,
    ): Step = Step(ManagementPlan.PlannedAction(change, target, key, summary), kind, key, spec, related)

    /**
     * Refuses, before any request, when a user must be created with no password.
     *
     * §27.6 rule 1: discovering this halfway through an apply leaves the tenant
     * part-reconciled, and the fix — supply the password — is one a caller
     * could have been told about before anything was written.
     */
    private fun requirePasswords(steps: List<Step>) {
        val missing = steps
            .filter { it.kind == Kind.CREATE_USER }
            .filter { (it.spec as ManagementManifest.UserSpec).initialPassword == null }
            .map { it.key }
        if (missing.isNotEmpty()) {
            throw ValidationError(
                "manifest would create ${missing.size} user(s) with no initialPassword: " +
                    "$missing. A user cannot be created without one, and this is refused " +
                    "before any request rather than part-way through an apply (§27.6 rule 1).",
            )
        }
    }

    private suspend fun execute(steps: List<Step>, res: Resolved): ApplyReport {
        val applied = mutableListOf<ApplyReport.AppliedStep>()
        var stopped = false
        for (s in steps) {
            if (stopped) {
                applied += ApplyReport.AppliedStep(
                    s.action, ApplyReport.StepOutcome(ApplyReport.Status.NOT_ATTEMPTED),
                )
                continue
            }
            if (s.kind == Kind.NOOP) {
                applied += ApplyReport.AppliedStep(
                    s.action, ApplyReport.StepOutcome(ApplyReport.Status.UNCHANGED),
                )
                continue
            }
            if (isBindKind(s.kind)) {
                val outcome = runBinding(kindOf(s.kind), s, res)
                applied += ApplyReport.AppliedStep(s.action, outcome)
                if (outcome.status == ApplyReport.Status.FAILED ||
                    outcome.status == ApplyReport.Status.BINDING_UPDATE_FAILED
                ) {
                    stopped = true
                }
                continue
            }
            try {
                val outcome = run(s, res)
                applied += ApplyReport.AppliedStep(s.action, outcome)
                if (outcome.status == ApplyReport.Status.FAILED) stopped = true
            } catch (e: RuntimeException) {
                // A cancelled apply ends as cancelled, not as a report with a failed step.
                currentCoroutineContext().ensureActive()
                applied += ApplyReport.AppliedStep(
                    s.action,
                    // §27.6.2 item 5: a 409's `reason_code` is exposed as data, so the
                    // caller branches on it and never on the message.
                    ApplyReport.StepOutcome(
                        ApplyReport.Status.FAILED, e.message, reasonCode = (e as? ConflictError)?.reasonCode,
                    ),
                )
                stopped = true
            }
        }
        return ApplyReport(applied)
    }

    private fun isBindKind(kind: Kind): Boolean =
        kind == Kind.BIND_GROUP_ROLE || kind == Kind.BIND_USER_ROLE || kind == Kind.BIND_SERVICE_ACCOUNT_ROLE

    private fun kindOf(kind: Kind): SubjectKind = when (kind) {
        Kind.BIND_GROUP_ROLE -> SubjectKind.GROUP
        Kind.BIND_USER_ROLE -> SubjectKind.USER
        Kind.BIND_SERVICE_ACCOUNT_ROLE -> SubjectKind.SERVICE_ACCOUNT
        else -> error("kindOf called on a non-binding Kind: $kind")
    }

    /**
     * Runs one role-binding step (§27.6.1). A `CREATE` assigns once and a `REMOVE` unassigns
     * once, neither compensated; an `UPDATE` (a changed `inherit`) unassigns then assigns and,
     * if the assign half fails after the unassign removed the binding, re-assigns it and reports
     * [ApplyReport.Status.BINDING_UPDATE_FAILED] with whether THAT restore succeeded. An
     * unassign answered `404` with AXIAM's `not_found` counts as removed already.
     *
     * Neither the unassign that has been sent nor the restore is stopped by the caller's
     * cancellation (see [uncancelled]); it is rethrown afterwards, and the unassign's answer
     * decides what follows. A pair that ends without a binding in place, or without knowing, is
     * logged once: the caller may not be there to read the report.
     */
    private suspend fun runBinding(kind: SubjectKind, s: Step, res: Resolved): ApplyReport.StepOutcome {
        val op = s.spec as BindingOp
        val roleId = res.roles.getValue(s.related!!)
        val subjectId = subjectIdFor(kind, op.subjectKey, res)
        suspend fun assign(resourceId: UUID?, inherit: Boolean, tenantScope: List<UUID>?) =
            assignFor(kind, roleId, subjectId, resourceId, inherit, tenantScope)
        suspend fun assignStated() =
            assign(op.resourceKey?.let { res.resources.getValue(it) }, op.inherit, op.tenantScope)
        fun failed(message: String?) = ApplyReport.StepOutcome(ApplyReport.Status.FAILED, message)

        if (s.action.change == ManagementPlan.Change.CREATE) {
            return try {
                assignStated()
                ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            } catch (e: RuntimeException) {
                currentCoroutineContext().ensureActive()
                failed(
                    if (e is ConflictError && op.holdsRole) {
                        "${e.message} -- giving a subject one role on several scopes needs " +
                            "AXIAM 1.8.0 or later"
                    } else {
                        e.message
                    },
                )
            }
        }

        val existing = op.existing!!
        val rebind = s.action.change == ManagementPlan.Change.UPDATE
        val binding = bindingName(kind, roleId, subjectId, op, res)
        suspend fun restore(removalKnown: Boolean): Throwable? =
            uncancelled { assign(existing.resourceId, existing.inherit, existing.tenantScope) }
                .also { logIfUnbound(binding, it, removalKnown) }
        // Whether THIS run removed the assignment. AXIAM's own 404 says the subject no longer
        // holds what the plan wanted gone (contract 1.75, S2-R6), so it counts as done. The body
        // carries only "not_found" and a message for a human, so an unknown role or subject is not
        // told apart from an assignment already removed; either way nothing is left to remove. A
        // 404 of something else (a proxy, a wrong base URL) says nothing about the assignment.
        currentCoroutineContext().ensureActive()
        val refusal = uncancelled { unassignFor(kind, roleId, subjectId, existing.resourceId) }
        if (refusal != null) {
            // A cancelled caller reads no report: restore what may have been removed. A refusal is
            // definite, and nothing was removed.
            if (rebind && !currentCoroutineContext().isActive && outcomeUnknown(refusal)) {
                restore(removalKnown = false)
            }
            currentCoroutineContext().ensureActive()
            if ((refusal as? NotFoundError)?.error != "not_found") {
                return failed("${refusal.message} -- the assignment of ${op.label} remains")
            }
        }
        val removed = refusal == null
        if (s.action.change == ManagementPlan.Change.REMOVE) {
            return ApplyReport.StepOutcome(ApplyReport.Status.REMOVED)
        }
        return try {
            assignStated()
            ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
        } catch (e: RuntimeException) {
            // A run that removed nothing has nothing to restore.
            if (!removed) {
                logIfUnbound(binding, e, removalKnown = false)
                currentCoroutineContext().ensureActive()
                return failed(
                    "${e.message}; the previous assignment was already gone; the subject holds no such binding",
                )
            }
            // The unassign already happened: restore the previous binding
            // exactly (its own resource, inherit and tenant_scope) rather
            // than leave the subject with NEITHER binding.
            val restoreError = restore(removalKnown = true)
            currentCoroutineContext().ensureActive()
            ApplyReport.StepOutcome(
                ApplyReport.Status.BINDING_UPDATE_FAILED,
                message = "${e.message}${restoreError?.let { "; restoring it also failed: ${it.message}" }.orEmpty()}",
                restoreSucceeded = restoreError == null,
            ).also { it.restoreError = restoreError }
        }
    }

    /**
     * Sends one request of a rebind where the caller's cancellation does not reach, and returns
     * why it failed, or `null`.
     *
     * It is given the client's own request deadline, so a server that never answers does not hold
     * the caller for ever. It runs in a job of its own because the transport blocks its thread:
     * the wait can be given up, the blocked call cannot.
     */
    private suspend fun uncancelled(request: suspend () -> Unit): Throwable? = withContext(NonCancellable) {
        // The context without its job keeps the dispatcher and the apply's session pin.
        val call = CoroutineScope(currentCoroutineContext().minusKey(Job) + SupervisorJob())
            .async { runCatching { request() }.exceptionOrNull() }
        val answered = withTimeoutOrNull(restoreLimitMillis) { listOf(call.await()) }
        if (answered == null) {
            call.cancel()
            val message = "the request did not answer within $restoreLimitMillis ms"
            NetworkError(message, TimeoutException(message))
        } else {
            answered.single()
        }
    }

    /**
     * Whether a failed write may have been carried out: no answer, an answer that could not be
     * read, `408` or a `5xx`. A refusal of the server or of this SDK is definite.
     */
    private fun outcomeUnknown(failure: Throwable): Boolean {
        if (failure is IOException) return true
        if (failure !is NetworkError || failure is ValidationError) return false
        val status = failure.summary?.removePrefix("http status ")?.substringBefore(',')?.toIntOrNull()
        return if (status == null) failure.cause != null else status == 408 || status >= 500
    }

    /**
     * One error record, identifiers only. A `409` to the assign says something is bound at that
     * scope, which is enough only when the removal is known to have happened.
     */
    private fun logIfUnbound(binding: String, error: Throwable?, removalKnown: Boolean) {
        if (error == null || (removalKnown && error is ConflictError)) return
        LOG.log(Level.SEVERE, "axiam_sdk.manifest: a role rebind ended and the subject may hold no such binding: $binding")
    }

    private fun bindingName(kind: SubjectKind, roleId: UUID, subjectId: UUID, op: BindingOp, res: Resolved): String {
        val resource = op.resourceKey?.let { res.resources.getValue(it) }?.toString() ?: "none (tenant-wide)"
        return "role $roleId, ${kind.name.lowercase().replace('_', ' ')} $subjectId, resource $resource"
    }

    private fun subjectIdFor(kind: SubjectKind, key: String, res: Resolved): UUID = when (kind) {
        SubjectKind.GROUP -> res.groups.getValue(key)
        SubjectKind.USER -> res.users.getValue(key)
        SubjectKind.SERVICE_ACCOUNT -> res.serviceAccounts.getValue(key)
    }

    private suspend fun assignFor(
        kind: SubjectKind,
        roleId: UUID,
        subjectId: UUID,
        resourceId: UUID?,
        inherit: Boolean,
        tenantScope: List<UUID>?,
    ) {
        // §27.13 S-10 rule 1: `inherit` reaches the wire only when `false`.
        val wireInherit = if (inherit) null else false
        when (kind) {
            SubjectKind.GROUP -> api.roles().assignToGroup(
                roleId,
                AssignRoleToGroupRequest(
                    groupId = subjectId, resourceId = resourceId,
                    inherit = wireInherit, tenantScope = tenantScope,
                ),
            )
            SubjectKind.USER -> api.roles().assignToUser(
                roleId,
                AssignRoleToUserRequest(
                    userId = subjectId, resourceId = resourceId,
                    inherit = wireInherit, tenantScope = tenantScope,
                ),
            )
            SubjectKind.SERVICE_ACCOUNT -> api.roles().assignToServiceAccount(
                roleId,
                AssignRoleToServiceAccountRequest(
                    serviceAccountId = subjectId, resourceId = resourceId,
                    inherit = wireInherit, tenantScope = tenantScope,
                ),
            )
        }
    }

    private suspend fun unassignFor(kind: SubjectKind, roleId: UUID, subjectId: UUID, resourceId: UUID?) {
        val resourceParam = resourceId?.toString()
        when (kind) {
            SubjectKind.GROUP -> api.roles().unassignFromGroup(roleId, subjectId, resourceParam)
            SubjectKind.USER -> api.roles().unassignFromUser(roleId, subjectId, resourceParam)
            SubjectKind.SERVICE_ACCOUNT -> api.roles().unassignFromServiceAccount(roleId, subjectId, resourceParam)
        }
    }

    private suspend fun run(s: Step, res: Resolved): ApplyReport.StepOutcome {
        when (s.kind) {
            Kind.CREATE_RESOURCE -> {
                val spec = s.spec as ManagementManifest.ResourceSpec
                val created = api.resources().create(
                    CreateResourceRequest(
                        name = spec.name,
                        parentId = spec.parent?.let { res.resources[it] },
                        resourceType = spec.resourceType,
                        metadata = spec.metadata,
                    ),
                )
                res.resources[s.key] = created.id
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_RESOURCE -> {
                val op = s.spec as ResourceUpdateOp
                api.resources().update(
                    res.resources.getValue(s.key),
                    UpdateResourceRequest(
                        resourceType = if (op.resourceTypeDrifted) op.spec.resourceType else null,
                        metadata = if (op.metadataDrifted) op.spec.metadata else null,
                    ),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.CREATE_SCOPE -> {
                val spec = s.spec as ManagementManifest.ScopeSpec
                val created = api.scopes().create(
                    res.resources.getValue(s.related!!),
                    CreateScopeRequest(description = spec.description, name = spec.name),
                )
                res.scopes[s.key] = created.id
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.CREATE_PERMISSION -> {
                val spec = s.spec as ManagementManifest.PermissionSpec
                val created = api.permissions().create(
                    CreatePermissionRequest(action = spec.action, description = spec.description),
                )
                res.permissions[s.key] = created.id
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_PERMISSION -> {
                val spec = s.spec as ManagementManifest.PermissionSpec
                api.permissions().update(
                    res.permissions.getValue(s.key),
                    UpdatePermissionRequest(description = spec.description),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.CREATE_ROLE -> {
                val spec = s.spec as ManagementManifest.RoleSpec
                val created = api.roles().create(
                    CreateRoleRequest(
                        description = spec.description,
                        isGlobal = spec.global,
                        name = spec.name,
                    ),
                )
                res.roles[s.key] = created.id
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_ROLE -> {
                val spec = s.spec as ManagementManifest.RoleSpec
                api.roles().update(
                    res.roles.getValue(s.key),
                    UpdateRole(description = spec.description, isGlobal = spec.global),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.GRANT_PERMISSION -> {
                val grant = s.spec as ManagementManifest.GrantSpec
                val scopeIds = grant.scopes.mapNotNull { res.scopes[it] }
                api.roles().grantPermission(
                    res.roles.getValue(s.related!!),
                    GrantPermissionRequest(
                        effect = grant.effect?.let(::effectOf),
                        permissionId = res.permissions.getValue(grant.permission),
                        scopeIds = scopeIds.ifEmpty { null },
                    ),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_GRANT -> return regrant(s, res)
            Kind.CREATE_GROUP -> {
                val spec = s.spec as ManagementManifest.GroupSpec
                val created = api.groups().create(
                    CreateGroupRequest(description = spec.description, name = spec.name),
                )
                res.groups[s.key] = created.id
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_GROUP -> {
                val spec = s.spec as ManagementManifest.GroupSpec
                api.groups().update(
                    res.groups.getValue(s.key),
                    UpdateGroup(description = spec.description),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.CREATE_USER -> {
                val spec = s.spec as ManagementManifest.UserSpec
                val created = api.users().create(
                    CreateUserRequest(
                        email = spec.email,
                        password = spec.initialPassword!!,
                        username = spec.username,
                    ),
                )
                res.users[s.key] = created.id
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_USER -> {
                val spec = s.spec as ManagementManifest.UserSpec
                api.users().update(res.users.getValue(s.key), UpdateUserRequest(email = spec.email))
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.ADD_GROUP_MEMBER -> {
                api.groups().addMember(
                    res.groups.getValue(s.spec as String),
                    AddMemberRequest(userId = res.users.getValue(s.related!!)),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.CREATE_SERVICE_ACCOUNT -> {
                val spec = s.spec as ManagementManifest.ServiceAccountSpec
                val created = api.serviceAccounts().create(
                    CreateServiceAccountRequest(description = spec.description, name = spec.name),
                )
                res.serviceAccounts[s.key] = created.id
                // §27.5 rule 5: the one-time secret rides on the OUTCOME, not
                // only on a value the caller would need this exact call to
                // capture — see ApplyReport.createdServiceAccounts().
                return ApplyReport.StepOutcome(
                    ApplyReport.Status.CREATED_SERVICE_ACCOUNT,
                    createdServiceAccount = created,
                )
            }
            Kind.UPDATE_SERVICE_ACCOUNT -> {
                val spec = s.spec as ManagementManifest.ServiceAccountSpec
                api.serviceAccounts().update(
                    res.serviceAccounts.getValue(s.key),
                    UpdateServiceAccount(description = spec.description),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.UPDATE_NETWORK_POLICY -> {
                val op = s.spec as PolicyOp
                // The version `plan` read, exactly (§27.6.2 item 4); no retry, no re-read.
                api.network().replacePolicy(
                    ReplaceNetworkPolicyRequest(
                        sessionTimeoutMaxSecs = op.spec.sessionTimeoutMaxSecs,
                        version = op.read.version,
                    ),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.CREATE_NETWORK_SEGMENT -> {
                val spec = (s.spec as SegmentOp).spec
                val created = api.network().createSegment(
                    CreateNetworkSegmentRequest(
                        enabled = spec.enabled,
                        // In the order the manifest states (item 3).
                        filterIds = spec.filterIds,
                        kind = spec.kind,
                        name = spec.name,
                        rank = spec.rank.orRead(null),
                        siteKey = spec.site,
                        vlanId = spec.vlanId,
                    ),
                )
                // A new segment's id, and the version of THIS write's response, are what
                // its profile is created against (item 4).
                res.networkSegmentIds[spec.key] = created.id
                res.networkSegmentVersions[spec.key] = created.version
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_NETWORK_SEGMENT -> {
                val op = s.spec as SegmentOp
                val read = op.read!!
                val replaced = api.network().replaceSegment(
                    read.id,
                    // Full body, built from the read: the stated members replace the read's,
                    // every unstated one is carried, a stated `null` is left out. No `kind`,
                    // `site_key` or `name`: they do not change (§36.2).
                    ReplaceNetworkSegmentRequest(
                        enabled = op.spec.enabled ?: read.enabled,
                        filterIds = op.spec.filterIds ?: read.filterIds,
                        rank = op.spec.rank.orRead(read.rank),
                        version = read.version,
                        vlanId = op.spec.vlanId,
                    ),
                )
                res.networkSegmentVersions[op.spec.key] = replaced.version
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.CREATE_NETWORK_PROFILE -> {
                val op = s.spec as ProfileOp
                val spec = op.spec
                api.network().createProfile(
                    CreateNetworkReplyProfileRequest(
                        profile = NetworkReplyProfileInput(
                            filterId = spec.filterId.orRead(null),
                            idleTimeoutSecs = spec.idleTimeoutSecs.orRead(null),
                            serviceType = spec.serviceType.orRead(null),
                            sessionTimeoutSecs = spec.sessionTimeoutSecs,
                            terminationAction = spec.terminationAction,
                        ),
                        segmentId = res.networkSegmentIds.getValue(op.segmentKey),
                        segmentVersion = res.networkSegmentVersions.getValue(op.segmentKey),
                    ),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.CREATED)
            }
            Kind.UPDATE_NETWORK_PROFILE -> {
                val op = s.spec as ProfileOp
                val spec = op.spec
                val read = op.read!!
                api.network().replaceProfile(
                    read.segmentId,
                    ReplaceNetworkReplyProfileRequest(
                        profile = NetworkReplyProfileInput(
                            dictionary = read.dictionary,
                            filterId = spec.filterId.orRead(read.filterId),
                            idleTimeoutSecs = spec.idleTimeoutSecs.orRead(read.idleTimeoutSecs),
                            serviceType = spec.serviceType.orRead(read.serviceType),
                            sessionTimeoutSecs = spec.sessionTimeoutSecs,
                            terminationAction = spec.terminationAction ?: read.terminationAction,
                        ),
                        // The segment's version as this apply left it (item 4), not the one plan read.
                        segmentVersion = res.networkSegmentVersions.getValue(op.segmentKey),
                        version = read.version,
                    ),
                )
                return ApplyReport.StepOutcome(ApplyReport.Status.UPDATED)
            }
            Kind.BIND_GROUP_ROLE, Kind.BIND_USER_ROLE, Kind.BIND_SERVICE_ACCOUNT_ROLE, Kind.NOOP ->
                error("handled by execute() before reaching run()")
        }
    }

    private companion object {
        private val LOG: Logger = Logger.getLogger(ManifestApi::class.java.name)

        /** The key a plan action for the singleton `network.policy` carries (it has none of its own). */
        const val NETWORK_POLICY_KEY = "network.policy"

        /** Longest part of a server-sent value a refusal quotes: the text is the server's, not ours. */
        const val MAX_QUOTED_VALUE = 64
    }
}
