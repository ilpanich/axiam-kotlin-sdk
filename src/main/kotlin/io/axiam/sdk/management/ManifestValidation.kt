package io.axiam.sdk.management

import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.management.models.NetworkSegmentKind
import io.axiam.sdk.management.models.RadiusServiceType
import io.axiam.sdk.management.models.RadiusTerminationAction

/**
 * Checks a [ManagementManifest] before a single request goes out
 * (CONTRACT.md §27.6 rule 1).
 *
 * Everything here is answerable from the manifest alone, so it is answered
 * from the manifest alone: a dangling reference or a cycle discovered halfway
 * through an apply leaves the tenant part-reconciled, and the fix is one the
 * caller could have been told about before anything was written.
 */
internal object ManifestValidation {

    /**
     * Reports every problem at once, or nothing.
     *
     * Every problem rather than the first: fixing them one run at a time is
     * the slowest possible way to learn about six of them.
     */
    fun validate(manifest: ManagementManifest) {
        val problems = mutableListOf<String>()
        val resourceKeys = manifest.resources.map { it.key }.toSet()
        val scopeKeys = manifest.resources.flatMap { r -> r.scopes.map { it.key } }.toSet()
        val permissionKeys = manifest.permissions.map { it.key }.toSet()
        val roleKeys = manifest.roles.map { it.key }.toSet()
        val groupKeys = manifest.groups.map { it.key }.toSet()
        // §27.6.1 item 2's MAY: a global role applies everywhere by
        // definition, so binding it "here only" is refused server-side and
        // caught here first.
        val globalRoleKeys = manifest.roles.filter { it.global }.map { it.key }.toSet()

        duplicates(manifest.resources.map { it.key }, "resource", problems)
        duplicates(manifest.permissions.map { it.key }, "permission", problems)
        duplicates(manifest.roles.map { it.key }, "role", problems)
        duplicates(manifest.groups.map { it.key }, "group", problems)
        duplicates(manifest.users.map { it.key }, "user", problems)
        duplicates(manifest.serviceAccounts.map { it.key }, "service_account", problems)
        // §27.6.1 item 4: the natural name is what the plan matches on, so two specs may not share one.
        uniqueNames("role", manifest.roles.map { it.key to it.name }, problems)
        uniqueNames("group", manifest.groups.map { it.key to it.name }, problems)
        uniqueNames("user", manifest.users.map { it.key to it.username }, problems)
        uniqueNames("service_account", manifest.serviceAccounts.map { it.key to it.name }, problems)

        // §27.6.1: two entries of one name under one parent would create one resource twice.
        val named = mutableSetOf<Pair<String?, String>>()
        for (resource in manifest.resources) {
            val parent = resource.parent
            if (!named.add(parent to resource.name)) {
                val under = if (parent == null) "no parent" else "parent '$parent'"
                problems += "resource name '${resource.name}' is declared more than once under $under"
            }
            if (parent != null && parent !in resourceKeys) {
                problems += "resource '${resource.key}' names parent '$parent', which no " +
                    "resource declares"
            }
        }
        for (role in manifest.roles) {
            for (grant in role.grants) {
                if (grant.permission !in permissionKeys) {
                    problems += "role '${role.key}' grants '${grant.permission}', which no " +
                        "permission declares"
                }
                for (scope in grant.scopes) {
                    if (scope !in scopeKeys) {
                        problems += "role '${role.key}' narrows a grant to scope '$scope', " +
                            "which no resource declares"
                    }
                }
                val effect = grant.effect
                if (effect != null && effect != "allow" && effect != "deny") {
                    problems += "role '${role.key}' grants '${grant.permission}' with effect " +
                        "'$effect'; only 'allow' and 'deny' exist"
                }
            }
        }
        bindings("group", manifest.groups.map { it.key to it.roles }, roleKeys, resourceKeys, globalRoleKeys, problems)
        bindings("user", manifest.users.map { it.key to it.roles }, roleKeys, resourceKeys, globalRoleKeys, problems)
        bindings(
            "service_account", manifest.serviceAccounts.map { it.key to it.roles },
            roleKeys, resourceKeys, globalRoleKeys, problems,
        )
        for (user in manifest.users) {
            for (group in user.groups) {
                if (group !in groupKeys) {
                    problems += "user '${user.key}' joins group '$group', which no group declares"
                }
            }
        }

        cycle(manifest)?.let { problems += it }
        network(manifest.network, problems)

        if (problems.isNotEmpty()) {
            throw ValidationError(
                "this manifest cannot be reconciled:\n  - " + problems.joinToString("\n  - ") +
                    "\n\nNothing was sent: §27.6 rule 1 refuses a manifest before the first " +
                    "request rather than part-way through an apply.",
            )
        }
    }

    /**
     * Shared reference/consistency checks for a subject's [ManagementManifest.RoleBinding]
     * list — groups, users and service accounts alike (§27.6.1 item 2).
     *
     * Two checks beyond "does the key exist": one role bound twice to one
     * subject at the same resource, or twice tenant-wide (the server keys an
     * assignment on (subject, role, resource), whatever `inherit` says, so this
     * is refused here rather than as a 409 half-way through an apply), and a GLOBAL role bound `inherit: false` (a global
     * role has no resource to stop at).
     */
    private fun bindings(
        what: String,
        subjects: List<Pair<String, List<ManagementManifest.RoleBinding>>>,
        roleKeys: Set<String>,
        resourceKeys: Set<String>,
        globalRoleKeys: Set<String>,
        problems: MutableList<String>,
    ) {
        for ((subjectKey, roleBindings) in subjects) {
            val seen = mutableSetOf<Pair<String, String?>>()
            for (binding in roleBindings) {
                if (binding.role !in roleKeys) {
                    problems += "$what '$subjectKey' holds role '${binding.role}', which no role declares"
                }
                if (binding is ManagementManifest.RoleBinding.Scoped) {
                    if (binding.resource !in resourceKeys) {
                        problems += "$what '$subjectKey' binds role '${binding.role}' to resource " +
                            "'${binding.resource}', which no resource declares"
                    }
                    if (!binding.inherit && binding.role in globalRoleKeys) {
                        problems += "$what '$subjectKey' binds global role '${binding.role}' with " +
                            "inherit=false; a global role applies everywhere and has no resource to " +
                            "stop at (§27.6.1 item 2)"
                    }
                }
                val resource = (binding as? ManagementManifest.RoleBinding.Scoped)?.resource
                if (!seen.add(binding.role to resource)) {
                    val place = resource?.let { "on resource '$it'" } ?: "tenant-wide"
                    problems += "$what '$subjectKey' binds role '${binding.role}' $place more than once; " +
                        "a subject holds a role at most once per scope"
                }
            }
        }
    }

    /**
     * §27.6.2 item 1: the `network` section's checks, all answerable from the
     * manifest alone and therefore made before a single request — a duplicate
     * natural key (two segments with one site, kind and name; two profiles for one
     * segment), a profile naming a segment the manifest does not declare, a segment
     * listing one Filter-Id twice (`filter_ids` compares as a set, and a set has no
     * repeated member), and a value this SDK does not know (it is never sent, so
     * refusing it here is better than refusing it half-way through an apply).
     */
    private fun network(network: ManagementManifest.NetworkSpec, problems: MutableList<String>) {
        duplicates(network.segments.map { it.key }, "network segment", problems)
        network.segments
            .groupingBy { Triple(it.site, it.kind.wire, it.name) }.eachCount()
            .filterValues { it > 1 }.keys
            .sortedWith(compareBy({ it.first }, { it.second }, { it.third }))
            .forEach { (site, kind, name) ->
                problems += "network segment '$site/$kind/$name' is declared more than once; a segment's " +
                    "natural key is site + kind + name and cannot be reconciled with one server row twice"
            }
        val segmentKeys = network.segments.map { it.key }.toSet()
        for (segment in network.segments) {
            if (segment.kind == NetworkSegmentKind.UNKNOWN) {
                problems += "network segment '${segment.key}' has a kind this SDK does not know; it is " +
                    "never sent (§34.2 P12.2) — state access or quarantine"
            }
            segment.filterIds?.groupingBy { it }?.eachCount()?.filterValues { it > 1 }?.keys?.sorted()?.forEach {
                problems += "network segment '${segment.key}' lists Filter-Id '$it' more than once; " +
                    "filter_ids is compared as a set (§27.6.2 item 1)"
            }
        }
        for (profile in network.profiles) {
            if (profile.segment !in segmentKeys) {
                problems += "network profile names segment '${profile.segment}', which no network " +
                    "segment declares"
            }
            if (profile.terminationAction == RadiusTerminationAction.UNKNOWN ||
                profile.serviceType.valueOrNull == RadiusServiceType.UNKNOWN
            ) {
                problems += "network profile of segment '${profile.segment}' states a value this SDK " +
                    "does not know; it is never sent (§34.2 P12.2)"
            }
        }
        network.profiles.groupingBy { it.segment }.eachCount().filterValues { it > 1 }.keys.sorted().forEach {
            problems += "network segment '$it' has more than one profile; a profile is keyed by its " +
                "segment, so a segment has at most one"
        }
    }

    private fun uniqueNames(what: String, keyed: List<Pair<String, String>>, problems: MutableList<String>) {
        val seen = mutableMapOf<String, String>()
        for ((key, name) in keyed) {
            val first = seen.putIfAbsent(name, key)
            if (first != null) problems += "$what '$name' is declared by keys '$first' and '$key'"
        }
    }

    private fun duplicates(keys: List<String>, what: String, problems: MutableList<String>) {
        keys.groupingBy { it }.eachCount().filterValues { it > 1 }.keys.sorted().forEach {
            problems += "$what key '$it' is declared more than once; keys must be unique"
        }
    }

    /**
     * Names a resource cycle, or null.
     *
     * A cycle is not merely invalid, it is unreconcilable: neither resource can
     * be created before the other, and a reconciler that did not check would
     * loop rather than fail.
     */
    private fun cycle(manifest: ManagementManifest): String? {
        val parents = manifest.resources.associate { it.key to it.parent }
        for (start in parents.keys.sorted()) {
            var seen = mutableSetOf(start)
            var at = parents[start]
            while (at != null) {
                if (!seen.add(at)) {
                    return "resource '$start' is its own ancestor via '$at'; a parent cycle " +
                        "can never be created in any order"
                }
                at = parents[at]
            }
        }
        return null
    }

    /**
     * Resource keys ordered so a parent always precedes its children.
     *
     * §27.6 rule 2: ordering is DERIVED, not declared. A manifest that lists a
     * child first is not wrong, it is just a manifest — the reconciler is what
     * knows a parent has to exist first.
     */
    fun topologicalOrder(manifest: ManagementManifest): List<String> {
        val parents = manifest.resources.associate { it.key to it.parent }
        val ordered = mutableListOf<String>()
        val placed = mutableSetOf<String>()

        fun place(key: String) {
            if (key in placed) return
            parents[key]?.let { if (it in parents) place(it) }
            if (placed.add(key)) ordered += key
        }
        manifest.resources.forEach { place(it.key) }
        return ordered
    }
}
