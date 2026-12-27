package io.axiam.sdk.management

import io.axiam.sdk.errors.ValidationError
import io.axiam.sdk.management.models.AssignRoleToGroupRequest
import io.axiam.sdk.management.models.AssignRoleToServiceAccountRequest
import io.axiam.sdk.management.models.AssignRoleToUserRequest
import io.axiam.sdk.management.models.ParseSamlSpMetadata
import java.util.UUID

/**
 * Local checks a generated operation runs before any I/O — the generator's
 * `PRECHECKS` table names them per operation.
 *
 * Each refuses with a [ValidationError] (the SDK's local-refusal mapping) and
 * no request is built.
 */
internal object ManagementChecks {

    /**
     * `saml.parse_sp_metadata` takes **exactly one** of `metadata_xml` and
     * `metadata_url` (CONTRACT.md §29.2); both or neither is refused locally.
     * `ParseSamlSpMetadata.fromUrl` / `fromXml` build only the valid shapes.
     *
     * @param operation the canonical operation name, for the message
     * @param body the request body
     */
    fun parseSpMetadataExactlyOne(operation: String, body: ParseSamlSpMetadata) {
        if ((body.metadataUrl == null) == (body.metadataXml == null)) {
            throw ValidationError(
                "$operation: exactly one of metadata_xml and metadata_url must be set " +
                    "(CONTRACT.md §29.2); this call was refused locally and never reached the network",
            )
        }
    }

    /** See [refuseEmptyTenantScope]. */
    fun tenantScopeNotEmpty(operation: String, body: AssignRoleToUserRequest) {
        refuseEmptyTenantScope(operation, body.tenantScope)
    }

    /** See [refuseEmptyTenantScope]. */
    fun tenantScopeNotEmpty(operation: String, body: AssignRoleToGroupRequest) {
        refuseEmptyTenantScope(operation, body.tenantScope)
    }

    /** See [refuseEmptyTenantScope]. */
    fun tenantScopeNotEmpty(operation: String, body: AssignRoleToServiceAccountRequest) {
        refuseEmptyTenantScope(operation, body.tenantScope)
    }

    /**
     * CONTRACT.md §5.2.3 rule 1: the server refuses `tenant_scope: []`, and leaving the member
     * out instead would assign the role for every tenant. So an empty list is refused here.
     */
    private fun refuseEmptyTenantScope(operation: String, tenantScope: List<UUID>?) {
        if (tenantScope?.isEmpty() == true) {
            throw ValidationError(
                "$operation: tenant_scope is empty; leave it null to assign for every tenant " +
                    "(CONTRACT.md §5.2.3). Nothing was sent.",
            )
        }
    }
}
