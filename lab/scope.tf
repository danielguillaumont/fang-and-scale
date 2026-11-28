# Renders ../scope.lab.yaml (gitignored) for `fns scout` and `fns prove --live`. The expiry is fixed when
# the lab is created (time_offset), so plans stay stable; re-render it with:
#   terraform -chdir=lab apply "-replace=time_offset.scope_expiry"   (quoted for PowerShell)

resource "time_offset" "scope_expiry" {
  offset_days = var.scope_valid_days
}

locals {
  # Must match the collector's request catalogue (fns.adapters.azure.arm/graph);
  # tests/test_lab.py fails if they drift.
  scout_operations = [
    "arm:Microsoft.Authorization/roleAssignments/read",
    "arm:Microsoft.Authorization/roleDefinitions/read",
    "arm:Microsoft.Authorization/denyAssignments/read",
    "arm:Microsoft.Resources/subscriptions/resourceGroups/resources/read",
    "arm:Microsoft.KeyVault/vaults/read",
    "arm:Microsoft.Storage/storageAccounts/read",
    "arm:Microsoft.Authorization/roleEligibilitySchedules/read",
    "graph:GET /servicePrincipals",
    "graph:GET /applications",
    "graph:GET /servicePrincipals/{id}/owners",
    "graph:GET /applications/{id}/owners",
    "graph:GET /servicePrincipals/{id}/appRoleAssignments",
    "graph:GET /servicePrincipals/{id}/memberOf",
    "graph:GET /roleManagement/directory/roleDefinitions",
    "graph:GET /roleManagement/directory/roleAssignments",
    "graph:GET /roleManagement/directory/roleEligibilitySchedules",
    "graph:GET /subscribedSkus",
    # Optional reads (approved 2026-11-28): credential metadata (never values),
    # federated identity credentials and transitive group memberships. All four use
    # Application.Read.All, which the scout already has; no new permission.
    "graph:GET /applications/{id}",
    "graph:GET /servicePrincipals/{id}",
    "graph:GET /applications/{id}/federatedIdentityCredentials",
    "graph:GET /servicePrincipals/{id}/transitiveMemberOf/microsoft.graph.group",
  ]
}

locals {
  # What `fns prove --live` may read as sp-billing-agent (M3 P5; docs/milestones/
  # M3-live-plan.md). Reads only: the gate has no write form for kv: or blob:.
  # tests/test_lab.py checks these against the probe code.
  secret_op       = "kv:GET /secrets/${azurerm_key_vault_secret.payroll_db.name}"
  payroll_blob_op = "blob:HEAD /${azurerm_storage_container.payroll.name}/${azurerm_storage_blob.payroll.name}"
  invoice_blob_op = "blob:HEAD /${azurerm_storage_container.invoices.name}/${azurerm_storage_blob.invoice.name}"
  prove_operations = [
    "arm:Microsoft.Authorization/permissions/read",
    "arm:Microsoft.KeyVault/vaults/secrets/read",
    "kv:GET /secrets",
    local.secret_op,
    local.payroll_blob_op,
    local.invoice_blob_op,
  ]
  data_objects = [
    { resource = azurerm_key_vault.crown_jewels.id, operation = local.secret_op },
    { resource = azurerm_storage_account.payroll.id, operation = local.payroll_blob_op },
    { resource = azurerm_storage_account.invoices.id, operation = local.invoice_blob_op },
  ]
}

# M4 strikes (lab/README.md, "Strikes"). Off by default; with enable_strikes the
# scope also lists the write forms S1 to S4 and D-1 to D-5 use, the lab objects
# they may touch, S4's escalation block (app-escalation-target's SP and the marker
# role defined in identities.tf) and the scout's two extra reads for S4. Every
# write still needs an approved plan hash and the gate's live lab check.
# tests/test_lab_strikes.py checks these against fns.strike.
resource "time_offset" "strike_expiry" {
  count = var.enable_strikes ? 1 : 0

  offset_hours = var.strike_valid_hours
}

locals {
  strike_operations = [
    "arm:Microsoft.Storage/storageAccounts/listKeys/action",
    "arm:Microsoft.Storage/storageAccounts/regenerateKey/action",
    "arm:Microsoft.KeyVault/vaults/write",
    "graph:POST /applications/{id}/addPassword",
    "graph:POST /applications/{id}/removePassword",
    "graph:POST /applications/{id}/owners/$ref",
    "graph:DELETE /applications/{id}/owners/{id}/$ref",
    "graph:POST /servicePrincipals/{id}/appRoleAssignedTo",
    "graph:DELETE /servicePrincipals/{id}/appRoleAssignedTo/{id}",
  ]
  # S4's reads as the scout: the assignments on app-escalation-target's SP
  # (pre-state, lost answers, verification). graph:GET /servicePrincipals is
  # already in scout_operations.
  strike_scout_operations = [
    "graph:GET /servicePrincipals/{id}/appRoleAssignedTo",
  ]
  strike_arm_targets = [
    azurerm_storage_account.payroll.id,
    azurerm_storage_account.invoices.id, # D-7: listKeys after harden, must be denied
    azurerm_key_vault.crown_jewels.id,
  ]
  strike_app_targets = [
    { id = azuread_application.escalation_target.object_id, display_name = azuread_application.escalation_target.display_name },
    { id = azuread_application.verifier.object_id, display_name = azuread_application.verifier.display_name },
    { id = azuread_application.scout.object_id, display_name = azuread_application.scout.display_name },
  ]
  strike_escalation = {
    service_principal = azuread_service_principal.escalation_target.object_id
    application       = azuread_application.escalation_target.object_id
    display_name      = azuread_application.escalation_target.display_name
    marker_role_id    = var.enable_strikes ? random_uuid.strike_marker[0].result : ""
  }
}

resource "local_file" "scope" {
  filename        = "${path.module}/../scope.lab.yaml"
  file_permission = "0600"
  content = templatefile("${path.module}/scope.lab.yaml.tftpl", {
    tenant_id          = lower(var.tenant_id)
    subscription_id    = lower(var.subscription_id)
    resource_group     = azurerm_resource_group.lab.id
    agent_object_id    = azuread_service_principal.billing_agent.object_id
    agent_app_id       = azuread_application.billing_agent.client_id
    operations         = local.scout_operations
    prove_operations   = local.prove_operations
    data_objects       = local.data_objects
    expires_at         = time_offset.scope_expiry.rfc3339
    enable_strikes     = var.enable_strikes
    strike_operations  = local.strike_operations
    strike_arm_targets = local.strike_arm_targets
    strike_app_targets = local.strike_app_targets
    strike_escalation  = local.strike_escalation
    strike_expires_at  = var.enable_strikes ? time_offset.strike_expiry[0].rfc3339 : ""

    strike_scout_operations = local.strike_scout_operations
  })
}
