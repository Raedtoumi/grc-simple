# Control Mapping — NIST SP 800-53 Rev 5 ↔ ISO/IEC 27001:2022

## NIST 800-53 → Policy File (Forward Mapping)

| Control ID | Title | Policy File | What It Checks |
|-----------|-------|-------------|----------------|
| SC-7 | Boundary Protection | `policies/sc7_boundary.rego` | Blocks open SSH/RDP (port 22/3389) to 0.0.0.0/0 |
| SC-28 | Protection of Information at Rest | `policies/sc28_encryption.rego` | Requires CMEK on GCS buckets |
| AC-3 | Access Enforcement | `policies/ac3_access.rego` | Requires uniform access + public access prevention |
| CM-6 | Configuration Settings | `policies/cm6_labels.rego` | Requires managed_by / environment / compliance_scope labels |
| AU-9 | Protection of Audit Information | `policies/au9_logging.rego` | Requires Cloud Logging bucket to be locked |

## ISO/IEC 27001:2022 → Policy File (Forward Mapping)

| Control ID | Title | Policy File | What It Checks |
|-----------|-------|-------------|----------------|
| A.8.20 | Network Security Controls | `policies/iso27001/a8_20_network.rego` | Same as SC-7 — no open management ports |
| A.8.24 | Use of Cryptography | `policies/iso27001/a8_24_crypto.rego` | Same as SC-28 — CMEK required |
| A.8.3 | Information Access Restriction | `policies/iso27001/a8_3_access.rego` | Same as AC-3 — no public buckets |
| A.8.9 | Configuration Management | `policies/iso27001/a8_9_config.rego` | Same as CM-6 — required labels |
| A.8.15 | Logging | `policies/iso27001/a8_15_logging.rego` | Same as AU-9 — locked log bucket |

## Policy File → Controls (Reverse Mapping)

| Policy File | NIST 800-53 | ISO 27001:2022 | Resource Type |
|------------|------------|---------------|---------------|
| `sc7_boundary.rego` | SC-7 | A.8.20 | google_compute_firewall |
| `sc28_encryption.rego` | SC-28 | A.8.24 | google_storage_bucket |
| `ac3_access.rego` | AC-3 | A.8.3 | google_storage_bucket |
| `cm6_labels.rego` | CM-6 | A.8.9 | google_storage_bucket |
| `au9_logging.rego` | AU-9 | A.8.15 | google_logging_project_bucket_config |

## Terraform Resource → Controls Enforced

| Terraform Resource | Controls Satisfied |
|--------------------|-------------------|
| `google_storage_bucket` with CMEK | SC-28, A.8.24 |
| `google_storage_bucket` with `uniform_bucket_level_access = true` | AC-3, A.8.3 |
| `google_storage_bucket` with `public_access_prevention = "enforced"` | AC-3, A.8.3 |
| `google_storage_bucket` with required labels | CM-6, A.8.9 |
| `google_compute_firewall` with restricted source CIDRs | SC-7, A.8.20 |
| `google_logging_project_bucket_config` with `locked = true` | AU-9, A.8.15 |
