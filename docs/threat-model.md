# Threat Model — GRC Simple IaC

**Scope:** GCP GCS storage bucket and supporting network/IAM resources  
**Method:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)

## STRIDE Analysis

| Threat | Category | NIST Control | ISO 27001 | Mitigation in Code |
|--------|----------|--------------|-----------|-------------------|
| Attacker uses stolen service account to read bucket data | Spoofing | AC-3 | A.8.3 | `uniform_bucket_level_access = true` removes ACLs; IAM-only access |
| Attacker modifies audit logs to cover tracks | Tampering | AU-9 | A.8.15 | `locked = true` on log bucket makes logs immutable |
| No evidence attacker accessed data (logs missing) | Repudiation | AU-9 | A.8.15 | Locked Cloud Logging bucket retains all access events |
| Bucket is public — anyone can read sensitive data | Information Disclosure | AC-3, SC-28 | A.8.3, A.8.24 | `public_access_prevention = "enforced"` + CMEK encryption |
| Attacker SSH brute-forces compute instances | DoS / Elevation | SC-7 | A.8.20 | Firewall rules deny port 22/3389 from 0.0.0.0/0 |
| Misconfigured bucket allows public write | Elevation of Privilege | AC-3 | A.8.3 | Uniform access + public access prevention block this |

## Controls in Scope

| Control | Implementation | Evidence |
|---------|---------------|----------|
| SC-7 | `sc7_boundary.rego` policy blocks open SSH/RDP in CI | OPA unit tests (3 tests) |
| SC-28 | `sc28_encryption.rego` enforces CMEK | OPA unit tests (3 tests) |
| AC-3 | `ac3_access.rego` enforces uniform access | OPA unit tests (3 tests) |
| CM-6 | `cm6_labels.rego` enforces required labels | OPA unit tests (3 tests) |
| AU-9 | `au9_logging.rego` enforces locked log bucket | OPA unit tests (3 tests) |

## Residual Risks

| Risk | Likelihood | Impact | Accepted? |
|------|-----------|--------|-----------|
| KMS key deletion (data loss) | Low | High | Mitigated by KMS key rotation policy |
| IAM over-permissioning outside Terraform scope | Medium | High | Out of scope for this IaC module |
| Exfiltration over egress (not checked by firewall ingress rules) | Low | Medium | Requires VPC Service Controls (future work) |
