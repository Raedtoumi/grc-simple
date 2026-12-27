terraform {
  required_version = ">= 1.6"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

variable "project_id" {
  type        = string
  description = "GCP project ID"
}

variable "kms_key_id" {
  type        = string
  description = "Full KMS key resource ID for CMEK encryption"
}

variable "environment" {
  type        = string
  default     = "production"
  description = "Deployment environment (production, staging, dev)"
}

# SC-28 / A.8.24 — CMEK encryption at rest
# AC-3 / A.8.3  — Uniform access + public access prevention
# CM-6 / A.8.9  — Required configuration labels
# AU-9 / A.8.15 — Locked log retention
resource "google_storage_bucket" "this" {
  name                        = "${var.project_id}-compliant-data"
  location                    = "US"
  project                     = var.project_id
  uniform_bucket_level_access = true        # AC-3
  public_access_prevention    = "enforced"  # AC-3

  encryption {
    default_kms_key_name = var.kms_key_id  # SC-28
  }

  retention_policy {
    retention_period = 7776000  # 90 days — AU-9
    is_locked        = true
  }

  versioning {
    enabled = true
  }

  labels = {
    managed_by       = "terraform"
    environment      = var.environment
    compliance_scope = "nist-800-53"
  }
}
