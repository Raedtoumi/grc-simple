package iso27001.a8_9_test

import rego.v1
import data.iso27001.a8_9

test_deny_missing_labels if {
	count(a8_9.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.no_labels",
		"type":    "google_storage_bucket",
		"values":  {"labels": {}},
	}]}}}
}

test_allow_labeled if {
	count(a8_9.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.labeled",
		"type":    "google_storage_bucket",
		"values":  {"labels": {"managed_by": "terraform", "environment": "prod", "compliance_scope": "iso27001"}},
	}]}}}
}
