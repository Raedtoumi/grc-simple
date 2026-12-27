package nist.cm6_test

import rego.v1
import data.nist.cm6

test_deny_missing_labels if {
	count(cm6.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.no_labels",
		"type": "google_storage_bucket",
		"values": {"labels": {}},
	}]}}}
}

test_deny_partial_labels if {
	count(cm6.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.partial",
		"type": "google_storage_bucket",
		"values": {"labels": {"managed_by": "terraform"}},
	}]}}}
}

test_allow_all_labels if {
	count(cm6.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.labeled",
		"type": "google_storage_bucket",
		"values": {"labels": {
			"managed_by": "terraform",
			"environment": "prod",
			"compliance_scope": "nist-800-53",
		}},
	}]}}}
}
