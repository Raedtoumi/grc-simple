package nist.ac3_test

import rego.v1
import data.nist.ac3

test_deny_public_access if {
	count(ac3.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.public",
		"type": "google_storage_bucket",
		"values": {
			"uniform_bucket_level_access": false,
			"public_access_prevention": "inherited",
		},
	}]}}}
}

test_deny_missing_prevention if {
	count(ac3.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.no_prev",
		"type": "google_storage_bucket",
		"values": {
			"uniform_bucket_level_access": true,
			"public_access_prevention": "inherited",
		},
	}]}}}
}

test_allow_compliant if {
	count(ac3.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.good",
		"type": "google_storage_bucket",
		"values": {
			"uniform_bucket_level_access": true,
			"public_access_prevention": "enforced",
		},
	}]}}}
}
