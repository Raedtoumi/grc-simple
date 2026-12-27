package iso27001.a8_3_test

import rego.v1
import data.iso27001.a8_3

test_deny_public_bucket if {
	count(a8_3.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.public",
		"type":    "google_storage_bucket",
		"values":  {"uniform_bucket_level_access": false, "public_access_prevention": "inherited"},
	}]}}}
}

test_allow_private_bucket if {
	count(a8_3.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.private",
		"type":    "google_storage_bucket",
		"values":  {"uniform_bucket_level_access": true, "public_access_prevention": "enforced"},
	}]}}}
}
