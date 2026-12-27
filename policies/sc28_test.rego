package nist.sc28_test

import rego.v1
import data.nist.sc28

test_deny_no_cmek if {
	count(sc28.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.no_enc",
		"type": "google_storage_bucket",
		"values": {"encryption": []},
	}]}}}
}

test_deny_null_cmek if {
	count(sc28.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.null_enc",
		"type": "google_storage_bucket",
		"values": {"encryption": null},
	}]}}}
}

test_allow_with_cmek if {
	count(sc28.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_storage_bucket.encrypted",
		"type": "google_storage_bucket",
		"values": {"encryption": [{"default_kms_key_name": "projects/p/locations/us/keyRings/kr/cryptoKeys/k"}]},
	}]}}}
}
