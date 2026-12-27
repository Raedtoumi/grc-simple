package nist.au9_test

import rego.v1
import data.nist.au9

test_deny_unlocked_log_bucket if {
	count(au9.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_logging_project_bucket_config.unlocked",
		"type": "google_logging_project_bucket_config",
		"values": {"locked": false},
	}]}}}
}

test_deny_missing_lock if {
	count(au9.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_logging_project_bucket_config.no_lock",
		"type": "google_logging_project_bucket_config",
		"values": {},
	}]}}}
}

test_allow_locked_bucket if {
	count(au9.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_logging_project_bucket_config.locked",
		"type": "google_logging_project_bucket_config",
		"values": {"locked": true},
	}]}}}
}
