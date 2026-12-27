package iso27001.a8_15_test

import rego.v1
import data.iso27001.a8_15

test_deny_unlocked_logs if {
	count(a8_15.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_logging_project_bucket_config.unlocked",
		"type":    "google_logging_project_bucket_config",
		"values":  {"locked": false},
	}]}}}
}

test_allow_locked_logs if {
	count(a8_15.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_logging_project_bucket_config.locked",
		"type":    "google_logging_project_bucket_config",
		"values":  {"locked": true},
	}]}}}
}
