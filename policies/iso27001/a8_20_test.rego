package iso27001.a8_20_test

import rego.v1
import data.iso27001.a8_20

test_deny_open_ssh if {
	count(a8_20.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_compute_firewall.bad",
		"type":    "google_compute_firewall",
		"values":  {"source_ranges": ["0.0.0.0/0"], "allow": [{"protocol": "tcp", "ports": ["22"]}]},
	}]}}}
}

test_allow_restricted if {
	count(a8_20.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_compute_firewall.good",
		"type":    "google_compute_firewall",
		"values":  {"source_ranges": ["10.0.0.0/8"], "allow": [{"protocol": "tcp", "ports": ["22"]}]},
	}]}}}
}
