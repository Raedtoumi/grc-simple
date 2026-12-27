package nist.sc7_test

import rego.v1
import data.nist.sc7

test_deny_open_ssh if {
	count(sc7.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_compute_firewall.bad",
		"type": "google_compute_firewall",
		"values": {
			"source_ranges": ["0.0.0.0/0"],
			"allow": [{"protocol": "tcp", "ports": ["22"]}],
		},
	}]}}}
}

test_deny_open_rdp if {
	count(sc7.deny) > 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_compute_firewall.rdp",
		"type": "google_compute_firewall",
		"values": {
			"source_ranges": ["0.0.0.0/0"],
			"allow": [{"protocol": "tcp", "ports": ["3389"]}],
		},
	}]}}}
}

test_allow_restricted_cidr if {
	count(sc7.deny) == 0 with input as {"planned_values": {"root_module": {"resources": [{
		"address": "google_compute_firewall.good",
		"type": "google_compute_firewall",
		"values": {
			"source_ranges": ["10.0.0.0/8"],
			"allow": [{"protocol": "tcp", "ports": ["22"]}],
		},
	}]}}}
}
