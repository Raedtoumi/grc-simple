package iso27001.a8_20

import rego.v1

# A.8.20 Network Security Controls: no unrestricted inbound access to management ports
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_compute_firewall"
	"0.0.0.0/0" in r.values.source_ranges
	some allow in r.values.allow
	some port in allow.ports
	port in {"22", "3389"}
	msg := sprintf("[A.8.20] %s: unrestricted access to management port %s violates network security controls", [r.address, port])
}
