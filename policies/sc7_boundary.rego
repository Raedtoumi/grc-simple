package nist.sc7

import rego.v1

# SC-7 Boundary Protection: no firewall rule may expose SSH (22) or RDP (3389) to 0.0.0.0/0
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_compute_firewall"
	"0.0.0.0/0" in r.values.source_ranges
	some allow in r.values.allow
	some port in allow.ports
	port in {"22", "3389"}
	msg := sprintf("[SC-7] %s: firewall exposes management port %s to 0.0.0.0/0", [r.address, port])
}
