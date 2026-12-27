package nist.cm6

import rego.v1

required_labels := {"managed_by", "environment", "compliance_scope"}

# CM-6 Configuration Settings: all GCS buckets must carry required labels
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	some lbl in required_labels
	not r.values.labels[lbl]
	msg := sprintf("[CM-6] %s: missing required label '%s'", [r.address, lbl])
}
