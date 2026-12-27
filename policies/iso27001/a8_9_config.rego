package iso27001.a8_9

import rego.v1

required_labels := {"managed_by", "environment", "compliance_scope"}

# A.8.9 Configuration Management: resources must carry standard configuration labels
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	some lbl in required_labels
	not r.values.labels[lbl]
	msg := sprintf("[A.8.9] %s: configuration management requires label '%s'", [r.address, lbl])
}
