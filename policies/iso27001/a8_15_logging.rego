package iso27001.a8_15

import rego.v1

# A.8.15 Logging: audit log buckets must be immutably locked
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_logging_project_bucket_config"
	not r.values.locked == true
	msg := sprintf("[A.8.15] %s: logging bucket must be locked to ensure log integrity", [r.address])
}
