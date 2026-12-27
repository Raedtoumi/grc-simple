package nist.au9

import rego.v1

# AU-9 Audit Log Protection: Cloud Logging bucket must be locked to prevent tampering
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_logging_project_bucket_config"
	not r.values.locked == true
	msg := sprintf("[AU-9] %s: Cloud Logging bucket must be locked (set locked = true)", [r.address])
}
