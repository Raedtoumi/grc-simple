package iso27001.a8_3

import rego.v1

# A.8.3 Information Access Restriction: storage must not be publicly accessible
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	not r.values.uniform_bucket_level_access == true
	msg := sprintf("[A.8.3] %s: access restriction requires uniform_bucket_level_access = true", [r.address])
}

deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	not r.values.public_access_prevention == "enforced"
	msg := sprintf("[A.8.3] %s: public_access_prevention must be 'enforced'", [r.address])
}
