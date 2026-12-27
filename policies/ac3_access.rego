package nist.ac3

import rego.v1

# AC-3 Access Enforcement: GCS buckets must enable uniform access and block public
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	not r.values.uniform_bucket_level_access == true
	msg := sprintf("[AC-3] %s: uniform_bucket_level_access must be true", [r.address])
}

deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	not r.values.public_access_prevention == "enforced"
	msg := sprintf("[AC-3] %s: public_access_prevention must be 'enforced'", [r.address])
}
