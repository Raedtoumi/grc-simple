package nist.sc28

import rego.v1

# SC-28 Protection of Information at Rest: GCS buckets must use CMEK
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	enc := r.values.encryption
	not _has_cmek(enc)
	msg := sprintf("[SC-28] %s: GCS bucket lacks CMEK encryption", [r.address])
}

_has_cmek(enc) if {
	enc != null
	count(enc) > 0
	enc[0].default_kms_key_name != ""
	enc[0].default_kms_key_name != null
}
