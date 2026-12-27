package iso27001.a8_24

import rego.v1

# A.8.24 Use of Cryptography: data at rest must be encrypted with customer-managed keys
deny contains msg if {
	some r in input.planned_values.root_module.resources
	r.type == "google_storage_bucket"
	enc := r.values.encryption
	not _has_cmek(enc)
	msg := sprintf("[A.8.24] %s: data at rest must use CMEK per cryptography policy", [r.address])
}

_has_cmek(enc) if {
	enc != null
	count(enc) > 0
	enc[0].default_kms_key_name != ""
	enc[0].default_kms_key_name != null
}
