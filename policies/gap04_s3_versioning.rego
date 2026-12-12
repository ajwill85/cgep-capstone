# METADATA
# title: GAP-04 — S3 buckets have versioning enabled
# description: >
#   Every S3 bucket must have versioning Enabled so PHI overwrites and deletes
#   are recoverable (contingency plan, data backup).
# custom:
#   gap: GAP-04
#   framework: hipaa
#   controls:
#     - "164.308(a)(7)"
#     - "164.308(a)(7)(ii)(A)"
#   severity: medium
#   remediation: >
#     Add aws_s3_bucket_versioning for the bucket with versioning_configuration.status = "Enabled".
package compliance.hipaa.gap04_s3_versioning

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some b in tf.resources("aws_s3_bucket")
	not versioned(b)
	msg := sprintf(
		"GAP-04 [HIPAA 164.308(a)(7)] %s: versioning is not enabled; PHI overwrites are unrecoverable",
		[b.address],
	)
}

versioned(b) if {
	some v in tf.attached("aws_s3_bucket_versioning", b)
	some c in v.change.after.versioning_configuration
	c.status == "Enabled"
}
