# METADATA
# title: GAP-03 — S3 buckets deny requests not made over TLS
# description: >
#   Every S3 bucket needs a bucket policy with a Deny on all principals and
#   all S3 actions when aws:SecureTransport is false. A missing policy fails.
#   A policy whose text is unknown at plan time (fresh deploy) produces a
#   warning, because its content cannot be inspected until the bucket exists.
# custom:
#   gap: GAP-03
#   framework: hipaa
#   controls:
#     - "164.312(e)(1)"
#   severity: high
#   remediation: >
#     Attach an aws_s3_bucket_policy with a Deny on s3:* for Principal "*" when aws:SecureTransport is "false", covering the bucket and bucket/*.
package compliance.hipaa.gap03_s3_tls

import rego.v1

import data.lib.terraform as tf

deny contains msg if {
	some b in tf.resources("aws_s3_bucket")
	not tls_enforced(b)
	not tls_unverifiable(b)
	msg := sprintf(
		"GAP-03 [HIPAA 164.312(e)(1)] %s: no bucket policy denying non-TLS (aws:SecureTransport=false) requests",
		[b.address],
	)
}

warn contains msg if {
	some b in tf.resources("aws_s3_bucket")
	not tls_enforced(b)
	tls_unverifiable(b)
	msg := sprintf(
		"GAP-03 [HIPAA 164.312(e)(1)] %s: bucket policy is unknown until apply; TLS enforcement re-checked on the next plan",
		[b.address],
	)
}

tls_enforced(b) if {
	some p in tf.attached("aws_s3_bucket_policy", b)
	some s in tf.as_array(tf.policy_doc(p).Statement)
	s.Effect == "Deny"
	all_principals(s.Principal)
	some a in tf.as_array(s.Action)
	a in {"s3:*", "*"}
	lower(sprintf("%v", [s.Condition.Bool["aws:SecureTransport"]])) == "false"
}

tls_unverifiable(b) if {
	some p in tf.attached("aws_s3_bucket_policy", b)
	tf.policy_unknown(p)
}

all_principals("*")

all_principals(p) if p.AWS == "*"
