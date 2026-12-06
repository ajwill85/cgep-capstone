# Offline unit tests for the HIPAA gap policies. No AWS access needed:
#   opa test policy/ -v
#
# `governed` mirrors a plan of this repo against live state (all values
# known). `starter` mirrors a fresh plan of the original starter (no
# remediations, IAM policy text unknown).
package tests.gaps

import rego.v1

import data.compliance.hipaa.gap01_s3_kms as g01
import data.compliance.hipaa.gap02_dynamodb_cmk as g02
import data.compliance.hipaa.gap03_s3_tls as g03
import data.compliance.hipaa.gap04_s3_versioning as g04
import data.compliance.hipaa.gap05_lambda_vpc as g05
import data.compliance.hipaa.gap06_lambda_resilience as g06
import data.compliance.hipaa.gap07_iam_least_privilege as g07
import data.compliance.hipaa.gap08_api_logging as g08

######################################################################
# Builders
######################################################################

rc(type, name, after, unknown) := {
	"address": sprintf("%s.%s", [type, name]),
	"mode": "managed",
	"type": type,
	"name": name,
	"change": {"actions": ["create"], "after": after, "after_unknown": unknown},
}

cfg(type, name, expressions) := {
	"address": sprintf("%s.%s", [type, name]),
	"mode": "managed",
	"type": type,
	"name": name,
	"expressions": expressions,
}

refs(addr) := {"references": [sprintf("%s.id", [addr]), addr]}

plan(changes, configs) := {
	"resource_changes": changes,
	"configuration": {"root_module": {"resources": configs}},
}

tls_policy := json.marshal({"Version": "2012-10-17", "Statement": [{
	"Effect": "Deny",
	"Principal": "*",
	"Action": "s3:*",
	"Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}]})

least_privilege := json.marshal({"Version": "2012-10-17", "Statement": [
	{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/t"},
	{"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "arn:aws:s3:::b/uploads/*"},
	{"Effect": "Allow", "Action": ["xray:PutTraceSegments"], "Resource": "*"},
]})

wildcard_policy := json.marshal({"Version": "2012-10-17", "Statement": [
	{"Effect": "Allow", "Action": "dynamodb:*", "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/t"},
]})

key := "arn:aws:kms:us-east-1:111122223333:key/1"

######################################################################
# Fixtures
######################################################################

bucket_rc := rc("aws_s3_bucket", "uploads", {"bucket": "b"}, {})

bucket_cfg := cfg("aws_s3_bucket", "uploads", {})

sse_rc(algorithm) := rc("aws_s3_bucket_server_side_encryption_configuration", "uploads", {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": algorithm}]}]}, {})

sse_cfg_with_key := cfg("aws_s3_bucket_server_side_encryption_configuration", "uploads", {
	"bucket": refs("aws_s3_bucket.uploads"),
	"rule": [{"apply_server_side_encryption_by_default": [{
		"sse_algorithm": {"constant_value": "aws:kms"},
		"kms_master_key_id": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]},
	}]}],
})

sse_cfg_without_key := cfg("aws_s3_bucket_server_side_encryption_configuration", "uploads", {
	"bucket": refs("aws_s3_bucket.uploads"),
	"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": {"constant_value": "aws:kms"}}]}],
})

bucket_policy_rc(policy) := rc("aws_s3_bucket_policy", "uploads", {"policy": policy}, {})

bucket_policy_unknown_rc := rc("aws_s3_bucket_policy", "uploads", {}, {"policy": true})

bucket_policy_cfg := cfg("aws_s3_bucket_policy", "uploads", {"bucket": refs("aws_s3_bucket.uploads")})

versioning_rc := rc("aws_s3_bucket_versioning", "uploads", {"versioning_configuration": [{"status": "Enabled"}]}, {})

versioning_cfg := cfg("aws_s3_bucket_versioning", "uploads", {"bucket": refs("aws_s3_bucket.uploads")})

table_rc := rc("aws_dynamodb_table", "intake", {"server_side_encryption": [{"enabled": true, "kms_key_arn": key}]}, {})

table_cfg := cfg("aws_dynamodb_table", "intake", {"server_side_encryption": [{
	"enabled": {"constant_value": true},
	"kms_key_arn": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]},
}]})

lambda_rc := rc("aws_lambda_function", "intake", {
	"vpc_config": [{"subnet_ids": ["subnet-1"], "security_group_ids": ["sg-1"]}],
	"tracing_config": [{"mode": "Active"}],
	"dead_letter_config": [{"target_arn": "arn:aws:sqs:us-east-1:111122223333:dlq"}],
	"reserved_concurrent_executions": 10,
}, {})

lambda_cfg(subnet_ref) := cfg("aws_lambda_function", "intake", {
	"vpc_config": [{
		"subnet_ids": {"references": [subnet_ref]},
		"security_group_ids": {"references": ["aws_security_group.lambda.id", "aws_security_group.lambda"]},
	}],
	"dead_letter_config": [{"target_arn": {"references": ["aws_sqs_queue.intake_dlq.arn", "aws_sqs_queue.intake_dlq"]}}],
})

iam_rc(policy) := rc("aws_iam_role_policy", "lambda_inline", {"policy": policy}, {})

attachment_rc(arn) := rc("aws_iam_role_policy_attachment", "lambda_basic", {"policy_arn": arn}, {})

stage_rc := rc("aws_apigatewayv2_stage", "default", {
	"access_log_settings": [{"destination_arn": "arn:aws:logs:us-east-1:111122223333:log-group:x"}],
	"default_route_settings": [{"throttling_burst_limit": 50, "throttling_rate_limit": 25}],
}, {})

stage_cfg := cfg("aws_apigatewayv2_stage", "default", {"access_log_settings": [{"destination_arn": {"references": ["aws_cloudwatch_log_group.api_access.arn"]}}]})

governed_with(overrides) := plan(
	[
		bucket_rc,
		object.get(overrides, "sse_rc", sse_rc("aws:kms")),
		object.get(overrides, "bucket_policy_rc", bucket_policy_rc(tls_policy)),
		versioning_rc,
		table_rc,
		lambda_rc,
		object.get(overrides, "iam_rc", iam_rc(least_privilege)),
		object.get(overrides, "attachment_rc", attachment_rc("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole")),
		stage_rc,
	],
	[
		bucket_cfg,
		object.get(overrides, "sse_cfg", sse_cfg_with_key),
		bucket_policy_cfg,
		versioning_cfg,
		table_cfg,
		object.get(overrides, "lambda_cfg", lambda_cfg("aws_subnet.private")),
		stage_cfg,
	],
)

governed := governed_with({})

starter := plan(
	[
		bucket_rc,
		rc("aws_dynamodb_table", "intake", {}, {"server_side_encryption": true}),
		rc("aws_lambda_function", "intake", {"vpc_config": [], "dead_letter_config": [], "reserved_concurrent_executions": -1}, {"tracing_config": true}),
		rc("aws_iam_role_policy", "lambda_inline", {}, {"policy": true}),
		rc("aws_apigatewayv2_stage", "default", {"access_log_settings": [], "default_route_settings": []}, {}),
	],
	[
		bucket_cfg,
		cfg("aws_dynamodb_table", "intake", {}),
		cfg("aws_lambda_function", "intake", {}),
		cfg("aws_apigatewayv2_stage", "default", {}),
	],
)

######################################################################
# Governed plan passes every policy
######################################################################

test_governed_passes_all if {
	count(g01.deny) == 0 with input as governed
	count(g02.deny) == 0 with input as governed
	count(g03.deny) == 0 with input as governed
	count(g03.warn) == 0 with input as governed
	count(g04.deny) == 0 with input as governed
	count(g05.deny) == 0 with input as governed
	count(g06.deny) == 0 with input as governed
	count(g07.deny) == 0 with input as governed
	count(g08.deny) == 0 with input as governed
}

######################################################################
# Original starter fails every gap
######################################################################

test_starter_gap01 if count(g01.deny) == 1 with input as starter

test_starter_gap02 if count(g02.deny) == 1 with input as starter

test_starter_gap03 if count(g03.deny) == 1 with input as starter

test_starter_gap04 if count(g04.deny) == 1 with input as starter

test_starter_gap05 if count(g05.deny) == 1 with input as starter

test_starter_gap06 if count(g06.deny) == 3 with input as starter

test_starter_gap07_fails_closed_on_unknown_policy if count(g07.deny) == 1 with input as starter

test_starter_gap08 if count(g08.deny) == 2 with input as starter

######################################################################
# Edge cases
######################################################################

test_gap01_aws_managed_key_denied if {
	count(g01.deny) == 1 with input as governed_with({"sse_cfg": sse_cfg_without_key})
}

test_gap01_sse_s3_denied if {
	count(g01.deny) == 1 with input as governed_with({"sse_rc": sse_rc("AES256")})
}

test_gap03_unknown_policy_warns_not_denies if {
	inp := governed_with({"bucket_policy_rc": bucket_policy_unknown_rc})
	count(g03.deny) == 0 with input as inp
	count(g03.warn) == 1 with input as inp
}

test_gap03_policy_without_tls_deny_denied if {
	no_tls := json.marshal({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]})
	count(g03.deny) == 1 with input as governed_with({"bucket_policy_rc": bucket_policy_rc(no_tls)})
}

test_gap05_public_subnet_denied if {
	count(g05.deny) == 1 with input as governed_with({"lambda_cfg": lambda_cfg("aws_subnet.public")})
}

test_gap07_wildcard_action_denied if {
	count(g07.deny) == 1 with input as governed_with({"iam_rc": iam_rc(wildcard_policy)})
}

test_gap07_admin_attachment_denied if {
	inp := governed_with({"attachment_rc": attachment_rc("arn:aws:iam::aws:policy/AdministratorAccess")})
	count(g07.deny) == 1 with input as inp
}
