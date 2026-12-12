# Shared plan fixtures for the per-policy unit tests (*_test.rego).
#
# `governed` mirrors `terraform show -json` of this repo planned against live
# state: every remediation present, all values known.
# `starter` mirrors a fresh plan of the original starter: no remediations,
# IAM policy text unknown at plan time.
# `governed_with(overrides)` swaps one piece of `governed` to build a
# targeted failing case.
package tests.fixtures

import rego.v1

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

key := "arn:aws:kms:us-east-1:111122223333:key/1"

######################################################################
# Policy documents
######################################################################

tls_policy := json.marshal({"Version": "2012-10-17", "Statement": [{
	"Effect": "Deny",
	"Principal": "*",
	"Action": "s3:*",
	"Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"],
	"Condition": {"Bool": {"aws:SecureTransport": "false"}},
}]})

no_tls_policy := json.marshal({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]})

least_privilege := json.marshal({"Version": "2012-10-17", "Statement": [
	{"Effect": "Allow", "Action": ["dynamodb:PutItem"], "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/t"},
	{"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "arn:aws:s3:::b/uploads/*"},
	{"Effect": "Allow", "Action": ["xray:PutTraceSegments"], "Resource": "*"},
]})

wildcard_policy := json.marshal({"Version": "2012-10-17", "Statement": [
	{"Effect": "Allow", "Action": "dynamodb:*", "Resource": "arn:aws:dynamodb:us-east-1:111122223333:table/t"},
]})

not_action_policy := json.marshal({"Version": "2012-10-17", "Statement": [
	{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
]})

######################################################################
# Resource fixtures
######################################################################

bucket_rc := rc("aws_s3_bucket", "uploads", {"bucket": "b"}, {})

bucket_cfg := cfg("aws_s3_bucket", "uploads", {})

sse_rc(algorithm) := rc(
	"aws_s3_bucket_server_side_encryption_configuration", "uploads",
	{"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": algorithm}]}]}, {},
)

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

versioning_rc(status) := rc("aws_s3_bucket_versioning", "uploads", {"versioning_configuration": [{"status": status}]}, {})

versioning_cfg := cfg("aws_s3_bucket_versioning", "uploads", {"bucket": refs("aws_s3_bucket.uploads")})

table_rc := rc("aws_dynamodb_table", "intake", {"server_side_encryption": [{"enabled": true, "kms_key_arn": key}]}, {})

table_cfg_with_key := cfg("aws_dynamodb_table", "intake", {"server_side_encryption": [{
	"enabled": {"constant_value": true},
	"kms_key_arn": {"references": ["aws_kms_key.phi.arn", "aws_kms_key.phi"]},
}]})

table_cfg_without_key := cfg("aws_dynamodb_table", "intake", {"server_side_encryption": [{"enabled": {"constant_value": true}}]})

lambda_rc(tracing_mode, concurrency) := rc(
	"aws_lambda_function", "intake", {
		"vpc_config": [{"subnet_ids": ["subnet-1"], "security_group_ids": ["sg-1"]}],
		"tracing_config": [{"mode": tracing_mode}],
		"dead_letter_config": [{"target_arn": "arn:aws:sqs:us-east-1:111122223333:dlq"}],
		"reserved_concurrent_executions": concurrency,
	},
	{},
)

lambda_cfg(subnet_ref) := cfg("aws_lambda_function", "intake", {
	"vpc_config": [{
		"subnet_ids": {"references": [subnet_ref]},
		"security_group_ids": {"references": ["aws_security_group.lambda.id", "aws_security_group.lambda"]},
	}],
	"dead_letter_config": [{"target_arn": {"references": ["aws_sqs_queue.intake_dlq.arn", "aws_sqs_queue.intake_dlq"]}}],
})

iam_rc(policy) := rc("aws_iam_role_policy", "lambda_inline", {"policy": policy}, {})

attachment_rc(arn) := rc("aws_iam_role_policy_attachment", "lambda_basic", {"policy_arn": arn}, {})

stage_rc(burst, rate) := rc(
	"aws_apigatewayv2_stage", "default", {
		"access_log_settings": [{"destination_arn": "arn:aws:logs:us-east-1:111122223333:log-group:x"}],
		"default_route_settings": [{"throttling_burst_limit": burst, "throttling_rate_limit": rate}],
	},
	{},
)

stage_cfg := cfg("aws_apigatewayv2_stage", "default", {"access_log_settings": [{"destination_arn": {"references": ["aws_cloudwatch_log_group.api_access.arn"]}}]})

stage_cfg_no_logging := cfg("aws_apigatewayv2_stage", "default", {})

######################################################################
# Plans
######################################################################

governed_with(o) := plan(
	[
		bucket_rc,
		object.get(o, "sse_rc", sse_rc("aws:kms")),
		object.get(o, "bucket_policy_rc", bucket_policy_rc(tls_policy)),
		object.get(o, "versioning_rc", versioning_rc("Enabled")),
		table_rc,
		object.get(o, "lambda_rc", lambda_rc("Active", 10)),
		object.get(o, "iam_rc", iam_rc(least_privilege)),
		object.get(o, "attachment_rc", attachment_rc("arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole")),
		object.get(o, "stage_rc", stage_rc(50, 25)),
	],
	[
		bucket_cfg,
		object.get(o, "sse_cfg", sse_cfg_with_key),
		bucket_policy_cfg,
		versioning_cfg,
		object.get(o, "table_cfg", table_cfg_with_key),
		object.get(o, "lambda_cfg", lambda_cfg("aws_subnet.private")),
		object.get(o, "stage_cfg", stage_cfg),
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
