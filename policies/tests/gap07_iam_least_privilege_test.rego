# Unit tests for GAP-07: IAM policies grant least privilege.
# Run: opa test ./policies
package tests.gap07

import rego.v1

import data.compliance.hipaa.gap07_iam_least_privilege as p
import data.tests.fixtures as f

test_pass_governed_plan if count(p.deny) == 0 with input as f.governed

test_fail_closed_when_policy_unknown if count(p.deny) == 1 with input as f.starter

test_fail_wildcard_action if {
	count(p.deny) == 1 with input as f.governed_with({"iam_rc": f.iam_rc(f.wildcard_policy)})
}

test_fail_not_action_allow if {
	count(p.deny) == 1 with input as f.governed_with({"iam_rc": f.iam_rc(f.not_action_policy)})
}

test_fail_admin_managed_policy if {
	inp := f.governed_with({"attachment_rc": f.attachment_rc("arn:aws:iam::aws:policy/AdministratorAccess")})
	count(p.deny) == 1 with input as inp
}

test_deny_message_cites_control if {
	some msg in p.deny with input as f.starter
	contains(msg, "164.312(a)(1)")
}
