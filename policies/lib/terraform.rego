# METADATA
# title: Terraform plan helpers
# description: >
#   Shared helpers for reading `terraform show -json` plan output.
#   Policies read planned values where they are known, and fall back to the
#   configuration block (always known) where a fresh plan leaves values
#   unknown, so the suite works against a brand-new copy of the starter.
package lib.terraform

import rego.v1

# Root-module managed resources that will exist after apply.
resources(type) := [r |
	some r in input.resource_changes
	r.type == type
	r.mode == "managed"
	r.change.actions != ["delete"]
]

# The configuration block for a planned resource (count/for_each instances
# share one configuration block).
config(r) := c if {
	some c in input.configuration.root_module.resources
	c.address == sprintf("%s.%s", [r.type, r.name])
}

# Planned resources of sub_type whose `bucket` argument references bucket b.
attached(sub_type, b) := [s |
	some s in resources(sub_type)
	sprintf("%s.%s", [b.type, b.name]) in config(s).expressions.bucket.references
]

as_array(x) := x if is_array(x)

as_array(x) := [x] if not is_array(x)

# Parsed IAM / resource policy document, when its value is known at plan time.
policy_doc(r) := json.unmarshal(r.change.after.policy) if is_string(r.change.after.policy)

policy_unknown(r) if r.change.after_unknown.policy == true
