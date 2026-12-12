#!/usr/bin/env bash
# Run the HIPAA Rego suite against a Terraform plan JSON and gate on the result.
#
# Uses Conftest's own exit code (non-zero on any deny) as the gate, and always
# writes machine-readable results for the evidence bundle, pass or fail.
#
# Usage: scripts/policy-gate.sh <plan.json> [results.json]
set -euo pipefail

PLAN_JSON="${1:?usage: policy-gate.sh <plan.json> [results.json]}"
RESULTS="${2:-$(dirname "$PLAN_JSON")/conftest.json}"
POLICY_DIR="$(cd "$(dirname "$0")/.." && pwd)/policies"

set +e
conftest test "$PLAN_JSON" -p "$POLICY_DIR" --all-namespaces --output json > "$RESULTS"
STATUS=$?
set -e

# Human-readable summary. Messages carry resource addresses and control IDs,
# never planned values, so they are safe for a public CI log.
conftest test "$PLAN_JSON" -p "$POLICY_DIR" --all-namespaces --no-color || true

if [[ $STATUS -eq 0 ]]; then
  echo "policy-gate: PASS"
else
  echo "policy-gate: FAIL (see $RESULTS)"
fi
exit "$STATUS"
