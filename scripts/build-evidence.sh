#!/usr/bin/env bash
# Package one pipeline run's evidence into a single tarball plus manifest.
#
# Contents: plan (binary + JSON), Conftest results, apply log, Terraform
# outputs, and a manifest with SHA-256 digests and run metadata linking the
# evidence to the commit, workflow run and actor.
#
# Usage: scripts/build-evidence.sh <build-dir> <out-dir>
# Sets the GitHub Actions output `name` to the bundle's base name.
set -euo pipefail

BUILD="${1:?build dir}"
OUT="${2:?out dir}"
SHA="${GITHUB_SHA:-$(git rev-parse HEAD)}"
NAME="evidence-${SHA:0:12}-${GITHUB_RUN_ID:-local}"
STAGE="$(mktemp -d)/${NAME}"
mkdir -p "$STAGE" "$OUT"

for f in tfplan plan.json conftest.json apply.txt outputs.json; do
  [ -f "$BUILD/$f" ] && cp "$BUILD/$f" "$STAGE/"
done

failures=$(jq '[.[].failures // [] | length] | add // 0' "$STAGE/conftest.json")
warnings=$(jq '[.[].warnings // [] | length] | add // 0' "$STAGE/conftest.json")

( cd "$STAGE" && sha256sum -- * > SHA256SUMS ) 2>/dev/null || ( cd "$STAGE" && shasum -a 256 -- * > SHA256SUMS )

jq -n \
  --arg repo "${GITHUB_REPOSITORY:-local}" \
  --arg sha "$SHA" \
  --arg ref "${GITHUB_REF:-local}" \
  --arg run_id "${GITHUB_RUN_ID:-local}" \
  --arg run_attempt "${GITHUB_RUN_ATTEMPT:-1}" \
  --arg actor "${GITHUB_ACTOR:-local}" \
  --arg workflow "${GITHUB_WORKFLOW_REF:-local}" \
  --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --argjson failures "$failures" \
  --argjson warnings "$warnings" \
  '{
    schema: "acme-health/evidence/v1",
    framework: "hipaa",
    catalog: "NIST SP 800-66 Rev. 2",
    repository: $repo, commit: $sha, ref: $ref,
    workflow: $workflow, run_id: $run_id, run_attempt: $run_attempt, actor: $actor,
    created_utc: $created,
    policy_gate: { failures: $failures, warnings: $warnings, result: (if $failures == 0 then "pass" else "fail" end) },
    controls_evaluated: ["164.308(a)(1)(ii)(D)", "164.308(a)(7)", "164.312(a)(1)", "164.312(a)(2)(iv)", "164.312(b)", "164.312(e)(1)"]
  }' > "$STAGE/manifest.json"

tar -czf "$OUT/${NAME}.tar.gz" -C "$(dirname "$STAGE")" "$NAME"
cp "$STAGE/manifest.json" "$OUT/${NAME}.manifest.json"
rm -rf "$(dirname "$STAGE")"

echo "bundle: $OUT/${NAME}.tar.gz"
[ -n "${GITHUB_OUTPUT:-}" ] && echo "name=${NAME}" >> "$GITHUB_OUTPUT"
exit 0
