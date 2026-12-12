#!/usr/bin/env bash
# Package one pipeline run's evidence into a single tarball plus its SHA-256.
#
# Bundle contents: plan (binary + JSON), Conftest results, apply log,
# Terraform outputs, SHA256SUMS of each file, and a manifest linking the
# evidence to the commit, workflow run, actor and policy-gate result.
#
# Output (vault layout expected by scripts/verify-evidence.sh):
#   <out-dir>/evidence-<run_id>-<sha12>.tar.gz
#   <out-dir>/evidence-<run_id>-<sha12>.tar.gz.sha256   (hex digest only)
#
# Usage: scripts/capture-evidence.sh <build-dir> <out-dir>
# Sets the GitHub Actions output `bundle` to the tarball's file name.
set -euo pipefail

BUILD="${1:?build dir}"
OUT="${2:?out dir}"
SHA="${GITHUB_SHA:-$(git rev-parse HEAD)}"
RUN_ID="${GITHUB_RUN_ID:-local}"
NAME="evidence-${RUN_ID}-${SHA:0:12}"

if command -v sha256sum >/dev/null 2>&1; then SHASUM="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHASUM="shasum -a 256"
else echo "Need sha256sum or shasum" >&2; exit 2; fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$NAME"
mkdir -p "$STAGE" "$OUT"

for f in tfplan plan.json conftest.json apply.txt outputs.json; do
  if [ -f "$BUILD/$f" ]; then cp "$BUILD/$f" "$STAGE/"; fi
done

failures=$(jq '[.[].failures // [] | length] | add // 0' "$STAGE/conftest.json")
warnings=$(jq '[.[].warnings // [] | length] | add // 0' "$STAGE/conftest.json")

( cd "$STAGE" && $SHASUM -- * > SHA256SUMS )

jq -n \
  --arg repo "${GITHUB_REPOSITORY:-local}" \
  --arg sha "$SHA" \
  --arg ref "${GITHUB_REF:-local}" \
  --arg run_id "$RUN_ID" \
  --arg run_attempt "${GITHUB_RUN_ATTEMPT:-1}" \
  --arg actor "${GITHUB_ACTOR:-local}" \
  --arg workflow "${GITHUB_WORKFLOW_REF:-local}" \
  --arg created "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --argjson failures "$failures" \
  --argjson warnings "$warnings" \
  '{
    schema: "acme-health/evidence/v1",
    framework: "hipaa",
    catalog: "oscal/catalog/hipaa-security-rule-sp800-66r2.json (NIST SP 800-66 Rev. 2)",
    repository: $repo, commit: $sha, ref: $ref,
    workflow: $workflow, run_id: $run_id, run_attempt: $run_attempt, actor: $actor,
    created_utc: $created,
    policy_gate: { failures: $failures, warnings: $warnings, result: (if $failures == 0 then "pass" else "fail" end) },
    controls_evaluated: ["164.308(a)(1)(ii)(D)", "164.308(a)(7)", "164.308(a)(7)(ii)(A)", "164.312(a)(1)", "164.312(a)(2)(iv)", "164.312(b)", "164.312(e)(1)"]
  }' > "$STAGE/manifest.json"

tar -czf "$OUT/${NAME}.tar.gz" -C "$WORK" "$NAME"
$SHASUM "$OUT/${NAME}.tar.gz" | awk '{print $1}' > "$OUT/${NAME}.tar.gz.sha256"

echo "bundle: $OUT/${NAME}.tar.gz ($(cat "$OUT/${NAME}.tar.gz.sha256"))"
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "bundle=${NAME}.tar.gz" >> "$GITHUB_OUTPUT"; fi
