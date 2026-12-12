#!/usr/bin/env bash
# Verify one pipeline run's evidence in the vault. Prints CHAIN INTACT only if
# all three chain-of-custody checks hold:
#
#   1. Integrity     SHA-256 of the bundle recomputes to the stored .sha256
#   2. Authenticity  Cosign keyless signature verifies against the public
#                    Sigstore (Rekor) log, and the signing certificate names
#                    this repository's grc-gate.yml workflow on main
#   3. Preservation  Object Lock retention on the bundle has not expired
#
# Same checks and vault layout (runs/<run_id>/) as the course's Lab 4.4
# verify-evidence.sh, with a stricter certificate identity.
#
# Usage: scripts/verify-evidence.sh <run_id> [--vault <bucket>] [--profile <aws-profile>]
#        EVIDENCE_VAULT may be set instead of --vault; defaults to the
#        evidence_vault_bucket Terraform output.
set -euo pipefail

RUN_ID="${1:?usage: verify-evidence.sh <run_id> [--vault <bucket>] [--profile <p>]}"
shift || true
VAULT="${EVIDENCE_VAULT:-}"
AWS_ARGS=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --vault)   VAULT="$2"; shift 2 ;;
    --profile) AWS_ARGS=(--profile "$2"); shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 2 ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
if [[ -z "$VAULT" ]]; then
  VAULT="$(terraform -chdir="$REPO_ROOT/terraform" output -raw evidence_vault_bucket 2>/dev/null || true)"
fi
[[ -n "$VAULT" ]] || { echo "Set --vault or EVIDENCE_VAULT" >&2; exit 2; }

IDENTITY_REGEXP='^https://github\.com/ajwill85/cgep-capstone/\.github/workflows/grc-gate\.yml@refs/heads/main$'
ISSUER='https://token.actions.githubusercontent.com'

if command -v sha256sum >/dev/null 2>&1; then SHASUM="sha256sum"
elif command -v shasum >/dev/null 2>&1; then SHASUM="shasum -a 256"
else echo "Need sha256sum or shasum" >&2; exit 2; fi

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
cd "$WORK"
PREFIX="runs/${RUN_ID}"

aws "${AWS_ARGS[@]}" s3 cp "s3://${VAULT}/${PREFIX}/" . --recursive --only-show-errors \
  --exclude "*" --include "evidence-*.tar.gz*" --include "receipt.json"

BUNDLE="$(ls evidence-*.tar.gz 2>/dev/null | head -1 || true)"
[[ -n "$BUNDLE" ]] || { echo "FAIL: no bundle under s3://${VAULT}/${PREFIX}/"; exit 1; }
echo "bundle: s3://${VAULT}/${PREFIX}/${BUNDLE}"

# 1. Integrity
EXPECTED="$(tr -d '[:space:]' < "${BUNDLE}.sha256")"
ACTUAL="$($SHASUM "$BUNDLE" | awk '{print $1}')"
[[ "$EXPECTED" == "$ACTUAL" ]] || { echo "FAIL: SHA-256 mismatch (expected $EXPECTED, got $ACTUAL)"; exit 1; }
echo "1. integrity     OK  sha256 $ACTUAL"

# 2. Authenticity + timestamp (Rekor transparency log)
cosign verify-blob \
  --bundle "${BUNDLE}.sig.bundle" \
  --certificate-identity-regexp "$IDENTITY_REGEXP" \
  --certificate-oidc-issuer "$ISSUER" \
  "$BUNDLE" >/dev/null 2>&1 || { echo "FAIL: cosign signature did not verify"; exit 1; }
echo "2. authenticity  OK  signed by grc-gate.yml@refs/heads/main, logged in Rekor"

# 3. Preservation
read -r MODE RETAIN_UNTIL < <(aws "${AWS_ARGS[@]}" s3api get-object-retention \
  --bucket "$VAULT" --key "${PREFIX}/${BUNDLE}" \
  --query '[Retention.Mode, Retention.RetainUntilDate]' --output text)
NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
[[ "$RETAIN_UNTIL" > "$NOW" ]] || { echo "FAIL: Object Lock retention expired ($RETAIN_UNTIL)"; exit 1; }
echo "3. preservation  OK  Object Lock $MODE until $RETAIN_UNTIL"

echo "CHAIN INTACT for run ${RUN_ID}"
