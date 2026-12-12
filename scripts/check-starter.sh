#!/usr/bin/env bash
# Prove the policy suite catches every gap in the original, ungoverned starter.
#
# Rebuilds the starter's Terraform from this repo's first commit in a temp
# directory, runs a fresh plan (read-only; needs AWS credentials for data
# sources), and asserts that conftest reports a failure for each of GAP-01
# through GAP-08.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
ROOT_COMMIT="$(git -C "$REPO" rev-list --max-parents=0 HEAD)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

mkdir -p "$WORK/lambda"
for f in main.tf variables.tf outputs.tf lambda/handler.py; do
  git -C "$REPO" show "$ROOT_COMMIT:terraform/$f" > "$WORK/$f"
done

cd "$WORK"
terraform init -input=false >/dev/null
terraform plan -input=false -lock=false -out=starter.tfplan >/dev/null
terraform show -json starter.tfplan > starter.json

RESULTS="$(conftest test starter.json -p "$REPO/policies" --all-namespaces --no-color || true)"
echo "$RESULTS" | grep '^FAIL' || true

missing=0
for g in 01 02 03 04 05 06 07 08; do
  if echo "$RESULTS" | grep -q "^FAIL.*GAP-$g "; then
    echo "OK    GAP-$g detected"
  else
    echo "MISS  GAP-$g not detected"
    missing=1
  fi
done
exit "$missing"
