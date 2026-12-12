#!/usr/bin/env bash
# Layer 4 checks:
#   1. the committed OSCAL JSON matches what scripts/generate_oscal.py produces
#   2. both files validate against NIST's official OSCAL 1.1.3 JSON schemas
#      (downloaded from the release and checked against pinned SHA-256s)
#   3. the gap -> policy -> OSCAL -> catalog trace is unbroken
# Needs: python3, opa, node/npx, curl.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

OSCAL_VERSION="1.1.3"
SHA256_component="9bde069f8f65ec82ea626348cc40ae5d42b0f74c1a2a8b9289a1604bf521a15c"
SHA256_catalog="5e120afbd14c480a9498ab6388857ef32b3b880e458525e966ff7c7f59333d90"
CACHE="${OSCAL_SCHEMA_CACHE:-$REPO/build/oscal-schemas}"
mkdir -p "$CACHE"

echo "== 1. generated files are up to date"
python3 -I scripts/generate_oscal.py >/dev/null
if ! git diff --quiet -- oscal/component-definition.json oscal/catalog/; then
  echo "OSCAL JSON differs from generator output. Run: make oscal, then commit." >&2
  git --no-pager diff --stat -- oscal/
  exit 1
fi
echo "ok"

echo "== 2. schema validation (OSCAL ${OSCAL_VERSION})"
for s in component catalog; do
  f="$CACHE/oscal_${s}_schema.json"
  if [ ! -f "$f" ]; then
    curl -sSfL -o "$f" "https://github.com/usnistgov/OSCAL/releases/download/v${OSCAL_VERSION}/oscal_${s}_schema.json"
  fi
  actual=$( (sha256sum "$f" 2>/dev/null || shasum -a 256 "$f") | cut -d' ' -f1)
  expected_var="SHA256_${s}"
  if [ "$actual" != "${!expected_var}" ]; then
    echo "checksum mismatch for $f" >&2
    exit 1
  fi
done
AJV=(npx -y -p ajv-cli@5.0.0 -p ajv-formats@3.0.1 ajv validate --spec=draft7 --strict=false -c ajv-formats)
"${AJV[@]}" -s "$CACHE/oscal_catalog_schema.json" -d oscal/catalog/hipaa-security-rule-sp800-66r2.json 2>&1 | grep -v '^npm warn'
"${AJV[@]}" -s "$CACHE/oscal_component_schema.json" -d oscal/component-definition.json 2>&1 | grep -v '^npm warn'

echo "== 3. traceability"
python3 -I scripts/check_oscal_trace.py
