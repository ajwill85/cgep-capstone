#!/usr/bin/env bash
# Layer 4 checks:
#   1. the committed OSCAL JSON matches what scripts/generate_oscal.py produces
#   2. `trestle validate` passes for the catalog, profile and component
#   3. all three validate against NIST's official OSCAL 1.1.3 JSON schemas
#      (downloaded from the release and checked against pinned SHA-256s)
#   4. the gap -> policy -> OSCAL -> catalog trace, the profile selection and
#      the evidence links are unbroken
# Needs: python3, trestle (pip install compliance-trestle), opa, node/npx, curl.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

CATALOG="oscal/catalog/hipaa-security-rule-sp800-66r2.json"
PROFILE="oscal/profiles/cge-p-minimum.json"
COMPONENT="oscal/components/component-definition.json"

OSCAL_VERSION="1.1.3"
SHA256_component="9bde069f8f65ec82ea626348cc40ae5d42b0f74c1a2a8b9289a1604bf521a15c"
SHA256_catalog="5e120afbd14c480a9498ab6388857ef32b3b880e458525e966ff7c7f59333d90"
SHA256_profile="d14c99b4bc48cb1ef370cd27a78c23e04bab847e737e11f478b37714db30851b"
CACHE="${OSCAL_SCHEMA_CACHE:-$REPO/build/oscal-schemas}"
mkdir -p "$CACHE"

echo "== 1. generated files are up to date"
python3 -I scripts/generate_oscal.py >/dev/null
if ! git diff --quiet -- oscal/ || [ -n "$(git ls-files --others --exclude-standard -- oscal/)" ]; then
  echo "OSCAL JSON differs from generator output. Run: make oscal, then commit." >&2
  git --no-pager diff --stat -- oscal/
  exit 1
fi
echo "ok"

echo "== 2. trestle validate"
TRESTLE="${TRESTLE:-trestle}"
WS="$(mktemp -d)"
trap 'rm -rf "$WS"' EXIT
( cd "$WS" && "$TRESTLE" init >/dev/null )
mkdir -p "$WS/catalogs/hipaa-sp800-66r2" "$WS/profiles/cge-p-minimum" "$WS/component-definitions/acme-health-intake-api"
cp "$CATALOG"   "$WS/catalogs/hipaa-sp800-66r2/catalog.json"
cp "$PROFILE"   "$WS/profiles/cge-p-minimum/profile.json"
cp "$COMPONENT" "$WS/component-definitions/acme-health-intake-api/component-definition.json"
for f in catalogs/hipaa-sp800-66r2/catalog.json profiles/cge-p-minimum/profile.json \
         component-definitions/acme-health-intake-api/component-definition.json; do
  out="$( cd "$WS" && "$TRESTLE" validate -f "$f" 2>&1 )" || { echo "$out"; exit 1; }
  echo "$out" | grep -q '^VALID' || { echo "$out"; exit 1; }
  echo "VALID  $f"
done

echo "== 3. schema validation (OSCAL ${OSCAL_VERSION})"
for s in component catalog profile; do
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
"${AJV[@]}" -s "$CACHE/oscal_catalog_schema.json"   -d "$CATALOG"   2>&1 | grep -v '^npm warn'
"${AJV[@]}" -s "$CACHE/oscal_profile_schema.json"   -d "$PROFILE"   2>&1 | grep -v '^npm warn'
"${AJV[@]}" -s "$CACHE/oscal_component_schema.json" -d "$COMPONENT" 2>&1 | grep -v '^npm warn'

echo "== 4. traceability"
python3 -I scripts/check_oscal_trace.py
