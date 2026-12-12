#!/usr/bin/env python3
"""Verify the traceability chain: starter gap -> Rego policy -> OSCAL -> catalog.

Checks:
  1. The control-implementation `source` resolves to a catalog file.
  2. Every implemented-requirement control-id exists in that catalog.
  3. Every control cited in a policy's METADATA (e.g. "164.312(b)") is the
     `label` of a catalog control, and the implemented-requirement for that
     control links the policy.
  4. Every gap in GAPS.md is claimed by at least one implemented-requirement,
     and each gap's policy is linked from a requirement claiming that gap.
  5. Every relative link and rego-policy path in the component exists.

Writes oscal/TRACEABILITY.md with the resulting matrix. Exits non-zero on any
broken link. Requires `opa` on PATH (reads policy METADATA via opa inspect).
"""

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
COMPONENT = ROOT / "oscal" / "components" / "component-definition.json"
PROFILE = ROOT / "oscal" / "profiles" / "cge-p-minimum.json"
MATRIX = ROOT / "oscal" / "TRACEABILITY.md"

errors = []


def fail(msg):
    errors.append(msg)


def walk_controls(controls, out):
    for c in controls:
        label = next((p["value"] for p in c.get("props", []) if p["name"] == "label"), None)
        out[c["id"]] = {"title": c["title"], "label": label}
        walk_controls(c.get("controls", []), out)


def props(obj, name):
    return [p["value"] for p in obj.get("props", []) if p["name"] == name]


# --- Component and catalog -------------------------------------------------
comp = json.loads(COMPONENT.read_text())["component-definition"]
impls = [ci for c in comp["components"] for ci in c["control-implementations"]]
catalog = {}
for ci in impls:
    src = (COMPONENT.parent / ci["source"]).resolve()
    if not src.is_file():
        fail(f"control-implementation source does not resolve: {ci['source']}")
        continue
    cat = json.loads(src.read_text())["catalog"]
    for g in cat.get("groups", []):
        walk_controls(g.get("controls", []), catalog)
    walk_controls(cat.get("controls", []), catalog)

label_to_id = {v["label"]: k for k, v in catalog.items() if v["label"]}
reqs = [r for ci in impls for r in ci["implemented-requirements"]]
by_control = {r["control-id"]: r for r in reqs}

for r in reqs:
    if r["control-id"] not in catalog:
        fail(f"implemented-requirement control-id not in catalog: {r['control-id']}")
    for path in props(r, "rego-policy"):
        if not (ROOT / path).is_file():
            fail(f"{r['control-id']}: rego-policy path missing: {path}")
    for link in r.get("links", []):
        href = link["href"]
        if not href.startswith(("http", "#", "s3://")) and not (COMPONENT.parent / href).resolve().exists():
            fail(f"{r['control-id']}: link does not resolve: {href}")

# --- Profile -----------------------------------------------------------------
profile = json.loads(PROFILE.read_text())["profile"]
selected = set()
for imp in profile["imports"]:
    if not (PROFILE.parent / imp["href"]).resolve().is_file():
        fail(f"profile import does not resolve: {imp['href']}")
    for inc in imp.get("include-controls", []):
        selected.update(inc.get("with-ids", []))
for cid in selected - set(catalog):
    fail(f"profile selects {cid}, which is not in the catalog")
for r in reqs:
    if r["control-id"] not in selected:
        fail(f"profile does not select implemented control {r['control-id']}")

# --- Evidence -----------------------------------------------------------------
receipts = sorted((ROOT / "evidence" / "receipts").glob("*.json"))
if receipts:
    bundle_uris = {json.loads(f.read_text())["bundle_uri"] for f in receipts}
    for r in reqs:
        ev = [l["href"] for l in r.get("links", []) if l["rel"] == "evidence" and l["href"].endswith(".tar.gz")]
        if not ev:
            fail(f"{r['control-id']}: no rel=evidence link to a signed bundle")
        for href in ev:
            if href not in bundle_uris:
                fail(f"{r['control-id']}: evidence link {href} matches no committed receipt")
else:
    print("note: no receipts in evidence/receipts/ yet; evidence links not checked")

# --- Policies ----------------------------------------------------------------
inspect = json.loads(subprocess.run(
    ["opa", "inspect", "-a", str(ROOT / "policies"), "--format", "json"],
    check=True, capture_output=True, text=True,
).stdout)
policies = []
for a in inspect.get("annotations", []):
    custom = a["annotations"].get("custom") or {}
    if "gap" not in custom:
        continue
    file = str(Path(a["location"]["file"]).resolve().relative_to(ROOT))
    policies.append({
        "file": file, "gap": custom["gap"], "controls": custom.get("controls", []),
        "title": a["annotations"].get("title", ""), "severity": custom.get("severity", ""),
    })

rows = []
for p in policies:
    for label in p["controls"]:
        cid = label_to_id.get(label)
        if not cid:
            fail(f"{p['file']}: control {label!r} is not a label in the catalog")
            continue
        req = by_control.get(cid)
        if not req:
            fail(f"{p['file']}: no implemented-requirement for {cid} ({label})")
            continue
        if p["file"] not in props(req, "rego-policy"):
            fail(f"{p['file']}: implemented-requirement {cid} does not link this policy")
        if p["gap"] not in props(req, "gap"):
            fail(f"{p['file']}: implemented-requirement {cid} does not claim {p['gap']}")
        rows.append((p["gap"], p["file"], label, cid, catalog[cid]["title"], props(req, "implementation-status")[0]))

# --- Gaps --------------------------------------------------------------------
gaps = sorted(set(re.findall(r"\|\s*(GAP-\d{2})\s*\|", (ROOT / "GAPS.md").read_text())))
claimed = {g for r in reqs for g in props(r, "gap")}
for g in gaps:
    if g not in claimed:
        fail(f"{g} (GAPS.md) is not claimed by any implemented-requirement")
    if not any(p["gap"] == g for p in policies):
        fail(f"{g} has no Rego policy")

# --- Matrix --------------------------------------------------------------------
lines = [
    "# Traceability matrix",
    "",
    "Generated by `scripts/check_oscal_trace.py`. Each row is one verified link in the chain",
    "starter gap → Rego policy → OSCAL implemented-requirement → catalog control.",
    "",
    "| Gap | Rego policy | Policy control | OSCAL control-id | Catalog control | Status |",
    "|---|---|---|---|---|---|",
]
for gap, file, label, cid, title, status in sorted(rows):
    lines.append(f"| {gap} | `{file}` | {label} | `{cid}` | {title} | {status} |")

lines += [
    "",
    "## Controls implemented without a starter gap",
    "",
    "| OSCAL control-id | Catalog control | Status |",
    "|---|---|---|",
]
for r in reqs:
    if not props(r, "gap"):
        cid = r["control-id"]
        lines.append(f"| `{cid}` | {catalog.get(cid, {}).get('title', '?')} ({catalog.get(cid, {}).get('label', '')}) | {props(r, 'implementation-status')[0]} |")

MATRIX.write_text("\n".join(lines) + "\n")

if errors:
    print("TRACE FAILED:")
    for e in errors:
        print(f"  - {e}")
    sys.exit(1)

print(f"trace OK: {len(gaps)} gaps, {len(policies)} policies, {len(rows)} policy→control links, "
      f"{len(reqs)} implemented requirements, {len(catalog)} catalog controls")
print(f"wrote {MATRIX.relative_to(ROOT)}")
