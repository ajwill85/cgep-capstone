#!/usr/bin/env python3
"""Generate the Layer 4 OSCAL artifacts from one source of truth.

Outputs (OSCAL 1.1.3 JSON):
  oscal/catalog/hipaa-security-rule-sp800-66r2.json
      A catalog of the HIPAA Security Rule standards and implementation
      specifications this workload touches. NIST publishes no official OSCAL
      catalog for HIPAA; this one is derived from 45 CFR Part 164 Subpart C,
      organized and cross-referenced per NIST SP 800-66 Rev. 2. Each control's
      `label` prop carries the regulatory citation, e.g. "164.312(a)(2)(iv)".

  oscal/components/component-definition.json
      How the governed Patient Intake API implements those controls. Every
      implemented-requirement names the starter gaps it closes, the Rego policy
      that enforces it, the Terraform resources that implement it, and links to
      the latest signed evidence bundle in the vault (from evidence/receipts/).

  oscal/profiles/cge-p-minimum.json
      A profile selecting, from the catalog, the controls the component
      implements.

UUIDs are derived deterministically (uuid5), so regenerating only changes
the files when the content changes. Run: python3 scripts/generate_oscal.py
"""

import json
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = ROOT / "oscal"
CATALOG_PATH = OUT_DIR / "catalog" / "hipaa-security-rule-sp800-66r2.json"
COMPONENT_PATH = OUT_DIR / "components" / "component-definition.json"
PROFILE_PATH = OUT_DIR / "profiles" / "cge-p-minimum.json"
RECEIPTS_DIR = ROOT / "evidence" / "receipts"
CATALOG_FROM_SUBDIR = "../catalog/hipaa-security-rule-sp800-66r2.json"

OSCAL_VERSION = "1.1.3"
LAST_MODIFIED = "2026-12-12T00:00:00Z"
DOC_VERSION = "1.0.0"

# Namespace for props that are not part of the NIST OSCAL vocabulary.
NS = "https://github.com/ajwill85/cgep-capstone/ns/oscal"
UUID_NS = uuid.UUID("6f1b3c2e-6a43-4b8e-9d55-2a1c0f6e7b10")

SP800_66R2_URL = "https://csrc.nist.gov/pubs/sp/800/66/r2/final"
CFR_URL = "https://www.ecfr.gov/current/title-45/subtitle-A/subchapter-C/part-164/subpart-C"
AWS_HTTP_VS_REST_URL = "https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vs-rest.html"


def uid(*parts: str) -> str:
    return str(uuid.uuid5(UUID_NS, "/".join(parts)))


def prop(name, value, ns=NS, remarks=None):
    p = {"name": name, "value": value}
    if ns:
        p["ns"] = ns
    if remarks:
        p["remarks"] = remarks
    return p


######################################################################
# Catalog content: 45 CFR 164 Subpart C, cross-referenced to SP 800-66r2
######################################################################

# (id, label, title, spec_type, sp800_66r2_section, regulation text, children)
CATALOG = [
    {
        "group": ("administrative", "Administrative Safeguards (45 CFR 164.308)"),
        "controls": [
            (
                "hipaa-164.308.a.1", "164.308(a)(1)", "Security Management Process", "Standard", "5.1.1",
                "Implement policies and procedures to prevent, detect, contain, and correct security violations.",
                [
                    (
                        "hipaa-164.308.a.1.ii.d", "164.308(a)(1)(ii)(D)", "Information System Activity Review",
                        "Required", "5.1.1 (Key Activity 5.1.1.7)",
                        "Implement procedures to regularly review records of information system activity, such as "
                        "audit logs, access reports, and security incident tracking reports.",
                    ),
                ],
            ),
            (
                "hipaa-164.308.a.7", "164.308(a)(7)", "Contingency Plan", "Standard", "5.1.7",
                "Establish (and implement as needed) policies and procedures for responding to an emergency or "
                "other occurrence (for example, fire, vandalism, system failure, and natural disaster) that "
                "damages systems that contain electronic protected health information.",
                [
                    (
                        "hipaa-164.308.a.7.ii.a", "164.308(a)(7)(ii)(A)", "Data Backup Plan", "Required", "5.1.7",
                        "Establish and implement procedures to create and maintain retrievable exact copies of "
                        "electronic protected health information.",
                    ),
                ],
            ),
        ],
    },
    {
        "group": ("technical", "Technical Safeguards (45 CFR 164.312)"),
        "controls": [
            (
                "hipaa-164.312.a.1", "164.312(a)(1)", "Access Control", "Standard", "5.3.1",
                "Implement technical policies and procedures for electronic information systems that maintain "
                "electronic protected health information to allow access only to those persons or software "
                "programs that have been granted access rights as specified in § 164.308(a)(4).",
                [
                    (
                        "hipaa-164.312.a.2.iv", "164.312(a)(2)(iv)", "Encryption and Decryption", "Addressable",
                        "5.3.1",
                        "Implement a mechanism to encrypt and decrypt electronic protected health information.",
                    ),
                ],
            ),
            (
                "hipaa-164.312.b", "164.312(b)", "Audit Controls", "Standard", "5.3.2",
                "Implement hardware, software, and/or procedural mechanisms that record and examine activity in "
                "information systems that contain or use electronic protected health information.",
                [],
            ),
            (
                "hipaa-164.312.c.1", "164.312(c)(1)", "Integrity", "Standard", "5.3.3",
                "Implement policies and procedures to protect electronic protected health information from "
                "improper alteration or destruction.",
                [],
            ),
            (
                "hipaa-164.312.d", "164.312(d)", "Person or Entity Authentication", "Standard", "5.3.4",
                "Implement procedures to verify that a person or entity seeking access to electronic protected "
                "health information is the one claimed.",
                [],
            ),
            (
                "hipaa-164.312.e.1", "164.312(e)(1)", "Transmission Security", "Standard", "5.3.5",
                "Implement technical security measures to guard against unauthorized access to electronic "
                "protected health information that is being transmitted over an electronic communications "
                "network.",
                [],
            ),
        ],
    },
    {
        "group": ("documentation", "Policies, Procedures and Documentation Requirements (45 CFR 164.316)"),
        "controls": [
            (
                "hipaa-164.316.b.1", "164.316(b)(1)", "Documentation", "Standard", "5.5",
                "Maintain the policies and procedures implemented to comply with this subpart in written (which "
                "may be electronic) form; and if an action, activity or assessment is required by this subpart "
                "to be documented, maintain a written (which may be electronic) record of the action, activity, "
                "or assessment.",
                [
                    (
                        "hipaa-164.316.b.2.i", "164.316(b)(2)(i)", "Time Limit", "Required", "5.5",
                        "Retain the documentation required by paragraph (b)(1) of this section for 6 years from the "
                        "date of its creation or the date when it last was in effect, whichever is later.",
                    ),
                ],
            ),
        ],
    },
]

RES_CFR = uid("resource", "45cfr164")
RES_SP800_66 = uid("resource", "sp800-66r2")


def build_control(cid, label, title, spec, section, text, children=None):
    control = {
        "id": cid,
        "class": "hipaa-" + spec.lower(),
        "title": title,
        "props": [
            prop("label", label, ns=None),
            prop("implementation-specification", spec),
            prop("sp800-66r2-section", section),
        ],
        "links": [
            {"href": f"#{RES_CFR}", "rel": "reference", "text": f"45 CFR {label}"},
            {"href": f"#{RES_SP800_66}", "rel": "reference", "text": f"NIST SP 800-66 Rev. 2, Section {section}"},
        ],
        "parts": [{"id": f"{cid}_smt", "name": "statement", "prose": text}],
    }
    if children:
        control["controls"] = [build_control(*c) for c in children]
    return control


def build_catalog():
    groups = []
    for g in CATALOG:
        gid, gtitle = g["group"]
        groups.append({
            "id": gid,
            "class": "hipaa-safeguard-category",
            "title": gtitle,
            "controls": [build_control(*c) for c in g["controls"]],
        })
    return {
        "catalog": {
            "uuid": uid("catalog"),
            "metadata": {
                "title": "HIPAA Security Rule (subset) — derived from NIST SP 800-66 Rev. 2",
                "last-modified": LAST_MODIFIED,
                "version": DOC_VERSION,
                "oscal-version": OSCAL_VERSION,
                "props": [prop("catalog-basis", "NIST SP 800-66 Rev. 2")],
                "remarks": (
                    "NIST does not publish an OSCAL catalog for the HIPAA Security Rule. This catalog encodes the "
                    "standards and implementation specifications of 45 CFR Part 164 Subpart C that apply to the "
                    "Acme Health Patient Intake API, organized and cross-referenced per NIST SP 800-66 Rev. 2. "
                    "Control IDs are OSCAL tokens; the regulatory citation is the `label` prop of each control. "
                    "It is a subset, not the full rule."
                ),
            },
            "groups": groups,
            "back-matter": {"resources": [
                {
                    "uuid": RES_CFR,
                    "title": "45 CFR Part 164 Subpart C — Security Standards for the Protection of ePHI",
                    "rlinks": [{"href": CFR_URL}],
                },
                {
                    "uuid": RES_SP800_66,
                    "title": "NIST SP 800-66 Rev. 2 — Implementing the HIPAA Security Rule: A Cybersecurity Resource Guide",
                    "rlinks": [{"href": SP800_66R2_URL}],
                },
            ]},
        }
    }


######################################################################
# Component content: how the governed workload implements each control
######################################################################

# status: implemented | partial | planned
# layers: where the control is enforced (terraform, rego, pipeline, process)
REQUIREMENTS = [
    {
        "control": "hipaa-164.312.a.2.iv",
        "status": "implemented",
        "gaps": ["GAP-01", "GAP-02"],
        "policies": ["policies/gap01_s3_kms.rego", "policies/gap02_dynamodb_cmk.rego"],
        "layers": ["terraform", "rego", "pipeline"],
        "resources": [
            "aws_kms_key.phi", "aws_s3_bucket_server_side_encryption_configuration.uploads",
            "aws_dynamodb_table.intake", "aws_sqs_queue.intake_dlq",
        ],
        "files": ["terraform/grc_baseline.tf", "terraform/gap_remediations.tf", "terraform/main.tf"],
        "secondary": {"soc2-tsc": ["CC6.1"], "cmmc-l2": ["SC.L2-3.13.11"]},
        "description": (
            "PHI at rest is encrypted under a customer-managed KMS key (aws_kms_key.phi, automatic annual "
            "rotation) that Acme controls, rather than AWS-owned or AWS-managed keys. GAP-01: the uploads bucket "
            "defaults to SSE-KMS with that key and an S3 Bucket Key. GAP-02: the submissions table declares "
            "server_side_encryption with kms_key_arn set to that key. The dead-letter queue, which can hold "
            "failed PHI payloads, uses the same key. The Lambda role may use the key only through S3, DynamoDB "
            "and SQS (kms:ViaService). Rego policies gap01 and gap02 fail any plan that removes the CMK, "
            "including SSE-KMS without an explicit key."
        ),
        "remarks": (
            "164.312(a)(2)(iv) is an addressable implementation specification. Acme has determined encryption "
            "at rest is reasonable and appropriate for this workload and implements it as specified; no "
            "alternative measure is documented."
        ),
    },
    {
        "control": "hipaa-164.312.e.1",
        "status": "implemented",
        "gaps": ["GAP-03", "GAP-05"],
        "policies": ["policies/gap03_s3_tls.rego", "policies/gap05_lambda_vpc.rego"],
        "layers": ["terraform", "rego", "pipeline"],
        "resources": [
            "aws_s3_bucket_policy.uploads", "aws_lambda_function.intake", "aws_security_group.lambda",
            "aws_vpc_endpoint.s3", "aws_vpc_endpoint.dynamodb", "aws_route_table.private",
        ],
        "files": ["terraform/gap_remediations.tf", "terraform/main.tf"],
        "secondary": {"soc2-tsc": ["CC6.6", "CC6.7"], "cmmc-l2": ["SC.L2-3.13.1", "SC.L2-3.13.8"]},
        "description": (
            "GAP-03: the uploads bucket policy denies every S3 action from every principal when "
            "aws:SecureTransport is false, so PHI objects can only be written or read over TLS. GAP-05: the "
            "intake Lambda runs in the VPC's private subnets. Its security group allows only HTTPS egress to "
            "the S3 and DynamoDB gateway endpoints' prefix lists, and the private route table has no internet "
            "route, so PHI travels from the function to the data stores without leaving the AWS network and "
            "the function cannot exfiltrate to the internet. The API Gateway HTTP API serves HTTPS only. Rego "
            "policies gap03 and gap05 fail plans that remove the TLS deny, detach the function from the VPC, or "
            "place it in a public subnet."
        ),
        "remarks": None,
    },
    {
        "control": "hipaa-164.308.a.7",
        "status": "partial",
        "gaps": ["GAP-04"],
        "policies": ["policies/gap04_s3_versioning.rego"],
        "layers": ["terraform", "rego", "process"],
        "resources": ["aws_s3_bucket_versioning.uploads", "aws_dynamodb_table.intake"],
        "files": ["terraform/gap_remediations.tf", "terraform/main.tf"],
        "secondary": {"soc2-tsc": ["A1.2"], "cmmc-l2": ["MP.L2-3.8.9"]},
        "description": (
            "The technical recovery capability of the contingency plan is implemented: PHI objects are "
            "versioned (GAP-04) and the submissions table has point-in-time recovery, so data damaged by a "
            "system failure or bad write can be restored. The whole stack is reproducible from Terraform via "
            "the pipeline."
        ),
        "remarks": (
            "Partial. The organizational elements of 164.308(a)(7) — disaster recovery plan, emergency mode "
            "operation plan, testing and revision procedures, and the applications and data criticality "
            "analysis — are process controls outside this repository. Multi-region failover is out of scope "
            "for the capstone workload (WORKLOAD.md)."
        ),
    },
    {
        "control": "hipaa-164.308.a.7.ii.a",
        "status": "implemented",
        "gaps": ["GAP-04"],
        "policies": ["policies/gap04_s3_versioning.rego"],
        "layers": ["terraform", "rego", "pipeline"],
        "resources": ["aws_s3_bucket_versioning.uploads", "aws_dynamodb_table.intake"],
        "files": ["terraform/gap_remediations.tf", "terraform/main.tf"],
        "secondary": {"soc2-tsc": ["A1.2"], "cmmc-l2": ["MP.L2-3.8.9"]},
        "description": (
            "Retrievable exact copies of ePHI are maintained. GAP-04: versioning is enabled on the uploads "
            "bucket, so every overwrite or delete keeps the prior version retrievable. The submissions table "
            "has point-in-time recovery (35-day window). Rego policy gap04 fails any plan that leaves an S3 "
            "bucket without versioning."
        ),
        "remarks": (
            "Copies remain in the same account and region. A production deployment would add cross-region "
            "replication or AWS Backup vaults in a separate account."
        ),
    },
    {
        "control": "hipaa-164.312.a.1",
        "status": "implemented",
        "gaps": ["GAP-07"],
        "policies": ["policies/gap07_iam_least_privilege.rego"],
        "layers": ["terraform", "rego", "pipeline"],
        "resources": [
            "aws_iam_role_policy.lambda_inline", "aws_iam_role_policy_attachment.lambda_basic",
            "aws_iam_role.plan (bootstrap)", "aws_iam_role.apply (bootstrap)",
        ],
        "files": ["terraform/main.tf", "bootstrap/main.tf"],
        "secondary": {"soc2-tsc": ["CC6.3"], "cmmc-l2": ["AC.L2-3.1.5"]},
        "description": (
            "Software access to ePHI is limited to exactly what the intake handler needs. GAP-07: the Lambda "
            "role's dynamodb:* and s3:* grants are replaced with dynamodb:PutItem on the submissions table and "
            "s3:PutObject on the uploads/ prefix; it cannot read, list or delete PHI. Human and pipeline access "
            "goes through GitHub OIDC roles with no long-lived keys: the plan role is read-only, the apply role "
            "is limited to this workload's services and role names, and both carry explicit denies on reading "
            "PHI objects and records. Rego policy gap07 fails plans with wildcard actions, NotAction allows, "
            "broad managed policy attachments, or IAM documents it cannot verify (fail closed)."
        ),
        "remarks": (
            "Unique user identification, emergency access and automatic logoff (164.312(a)(2)(i)-(iii)) apply "
            "to human users of PHI systems; this workload has no interactive users. API-level authentication "
            "is out of scope for the capstone (see hipaa-164.312.d)."
        ),
    },
    {
        "control": "hipaa-164.312.b",
        "status": "implemented",
        "gaps": ["GAP-08"],
        "policies": ["policies/gap08_api_logging.rego"],
        "layers": ["terraform", "rego", "pipeline"],
        "resources": [
            "aws_apigatewayv2_stage.default", "aws_cloudwatch_log_group.api_access", "aws_cloudtrail.main",
            "aws_kms_key.audit", "aws_s3_bucket.cloudtrail_logs",
        ],
        "files": ["terraform/main.tf", "terraform/gap_remediations.tf", "terraform/grc_baseline.tf"],
        "secondary": {"soc2-tsc": ["CC7.2"], "cmmc-l2": ["AU.L2-3.3.1"]},
        "description": (
            "Activity in systems containing ePHI is recorded. GAP-08: the API stage writes structured access "
            "logs (request ID, source IP, route, status, latency) to a KMS-encrypted CloudWatch log group "
            "retained for 365 days, and default-route throttling is set. A multi-region CloudTrail trail "
            "records management events plus data events for every object operation on the uploads bucket and "
            "every item operation on the submissions table, so each PHI access is attributable. Trail logs are "
            "encrypted with the audit key and delivered, with log file validation, to a dedicated versioned "
            "bucket (aws_s3_bucket.cloudtrail_logs) separate from the evidence vault. Rego policy gap08 fails plans that remove access logging or throttling."
        ),
        "remarks": (
            "AWS WAF cannot be associated with API Gateway HTTP APIs (v2), so the WAF element of GAP-08 is not "
            "implemented. AWS lists WAF as supported for REST APIs only, because HTTP APIs are designed with "
            f"minimal features for a lower price ({AWS_HTTP_VS_REST_URL}). Compensating controls: route "
            "throttling, Lambda reserved concurrency, and access logs. Fronting the API with CloudFront plus WAF, "
            "or moving to a REST API, would close this residual risk."
        ),
        "references": [(AWS_HTTP_VS_REST_URL, "AWS: Choose between REST APIs and HTTP APIs (WAF support)")],
    },
    {
        "control": "hipaa-164.308.a.1.ii.d",
        "status": "partial",
        "gaps": ["GAP-06"],
        "policies": ["policies/gap06_lambda_resilience.rego"],
        "layers": ["terraform", "rego", "process"],
        "resources": ["aws_lambda_function.intake", "aws_sqs_queue.intake_dlq", "aws_cloudtrail.main"],
        "files": ["terraform/main.tf", "terraform/gap_remediations.tf"],
        "secondary": {"soc2-tsc": ["CC7.2"], "cmmc-l2": ["SI.L2-3.14.6"]},
        "description": (
            "The records needed for information system activity review are produced. GAP-06: the intake Lambda "
            "has active X-Ray tracing, a KMS-encrypted dead-letter queue so failed PHI writes are retained for "
            "review rather than silently lost, and reserved concurrency so a burst cannot exhaust the account. "
            "Together with CloudTrail data events and API access logs (hipaa-164.312.b), these give reviewers "
            "access reports and failure records. Rego policy gap06 fails plans that remove tracing, the "
            "dead-letter queue or the concurrency cap."
        ),
        "remarks": (
            "Partial: the records exist; the regular review procedure (who reviews, how often, how findings "
            "are tracked) is an organizational process not implemented in this repository. GAPS.md names no "
            "HIPAA control for GAP-06; this mapping is the project's own, on the basis that silent loss of "
            "failed PHI writes would defeat activity review."
        ),
    },
    {
        "control": "hipaa-164.312.c.1",
        "status": "implemented",
        "gaps": [],
        "policies": [],
        "layers": ["terraform", "pipeline"],
        "resources": [
            "aws_s3_bucket_versioning.uploads", "aws_cloudtrail.main",
            "aws_s3_bucket_object_lock_configuration.evidence_vault",
        ],
        "files": [
            "terraform/grc_baseline.tf", ".github/workflows/grc-gate.yml",
            "scripts/capture-evidence.sh", "scripts/verify-evidence.sh",
        ],
        "secondary": {},
        "description": (
            "ePHI and the records about it are protected from improper alteration or destruction. Versioning "
            "preserves prior copies of PHI objects. CloudTrail log file validation produces signed digests that "
            "detect altered or deleted log files. The evidence vault uses S3 Object Lock, so stored evidence "
            "cannot be overwritten or deleted during its retention period. Each pipeline run's evidence bundle "
            "(plan, policy results, apply log, outputs, SHA-256 manifest) is hashed, signed with Cosign keyless "
            "signing bound to this repository's grc-gate.yml workflow (recorded in the public Rekor log), and "
            "stored under runs/<run_id>/ with its .sha256, .sig.bundle and receipt.json. "
            "scripts/verify-evidence.sh re-checks integrity, authenticity and retention and prints CHAIN INTACT; "
            "any modified byte fails verification."
        ),
        "remarks": None,
    },
    {
        "control": "hipaa-164.316.b.2.i",
        "status": "partial",
        "gaps": [],
        "policies": [],
        "layers": ["terraform"],
        "resources": ["aws_s3_bucket_object_lock_configuration.evidence_vault"],
        "files": ["terraform/grc_baseline.tf", "terraform/variables.tf"],
        "secondary": {},
        "description": (
            "Compliance evidence is retained in a write-once evidence vault (S3 Object Lock). Retention mode "
            "and period are Terraform variables (evidence_lock_mode, evidence_retention_days)."
        ),
        "remarks": (
            "Partial by design for the sandbox: GOVERNANCE mode with 14-day retention, long enough to keep "
            "evidence locked through review while still allowing teardown afterwards. Production values are COMPLIANCE mode and 2190 days (6 years), which meets the time "
            "limit and prevents deletion by any user, including the account root."
        ),
    },
    {
        "control": "hipaa-164.312.d",
        "status": "planned",
        "gaps": [],
        "policies": [],
        "layers": ["process"],
        "resources": [],
        "files": ["WORKLOAD.md"],
        "secondary": {},
        "description": (
            "Entity authentication is implemented for the delivery pipeline: GitHub Actions authenticates to "
            "AWS with OIDC, and the trust policy matches GitHub's immutable subject (owner and repository IDs), "
            "so a renamed or recreated repository cannot assume the roles. Evidence signatures bind each bundle "
            "to the workflow identity that produced it."
        ),
        "remarks": (
            "Planned: the intake API itself does not authenticate callers. API authentication is explicitly "
            "out of scope for the capstone workload (WORKLOAD.md). The planned implementation is a JWT "
            "authorizer (e.g. Amazon Cognito) on the HTTP API route. Until then, any caller who knows the URL "
            "can submit intake records; they cannot read PHI back."
        ),
    },
]


def latest_receipt():
    """The most recent pipeline receipt committed under evidence/receipts/, if any."""
    receipts = [json.loads(f.read_text()) | {"_file": f.name} for f in sorted(RECEIPTS_DIR.glob("*.json"))]
    return max(receipts, key=lambda r: r["uploaded_utc"]) if receipts else None


def evidence_links():
    """rel=evidence links to the latest signed bundle, its signature and receipt."""
    r = latest_receipt()
    if not r:
        return []
    return [
        {"href": r["bundle_uri"], "rel": "evidence",
         "text": f"Signed evidence bundle, pipeline run {r['run_id']} (sha256 {r['sha256']})"},
        {"href": r["signature_uri"], "rel": "evidence",
         "text": f"Cosign keyless signature bundle (Rekor log index {r['rekor_log_index']})"},
        {"href": f"../../evidence/receipts/{r['_file']}", "rel": "evidence",
         "text": f"Pipeline receipt for run {r['run_id']}"},
        {"href": r["run_url"], "rel": "related", "text": f"GitHub Actions run {r['run_id']}"},
    ]


def build_profile():
    return {
        "profile": {
            "uuid": uid("profile", "cge-p-minimum"),
            "metadata": {
                "title": "CGE-P minimum control selection — HIPAA Security Rule (Acme Health)",
                "last-modified": LAST_MODIFIED,
                "version": DOC_VERSION,
                "oscal-version": OSCAL_VERSION,
                "remarks": "Selects from the HIPAA (subset) catalog the controls implemented by "
                           "oscal/components/component-definition.json.",
            },
            "imports": [{
                "href": CATALOG_FROM_SUBDIR,
                "include-controls": [{"with-ids": [r["control"] for r in REQUIREMENTS]}],
            }],
            "merge": {"as-is": True},
        }
    }


def build_requirement(r):
    cid = r["control"]
    props = [prop("implementation-status", r["status"])]
    props += [prop("gap", g) for g in r["gaps"]]
    props += [prop("rego-policy", p) for p in r["policies"]]
    props += [prop("enforcement-layer", layer) for layer in r["layers"]]
    props += [prop("terraform-resource", res) for res in r["resources"]]
    for framework, ids in r["secondary"].items():
        props += [prop(framework, i) for i in ids]

    links = [{"href": f"../../{f}", "rel": "implementation", "text": f} for f in r["files"]]
    links += [{"href": f"../../{p}", "rel": "policy", "text": p} for p in r["policies"]]
    links += evidence_links()
    links += [{"href": url, "rel": "reference", "text": text} for url, text in r.get("references", [])]

    req = {
        "uuid": uid("requirement", cid),
        "control-id": cid,
        "description": r["description"],
        "props": props,
        "links": links,
        "responsible-roles": [{"role-id": "provider", "party-uuids": [uid("party", "acme")]}],
    }
    if r["remarks"]:
        req["remarks"] = r["remarks"]
    return req


def build_component():
    return {
        "component-definition": {
            "uuid": uid("component-definition"),
            "metadata": {
                "title": "Acme Health Patient Intake API — HIPAA Component Definition",
                "last-modified": LAST_MODIFIED,
                "version": DOC_VERSION,
                "oscal-version": OSCAL_VERSION,
                "roles": [{"id": "provider", "title": "Provider"}],
                "parties": [{"uuid": uid("party", "acme"), "type": "organization", "name": "Acme Health GRC Engineering"}],
                "props": [prop("primary-framework", "hipaa-security-rule")],
                "remarks": (
                    "Layer 4 of the CGE-P capstone. Traceability: each starter gap (GAPS.md) is listed as a `gap` "
                    "prop on the implemented-requirement that closes it; the enforcing Rego policy is a "
                    "`rego-policy` prop and link; the control-id resolves to a control in the catalog named by "
                    "the control-implementation source, whose `label` prop is the 45 CFR citation used in the "
                    "policy METADATA. scripts/check_oscal_trace.py verifies every link in that chain."
                ),
            },
            "components": [{
                "uuid": uid("component", "intake-api"),
                "type": "service",
                "title": "Acme Health Patient Intake API (governed)",
                "description": (
                    "POST /intake on an API Gateway HTTP API invokes a Python Lambda in private VPC subnets, which "
                    "writes patient intake submissions (PHI) to a DynamoDB table and optional attachments to an "
                    "S3 bucket. Wrapped with a Terraform GRC baseline (customer-managed KMS keys, Object Lock "
                    "evidence vault, CloudTrail), a Rego policy gate, and a signed-evidence CI/CD pipeline."
                ),
                "purpose": "Collect patient intake forms before a first telehealth visit.",
                "props": [
                    prop("data-classification", "ePHI"),
                    prop("deployment-region", "us-east-1"),
                    prop("iac", "terraform"),
                ],
                "responsible-roles": [{"role-id": "provider", "party-uuids": [uid("party", "acme")]}],
                "control-implementations": [{
                    "uuid": uid("control-implementation", "hipaa"),
                    "source": CATALOG_FROM_SUBDIR,
                    "description": (
                        "Implementation of the HIPAA Security Rule controls in the HIPAA (subset) catalog derived "
                        "from NIST SP 800-66 Rev. 2."
                    ),
                    "props": [prop("catalog-basis", "NIST SP 800-66 Rev. 2")],
                    "implemented-requirements": [build_requirement(r) for r in REQUIREMENTS],
                }],
            }],
            "back-matter": {"resources": [
                {
                    "uuid": uid("resource", "catalog-file"),
                    "title": "HIPAA Security Rule (subset) OSCAL catalog",
                    "rlinks": [{"href": CATALOG_FROM_SUBDIR, "media-type": "application/oscal.catalog+json"}],
                },
                {
                    "uuid": uid("resource", "sp800-66r2"),
                    "title": "NIST SP 800-66 Rev. 2",
                    "rlinks": [{"href": SP800_66R2_URL}],
                },
                {
                    "uuid": uid("resource", "gaps"),
                    "title": "Starter gap register (GAPS.md)",
                    "rlinks": [{"href": "../../GAPS.md", "media-type": "text/markdown"}],
                },
            ]},
        }
    }


def write(path: Path, doc: dict):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    write(CATALOG_PATH, build_catalog())
    write(COMPONENT_PATH, build_component())
    write(PROFILE_PATH, build_profile())
