# CGE-P Capstone: Governing the Acme Health Patient Intake API

**Primary framework: HIPAA Security Rule** (45 CFR 164 Subpart C), using NIST SP 800-66 Rev. 2 as the implementation guide. Acme Health is a covered entity and every intake submission is ePHI, so HIPAA is the obligation Acme already has today. SOC 2 and CMMC IDs are carried as secondary cross-references.

**Result:** all 8 starter gaps are detected by policy. 7 are fully remediated in Terraform. GAP-08 is remediated except for WAF, which HTTP APIs don't support; that residual risk is documented in OSCAL.

**Start here:** [oscal/TRACEABILITY.md](oscal/TRACEABILITY.md) shows every link from starter gap to Rego policy, OSCAL requirement and catalog control. The [README](README.md) lists the grader verification steps.

---

## 1. Why HIPAA

Acme Health collects patient intake forms before a first telehealth visit. HIPAA is the only one of the three frameworks that Acme is **legally required** to meet today:

- **SOC 2** is a commercial attestation Acme *wants* for enterprise sales. It's valuable, but it's voluntary.
- **CMMC Level 2** applies only if Acme wins federal pilots, which it is still exploring.

The controls also line up. Every gap in [GAPS.md](GAPS.md) except GAP-06 maps directly to a HIPAA standard or implementation specification. Choosing HIPAA as primary means the governance work tracks the legal obligation, not the sales roadmap. SOC 2 and CMMC IDs from GAPS.md are carried as secondary cross-references (`soc2-tsc`, `cmmc-l2` props) on each OSCAL requirement, so the same evidence can be reused when those efforts start.

### Catalog choice
NIST publishes no OSCAL catalog for HIPAA. [FRAMEWORKS.md](FRAMEWORKS.md) suggests citing SP 800-66 Rev. 2 and carrying 164.x sections as props. I went one step further and wrote a small OSCAL catalog ([oscal/catalog/hipaa-security-rule-sp800-66r2.json](oscal/catalog/hipaa-security-rule-sp800-66r2.json)) containing the 12 standards and implementation specifications related to this workload.

- Each control holds the regulation text and its SP 800-66r2 section.
- Each control's `label` is the exact citation used in the Rego METADATA, e.g. `164.312(a)(2)(iv)`.

This gives the OSCAL `source` and profile `import` a real file to resolve, so the chain from policy to OSCAL to catalog can be checked by machine rather than by a human. The catalog is a subset of the rule, not the full rule, and its metadata says so.

---

## 2. Control coverage

Every gap is enforced in at least two layers: Terraform fixes it, and a Rego policy blocks any plan that brings it back. Each is documented in OSCAL.

| Gap | Remediation (Terraform) | Policy | HIPAA | OSCAL status |
|---|---|---|---|---|
| **GAP-01** S3 not under customer key | SSE-KMS default encryption with customer-managed key `aws_kms_key.phi` (rotation on), S3 Bucket Key | [gap01](policies/gap01_s3_kms.rego) | 164.312(a)(2)(iv) | implemented |
| **GAP-02** DynamoDB on AWS-owned key | `server_side_encryption` with `kms_key_arn` = the PHI key | [gap02](policies/gap02_dynamodb_cmk.rego) | 164.312(a)(2)(iv) | implemented |
| **GAP-03** No TLS enforcement | Bucket policy denying `s3:*` to `*` when `aws:SecureTransport=false` | [gap03](policies/gap03_s3_tls.rego) | 164.312(e)(1) | implemented |
| **GAP-04** No versioning | Versioning on uploads; point-in-time recovery on the table | [gap04](policies/gap04_s3_versioning.rego) | 164.308(a)(7), (a)(7)(ii)(A) | implemented (backup); partial (contingency plan) |
| **GAP-05** Lambda outside VPC | `vpc_config` on private subnets; SG allows only 443 to the S3/DynamoDB gateway endpoints; private route table has no internet route | [gap05](policies/gap05_lambda_vpc.rego) | 164.312(e)(1) | implemented |
| **GAP-06** No DLQ / tracing / concurrency | X-Ray `Active`, KMS-encrypted SQS dead-letter queue, reserved concurrency 10 | [gap06](policies/gap06_lambda_resilience.rego) | 164.308(a)(1)(ii)(D) | partial |
| **GAP-07** `dynamodb:*` / `s3:*` | `dynamodb:PutItem` on the table and `s3:PutObject` on `uploads/*` only; KMS use limited via `kms:ViaService` | [gap07](policies/gap07_iam_least_privilege.rego) | 164.312(a)(1) | implemented |
| **GAP-08** No logging / throttling / WAF | Structured access logs to a KMS-encrypted log group (365-day retention); route throttling (burst 50, rate 25) | [gap08](policies/gap08_api_logging.rego) | 164.312(b) | implemented, WAF residual (below) |

Each policy's METADATA carries `framework: hipaa`, its control IDs, a severity and a `remediation` statement, so a failed check tells the engineer what to change.

**Three controls have no starter gap,** because a governed system needs them anyway:
- **164.312(c)(1) Integrity:** Object Lock, CloudTrail log file validation, signed evidence
- **164.316(b)(2)(i) Time Limit:** evidence retention
- **164.312(d) Person or Entity Authentication:** *planned*, because the API has no authentication

### Judgment calls a reviewer should check
- **GAP-06 mapping.** GAPS.md lists no HIPAA control for GAP-06. I mapped it to **164.308(a)(1)(ii)(D) Information System Activity Review**. Without a DLQ, failed PHI writes disappear silently, and without tracing, failures can't be reviewed. It's marked *partial* because the records exist but the regular review procedure (who reviews, how often) is an organizational process not in this repo.
- **GAP-08 WAF.** AWS WAF can't be attached to API Gateway HTTP APIs (v2). AWS's [REST vs HTTP API comparison](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vs-rest.html) lists AWS WAF as supported for REST APIs only, because HTTP APIs "are designed with minimal features so that they can be offered at a lower price." Rather than rebuild the workload (I'm not the architect/developer) as a REST API, I documented the residual risk in OSCAL. The compensating controls are route throttling, Lambda reserved concurrency, and access logs for detection. The fix in a production environment would be CloudFront with WAF in front of the API.
- **GAP-04 goes beyond S3.** The gap names only the bucket, but the table also holds PHI, so it got point-in-time recovery too.

---

## 3. Design decisions

| Decision | Choice | Why |
|---|---|---|
| **Region** | `us-east-1`, single region | The starter's region. All services used are HIPAA-eligible there. Multi-region is in "another sprint" below. |
| **Object Lock mode** | **GOVERNANCE, 14 days** | COMPLIANCE mode can't be shortened or removed by anyone, including root, so a sandbox account would be stuck holding the bucket. GOVERNANCE still blocks every normal delete and overwrite; only a principal with `s3:BypassGovernanceRetention` can remove it, and neither pipeline role has that. 14 days covers the grading window. Production would be COMPLIANCE with 6 years (`evidence_lock_mode = "COMPLIANCE"`, `evidence_retention_days = 2190`), matching 164.316(b)(2)(i). |
| **Apply gate** | **Apply-on-merge** to `main`, no manual approval | The gate is the required policy check: a PR that fails Conftest can't merge, and apply uses the exact plan file that passed. As a solo project there is no second reviewer to approve, so a manual step would add a click, not a control. For production I'd add a GitHub Environment with required reviewers on the apply job. |
| **Accounts** | **Single account** for workload and evidence vault | Sandbox constraint. Mitigated by a separate audit KMS key the workload can't use, Object Lock, and explicit denies on the pipeline roles. A separate log-archive account is the first thing I'd add. |
| **Terraform vs. policy split** | Terraform **fixes**, Rego **prevents regression**, OSCAL **documents** | Every technical gap is closed in Terraform, because GAPS.md is explicit that OSCAL is not a cop-out for technical gaps. Rego blocks any plan that re-introduces a gap. OSCAL covers what code can't enforce: review procedures, contingency plans and residual risks. **Every starter resource address is unchanged**, so a gap re-introduced into a copy of this repo lands exactly where the policy looks for it. |
| **Dedicated CloudTrail bucket** | Separate from the evidence vault | New evidence goes only under `runs/<run_id>/` (see the note on older folders in section 4). CloudTrail gets its own bucket (versioned, audit-key encrypted, TLS-only), so trail delivery never mixes with, or needs write access to, the vault. |
| **Two KMS keys** | PHI key and audit key, separated by duty | The Lambda role can use the PHI key (only through S3, DynamoDB and SQS) and has no access to the audit key, so a compromised function can't decrypt or tamper with the audit trail. |

### A design decision forced by the plan format
> **A fresh plan hides the values policies need to inspect.** In a plan of a brand-new copy of the starter (no state), the DynamoDB encryption block and the IAM policy JSON are both *unknown until apply*. A policy that reads only planned values silently passes the starter, which I assume you're testing for :D.

So the policies read the plan's **configuration block** (always known) wherever planned values may be unknown:
- **GAP-07 fails closed:** an IAM document that can't be read at plan time counts as unverified least privilege, which means non-compliant.
- **GAP-03 warns instead of failing, on an unknown bucket policy.** A *missing* TLS policy still fails; only a present-but-not-yet-readable one warns.

---

## 4. How the pipeline produces evidence

Workflow: [.github/workflows/grc-gate.yml](.github/workflows/grc-gate.yml)

```
Policy tests + OSCAL ─┐
                      ├─> Plan ─> Policy check ─> Apply ─> Sign ─> Upload
                      │   (every PR and push)     (push to main only)
```

| Step | What it does |
|---|---|
| **Policy tests + OSCAL** | `opa check --strict`, `opa test ./policies` (38 tests: a pass, a fail and edge cases per gap), then `validate-oscal.sh`: generated OSCAL is current, `trestle validate` and NIST schema validation pass, and the trace is complete. |
| **Plan** | `terraform plan -out` with the read-only plan role. |
| **Policy check** | [scripts/policy-gate.sh](scripts/policy-gate.sh) runs Conftest over every policy. Any `deny` fails the job and the PR can't merge. |
| **Apply** | Applies the saved plan file that passed the gate, so nothing can change between check and apply. |
| **Sign** | [capture-evidence.sh](scripts/capture-evidence.sh) builds `evidence-<run_id>-<sha>.tar.gz` (plan binary and JSON, Conftest results, apply log, outputs, `SHA256SUMS`, and a manifest with commit, run, actor and gate result). Cosign keyless signs it, producing `.sig.bundle`, and the signature is verified before upload. |
| **Upload** | Bundle, `.sha256` and `.sig.bundle` go to `s3://<vault>/runs/<run_id>/` under Object Lock. A `receipt.json` records run URL, commit, bundle URI, SHA-256, signature URI, Rekor log index and retain-until date. |

**Every piece of evidence is keyed by the GitHub run ID.** The run ID names the vault prefix, the bundle file and the receipt, and the manifest inside the bundle records it too. One number takes a reviewer from the Actions run to the stored evidence and back.

**Older folders in the vault.** The vault also holds `cloudtrail/` (trail logs from before the dedicated CloudTrail bucket) and `evidence/` (bundles in the earlier `evidence/YYYY/MM/DD` layout). They come from the earlier design and are left in place rather than deleted, because deleting audit evidence to tidy a bucket is the wrong habit. Since run 49032761492, all new evidence goes under `runs/`.

**Why the cited run isn't the newest.** Every merge to `main` produces a new evidence run. This write-up and the OSCAL cite run 49032761492 because that is the run whose receipt is committed in [evidence/receipts/](evidence/receipts/). Any later run can be checked the same way with `make verify RUN_ID=<id>`.

**Verifying a run** ([scripts/verify-evidence.sh](scripts/verify-evidence.sh), `make verify RUN_ID=<id>`) runs three checks and prints `CHAIN INTACT for run <id>`:
1. Recompute the SHA-256 and compare it with the stored `.sha256`.
2. `cosign verify-blob` against the Rekor transparency log, requiring the certificate identity `https://github.com/ajwill85/cgep-capstone/.github/workflows/grc-gate.yml@refs/heads/main`.
3. Confirm Object Lock retention on the bundle is still in the future.

Appending a single byte to the tarball makes check 1 and check 2 fail. That's the integrity property for 164.312(c)(1).

**The OSCAL links to the evidence.** Each implemented requirement carries `rel="evidence"` links to the latest signed bundle, its signature, and the committed receipt in [evidence/receipts/](evidence/receipts/), plus a `rel="related"` link to the run. The trace checker fails if any requirement's evidence link doesn't match a receipt.

### Runs and PRs

| What | Link |
|---|---|
| Green PR: governed changes pass the gate and merge | [#1](https://github.com/ajwill85/cgep-capstone/pull/1), PR run [49032586992](https://github.com/ajwill85/cgep-capstone/actions/runs/49032586992) |
| Evidence run on `main` (CHAIN INTACT) | [49032761492](https://github.com/ajwill85/cgep-capstone/actions/runs/49032761492), commit `df48114`, receipt [evidence/receipts/49032761492.json](evidence/receipts/49032761492.json) |
| Red PR: GAP-07 re-introduced, blocked by Policy check | [#2](https://github.com/ajwill85/cgep-capstone/pull/2), run [49032988348](https://github.com/ajwill85/cgep-capstone/actions/runs/49032988348): `FAIL ... gap07_iam_least_privilege ... allows wildcard action "dynamodb:*"`, merge `BLOCKED` |

`make verify RUN_ID=49032761492` output:

```
1. integrity     OK  sha256 c4d8263ebb68cecd38c4db0412f8074eb13e1a26c50c99ee4367fdf4954d00c2
2. authenticity  OK  signed by grc-gate.yml@refs/heads/main, logged in Rekor
3. preservation  OK  Object Lock GOVERNANCE until 2026-12-26T22:12:37Z
CHAIN INTACT for run 49032761492
```

`main` is branch-protected: "Policy tests + OSCAL" and "Plan + Policy check" are required, so a red PR can't merge.

### Pipeline security
- **No long-lived AWS keys exist in GitHub.** Access is GitHub OIDC to two roles, created by a separate [bootstrap](bootstrap/main.tf) root that `make destroy` doesn't touch:
  - **Plan role:** read-only, trusted for pull requests and `main`.
  - **Apply role:** trusted for `main` only, so pull requests can plan but never apply.
  - **Both roles carry explicit denies on reading PHI objects and records.** The pipeline can see the resources that hold patient data but can't read the data (minimum necessary, 164.312(a)(1)).
  - **The apply role is limited:** it can only create `acme-health-intake-*` roles, and can only attach Lambda execution policies to them. It can't modify its own roles, touch the organization's `AccountTrail`, or tamper with the state bucket or its key.
- **The trust policy uses GitHub's immutable OIDC subject:** `repo:<owner>@<id>/<repo>@<id>`. A deleted-and-recreated or renamed repository with the same name can't assume the roles.
- **Cosign keyless signing** binds each bundle to this repo, this workflow and this commit, with no signing key to protect or rotate.
- **Supply chain:** third-party actions pinned to full commit SHAs; the Conftest binary checked against its published checksum; OSCAL schemas pinned by SHA-256; Terraform provider lock files committed.
- **Public-repo hygiene:** plan output goes to the private vault and a run artifact, never to the public job log.

---

## 5. Trade-offs

- **GOVERNANCE over COMPLIANCE.** I traded a stronger lock for the ability to tear the sandbox down. The roles that run day to day can't bypass it, but an administrator can.
- **Failing closed on GAP-07.** A from-scratch plan fails the gate by design, because IAM documents can't be verified before the resources exist. Bootstrapping a new environment needs one local deploy before the pipeline takes over. I preferred that to a policy that passes something it can't read.
- **Warning, not failing, on an unknown TLS policy (GAP-03).** Failing would block every first deploy of a new bucket. A missing policy still fails.
- **Apply-on-merge with no human approval.** Faster, and every change is still reviewed at the PR, but there's no second look at the exact plan.
- **Self-authored HIPAA catalog.** It makes the trace machine-checkable, but it's my reading of the rule, not an official source. It's limited to the 12 relevant controls and cites SP 800-66r2 for each.
- **Single account.** Simpler and cheaper, but a compromised admin in this account could reach both the workload and the evidence.
- **Run artifacts are public.** The 90-day workflow artifact (so graders without vault access can verify signatures) contains the plan, which includes the account ID and resource ARNs. Those aren't secrets, but a production repo would be private.

---

## 6. What I'd do with another sprint

1. **Separate log-archive account** for the evidence vault and CloudTrail bucket, with COMPLIANCE-mode Object Lock and 6-year retention.
2. **CloudFront + WAF** in front of the API to close the GAP-08 residual.
3. **JWT authorizer** (Cognito) on the route to move 164.312(d) from *planned* to *implemented*.
4. **GitHub Environment with required reviewers** on the apply job, and a permissions boundary on the apply role in place of `service:*` within its 10 services.
5. **Declare the Lambda's log group** with the audit key and a retention period.
6. **AWS Config rules** for the same 8 gaps, so drift made outside Terraform is caught too.
7. **Cross-region backup** with AWS Backup into the archive account.

## 7. What I didn't get to

| Gap | Risk | What would close it |
|---|---|---|
| **No API authentication** (164.312(d), *planned*) | Anyone with the URL can submit intake records. They can't read PHI back: the function only writes. | JWT authorizer on the route. Out of scope per [WORKLOAD.md](WORKLOAD.md). |
| **No WAF** (GAP-08 residual) | No managed rules against injection or bot traffic. HTTP APIs don't support WAF ([AWS docs](https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-vs-rest.html)). | CloudFront + WAF in front of the API, or a REST API |
| **Patient data lifecycle** | No deletion or export path for patient rights requests | Deletion/export workflow with audit trail. Out of scope per WORKLOAD.md. |
| **Organizational safeguards** | Risk analysis (164.308(a)(1)(ii)(A)), the activity review procedure, the DR and emergency-mode plans, and workforce training are processes this repo can't enforce | Written procedures referenced from the OSCAL component |
| **Business associate agreement** | PHI on AWS requires a signed AWS BAA, and use of HIPAA-eligible services only | Execute the BAA before any real PHI. This sandbox only holds synthetic test records. |
| **Sandbox retention** (164.316(b)(2)(i), *partial*) | Evidence is GOVERNANCE-locked for 14 days | COMPLIANCE mode, 2190 days |
| **Lambda's own log group** | Auto-created by Lambda: AWS-managed encryption, no retention limit. The handler doesn't log request bodies. | Declare `aws_cloudwatch_log_group` with the audit key and a retention period |
| **Single account, single region** | Backups and evidence share an account and region with the workload | Cross-region replication or AWS Backup into a separate account |
| **Break-glass path** | `make deploy` from a laptop bypasses the pipeline | Restrict human deploy rights to an audited break-glass role |

---

## 8. Lessons learned

- **AWS tag values can't contain parentheses.** My first apply failed because I tagged resources `HipaaControl = "164.312(a)(2)(iv)"`. The KMS keys failed to create and everything that depended on them stopped, but `make deploy` didn't specifically say so. I found it in CloudTrail (`TagException`) and switched to dotted tags (`164.312.a.2.iv`). The lesson: **verify an apply against state.**
- **Fresh plans and live plans aren't the same input.** The design of the whole policy suite follows from noticing that the starter, planned from scratch, hides values the policy would check.
- **GitHub's OIDC subject format changed under me.** The first pipeline run failed to assume its role. CloudTrail's failed `AssumeRoleWithWebIdentity` event showed the actual subject, which used the immutable-ID format. I kept that format because it's the stronger control.

## 9. Reproducing this

```bash
make policy-test                           # offline Rego unit tests
make oscal-check                           # OSCAL current + trestle + schema-valid + full trace
make policy AWS_PROFILE=<profile>          # plan this repo, run the gate
make policy-starter AWS_PROFILE=<profile>  # prove all 8 gaps fire on the original starter
make verify RUN_ID=<run_id>                # CHAIN INTACT check on a pipeline run
```

Deploying from scratch: `make deploy`, then `make test`. The pipeline needs a one-time `make bootstrap`, `make migrate-state` and `make gh-vars`; see the [Makefile](Makefile).
