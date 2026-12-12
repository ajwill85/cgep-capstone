# Acme Health Patient Intake API: CGE-P capstone

The [`cgep-app-starter`](https://github.com/GRCEngClub/cgep-app-starter) workload, governed against the **HIPAA Security Rule**, with four layers:

1. a Terraform GRC baseline
2. a Rego policy gate
3. a signed-evidence GitHub Actions pipeline
4. an OSCAL component definition

- **Write-up:** [WRITEUP.md](WRITEUP.md)
- **Gap → policy → OSCAL → catalog trace:** [oscal/TRACEABILITY.md](oscal/TRACEABILITY.md)
- **Original starter README:** [docs/STARTER_README.md](docs/STARTER_README.md)

## Grader verification

| What | Where / command |
|---|---|
| Green PR (gate passed, merged) and red PR (gate failed, blocked) | [Pull requests](https://github.com/ajwill85/cgep-capstone/pulls?q=is%3Apr), listed in [WRITEUP.md §4](WRITEUP.md#4-how-the-pipeline-produces-evidence) |
| Pipeline: Plan → Policy check → Apply → Sign → Upload | [.github/workflows/grc-gate.yml](.github/workflows/grc-gate.yml), [runs](https://github.com/ajwill85/cgep-capstone/actions/workflows/grc-gate.yml) |
| Policies + tests (no AWS needed) | `opa test ./policies` |
| OSCAL (trestle + NIST schema + trace) | `make oscal-check` |
| Evidence chain for a run | `make verify RUN_ID=<run_id> AWS_PROFILE=<profile>` → `CHAIN INTACT` |

`make verify` runs the same three checks as the course's Lab 4.4 `verify-evidence.sh`:
1. the bundle's SHA-256 recomputes to the stored `.sha256`
2. the Cosign signature verifies against the public Sigstore log, with a certificate naming this repo's `grc-gate.yml` on `main`
3. Object Lock retention on the bundle is still active

Bundles live at `s3://<vault>/runs/<run_id>/`. The latest run's receipt is committed in [evidence/receipts/](evidence/receipts/) and linked from the OSCAL component.

**Without vault access**, download the signed bundle from the run's `evidence-<run_id>` artifact (kept for 90 days) and verify the signature:

```bash
cosign verify-blob --bundle evidence-<run_id>-<sha>.tar.gz.sig.bundle \
  --certificate-identity "https://github.com/ajwill85/cgep-capstone/.github/workflows/grc-gate.yml@refs/heads/main" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  evidence-<run_id>-<sha>.tar.gz
shasum -a 256 evidence-<run_id>-<sha>.tar.gz   # compare with the .sha256 file
```

## Run it

```bash
make deploy AWS_PROFILE=<profile>          # starter + GRC baseline
make test   AWS_PROFILE=<profile>          # {"submission_id": "...", "status": "received"}
make policy AWS_PROFILE=<profile>          # plan + policy gate
make policy-starter AWS_PROFILE=<profile>  # proves all 8 gaps fire on the original starter
```

One-time pipeline setup: `make bootstrap`, `make migrate-state`, `make gh-vars`. Every target is documented in the [Makefile](Makefile).
