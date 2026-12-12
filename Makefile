.PHONY: deploy plan test destroy fmt creds policy policy-test policy-starter bootstrap migrate-state gh-vars oscal oscal-check verify receipt

# Set AWS_PROFILE in your shell before running, or pass on the command line:
#   make deploy AWS_PROFILE=my-sandbox
AWS_PROFILE ?= default

# If your profile is AWS SSO-based, the Terraform provider can't always
# read the profile directly. Export credentials into env vars first.
CREDS = eval "$$(aws configure export-credentials --profile $(AWS_PROFILE) --format env)"

deploy: ## Deploy the starter (terraform init + apply)
	@$(CREDS) && cd terraform && terraform init -input=false && terraform apply -auto-approve

plan: ## Show what deploy would do
	@$(CREDS) && cd terraform && terraform init -input=false && terraform plan

test: ## Smoke test the deployed API
	@$(CREDS) && cd terraform && API_URL=$$(terraform output -raw api_url) && \
		echo "POST $$API_URL" && \
		curl -sS -X POST "$$API_URL" \
			-H 'content-type: application/json' \
			-d '{"patient_id":"P-0001","fields":{"reason":"smoke-test"}}' \
		| python3 -m json.tool

destroy: ## Tear it all down
	@$(CREDS) && cd terraform && terraform destroy -auto-approve

fmt:
	cd terraform && terraform fmt -recursive

creds: ## Print the active AWS identity (sanity check)
	@$(CREDS) && aws sts get-caller-identity

policy: ## Plan, export plan JSON, and run the Rego policy suite (Layer 2 gate)
	@mkdir -p build && $(CREDS) && cd terraform && terraform init -input=false >/dev/null && \
		terraform plan -input=false -out=../build/tfplan >/dev/null && \
		terraform show -json ../build/tfplan > ../build/plan.json
	./scripts/policy-gate.sh build/plan.json build/conftest.json

policy-test: ## Offline unit tests for the policies (no AWS needed)
	opa test ./policies -v

policy-starter: ## Prove the suite catches all 8 gaps in the original starter
	@$(CREDS) && ./scripts/check-starter.sh

oscal: ## Regenerate the OSCAL catalog + component definition and the traceability matrix
	python3 -I scripts/generate_oscal.py
	python3 -I scripts/check_oscal_trace.py

oscal-check: ## trestle + schema-validate OSCAL and verify the gap -> policy -> OSCAL -> catalog trace
	./scripts/validate-oscal.sh

verify: ## Verify a pipeline run's evidence chain: make verify RUN_ID=<id>  (prints CHAIN INTACT)
	@test -n "$(RUN_ID)" || { echo "usage: make verify RUN_ID=<github-run-id>"; exit 2; }
	@$(CREDS) && ./scripts/verify-evidence.sh $(RUN_ID)

receipt: ## Save a run's vault receipt to evidence/receipts/ (then: make oscal, commit)
	@test -n "$(RUN_ID)" || { echo "usage: make receipt RUN_ID=<github-run-id>"; exit 2; }
	@mkdir -p evidence/receipts && $(CREDS) && aws s3 cp --only-show-errors \
		"s3://$$(terraform -chdir=terraform output -raw evidence_vault_bucket)/runs/$(RUN_ID)/receipt.json" \
		evidence/receipts/$(RUN_ID).json && cat evidence/receipts/$(RUN_ID).json

######################################################################
# Layer 3 pipeline setup (run once, in this order)
######################################################################

bootstrap: ## Create state bucket, GitHub OIDC provider and pipeline roles; point workload at remote state
	@$(CREDS) && cd bootstrap && terraform init -input=false >/dev/null && terraform apply
	@./scripts/write-backend.sh "$$(terraform -chdir=bootstrap output -raw state_bucket)" us-east-1

migrate-state: ## Move the workload's local state into the S3 backend
	@$(CREDS) && cd terraform && terraform init -input=false -migrate-state -force-copy && \
		terraform state list | wc -l | xargs echo "resources in remote state:"

gh-vars: ## Store the bootstrap outputs as GitHub Actions repository variables
	gh variable set TF_STATE_BUCKET    --body "$$(terraform -chdir=bootstrap output -raw state_bucket)"
	gh variable set AWS_PLAN_ROLE_ARN  --body "$$(terraform -chdir=bootstrap output -raw plan_role_arn)"
	gh variable set AWS_APPLY_ROLE_ARN --body "$$(terraform -chdir=bootstrap output -raw apply_role_arn)"
