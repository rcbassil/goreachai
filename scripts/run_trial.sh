#!/usr/bin/env bash
set -e

echo "=== 1. Running Baseline 1: Trivy Signature Scan ==="
trivy fs ./benchmarks/trial_run_repo
trivy fs --format json -o ./outputs/trivy-results.json ./benchmarks/trial_run_repo

echo -e "\n=== 2. Running Baseline 2: govulncheck ==="
cd ./benchmarks/trial_run_repo/
govulncheck ./... || true

cd ../..

echo -e "\n=== 3. Running Hybrid AI Analyzer Trial Run ==="
if [ -z "$OPENAI_API_KEY" ]; then
  echo "Error: OPENAI_API_KEY environment variable is not set." >&2
  echo 'Run: export OPENAI_API_KEY="your-openai-api-key"' >&2
  exit 1
fi

# Step 3: extractor + version matching + LLM triage, all in one pass -> outputs/findings.json.
# --module only takes one package at a time right now; gin is the one with a direct exploit
# path in this target. The LLM triage step used to be a separate script (hybrid.py); it's now
# integrated directly into the orchestrator, so that call is no longer needed here.
go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go --prompt-mode zero-shot > outputs/findings.json

# Step 3b (deprecated): hybrid.py used to perform LLM triage as a separate step on
# outputs/findings.json. That logic now lives in cmd/orchestrator, so this is no longer run.
# (cd outputs && uv run ../scripts/hybrid.py findings.json)