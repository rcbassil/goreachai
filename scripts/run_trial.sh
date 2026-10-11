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

# Step 3a: extractor + version matching -> outputs/findings.json. --module only takes
# one package at a time right now; gin is the one with a direct exploit path in this target.
go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go > outputs/findings.json

# Step 3b: LLM triage of the findings that are both in a vulnerable version range and
# flagged reachable. hybrid.py writes hybrid_evaluation_report.json into its cwd, so run
# it from outputs/ to keep both files together.
(cd outputs && uv run ../scripts/hybrid.py findings.json)