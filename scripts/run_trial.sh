#!/usr/bin/env bash
set -e

echo "=== 1. Running Baseline 1: Trivy Signature Scan ==="
trivy fs ../benchmarks/trial_run_repo
trivy fs --format json -o ../benchmarks/trial_run_repo/trivy-results.json ../benchmarks/trial_run_repo

echo -e "\n=== 2. Running Baseline 2: govulncheck ==="
govulncheck ../benchmarks/trial_run_repo/... || true

echo -e "\n=== 3. Running Hybrid AI Analyzer Trial Run ==="
go run ../cmd/reachability-analyzer scan \
  --dir ../benchmarks/trial_run_repo \
  --module github.com/gin-gonic/gin \
  --output ../benchmarks/trial_run_repo/results.sarif \
  --llm=true