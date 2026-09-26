#!/usr/bin/env bash
set -e

echo "=== 1. Running Baseline 1: Trivy Signature Scan ==="
trivy fs ./benchmarks/trial_run_repo
trivy fs --format json -o ./benchmarks/trial_run_repo/trivy-results.json ./benchmarks/trial_run_repo

echo -e "\n=== 2. Running Baseline 2: govulncheck ==="
cd ./benchmarks/trial_run_repo/
govulncheck ./... || true

echo -e "\n=== 3. Running Hybrid AI Analyzer Trial Run ==="
cd ../..
go run pkg/static/extract_paths.go -dir ./benchmarks/trial_run_repo -module github.com/gin-gonic/gin
python3 scripts/hybrid.py