# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable dependency is present but never actually called.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), depends on `github.com/gin-gonic/gin v1.6.0`, which has known CVEs. Its `main()` only calls `gin.New()`. The `gin` route code lives in `UnusedVulnerableHandler()`, which nothing calls. A reachability-aware tool should therefore rate these CVEs as not exploitable, while a signature-only scanner will report them.

## What the trial run does

[scripts/run_trial.sh](scripts/run_trial.sh) runs three stages in order:

| Stage | Tool | Purpose | Status |
|-------|------|---------|--------|
| 1 | `trivy fs` | Baseline 1: signature (version-match) scan | Implemented |
| 2 | `govulncheck` | Baseline 2: symbol-level reachability scan | Implemented |
| 3 | Hybrid AI analyzer | Static path extraction plus LLM judgement | **Not implemented yet** |

## Prerequisites

- Go 1.27.1 or newer (matches `go.mod`)
- [Trivy](https://trivy.dev/): `brew install trivy`
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck): `go install golang.org/x/vuln/cmd/govulncheck@latest`, and make sure `$(go env GOPATH)/bin` is on your `PATH`
- Network access, since both scanners fetch their vulnerability databases

## Running the trial

Run the script from the **repository root**. It uses relative paths.

```bash
./scripts/run_trial.sh
```

The script has `set -e`, so it stops if Trivy fails. `govulncheck` is allowed to exit non-zero (`|| true`), because it does so whenever it finds reachable vulnerabilities.

### Output

- Trivy prints a table to the terminal and writes `benchmarks/trial_run_repo/trivy-results.json`.
- govulncheck prints to the terminal only.
- `benchmarks/trial_run_repo/govulncheck.sarif` is **not** written by the script. It was generated separately. To regenerate it:

  ```bash
  cd benchmarks/trial_run_repo
  govulncheck -format sarif ./... > govulncheck.sarif
  ```

### Expected results

| Tool | Result |
|------|--------|
| Trivy | Reports the gin v1.6.0 CVEs (CVE-2020-28483, CVE-2023-26125, CVE-2023-29401) regardless of whether the code is called. |
| govulncheck | Reports GO-2021-0052, GO-2022-0493, GO-2023-1737 and GO-2026-5024, but marks each as imported-but-not-called, so none are reachable. |

Both databases update continuously, so exact findings may differ from these.

## Stage 3: path extractor (work in progress)

[benchmarks/trial_run_repo/extract_paths.go](benchmarks/trial_run_repo/extract_paths.go) loads the target packages, builds SSA, finds functions that reference `gin` (or a supplied module), and emits JSON with each candidate's name, source, file path and a `static_reachable` flag. It is meant to feed a `trial_run.py` script that does not exist yet.

Current gaps:

- `extractPaths()` is never called. `main.go` has its own `main()`, so the extractor cannot be run as-is. It needs its own `main` package or a call from an entry point.
- `isReachableFromMain()` is a stub. It returns `true` only for functions named `main` or `SafeActiveHandler`, and does no call-graph analysis.
- Stage 3 in `run_trial.sh` is an empty heading.

Once wired up, the intended invocation is:

```bash
go run ./benchmarks/trial_run_repo -dir ./benchmarks/trial_run_repo -module github.com/gin-gonic/gin
```

## Layout

```
benchmarks/trial_run_repo/
  main.go                 Target app: gin imported, vulnerable code path is dead
  extract_paths.go        Static candidate-path extractor (stage 3)
  go.mod, go.sum          Pins gin v1.6.0
  trivy-results.json      Trivy output
  govulncheck.sarif       govulncheck output
scripts/run_trial.sh      Runs the trial stages
```
