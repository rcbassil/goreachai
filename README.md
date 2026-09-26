# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable dependency is present but never actually called.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), depends on `github.com/gin-gonic/gin v1.6.0`, which has known CVEs. Its `main()` only calls `gin.New()`. The `gin` route code lives in `UnusedVulnerableHandler()`, which nothing calls. A reachability-aware tool should therefore rate these CVEs as not exploitable, while a signature-only scanner will report them.

## What the trial run does

[scripts/run_trial.sh](scripts/run_trial.sh) runs three stages in order:

| Stage | Tool               | Purpose                                                                                                                                                                    |
| ----- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | `trivy fs`         | Baseline 1: signature (version-match) scan                                                                                                                                 |
| 2     | `govulncheck`      | Baseline 2: symbol-level reachability scan                                                                                                                                 |
| 3     | Hybrid AI analyzer | Static path extraction ([pkg/static/extract_paths.go](pkg/static/extract_paths.go)) plus an OpenAI verdict per candidate function ([scripts/hybrid.py](scripts/hybrid.py)) |

## Prerequisites

- Go 1.27.1 or newer (matches `go.mod`)
- [Trivy](https://trivy.dev/): `brew install trivy`
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck): `go install golang.org/x/vuln/cmd/govulncheck@latest`, and make sure `$(go env GOPATH)/bin` is on your `PATH`
- [uv](https://docs.astral.sh/uv/): `brew install uv`. Python dependencies (`openai`) are declared in [pyproject.toml](pyproject.toml) and locked in `uv.lock`. `uv run` installs them into `.venv` automatically on first use, so there is no manual `pip install`.
- An OpenAI API key for stage 3: `export OPENAI_API_KEY="your-openai-api-key"`
- Network access, since the scanners fetch their vulnerability databases and stage 3 calls the OpenAI API

## Running the trial

Run the script from the **repository root**. It uses relative paths.

```bash
export OPENAI_API_KEY="your-openai-api-key"
./scripts/run_trial.sh
```

The script has `set -e`, so it stops if any command other than `govulncheck` fails. `govulncheck` is allowed to exit non-zero (`|| true`), because it does so whenever it finds reachable vulnerabilities. Without `OPENAI_API_KEY`, stages 1 and 2 still complete, and `hybrid.py` then exits with an error.

To run stages 1 and 2 only, comment out the last two lines of the script.

### Running stage 3 on its own

```bash
# Extractor only: prints the candidate functions as JSON
go run pkg/static/extract_paths.go -dir ./benchmarks/trial_run_repo -module github.com/gin-gonic/gin

# Extractor plus OpenAI verdicts
uv run scripts/hybrid.py
```

`hybrid.py` runs the extractor itself and parses its JSON, so it does not need the extractor's output piped in and takes no command-line arguments. As a result, `run_trial.sh` runs the extractor twice: once to print the JSON and once inside `hybrid.py`.

### Output

- Trivy prints a table to the terminal and writes `benchmarks/trial_run_repo/trivy-results.json`. Because the script overwrites this file, it shows as modified in git after every run.
- govulncheck prints to the terminal only.
- `benchmarks/trial_run_repo/govulncheck.sarif` is **not** written by the script. It was generated separately. To regenerate it:

  ```bash
  cd benchmarks/trial_run_repo
  govulncheck -format sarif ./... > govulncheck.sarif
  ```

- Stage 3 prints the extractor JSON, then for each candidate function the static verdict, the AI verdict (`is_reachable`, `confidence`) and its reasoning.

### Expected results

| Tool            | Result                                                                                                                                                                                                           |
| --------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trivy           | Reports the gin v1.6.0 CVEs (CVE-2020-28483, CVE-2023-26125, CVE-2023-29401) regardless of whether the code is called.                                                                                           |
| govulncheck     | Reports GO-2021-0052, GO-2022-0493, GO-2023-1737 and GO-2026-5024, but marks each as imported-but-not-called, so none are reachable.                                                                             |
| Hybrid analyzer | Candidates are `main` and `UnusedVulnerableHandler`. The extractor marks `main` reachable and `UnusedVulnerableHandler` not reachable. The AI verdict should agree, but the model's output is not deterministic. |

Both vulnerability databases update continuously, so exact findings may differ from these.

## Known limitations of stage 3

- `isReachableFromMain()` in [pkg/static/extract_paths.go](pkg/static/extract_paths.go) is a stub for the trial. It returns `true` only for functions named `main` or `SafeActiveHandler`, and does no call-graph analysis.
- Candidate selection is a name match. A function is a candidate if it uses a selector whose receiver identifier contains `gin` (or matches the `-module` value).
- The model is hardcoded to `gpt-4o` in `evaluate_with_openai()`.

## Layout

```
benchmarks/trial_run_repo/
  main.go                 Target app: gin imported, vulnerable code path is dead
  go.mod, go.sum          Pins gin v1.6.0
  trivy-results.json      Trivy output
  govulncheck.sarif       govulncheck output
pkg/static/extract_paths.go   Static candidate-path extractor (Go, prints JSON)
scripts/run_trial.sh          Runs the trial stages
scripts/hybrid.py             Calls the extractor and asks OpenAI to judge each candidate
```
