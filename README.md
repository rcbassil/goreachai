# goreachai

A hybrid vulnerability-reachability engine for Go. It answers a question most scanners leave open: **a dependency has a known CVE, but does the program actually execute the vulnerable code?**

`goreachai` combines three things:

1. **Version matching** against the Go vulnerability database (OSV), to find advisories that affect the module versions in `go.mod`.
2. **Static reachability** from an SSA call graph, to find functions that mention the vulnerable package and are reachable from `main`.
3. **LLM triage** of each remaining candidate, to decide whether the vulnerable call can really execute, and to clear false positives such as calls behind a guard that never opens.

The result is a SARIF 2.1.0 report. This repository also contains a benchmark that measures the engine against [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) on cases whose answer is known.

## Contents

- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [CLI reference](#cli-reference)
- [Benchmark](#benchmark)
- [Results](#results)
- [Repository layout](#repository-layout)
- [Known limitations](#known-limitations)

## How it works

```
data/vulndb/ID (OSV)          target repo (go.mod)
        |                           |
        v                           v
  1. index advisories   2. which go.mod dependencies are affected?
        |                  installed version inside an advisory's range?
        |                  (free: no extractor, no LLM)
        +-------------+------------+
                      | only the affected modules continue
                      v
        3. per affected module: extract candidates (pkg/static/extract_paths.go)
             - SSA + CHA call graph, DFS from main()
             - candidate = function whose body mentions the module
             - constant propagation from main()/init(): a candidate whose
               vulnerable call sits behind a guard the passed constants
               always close is cleared here, with no LLM call
             - call path (callers, call-site lines, constant arguments)
             needs_llm_triage = vulnerable version AND statically reachable
                                AND not proven unreachable
                      |
                      v   optional: --filter-functions / --filter-osv
                      |
        4. LLM triage per candidate (pkg/llm)
           "does the vulnerable symbol actually execute?"
                      |
                      v
        5. one SARIF report for all modules (pkg/sarif)
```

- **Module selection** is the cheap first filter: `go.mod` is read and each dependency's installed version is checked against the advisory index. Only modules whose version is inside an affected range go on to the extractor and the LLM; every other dependency is never extracted or sent to a model. Indirect (`// indirect`) requirements are included, since they can still be on the call graph.
- **Candidates** are found by `pkg/static/extract_paths.go`, run as a subprocess. It builds SSA for the target, builds a CHA call graph, and marks every function reachable from `main()`. A function is a candidate if any instruction in it mentions the target module.
- **Constant propagation and call paths.** The same extractor then walks the program from `main()` and the package `init`s over an RTA call graph (CHA links every function value to every function with the same signature, which is too coarse to prove anything), carrying the constant arguments each call passes and folding `if` conditions that depend only on constants and bound parameters. Two results come out of it per candidate:
  - **Proof of unreachability.** If no state of the walk reaches the block that holds the vulnerable call (a `switch` case the passed constant never selects, `if mode == "skip" { return }` called with `"skip"`, a `const` flag that is false), the finding is cleared with `proven_unreachable` and a reason, and no LLM call is spent. It is kept in the SARIF as a `note` with a `static_proof` property. Anything it cannot fold to a constant leaves both branches open, and if the walk hits its size cap no proof is made. Reflection and assembly are not modelled.
  - **Call path.** For every candidate that is still open, the nearest three in-repo callers (oldest first) are sent to the LLM: each caller's source, the line where it calls the next function, and the arguments passed (`mode = "skip" (string)`, or `<not a constant>`).
- **Triage** sends the advisory summary, the candidate's source and its call path to an LLM and gets back `is_true_positive`, `confidence_score`, `ambiguity_resolved` and `reasoning`. The prompts ask a **reachability** question (does the vulnerable call run?), not an exploitability one. This is deliberate: an earlier prompt let the model clear calls because the input "looked benign", which is not a reason the call is unreachable. See [pkg/llm/prompts](pkg/llm/prompts).
- **Output** is SARIF. A finding the LLM clears, or constant propagation proves unreachable, is kept as a `note`-level result, for an audit trail. A finding that is not statically reachable is dropped from the report entirely.

## Quick start

### Prerequisites

- Go 1.27.1 or newer (see `go.mod`)
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), for the benchmark: `go install golang.org/x/vuln/cmd/govulncheck@latest`, with `$(go env GOPATH)/bin` on your `PATH`
- Python 3.9+ (standard library only), for the benchmark script
- An LLM provider: `OPENAI_API_KEY` (default), `GEMINI_API_KEY`, or a local [Ollama](https://ollama.com) server
- Network access if you use a hosted provider

### Scan a repository

Point it at a repository. It finds the dependencies with an advisory that affects the installed version and scans only those:

```bash
export OPENAI_API_KEY="your-openai-api-key"

go run ./cmd/goreachai \
  --repo ./benchmarks/trial_run_repo \
  --vulns ./data/vulndb/ID \
  --dry-run
```

`--dry-run` stops before any LLM call and reports how much a real run would cost. On the bundled `trial_run_repo` it finds 6 affected modules and 131 findings that would need triage. When you are happy with that number, drop `--dry-run` (optionally add `--max-llm-calls 150` as a safety limit):

```bash
go run ./cmd/goreachai --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --max-llm-calls 150 --output outputs/security_report.sarif
```

To scan one dependency, or to narrow to specific functions or advisories (which is how the benchmark keeps to one call per case):

```bash
go run ./cmd/goreachai --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module golang.org/x/net \
  --filter-functions "CaseFP9_HTMLRenderGuard,CaseFN5_HTMLRenderViaReflection" \
  --filter-osv GO-2023-1988 \
  --output outputs/security_report.sarif
```

> **Cost.** Every candidate that survives matching gets a paid LLM call, and a broad module can have a lot of them. Run `--dry-run` first, and use `--max-llm-calls` and the filters to bound the spend. If nothing in `go.mod` is affected, the tool writes an empty (but valid) SARIF report and exits without calling a model.

## CLI reference

`go run ./cmd/goreachai [flags]`

| Flag                 | Default                       | Meaning                                                                                                                                                                                         |
| -------------------- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--repo`             | _(required)_                  | Path to the target repository root (must contain a `go.mod`).                                                                                                                                   |
| `--vulns`            | _(required)_                  | Directory of OSV JSON records. This repo vendors [data/vulndb/ID](data/vulndb/ID), a copy of the [vuln.go.dev](https://vuln.go.dev) database (4,613 records).                                   |
| `--module`           | all affected modules          | Scan only this dependency, as written in `go.mod` (a module root, not a sub-package path). Without it, every `go.mod` dependency whose installed version is affected by an advisory is scanned. |
| `--extractor`        | `pkg/static/extract_paths.go` | Path to the candidate extractor.                                                                                                                                                                |
| `--filter-functions` | none                          | Comma-separated candidate function names to keep before triage.                                                                                                                                 |
| `--filter-osv`       | none                          | Comma-separated advisory IDs to keep before triage. If both filters are set, a candidate must match both.                                                                                       |
| `--provider`         | `openai`                      | `openai`, `gemini` or `ollama`.                                                                                                                                                                 |
| `--model`            | provider default              | Override the model (defaults: `gpt-4o`, `gemini-2.5-pro`).                                                                                                                                      |
| `--prompt-mode`      | `few-shot`                    | `zero-shot` or `few-shot`.                                                                                                                                                                      |
| `--max-llm-calls`    | `0` (no limit)                | Refuse to start if more than this many LLM calls would be needed. Checked before any call is made.                                                                                              |
| `--dry-run`          | off                           | Do everything except the LLM calls and the report: list the affected modules and how many findings would be triaged, then stop.                                                                 |
| `--output`           | `results.sarif`               | Where to write the SARIF report (one report covering all scanned modules).                                                                                                                      |

Function names are the extractor's: methods look like `(*SecurityHandler).ExecuteVulnerablePath`, and closures are suffixed `$1`, `$1$1` and so on, sometimes where the vulnerable call actually lives.

### SARIF output

Each result carries the advisory in `ruleId`, the function in `logicalLocations`, and the verdict in `properties`: `is_true_positive`, `confidence_score`, `llm_reasoning`, `package_name`, `installed_version`, `function_name`. Results the LLM judges unreachable are `level: note`; the rest are `level: error`.

## Benchmark

The benchmark asks whether the hybrid engine **removes govulncheck's false positives without losing true positives**, scored against ground truth that was known by construction, not against either tool's own output.

Every case calls one of four real vulnerable symbols that an OSV advisory tracks (`html.Render`, `ssh.Dial`, `norm.NFC.String`, `protojson.Unmarshal`), and is either **reachable** (the call executes when the program runs) or **unreachable** (it never does).

### Case sets

Ground truth for all 58 cases is in [benchmarks/cases.json](benchmarks/cases.json): expected verdict, advisory, function names, mechanism, difficulty and how to verify it.

| Set        | Program                                                | Cases               | Purpose                                                                                                                                                                                                                                              |
| ---------- | ------------------------------------------------------ | ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tuning`   | [benchmarks/trial_run_repo](benchmarks/trial_run_repo) | FP1-FP12, FN1-FN8   | The prompts were refined after reading the model's reasoning on these, so scores on them are **optimistic**. FP1-FP8 and FN1-FN4 call gin, whose only in-range advisory does not cover the calls they make, so they are listed but cannot be scored. |
| `heldout`  | [benchmarks/heldout_repo](benchmarks/heldout_repo)     | FP13-FP16, FN9-FN12 | Written after the prompts were tuned, using different mechanisms.                                                                                                                                                                                    |
| `extended` | [benchmarks/extended_repo](benchmarks/extended_repo)   | E01-E30             | 30 cases (15 + 15) with neutral names, so nothing in a function name or path hints the answer to the LLM. Each is labelled `local`, `nonlocal`, `runtime`, `indirect` or `guarded-true`.                                                             |

**Unreachable** cases use a guard that never opens: a false constant, a short-circuit, an unset environment variable, an empty loop, a switch case that is never selected, a flag set in `init()`, a closure overwritten before use and so on. **Reachable** cases reach the call indirectly: reflection, interfaces, `init()` maps, factories, goroutines, channels, `sync.Once`, generics, method values, deferred calls after a panic. Some reachable cases have a guard that _is_ satisfied, so "there is a guard, therefore unreachable" is not a winning shortcut.

### Why each case is its own program

govulncheck reports **one call stack per vulnerable symbol**. If two cases that call the same symbol share a program, which of them govulncheck is credited with is arbitrary. (Adding a second `html.Render` caller to the first program silently changed govulncheck's verdict on an existing case.) So the held-out and extended cases are separate packages, and govulncheck is run on each one alone.

### Running it

```bash
python3 scripts/benchmark.py verify                   # confirm the ground truth by running every case (free)
python3 scripts/benchmark.py run --set extended       # run the hybrid pipeline; paid LLM calls
python3 scripts/benchmark.py                          # score govulncheck and the hybrid
```

- **`verify`** builds each program with `go build -cover`, runs it, and checks that the line holding the vulnerable call executed exactly when the manifest says the case is reachable. All 56 checkable cases match. FP6 and FP13 are skipped because their call sits inside an `&&` condition, which line coverage cannot distinguish; they are true by construction.
- **`run`** takes `--set tuning|heldout|extended|all`, `--dry-run` to print the commands, and passes any other flag (for example `--prompt-mode zero-shot`) through to `goreachai`. It writes `outputs/security_report-<set>-<module>.sarif`, one report per module, with the filters set so one LLM call is made per case.
- **Scoring** takes about two minutes, because it runs govulncheck on 33 programs. It prints per-case verdicts, precision and recall per set, and a breakdown by difficulty.

A scorable case whose module was run but that has **no finding at all** in its SARIF (the extractor emitted no candidate for it) is scored as _not flagged_ and listed explicitly, since that is what the pipeline told the user.

## Results

One run per case with the default settings (`gpt-4o`, `few-shot`). LLM output varies between runs, so treat small differences as noise.

**The result to quote is the unbiased set: the 38 held-out and extended cases the prompts were never tuned on.**

| Unbiased set (38 cases)                   | govulncheck | Hybrid   |
| ----------------------------------------- | ----------- | -------- |
| Unreachable cases wrongly flagged (of 19) | 17          | **3**    |
| Reachable cases found (of 19)             | **18**      | 16       |
| Precision                                 | 0.51        | **0.84** |
| Recall                                    | **0.95**    | 0.84     |

Per set (TP / FP / FN):

| Set                             | govulncheck | Hybrid     |
| ------------------------------- | ----------- | ---------- |
| Tuning (8 scorable; optimistic) | 0 / 4 / 4   | 4 / 0 / 0  |
| Held-out (8)                    | 4 / 4 / 0   | 4 / 0 / 0  |
| Extended (30)                   | 14 / 13 / 1 | 12 / 3 / 3 |

**What this shows**

- The LLM step removes most of govulncheck's false positives: 17 of 19 unreachable cases flagged by govulncheck drop to 3.
- It is **not** better on recall on the unbiased set: it finds 16 of 19 reachable cases against govulncheck's 18 of 19. The hybrid's gain is precision, and it pays for it with a few missed true positives.
- On the tuning set the hybrid found reachable calls govulncheck misses (reflection, `init()` maps, factories). That gap does not carry over to the held-out and extended mechanisms, which govulncheck traces correctly.

**Where the hybrid is wrong** (extended set)

| Case     | Cause                                                                                                                        |
| -------- | ---------------------------------------------------------------------------------------------------------------------------- |
| E19, E26 | The deciding fact is in `main()` (which argument it passes). The model sees one function and cannot know.                    |
| E24      | The line that proves the map entry is never used is outside the snippet the model sees.                                      |
| E12      | The model clears a reachable call because the input is "static" - the exploitability mistake the prompt is meant to prevent. |
| E18      | A plain logic error: the model reads `!isDisabled()` as false when `isDisabled()` returns false.                             |
| E29      | The extractor emits no candidate for a generic instantiation, so the LLM never sees it.                                      |

**Caveats on validity**

- The prompts were revised twice after reading results on the tuning set, so its 1.00 scores say little. The held-out and extended sets were not used for tuning; if you tune on them, write a new set.
- 38 cases and one run each is a small sample. A single flipped verdict moves recall by about 5 points.
- All cases are called from `main()`. A function that nothing calls is not scored: the SARIF generator drops statically unreachable findings.
- The held-out and extended cases were written by the same author as the prompts, with different mechanisms but not blind.

## Repository layout

```
cmd/goreachai/             the CLI (cobra): index -> match -> triage -> SARIF
cmd/test_ingestor/          exercises pkg/vulndb on its own
cmd/test_parser/            exercises pkg/osv on its own
pkg/osv/                    OSV types, parser, SemVer range matcher
pkg/vulndb/                 in-memory advisory index keyed by ecosystem:package
pkg/analyzer/               go.mod parsing, runs the extractor, version + reachability match, FilterFindings
pkg/static/extract_paths.go SSA/CHA candidate extractor (prints JSON)
pkg/llm/                    Provider interface; OpenAI, Gemini and Ollama clients; prompts and examples
pkg/sarif/                  SARIF 2.1.0 report generator
data/vulndb/ID/             vendored vuln.go.dev OSV database
benchmarks/cases.json       ground truth for all benchmark cases
benchmarks/trial_run_repo/  tuning set (28 labelled cases, 20 of them in cases.json)
benchmarks/heldout_repo/    held-out set (fp/ and fn/ packages)
benchmarks/extended_repo/   extended set (cases/e01 ... cases/e30, one package each)
scripts/benchmark.py        verify / run / score the benchmark
outputs/                    SARIF reports written by the pipeline and read by the benchmark
```

## Known limitations

- **Modules are scanned one after another.** Each affected module gets its own extractor run, which reloads and rebuilds the target's SSA, so a repository with many affected modules is slow. A module whose extractor run fails is reported and skipped, the rest of the report is still written, and the exit code is non-zero.
- **Module selection trusts `go.mod`.** It reads `require` lines only: `replace` directives are ignored, and pseudo-versions or other non-semver versions are treated as not affected.
- **The LLM sees a bounded call path, not the whole program.** It gets the advisory, the candidate's source and up to three callers with their constant arguments. It still has no repo-wide search and no values that are not constants, and where no call path is available the prompts tell it to assume the function is invoked. That default keeps false positives on registry-style cases such as E24 (a map entry registered but never looked up), where proving the absence needs a search for readers of the map.
- **Extractor gaps.** Reachability is a DFS over a CHA call graph, so some functions never become candidates (generic instantiations, methods of types that are never constructed). Candidate matching is a substring check on SSA instruction text across the whole loaded program, which is why broad modules match thousands of candidates. The snippet reader is a plain brace counter capped at 120 lines. The `call_chain` field is never populated.
- **`--repo` is one module root.** A folder holding several `go.mod` files (like `benchmarks/`) needs one run per module.
- **LLM errors count as "cleared".** If an LLM call fails, the finding is recorded with `is_true_positive: false`, confidence 0 and the error text in `reasoning`. Check for that before trusting a clean report.
- **Statically unreachable findings are dropped** from the SARIF, so a function the extractor cannot reach is silent, not reported as cleared.
- **Only tracked symbols are scorable.** A case counts only if its call targets a symbol a real OSV advisory tracks. The reported results all use OpenAI; the Gemini and Ollama clients exist but were not used for them.
