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

![Architecture of the goreachai CLI](docs/architecture.svg)

The diagram shows the CLI's components and data flow; `docs/architecture.drawio` is the editable source. The same pipeline, step by step:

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
             - SSA + CHA call graph, DFS from main()/init()
             - candidate = function whose body mentions the module
             - constant propagation over an RTA walk from main()/init(): a
               candidate whose vulnerable call sits behind a guard the passed
               constants always close is cleared here, with no LLM call
             - for the rest: call path (callers, call-site lines, constant
               arguments) and constant facts (guards known to be satisfied)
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
- **Candidates** are found by `pkg/static/extract_paths.go`, run as a subprocess. It builds SSA for the target, builds a CHA call graph, and marks every function reachable from `main()` or its package's `init`, following the inits of the repository's other packages but not those of dependencies. A function is a candidate if any instruction in it mentions the target module.
- **Constant propagation and call paths.** The same extractor then walks the program from `main()` and the package `init`s over an RTA call graph (CHA links every function value to every function with the same signature, which is too coarse to prove anything), carrying the constant arguments each call passes (each `main` package is analysed as its own program, since the code of one never runs in another) and folding `if` conditions that depend only on constants and bound parameters. Two results come out of it per candidate:
  - **Proof of unreachability.** If no state of the walk reaches the block that holds the vulnerable call (a `switch` case the passed constant never selects, `if mode == "skip" { return }` called with `"skip"`, a `const` flag that is false), the finding is cleared with `proven_unreachable` and a reason, and no LLM call is spent. It is kept in the SARIF as a `note` with a `static_proof` property. Anything it cannot fold to a constant leaves both branches open, and if the walk hits its size cap no proof is made. Reflection and assembly are not modelled.
  - **Constant facts.** Calls to a function that returns the same constant on every executable path (`func isDisabled() bool { return 10 > 100 }`) are folded too, up to three calls deep, and never through a function that defers or recovers. For a candidate that stays open, the guards on the way to the call that resolved to a constant are sent to the LLM as exact facts, worded by where the guard leads (`always continues to <the guarded line>`), not as a truth value for the source expression, because SSA swaps the branches of `if !x`.
  - **Call path.** For every candidate that is still open, the nearest three in-repo callers (oldest first) are sent to the LLM: each caller's source, the line where it calls the next function, and the arguments passed (`mode = "skip" (string)`, or `<not a constant>`).
- **Triage** sends the advisory summary, the candidate's source and its call path to an LLM and gets back `is_true_positive`, `confidence_score`, `ambiguity_resolved` and `reasoning`. The prompts ask a **reachability** question (does the vulnerable call run?), not an exploitability one. This is deliberate: an earlier prompt let the model clear calls because the input "looked benign", which is not a reason the call is unreachable. See [pkg/llm/prompts](pkg/llm/prompts).
- **Output** is SARIF. A finding the LLM clears, or constant propagation proves unreachable, is kept as a `note`-level result, for an audit trail. A finding that is not statically reachable is dropped from the report entirely.

## Quick start

### Prerequisites

- Go 1.27.1 or newer (see `go.mod`)
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck), for the benchmark: `go install golang.org/x/vuln/cmd/govulncheck@latest`, with `$(go env GOPATH)/bin` on your `PATH`
- Python 3.12+ and the packages in `pyproject.toml` (`uv sync`), for the benchmark script. `matplotlib` is only used by `benchmark.py compare --plots`.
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

`--dry-run` stops before any LLM call and reports how much a real run would cost. On the bundled `trial_run_repo` it finds 6 affected modules and 265 findings: 78 would be sent to the LLM, and 92 are cleared by constant propagation without one. When you are happy with that number, drop `--dry-run` (optionally add `--max-llm-calls 100` as a safety limit):

```bash
go run ./cmd/goreachai --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --max-llm-calls 100 --output outputs/security_report.sarif
```

To scan one dependency, or to narrow to specific functions or advisories (which is how the benchmark keeps to one call per case):

```bash
go run ./cmd/goreachai --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module golang.org/x/net \
  --filter-functions "CaseFP9_HTMLRenderGuard,CaseFN5_HTMLRenderViaReflection" \
  --filter-osv GO-2023-1988 \
  --output outputs/security_report.sarif
```

> **Cost.** Every candidate that survives matching gets a paid LLM call, and a broad module can have a lot of them. Findings that constant propagation proves unreachable cost nothing. Run `--dry-run` first, and use `--max-llm-calls` and the filters to bound the spend. If nothing in `go.mod` is affected, the tool writes an empty (but valid) SARIF report and exits without calling a model.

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
| `--model`            | provider default              | Override the model (defaults: `gpt-4o`, `gemini-2.5-pro`, `deepseek-coder:v2`).                                                                                                                 |
| `--prompt-mode`      | `few-shot`                    | `zero-shot` or `few-shot`.                                                                                                                                                                      |
| `--max-llm-calls`    | `0` (no limit)                | Refuse to start if more than this many LLM calls would be needed. Checked before any call is made.                                                                                              |
| `--llm-concurrency`  | `4` (`1` for `ollama`)        | Number of LLM calls to run at once. Lower it if the provider keeps rate limiting. The report order does not depend on it.                                                                      |
| `--llm-retries`      | `4`                           | Retries per LLM call for network errors, timeouts, 429 and 5xx responses, with exponential backoff that honors `Retry-After`.                                                                  |
| `--llm-timeout`      | `2m` (`10m` for `ollama`)     | Timeout for one LLM attempt, for example `90s`.                                                                                                                                                 |
| `--dry-run`          | off                           | Do everything except the LLM calls and the report: list the affected modules, how many findings would be triaged and how many constant propagation already cleared, then stop.                  |
| `--output`           | `results.sarif`               | Where to write the SARIF report (one report covering all scanned modules).                                                                                                                      |

Function names are the extractor's: methods look like `(*SecurityHandler).ExecuteVulnerablePath`, and closures are suffixed `$1`, `$1$1` and so on, sometimes where the vulnerable call actually lives.

### SARIF output

Each result carries the advisory in `ruleId`, the function in `logicalLocations`, and the verdict in `properties`:

| Property                                                | Meaning                                                                                                                                                                               |
| ------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `is_true_positive`, `confidence_score`, `llm_reasoning` | The verdict and the model's reasoning. Confidence is 0 and `is_true_positive` false for a finding constant propagation cleared.                                                       |
| `static_proof`                                          | Set when constant propagation proved the vulnerable call can never execute, with the guard and the constants that close it. No LLM was involved, so the `llm_*` properties are empty. |
| `triage_error`                                          | Set when the LLM call failed. The result has level `warning` and `is_true_positive` true: it has no verdict and needs review.                                                         |
| `llm_provider`, `llm_model`, `prompt_mode`              | Which model and prompt mode judged the finding, so reports from different runs can be compared.                                                                                       |
| `package_name`, `installed_version`, `function_name`    | What and where.                                                                                                                                                                       |

A finding the LLM judges unreachable, or that carries a `static_proof`, is `level: note`; the rest are `level: error`. The run itself also records `llm_provider`, `llm_model` and `prompt_mode` in `runs[0].properties` (left out when no finding went to an LLM). Reports written before the model was recorded have none of these fields.

## Benchmark

The benchmark asks whether the hybrid engine **removes govulncheck's false positives without losing true positives**, scored against ground truth that was known by construction, not against either tool's own output.

Every case calls one real vulnerable symbol that an OSV advisory tracks (11 of them: `html.Render`, `ssh.Dial`, `norm.NFC.String`, `protojson.Unmarshal`, `yaml.Unmarshal`, `jsonparser.Delete`, `jwt.Parse`, `gjson.Get`, `bluemonday.UGCPolicy`, `jose.ParseSigned` and `idna.ToASCII`; the hand-written sets use the first four), and is either **reachable** (the call executes when the program runs) or **unreachable** (it never does).

### Case sets

Ground truth for all 454 cases (58 written by hand, 396 generated) is in [benchmarks/cases.json](benchmarks/cases.json): expected verdict, advisory, function names, mechanism, difficulty and how to verify it.

| Set         | Program                                                | Cases               | Purpose                                                                                                                                                                                                                                              |
| ----------- | ------------------------------------------------------ | ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `tuning`    | [benchmarks/trial_run_repo](benchmarks/trial_run_repo) | FP1-FP12, FN1-FN8   | The prompts were refined after reading the model's reasoning on these, so scores on them are **optimistic**. FP1-FP8 and FN1-FN4 call gin, whose only in-range advisory does not cover the calls they make, so they are listed but cannot be scored. |
| `heldout`   | [benchmarks/heldout_repo](benchmarks/heldout_repo)     | FP13-FP16, FN9-FN12 | Written after the prompts were tuned, using different mechanisms.                                                                                                                                                                                    |
| `extended`  | [benchmarks/extended_repo](benchmarks/extended_repo)   | E01-E30             | 30 cases (15 + 15) with neutral names, so nothing in a function name or path hints the answer to the LLM. Each is labelled `local`, `nonlocal`, `runtime`, `indirect` or `guarded-true`.                                                             |
| `generated` | [benchmarks/generated_repo](benchmarks/generated_repo) | G01aR-G18kU (396)   | 18 mechanisms x 11 symbols x a reachable and an unreachable twin, written by [scripts/gen_cases.py](scripts/gen_cases.py). See below. Not part of the headline "unbiased" result.                                                                    |

**Unreachable** cases use a guard that never opens: a false constant, a short-circuit, an unset environment variable, an empty loop, a switch case that is never selected, a flag set in `init()`, a closure overwritten before use and so on. **Reachable** cases reach the call indirectly: reflection, interfaces, `init()` maps, factories, goroutines, channels, `sync.Once`, generics, method values, deferred calls after a panic. Some reachable cases have a guard that _is_ satisfied, so "there is a guard, therefore unreachable" is not a winning shortcut.

### The generated set

The hand-written sets are small and use four symbols. The generated set multiplies them from templates, so a result rests on hundreds of cases instead of dozens:

- **A case is a mechanism, a symbol and a variant.** A mechanism is what decides whether the call runs: a constant flag, a parameter value the caller passes, a switch case, a loop count, an interface implementation, a map lookup, a deferred call after a panic, a select with a default, an `os.Args` or environment guard, and so on (18 of them, listed by `python3 scripts/gen_cases.py --list`). Each is written once and instantiated for every one of the 11 symbols.
- **Symbols.** A symbol is which vulnerable function the program calls, for example `html.Render`, `ssh.Dial`, `yaml.Unmarshal` or `jwt.Parse`. There are 11 (letters a–k). Every symbol is tied to a real OSV advisory. The symbol changes the imports and the call, but not the guard around it.
- **The two variants are a minimal pair.** Variant `R` (the call runs) and variant `U` (it never does) are the same program with one token changed: `const enabled = true` against `false`, the argument `"run"` against `"skip"`, the map key `"a"` against `"b"`. A tool that answers "there is a guard, so unreachable" gets exactly half of every pair right, and a verdict that flips between the twins is attributable to that one token. `compare` reports, per contender, how many pairs it got both right, and how many it answered the same for both twins.
- **Labels are stable.** `G03bU` is mechanism 03, symbol `b`, variant `U`. New mechanisms and symbols are appended in `gen_cases.py`, so existing labels and any saved results do not move.
- **Ground truth is checked, not assumed.** All 396 programs are built with `go build -cover` and run by `verify --set generated`, and the call line executed exactly when the manifest says. (That check caught one template bug: a call on the same line as the map entry that builds a closure counts as executed.)
- **Where it does not help.**
  - The cases are correlated: 11 symbols of one mechanism test one idea 11 times, not 11 ideas.
  - Three mechanisms are entangled with the prompts, and the manifest says how in `prompt_overlap`: `const-flag` and `param-guard` mirror few-shot examples, and the environment-check rule in both system prompts was reworded after `env-guard`'s first results (the model cleared `os.Getenv("X") == ""` by reasoning about whether the variable would be set). Results on those three are not a clean test of the prompts.
  - Three mechanisms (`iface-impl`, `closure-overwrite` and `generic-call`, in their unreachable variant) leave no candidate function at all, so the pipeline is silent on them. They are scored as correct, and `compare` counts them in its `Silent` column.

Regenerate it with `python3 scripts/gen_cases.py` (`--check` fails if the files on disk differ from the templates), then `cd benchmarks/generated_repo && go mod tidy` if you add a module.

### The 11 symbols

A symbol is the vulnerable function a case calls. The letter in a case label picks it, so `G15cU` calls `norm.NFC.String`. Each one is tracked by an OSV advisory, and the call is a plain one that needs no set-up. The symbol changes the imports and the call, not the guard around it, so the 11 symbols of one mechanism test the same logic 11 times.

| Letter | Symbol                 | Module                               | Advisory     |
| ------ | ---------------------- | ------------------------------------ | ------------ |
| a      | `html.Render`          | `golang.org/x/net`                   | GO-2023-1988 |
| b      | `ssh.Dial`             | `golang.org/x/crypto`                | GO-2026-6355 |
| c      | `norm.NFC.String`      | `golang.org/x/text`                  | GO-2026-5970 |
| d      | `protojson.Unmarshal`  | `google.golang.org/protobuf`         | GO-2024-2611 |
| e      | `yaml.Unmarshal`       | `gopkg.in/yaml.v2`                   | GO-2022-0956 |
| f      | `jsonparser.Delete`    | `github.com/buger/jsonparser`        | GO-2026-4514 |
| g      | `jwt.Parse`            | `github.com/golang-jwt/jwt/v4`       | GO-2024-3250 |
| h      | `gjson.Get`            | `github.com/tidwall/gjson`           | GO-2022-0957 |
| i      | `bluemonday.UGCPolicy` | `github.com/microcosm-cc/bluemonday` | GO-2022-0588 |
| j      | `jose.ParseSigned`     | `github.com/go-jose/go-jose/v3`      | GO-2025-3485 |
| k      | `idna.ToASCII`         | `golang.org/x/net`                   | GO-2026-5026 |

`python3 scripts/gen_cases.py --list` prints both lists. Symbols `a`-`d` are the ones the hand-written sets use.

### The 18 mechanisms

Each mechanism is one way a call can be guarded or reached. The reachable (`R`) and unreachable (`U`) twins differ by one token. "Decided by" is how the hybrid pipeline handles the unreachable twin: constant propagation proves it unreachable before any LLM call, the LLM decides, or the pipeline finds no candidate function and reports nothing (scored as not flagged).

| #   | Mechanism           | What decides whether the call runs                                            | `R` twin                                        | `U` twin                                            | Decided by            |
| --- | ------------------- | ----------------------------------------------------------------------------- | ----------------------------------------------- | --------------------------------------------------- | --------------------- |
| 01  | `const-flag`        | A constant flag guards the call                                               | The flag is `true`                              | The flag is `false`                                 | Constant propagation  |
| 02  | `param-guard`       | A function returns early on the value its caller passes                       | `main` passes `"run"`                           | `main` passes `"skip"`                              | Constant propagation  |
| 03  | `switch-case`       | A `switch` has the call in one case                                           | `main` selects the case that calls              | `main` selects the other case                       | Constant propagation  |
| 04  | `loop-count`        | The call is in a loop body                                                    | The loop runs once                              | The loop never runs                                 | LLM                   |
| 05  | `arith-cond`        | An arithmetic condition on a value                                            | `x*x > 0`                                       | `x*x < 0`                                           | Constant propagation  |
| 06  | `map-lookup`        | Handlers are stored in a map and one is looked up                             | The handler `"a"` (which calls) is looked up    | Only the handler `"b"` is looked up                 | LLM                   |
| 07  | `iface-impl`        | An interface has two implementations and the caller chooses which one is used | `main` passes the implementation that calls     | `main` passes the other implementation              | No candidate (silent) |
| 08  | `defer-recover`     | A deferred call after a recovered panic                                       | The defer is registered, then the panic runs it | The function returns before the defer is registered | Constant propagation  |
| 09  | `closure-overwrite` | A closure variable is called later                                            | The closure is called as defined                | The closure is replaced before the call             | No candidate (silent) |
| 10  | `func-table`        | A table of functions is indexed by a constant                                 | Entry 1 (which calls) is called                 | Entry 0 is called                                   | LLM                   |
| 11  | `init-flag`         | A package flag is set in `init()`                                             | `init()` sets it to `true`                      | `init()` sets it to `false`                         | LLM                   |
| 12  | `helper-constant`   | A helper function returns a constant that the guard uses                      | The helper returns 20                           | The helper returns 5                                | Constant propagation  |
| 13  | `type-assert`       | A type assertion on an interface value                                        | The value is a `string`                         | The value is an `int`                               | LLM                   |
| 14  | `os-args`           | A guard on the number of command-line arguments                               | It needs more than 0 arguments                  | It needs more than 5 arguments                      | LLM                   |
| 15  | `env-guard`         | A guard on an environment variable                                            | Runs when the variable is unset                 | Runs only when the variable is set                  | LLM                   |
| 16  | `select-default`    | A `select` with a `default` case                                              | A value is waiting on the channel               | The channel is never ready                          | LLM                   |
| 17  | `generic-call`      | A generic function calls a method of its type parameter's constraint          | It is instantiated with the type that calls     | It is instantiated with the other type              | No candidate (silent) |
| 18  | `http-served`       | A handler is registered on a mux, and only a matching request reaches it      | The request is for the registered path          | The request is for another path                     | LLM                   |

Six mechanisms (01, 02, 03, 05, 08, 12) are decided by constant propagation, which accounts for the 66 unreachable cases cleared without a model. Three (07, 09, 17) leave no candidate in their unreachable variant, which accounts for the 33 silent cases. The other nine are decided by the LLM. `os-args` is the hardest of them in the results below, because "more than five arguments" depends on what counts as a normal run.

### Why each case is its own program

govulncheck reports **one call stack per vulnerable symbol**. If two cases that call the same symbol share a program, which of them govulncheck is credited with is arbitrary. (Adding a second `html.Render` caller to the first program silently changed govulncheck's verdict on an existing case.) So the held-out and extended cases are separate packages, and govulncheck is run on each one alone.

### Running it

```bash
python3 scripts/benchmark.py verify                   # confirm the ground truth by running every case (free)
python3 scripts/benchmark.py verify --set generated --quiet   # just the generated set; prints only failures
python3 scripts/benchmark.py check-proofs             # constant propagation never proves a reachable case unreachable (free)
python3 scripts/benchmark.py run --set extended       # run the hybrid pipeline; paid LLM calls
python3 scripts/benchmark.py run --set generated --dry-run   # the generated set is ~360 LLM calls per run: look first
python3 scripts/benchmark.py                          # score govulncheck and the hybrid

# Compare models and prompt modes (each combination is its own run under outputs/runs/)
python3 scripts/benchmark.py run --set extended --model gpt-4o,gpt-4o-mini --prompt-mode zero-shot,few-shot
python3 scripts/benchmark.py run --set extended --model openai:gpt-4o,ollama:llama3:8b --prompt-mode few-shot --repeat 3
python3 scripts/benchmark.py compare                  # every run side by side, against govulncheck and ground truth
python3 scripts/benchmark.py evaluate --dir outputs/runs/<run>   # full report for a single run
python3 scripts/benchmark.py compare --set generated      # score one set only
python3 scripts/benchmark.py compare --set generated --plots outputs/plots/generated   # also write the charts (matplotlib, installed by `uv sync`)
```

- **`verify`** builds each program with `go build -cover`, runs it, and checks that the line holding the vulnerable call executed exactly when the manifest says the case is reachable. All 56 checkable hand-written cases match, and so do all 396 generated ones. Programs are verified in parallel. FP6 and FP13 are skipped because their call sits inside an `&&` condition, which line coverage cannot distinguish; they are true by construction.
- **`check-proofs`** runs the extractor on every case and checks each candidate that constant propagation proved unreachable against the ground truth. It exits 1 if a reachable case is ever proven unreachable, which would be a silent loss (the LLM never sees that finding). It also lists the cases that get no candidate function at all. Run it after any change to `pkg/static`.
- **`run`** takes `--set tuning|heldout|extended|generated|all`, `--dry-run` to print the commands, and passes any other flag (for example `--max-llm-calls 50`) through to `goreachai`. With none of the options below it writes `outputs/security_report-<set>-<module>.sarif`, one report per module, with the filters set so one LLM call is made per case. With `--provider`, `--model` or `--prompt-mode` it runs the cross product of those, and writes each combination to `outputs/runs/<provider>-<model>-<mode>/`:
  - `--model` is a comma-separated list. An entry is a model name (used with `--provider`, default `openai`) or `provider:model`, so `openai:gpt-4o,ollama:llama3:8b` is valid. Leave it out to use the provider's default model.
  - `--prompt-mode` is a comma-separated list of `zero-shot` and `few-shot` (default `few-shot`).
  - `--repeat N` runs each combination N times (`-r1`, `-r2`, ...), to see how much of a difference between two configurations is just run-to-run variance. `--resume` skips modules whose SARIF already exists, so an interrupted run can continue.
- **`compare`** scores every run under `outputs/runs/` (or the directories you pass) next to govulncheck. Runs need not cover the same sets: each group of cases (the unbiased headline, then each set) is scored on the runs that cover it, and only on the cases govulncheck and all of those runs have a verdict for, so a run that covered more cases isn't favoured. Run directories that cover different sets can be compared in the same call. `--set tuning|heldout|extended|generated|unbiased` (`unbiased` is held-out plus extended) restricts the scoring to one set, and with `--plots` gives one chart folder per set. It prints precision and recall per set, a minimal-pairs table for the generated set, a `Silent` count (cases with no candidate function, so no finding), how many unreachable cases each run cleared, how many of those were cleared by constant propagation alone (no LLM involved, so identical across models), and a case-by-case table of where any contender is wrong. Provider, model and prompt mode come from the SARIF itself; reports from before the model was recorded show as "unknown model".
  - **`--plots DIR`** also writes charts (PNG and SVG) and a `summary.csv` with the same numbers as a table (`tp`, `fp`, `fn`, `tn`, precision, recall, cases cleared by constant propagation, silent cases, one row per contender and scope). It needs matplotlib, which is a project dependency (`uv sync`). Charts 1, 3, 4 and 6 are drawn for the held-out and extended cases, and again for the generated set with a `_generated` suffix; chart 2 is drawn only for sets of up to 60 cases, and chart 5 only for the generated set:
    1. `1_precision_recall`: one dot per run and a ring at each configuration's mean, so the gap to govulncheck and the run-to-run spread are both visible.
    2. `2_case_heatmap`: every case against every contender, with errors coloured (`MISS` reachable but not flagged, `FP` unreachable but flagged) and a dot where constant propagation decided without the LLM. Skipped above 60 cases, where one row per case stops being readable.
    3. `3_verdict_sources`: for the unreachable cases, how many each contender cleared by constant propagation (no LLM), by the LLM, or by govulncheck, how many produced no finding at all (scored as not flagged, no LLM call), and how many it wrongly flagged.
    4. `4_category_accuracy`: share of cases judged correctly by kind of case, with a whisker from the best to the worst run of a configuration.
    5. `5_generated_by_mechanism` (generated set only): per mechanism, how many of its cases each contender gets wrong, separately for the reachable and the unreachable twins. A mechanism that is red on only one side is one the contender answers the same whatever the twin says. It stands in for the per-case heatmap on the generated set.
    6. `6_confusion_matrix`: one 2x2 panel per contender with the counts of true positives, false negatives (reachable cases it missed), false positives (unreachable cases it flagged) and true negatives.
- **Scoring** runs govulncheck on every program (33 hand-written ones; the 396 generated ones only when a run covers them). It runs them in parallel and caches each answer under `outputs/.cache`, keyed by the program's source and `go.mod`, so only the first run is slow. Pass `--refresh` after the vulnerability database changes. It prints per-case verdicts, precision and recall per set, and a breakdown by difficulty.

A scorable case whose module was run but that has **no finding at all** in its SARIF (the extractor emitted no candidate for it) is scored as _not flagged_ and listed explicitly, since that is what the pipeline told the user.

## Results

### Generated set (396 cases, 3 models, 12 runs)

Three models, each run twice per prompt mode, every run scoring all 396 cases (198 reachable, 198 unreachable, in 198 minimal pairs). Regenerate with:

```bash
python3 scripts/benchmark.py run --set generated \
  --model gemini:gemini-3.8-flash,openai:gpt-4o-mini,openai:gpt-6.1-terra \
  --prompt-mode zero-shot,few-shot --repeat 2
python3 scripts/benchmark.py compare --set generated --plots outputs/plots/generated
```

The run ids (R1-R12) are the ones `compare` and the charts use.

| Run | Contender                   | TP  | FP  | FN  | TN  | Precision | Recall   |
| --- | --------------------------- | --- | --- | --- | --- | --------- | -------- |
|     | govulncheck                 | 198 | 165 | 0   | 33  | 0.55      | **1.00** |
| R1  | gemini-3.8-flash, few-shot  | 198 | 11  | 0   | 187 | 0.95      | **1.00** |
| R2  | gemini-3.8-flash, few-shot  | 198 | 11  | 0   | 187 | 0.95      | **1.00** |
| R3  | gemini-3.8-flash, zero-shot | 198 | 9   | 0   | 189 | 0.96      | **1.00** |
| R4  | gemini-3.8-flash, zero-shot | 198 | 5   | 0   | 193 | **0.98**  | **1.00** |
| R5  | gpt-4o-mini, few-shot       | 198 | 42  | 0   | 156 | 0.82      | **1.00** |
| R6  | gpt-4o-mini, few-shot       | 198 | 45  | 0   | 153 | 0.81      | **1.00** |
| R7  | gpt-4o-mini, zero-shot      | 191 | 36  | 7   | 162 | 0.84      | 0.96     |
| R8  | gpt-4o-mini, zero-shot      | 198 | 39  | 0   | 159 | 0.84      | **1.00** |
| R9  | gpt-6.1-terra, few-shot     | 198 | 11  | 0   | 187 | 0.95      | **1.00** |
| R10 | gpt-6.1-terra, few-shot     | 198 | 11  | 0   | 187 | 0.95      | **1.00** |
| R11 | gpt-6.1-terra, zero-shot    | 198 | 11  | 0   | 187 | 0.95      | **1.00** |
| R12 | gpt-6.1-terra, zero-shot    | 198 | 11  | 0   | 187 | 0.95      | **1.00** |

![Precision against recall](outputs/plots/generated/1_precision_recall_generated.png)

**Improvement over govulncheck**, averaged over each model's four runs (two per prompt mode). govulncheck has 165 false positives, precision 0.55 and recall 1.00 on these cases.

| Model            | Fewer false positives | Precision | Recall |
| ---------------- | --------------------- | --------- | ------ |
| gemini-3.8-flash | **94.5%**             | 0.96      | 1.00   |
| gpt-6.1-terra    | 93.3%                 | 0.95      | 1.00   |
| gpt-4o-mini      | 75.5%                 | 0.83      | 0.99   |

"Fewer false positives" is the drop from govulncheck's 165 to the model's mean number of false positives. Recall is the mean over the four runs, so gpt-4o-mini's 0.99 comes from R7's seven misses.

**What this shows**

- **Precision is the gain.** govulncheck flags 165 of the 198 unreachable cases and clears 33. The hybrid clears 153-193 of them, depending on the model. With gemini-3.8-flash or gpt-6.1-terra it flags only 5-11.
- **Recall is almost free.** govulncheck finds all 198 reachable cases, because it flags any case whose symbol is called. The hybrid does too in 11 of 12 runs. The one exception is R7 (gpt-4o-mini, zero-shot), which missed 7 reachable cases, all in `env-guard`; its second run (R8) missed none. In security triage a miss is usually worse than a false positive, so this is the number to watch.
- **The model matters more than the prompt.** gemini-3.8-flash and gpt-6.1-terra reach precision 0.95-0.98 in every run, and gpt-4o-mini 0.81-0.84. Within a model, few-shot and zero-shot differ by little: gpt-6.1-terra gives identical results in all four runs, and gemini-3.8-flash's two zero-shot runs differ from each other by 4 cases (9 and 5 false positives).
- **Much of the clearing needs no model.** Constant propagation proves 66 of the unreachable cases unreachable before any LLM call (six mechanisms x 11 symbols), and is right in every run. A further 33 cases (three mechanisms) leave no candidate function at all, so the pipeline reports nothing for them and they are scored as not flagged. The LLM clears the remaining 54-94, and that is the part that varies between models.
- **No run answers a pair backwards.** Per pair, 187-193 of 198 pairs are answered correctly on both twins for gemini-3.8-flash and gpt-6.1-terra, and 153-159 for gpt-4o-mini. The rest are pairs where the model flags both twins, except R7's 7, where it clears both.

![Verdict sources for the unreachable cases](outputs/plots/generated/3_verdict_sources_generated.png)

**Where the hybrid is wrong**, summed over the four runs of each model (44 run-cases per mechanism and twin):

| Mechanism        | gemini-3.8-flash | gpt-6.1-terra | gpt-4o-mini          | What the cases are                                                |
| ---------------- | ---------------- | ------------- | -------------------- | ----------------------------------------------------------------- |
| `os-args`        | 36 flagged       | 44 flagged    | 44 flagged           | A guard on `len(os.Args)`; depends on what counts as a normal run |
| `select-default` | 0                | 0             | 41 flagged           | A `select` with a default case                                    |
| `http-served`    | 0                | 0             | 29 flagged           | A handler reached only if it is served                            |
| `env-guard`      | 0                | 0             | 24 flagged, 7 missed | A guard on an environment variable; the 7 misses are all in R7    |
| `func-table`     | 0                | 0             | 16 flagged           | A function chosen from a table                                    |
| `type-assert`    | 0                | 0             | 8 flagged            | A type assertion                                                  |

"Flagged" is an unreachable case the hybrid wrongly reports; "missed" is a reachable case it clears. Every other mechanism is right in all twelve runs.

The `os-args` cases are the whole of gpt-6.1-terra's errors and nearly all of gemini-3.8-flash's: the unreachable twin only runs when the program is started with more than five arguments, and almost every run flags it. Only gemini-3.8-flash's zero-shot runs clear some (2 of 11 in R3, 6 of 11 in R4). Whether that is a model error depends on what counts as a normal run, and the ground truth takes a run with no extra arguments as the normal one. gpt-4o-mini adds four more mechanisms that the other two models get right. I have not examined these false positives case by case.

Chart 5 shows the same errors for every run; the key under the grid says which model and prompt mode each run is.

![Wrong answers by mechanism](outputs/plots/generated/5_generated_by_mechanism.png)

![Confusion matrices](outputs/plots/generated/6_confusion_matrix_generated.png)

### Reading these results

- The hybrid removes most of govulncheck's false positives and, in 11 of 12 runs, loses no true positive.
- Two runs per configuration is enough to see that gemini-3.8-flash and gpt-6.1-terra beat gpt-4o-mini by a wide margin. It is not enough to rank few-shot against zero-shot, or gemini-3.8-flash against gpt-6.1-terra.

## Repository layout

```
cmd/goreachai/             the CLI (cobra): index -> match -> triage -> SARIF
cmd/test_ingestor/          exercises pkg/vulndb on its own
cmd/test_parser/            exercises pkg/osv on its own
pkg/osv/                    OSV types, parser, SemVer range matcher
pkg/vulndb/                 in-memory advisory index keyed by ecosystem:package
pkg/analyzer/               go.mod parsing, runs the extractor, version + reachability match, FilterFindings, call-path rendering
pkg/static/extract_paths.go SSA candidate extractor: CHA reachability, RTA constant propagation, call paths (prints JSON)
pkg/llm/                    Provider interface; OpenAI, Gemini and Ollama clients; prompts and examples
pkg/sarif/                  SARIF 2.1.0 report generator (records provider, model and prompt mode)
data/vulndb/ID/             vendored vuln.go.dev OSV database
benchmarks/cases.json       ground truth for all benchmark cases
benchmarks/trial_run_repo/  tuning set (28 labelled cases, 20 of them in cases.json)
benchmarks/heldout_repo/    held-out set (fp/ and fn/ packages)
benchmarks/extended_repo/   extended set (cases/e01 ... cases/e30, one package each)
benchmarks/generated_repo/  generated set (cases/g01ar ... cases/g18ku), written by scripts/gen_cases.py
scripts/benchmark.py        verify / run / evaluate / compare the benchmark, and draw the charts
scripts/gen_cases.py        generates the generated set (programs + manifest entries) from templates
outputs/runs/               one directory of SARIF reports per benchmark run (model x prompt mode x repeat)
outputs/plots/              charts and summary.csv written by `benchmark.py compare --plots`
```

## Known limitations

- **Modules are scanned one after another.** Each affected module gets its own extractor run, which reloads and rebuilds the target's SSA, so a repository with many affected modules is slow. A module whose extractor run fails is reported and skipped, the rest of the report is still written, and the exit code is non-zero.
- **Module selection trusts `go.mod`.** It reads `require` lines only: `replace` directives are ignored, and pseudo-versions or other non-semver versions are treated as not affected.
- **Extractor gaps.** The reachable-from-`main()`/`init` check is a DFS over a CHA call graph, so some functions never become candidates (for example methods of types that are never constructed, or a closure that is overwritten before it is called). Candidate matching is a substring check on SSA instruction text across the whole loaded program, which is why broad modules match thousands of candidates. The snippet reader is a plain brace counter capped at 120 lines.
- **Constant propagation only knows constants.** It folds literals, `const`s, arguments `main()` passes and calls to functions that always return the same constant. It knows nothing about `os.Args`, the environment, the clock or global state, so guards on those stay open and go to the LLM (E14 and E27 in the benchmark). It does not model a deferred call that runs after a panic (E11). It follows calls through an RTA call graph, which still lets any function value reach every function of the same signature whose address is taken, so a closure stored in a map (E24) can look reachable from an unrelated call. Reflection and assembly are not modelled. It makes no proof when the walk passes 200,000 states, and it stops tracking constants for a function after 16 distinct argument sets. Where it does prove a call unreachable, a mistake here is silent: the LLM never sees the finding.
- **`--repo` is one module root.** A folder holding several `go.mod` files (like `benchmarks/`) needs one run per module.
- **Failed LLM calls need review.** If a call still fails after its retries, the finding is reported as a `warning` with `triage_error`, the rest of the report is written, and the exit code is non-zero. `scripts/benchmark.py` does not score such results, and `run --resume` runs those reports again.
- **Statically unreachable findings are dropped** from the SARIF, so a function the extractor cannot reach from `main()` is silent, not reported as cleared. A finding that constant propagation proves unreachable is different: it is kept as a `note` with its `static_proof`.
- **Only tracked symbols are scorable.** A case counts only if its call targets a symbol a real OSV advisory track.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

The Apache 2.0 license covers the source code only (`cmd/`, `pkg/`, `scripts/`). The paper (`paper/`) and the benchmark data (`data/`, `benchmarks/`, `outputs/`) are not licensed under it and keep their own terms.
