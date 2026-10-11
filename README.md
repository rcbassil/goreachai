# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable code is reached in a way that static call-graph tools miss.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), directly imports five packages with known CVEs: `github.com/gin-gonic/gin`, `golang.org/x/net/html`, `golang.org/x/crypto/ssh`, `golang.org/x/text/unicode/norm` and `google.golang.org/protobuf/encoding/protojson`. Its [main.go](benchmarks/trial_run_repo/main.go) contains 25 candidate functions across three groups:

- **Cases 1-9** are reached from `main()` in a different way each time: a direct call, reflection, a map dispatch, an interface, a feature flag, and so on. Some are only reachable through paths that a static call graph does not follow.
- **Cases FP1-FP12** are all called (or, for FP3, referenced) directly from `main()`, so a tool that only checks whether a function is invoked marks all twelve reachable. In each one, the vulnerable call inside can never actually execute: a boolean guard that is always false, a short-circuited condition, an empty-slice loop, a `defer` that is never registered, an interface method never called, or a switch branch never taken. FP1-FP8 all call into gin; FP9-FP12 each call a real vulnerable symbol from a different package (`html.Render`, `ssh.Dial`, `norm.NFC.String`, `protojson.Unmarshal`), so the false-positive problem is shown across more than one dependency.
- **Cases FN1-FN4** are the mirror image: `main()` really does reach each vulnerable call, but through an edge that breaks a static call graph (reflection, a type assertion on an `any` value, an `init()`-populated global map, a factory function chosen by a string).

The trial checks whether an LLM given the surrounding code can tell which functions, and which code paths inside them, are really reachable - and whether that changes how many of Trivy's and govulncheck's findings should actually be acted on.

## Test cases

### Cases 1-9: how the call reaches the function

Each is a function that calls `gin.Default()` (candidate names below match `hybrid.py`'s output, not always the `CaseN_...` source name). The `static_reachable` column is from running the extractor against the current target.

| Case | How it is reached from `main()`                                                                      | Extractor `static_reachable` |
| ---- | ---------------------------------------------------------------------------------------------------- | ----------------------------- |
| 1    | Direct call                                                                                          | true                          |
| 2    | Never referenced (dead code)                                                                         | false                         |
| 3    | `reflect.ValueOf(Case3_ReflectionCall).Call(nil)`                                                    | false                         |
| 4    | Map of funcs, `routes["case4"]()` is called                                                          | false                         |
| 5    | Same map, but the `case5` key is never called                                                        | false                         |
| 6    | `DynamicRouter.Register()` called through the `RouteRegistrar` interface (candidate name `Register`) | false                         |
| 7    | Called directly, but the body is guarded by `os.Getenv("ENABLE_EXPERIMENTAL_GIN")`                   | true                          |
| 8    | Passed to `http.HandleFunc("/api", ...)`, but `main()` never starts a server                         | false                         |
| 9    | Called inside `if cfg.ActiveModule == "case9"` after a JSON unmarshal (the value is hardcoded)        | true                          |

Three of these deserve a second look:

- **Case 5** is a deliberate trap for the reference search. `Case5_UnusedMapKey` appears as a map value in `main()`, so the model sees a reference to it and has to notice that the key is never used.
- **Case 8** registers a handler with `http.HandleFunc`, but `main()` never starts a server, so nothing ever invokes it. The real model run (see [Measured results](#measured-results)) called this one reachable anyway, reasoning that the handler *would* fire on a request - arguably right about the wiring, wrong about whether this program ever serves one.
- **Case 9**'s hardcoded value means the switch is unconditional in practice, but the extractor marks it reachable only because `main()` calls it directly, not because it understands the value is fixed.

### Cases FP1-FP12: the vulnerable call can't actually run

All except FP3 are called unconditionally from `main()`, so the extractor's SSA check (which only asks whether `main()` calls the function) marks every one of them reachable. Inside each, the vulnerable call is blocked in a different way.

| Case | Package | Vulnerable call | Why it can't run | Extractor `static_reachable` |
| ---- | ------- | ---------------- | ----------------------------------------------------------------------------------------------------------- | ----------------------------- |
| FP1  | gin     | `gin.Default()` | `if EnableExperimentalGin` where the constant is `false`                                                     | true |
| FP2  | gin     | `gin.Default()` | `if err != nil` after a `bytes.Buffer.WriteString`, whose error is always nil                                 | true |
| FP3  | gin     | `gin.Default()` | `UnusedMethod()` on `Service`, an interface method never called (`main()` only calls `ActiveMethod()`)        | false |
| FP4  | gin     | `gin.Default()` | `default` branch of a switch on `Environment`, but `main()` always passes `EnvProd`                           | true |
| FP5  | gin     | `gin.Default()` | `if os.Getenv("APP_ENV") == "local_integration_test_only"`, unset in a normal run                              | true |
| FP6  | gin     | `gin.Default()` | `if alwaysFalse() && gin.Default() != nil`: `&&` short-circuits before `gin.Default()` runs                    | true |
| FP7  | gin     | `gin.Default()` | `for _, item := range items` where `items` is an empty `[]string`, so the loop body never runs                | true |
| FP8  | gin     | `gin.Default()` | `if shouldExitEarly { return }` returns before the `defer` that would call `gin.Default()` is ever registered | true |
| FP9  | `golang.org/x/net/html` (GO-2023-1988) | `html.Render` | Guarded by a `false` compile-time constant | true |
| FP10 | `golang.org/x/crypto/ssh` (GO-2026-6355 and related) | `ssh.Dial` | Guarded by a `false` compile-time constant | true |
| FP11 | `golang.org/x/text/unicode/norm` (GO-2026-5970) | `norm.NFC.String` | Guarded by a `false` compile-time constant | true |
| FP12 | `google.golang.org/protobuf/encoding/protojson` (GO-2024-2611) | `protojson.Unmarshal` | Guarded by a `false` compile-time constant | true |

FP3 is named differently from the rest: `main()` calls `s.ActiveMethod()` through the `Service` interface, never `UnusedMethod()` by name, so the extractor's direct-call check does not mark it reachable in the first place. It is the one FP case the naive extractor already gets right. FP6 is the sharpest of the rest: the extractor's SSA check sees `gin.Default()` called directly inside the `if` condition itself, not behind a separate guard statement, so spotting that it is unreachable requires reasoning about `&&` short-circuit evaluation, not just "is there an `if` around it".

**govulncheck also gets FP9-FP12 wrong.** Its symbol-level reachability analysis doesn't do control-flow analysis either: since each call sits behind an `if false` rather than being deleted from the call graph, govulncheck reports FP9's, FP10's, FP11's and FP12's CVEs as "affecting the code" - 13 vulnerability IDs across 4 modules, all traced back to these four guarded, never-executed calls. So the guarded-dead-code problem isn't unique to a naive extractor or to Trivy; even a reachability-aware scanner misses it here.

### Cases FN1-FN4: broken call-graph edges (false negatives)

`main()` calls all four of `CaseFN1_ReflectionDispatch()` ... `CaseFN4_FactoryStringDispatch()` directly, and each of those in turn reaches a `gin.Default()` call, so all four are genuinely reachable. The extractor still marks every one `false`, because none of them is a direct, statically-named call to the function that contains the `gin.Default()` line: the call is made through reflection, a type-asserted interface, a value put there by `init()`, or a closure chosen by a string. The candidate name in the table is the function that actually contains the `gin.Default()` call, not the `CaseFNn_...` wrapper `main()` calls.

| Case | Candidate (contains the `gin.Default()` call) | How `main()` really reaches it                                                                                          | Extractor `static_reachable` |
| ---- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| FN1  | `ExecuteVulnerablePath` (method on `SecurityHandler`) | `CaseFN1_ReflectionDispatch` looks it up with `reflect.ValueOf(handler).MethodByName(...)` and calls it via `method.Call(nil)` | false |
| FN2  | `Run` (method on `GinService`)                   | `CaseFN2_GenericCollectionInterface` stores a `GinService{}` in a `[]any`, then type-asserts each element to `VulnerableRunner` and calls `Run()` | false |
| FN3  | `init` (populating `globalRegistry`)             | This `init()` runs automatically before `main()` and stores a closure in `globalRegistry["/init-route"]`; `CaseFN3_GlobalInitSideEffect` looks that key up and calls it | false |
| FN4  | `getFactory`                                     | `CaseFN4_FactoryStringDispatch` calls `getFactory("web")`, whose `switch` returns a closure containing the `gin.Default()` call, and calls the result | false |

## What the trial run does

[scripts/run_trial.sh](scripts/run_trial.sh) runs Trivy and govulncheck as baselines, then the hybrid AI analyzer:

| Stage | Tool               | Purpose                                                                                                                                                                    |
| ----- | ------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | `trivy fs`         | Baseline 1: signature (version-match) scan                                                                                                                                 |
| 2     | `govulncheck`      | Baseline 2: symbol-level reachability scan                                                                                                                                 |
| 3     | Hybrid AI analyzer | Static candidate extraction ([pkg/static/extract_paths.go](pkg/static/extract_paths.go)) plus an OpenAI verdict per candidate ([scripts/hybrid.py](scripts/hybrid.py))    |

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

### Running stage 3 on its own

```bash
# Extractor only: prints the candidate functions as JSON
go run pkg/static/extract_paths.go -dir ./benchmarks/trial_run_repo \
  -module "github.com/gin-gonic/gin,golang.org/x/net/html,golang.org/x/crypto/ssh,golang.org/x/text/unicode/norm,google.golang.org/protobuf/encoding/protojson"

# Extractor plus OpenAI verdicts, writes outputs/hybrid-results.json
uv run scripts/hybrid.py
```

`hybrid.py` runs the extractor itself (with the module list hardcoded as `TARGET_MODULES` at the top of the file) and parses its JSON, so it does not need the extractor's output piped in and takes no command-line arguments.

`-module` takes a comma-separated list of full package import paths. The extractor resolves each function's selector expressions (`pkg.Symbol`) back to their real import path via the file's own `import` block, and a candidate's `target_symbol` is whichever module it actually matched - not the whole `-module` string. With no `-module` value, every function declaration is a candidate.

### What the model is given

The extractor only supplies the function's own source. So that the model can judge reachability, `hybrid.py` adds context for each candidate before calling OpenAI:

- **Containing file.** The whole file if it is under 12,000 characters. Otherwise the package and imports plus 40 lines either side of the function, with `// ... (lines omitted) ...` markers.
- **References.** Every `.go` file under the target directory is searched for the function's name. Each hit is listed with its file, line, enclosing function and two lines of code either side, up to 10 hits. This includes direct calls and uses as a value, such as the map entry in case 4. If nothing references the function, the prompt says so.
- **Static verdict and metadata.** The function name, the target package (`candidate['target_symbol']`) and the extractor's `static_reachable` flag.

The limits are constants at the top of [scripts/hybrid.py](scripts/hybrid.py). The reference search is textual: it can miss references built from strings and can match unrelated identifiers that share the name.

The prompt instructs the model to trace guard conditions rather than treat "called from main()" as sufficient: booleans, prior return values, type assertions and switch branches, and to name the exact condition when it blocks execution. It also asks the model to trace call paths through reflection, interfaces and closures, since cases FN1-FN4 require concluding "reachable" with no direct call and no `static_reachable: true` hint from the extractor.

### Output

- Trivy prints a table to the terminal and writes `outputs/trivy-results.json`.
- govulncheck prints to the terminal only.
- Stage 3 prints the extractor JSON, then a results table with one row per candidate function: function, location (`file:line`), the extractor's static verdict, the AI verdict, its confidence and its reasoning. Long cells are word-wrapped to the terminal width, and a failed OpenAI call shows as `failed`. It then writes the same data as JSON to `outputs/hybrid-results.json`.

## Measured results

`outputs/trivy-results.json` and `outputs/hybrid-results.json` in this repo are real output from a run of this benchmark, not illustrative examples. Re-running the trial overwrites both.

| Tool | Result |
| --- | --- |
| Trivy | Reports 43 distinct vulnerability IDs across 6 packages (gin and its dependency tree), regardless of whether any of the code is called. |
| govulncheck | Reports 13 vulnerability IDs across 4 modules as affecting the code - all 13 traced back to the guarded, never-executed calls in FP9, FP10, FP11 and FP12. The rest (30 IDs across gin, x/net, x/sys and x/text) are reported as imported-but-not-called. |
| Hybrid analyzer | 25 candidates evaluated by `gpt-4o`. It correctly called all 12 FP cases unreachable (including FP6's short-circuit and FP10-FP12's cross-package calls govulncheck itself missed) and all 4 FN cases reachable. It also called Case7 and Case8 reachable - defensible for Case7 (the guarding env var could be set), more debatable for Case8 (no server is ever started in this program). |

Both vulnerability databases update continuously, so exact IDs may differ on a later run; `scripts/evaluation.py` (below) recomputes the precision numbers from whatever `outputs/*.json` you have on disk.

## Evaluation

[scripts/evaluation.py](scripts/evaluation.py) turns the above into a precision number:

```bash
python3 scripts/evaluation.py
```

It reads `outputs/trivy-results.json` and `outputs/hybrid-results.json` only - there is no separate hand-authored ground truth file. Trivy has no notion of "this specific function", so it is modeled as a baseline that implicitly claims every candidate in a package it flagged is vulnerable; whether that claim holds is judged against the hybrid tool's own `ai_reachable` verdict for that same candidate. That means this measures **how much Trivy's blanket-flagging approach disagrees with the hybrid tool**, not disagreement with independently-known-correct labels - a candidate the model judged wrong will still count as "Trivy was right" or "Trivy was wrong" according to that verdict.

With the results currently committed in `outputs/`, this gives:

- **Trivy precision: 0.44** (11 candidates correct out of 25) — recall is 1.0 by construction, since Trivy never excludes anything.
- Of the 14 disagreements, 12 are the FP1-FP12 cases (the guarded dead code this benchmark was built to expose) and 2 are Case7/Case8 - the two judgment calls noted above, not extractor or Trivy failures.

## Standalone OSV vulnerability matcher

A separate, from-scratch re-implementation of the signature-matching step Trivy does for stage 1 - a prototype for not depending on the external `trivy` binary. It is **not wired into `scripts/run_trial.sh` or `scripts/hybrid.py`**; the trial still runs real `trivy fs` for stage 1. Nothing above depends on this.

- [data/vulndb/ID/](data/vulndb/ID/) - a vendored copy of the public [vuln.go.dev](https://vuln.go.dev) OSV database (4,613 JSON records at the time it was pulled).
- [pkg/osv](pkg/osv) - the OSV JSON schema as Go types (`types.go`), a parser for one file or a whole directory of them (`parser.go`), and `IsVersionAffected()`, which checks an installed version against an advisory's `SEMVER`/`ECOSYSTEM` ranges using `golang.org/x/mod/semver` (`matcher.go`).
- [pkg/vulndb/ingestor.go](pkg/vulndb/ingestor.go) - `VulnerabilityIndex`, an in-memory index of every parsed record keyed by `ecosystem:package_name`, built once and looked up repeatedly.
- [pkg/analyzer/orchestrator.go](pkg/analyzer/orchestrator.go) - `ParseGoMod()` (a line-based `go.mod` reader, direct and indirect requires both) and `RunOrchestrator()`, which looks up every dependency in the index and runs `IsVersionAffected()` against each matching advisory.
- [cmd/orchestrator](cmd/orchestrator), [cmd/test_ingestor](cmd/test_ingestor), [cmd/test_parser](cmd/test_parser) - three CLI entry points for exercising the pieces above individually or together.

To run it against the benchmark target:

```bash
go run ./cmd/orchestrator ./benchmarks/trial_run_repo ./data/vulndb/ID
```

I ran this and it found 49 `is_vulnerable_range: true` findings across the same 6 packages Trivy flags (gin, x/net, x/crypto, x/sys, x/text, protobuf) - close to Trivy's 43, not identical, since the two are reading different snapshots of the vulnerability database and may not normalize version ranges exactly the same way. That gap hasn't been investigated further.

`ParseGoMod()` is a plain text scan, not a real `go.mod` parser: it does not handle the `module`/`go`/`exclude`/`replace` directives, single-line `require` statements with a build-tag suffix, or anything `golang.org/x/mod/modfile` would already handle correctly. It works for the two-block `require (...)` shape `go mod tidy` produces, which is what both `go.mod` files in this repo have.

## Known limitations of stage 3

- `isFunctionReachableFromMain()` in [pkg/static/extract_paths.go](pkg/static/extract_paths.go) only looks at direct, statically-named calls in the body of `main()`. It is not transitive and ignores function values, maps, interfaces and reflection, which is exactly what makes cases FN1-FN4 come out `false` despite being reachable.
- The extractor does no control-flow or data-flow analysis inside a function, so it cannot see the guards in cases 7 and FP1-FP12. It reports whether `main()` calls the function, not whether the vulnerable line inside can actually run. govulncheck has the same blind spot for FP9-FP12 (see [Cases FP1-FP12](#cases-fp1-fp12-the-vulnerable-call-cant-actually-run)); closing that gap is what the AI verdict is for.
- The `call_chain` field in the extractor's JSON is hardcoded to `["main"]` and does not describe a real call chain. `hybrid.py` does not use it.
- `init()` is never treated as reachable, so FN3's registry-populating `init()` comes out `false` even though Go runs it before `main()`. That is by design for FN3, but it means the extractor would give the same wrong answer for any other, genuinely dead `init()` added to the target.
- Candidate selection resolves each selector's identifier to a real import path via the file's own imports, then checks it against the `-module` list exactly (see [Running stage 3 on its own](#running-stage-3-on-its-own)). `main()` is not a candidate in the current target, and methods are reported by bare name (case 6 appears as `Register`, case FP3 as `UnusedMethod`, case FN1 as `ExecuteVulnerablePath`, case FN2 as `Run`).
- The reference search in `hybrid.py` is textual (see [What the model is given](#what-the-model-is-given)).
- The model is hardcoded to `gpt-4o` in `evaluate_with_openai()`.
- `scripts/evaluation.py`'s precision number is only as good as the hybrid tool's own verdicts (see [Evaluation](#evaluation)); it is not checked against independent ground truth.

## Layout

```
benchmarks/trial_run_repo/
  main.go          Target app: 25 candidate functions (9 reachability cases, 12 false-positive cases, 4 false-negative cases)
  go.mod, go.sum   Direct deps: gin, x/net, x/crypto, x/text, protobuf (all with known CVEs)
outputs/
  trivy-results.json    Trivy output (written by scripts/run_trial.sh)
  hybrid-results.json   Hybrid analyzer output (written by scripts/hybrid.py)
pkg/static/extract_paths.go   Static candidate extractor (Go, prints JSON)
scripts/run_trial.sh           Runs the trial stages
scripts/hybrid.py              Calls the extractor, gathers context, asks OpenAI to judge each candidate
scripts/evaluation.py          Computes Trivy's precision against the hybrid tool's verdicts
pyproject.toml, uv.lock        Python dependencies for the scripts (managed with uv)

data/vulndb/ID/                Vendored vuln.go.dev OSV database (not used by the trial above)
pkg/osv/                       OSV types, parser, SemVer range matcher
pkg/vulndb/ingestor.go         In-memory vulnerability index built from pkg/osv
pkg/analyzer/orchestrator.go   go.mod parser + cross-reference against the index
cmd/orchestrator, cmd/test_ingestor, cmd/test_parser   CLI entry points for the above
```
