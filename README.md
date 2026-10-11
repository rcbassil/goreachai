# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable code is reached in a way that static call-graph tools miss.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), directly imports five packages with known CVEs: `github.com/gin-gonic/gin`, `golang.org/x/net/html`, `golang.org/x/crypto/ssh`, `golang.org/x/text/unicode/norm` and `google.golang.org/protobuf/encoding/protojson`. Its [main.go](benchmarks/trial_run_repo/main.go) contains 25 candidate functions across three groups:

- **Cases 1-9** are reached from `main()` in a different way each time: a direct call, reflection, a map dispatch, an interface, a feature flag, and so on. Some are only reachable through paths that a static call graph does not follow.
- **Cases FP1-FP12** are all called (or, for FP3, referenced) directly from `main()`, so a tool that only checks whether a function is invoked marks all twelve reachable. In each one, the vulnerable call inside can never actually execute: a boolean guard that is always false, a short-circuited condition, an empty-slice loop, a `defer` that is never registered, an interface method never called, or a switch branch never taken. FP1-FP8 all call into gin; FP9-FP12 each call a real vulnerable symbol from a different package (`html.Render`, `ssh.Dial`, `norm.NFC.String`, `protojson.Unmarshal`), so the false-positive problem is shown across more than one dependency.
- **Cases FN1-FN4** are the mirror image: `main()` really does reach each vulnerable call, but through an edge that breaks a static call graph (reflection, a type assertion on an `any` value, an `init()`-populated global map, a factory function chosen by a string).

The trial checks whether an LLM given the surrounding code can tell which functions, and which code paths inside them, are really reachable - and whether that changes how many of Trivy's and govulncheck's findings should actually be acted on.

## ⚠️ Current status

Stage 3 (extractor + `scripts/hybrid.py`) was replaced with a different, two-stage pipeline built around the [standalone OSV matcher](#standalone-osv-vulnerability-matcher) below, which broke the original trial. Two of the three problems that caused have since been fixed; one is still open. Everything in this section is something I ran myself against the actual files on disk, not a reading of the diffs.

**Fixed: `scripts/run_trial.sh` runs to completion again.** Its stage 3 used to call `uv run scripts/hybrid.py` with no arguments, but `hybrid.py` now requires a `findings.json` file path as its one positional argument. Stage 3 now runs `cmd/orchestrator` into `outputs/findings.json` first, then `hybrid.py` on that, from inside `outputs/` so both JSON files land together. I ran the whole script end to end (with a dummy key, to check the wiring without spending a real one) and confirmed all three stages execute in order.

**Fixed: the orchestrator's progress output no longer corrupts `findings.json`.** It used to print status banners to stdout ahead of the JSON array; those now go to stderr (`cmd/orchestrator/main.go`, `pkg/vulndb/ingestor.go`, `pkg/osv/parser.go`), so a plain `go run ./cmd/orchestrator ... > findings.json` redirect is valid JSON. I confirmed this by running it.

**Fixed, and it mattered a lot: `readSourceLine()` now returns real code.** It used to be a stub that returned the literal string `"Line 57 in recovery.go"`; it now reads the actual file and returns a window of real source (3 lines either side of the target line, with a `>` marker on it). I re-ran the full pipeline against `github.com/gin-gonic/gin`'s `GO-2023-1737` advisory (the committed `outputs/findings.json` and `outputs/hybrid_evaluation_report.json` are this real run) and the difference is large: **70 of 71 queued candidates are now correctly called false positive**, with reasoning that's actually grounded in the code it was given - for example, correctly noting that `Case7_EnvFeatureFlag`'s snippet "does not explicitly handle or manipulate any Content-Disposition headers," which is true and specific, not a guess from a filename. The one `true_positive` is a real gin library internal (`(*RouterGroup).createStaticHandler`, in `routergroup.go`) serving files via `http.FileServer` without filename sanitization - a defensible call given what it was shown, not one of `main.go`'s own test cases.

**Still open: the candidate queue itself is still too broad, for two separate reasons the fix above didn't touch.** `outputs/findings.json` still has the same 327 total / 71 `needs_llm_triage` candidates as before:

- The extractor's reachability is still over-approximated. [pkg/static/extract_paths.go](pkg/static/extract_paths.go) builds a real call graph (`golang.org/x/tools/go/callgraph/cha`) and does a DFS from `main()`, instead of checking for a direct call in `main()`'s body - but it still marks `Case2_DeadCode` and `Case5_UnusedMapKey` (both genuinely dead code, both correctly `false` under the version before this rewrite) as `static_reachable: true`, along with every FP1-FP8 case. I have not diagnosed why.
- The orchestrator still doesn't check whether a candidate uses the *specific* symbol an advisory names (`Context.FileAttachment`, for `GO-2023-1737`) - only whether the package version is vulnerable and the candidate is "reachable" at all. That's why all 39 of `main.go`'s candidates got queued for an advisory none of them are actually near. Right now, the LLM step is doing the semantic filtering this candidate selection doesn't do, and - with real source code to work from - it's doing that job well. It's relying on the model to catch every one of these on its own, though, rather than narrowing the queue before the model ever sees it.

The `outputs/trivy-results.json` and `outputs/hybrid-results.json` in this repo (described in [Measured results](#measured-results) and [Evaluation](#evaluation) below) are from the *previous* pipeline (extractor + the old `hybrid.py`), before any of this. They describe a real past run of a since-replaced pipeline, not something `outputs/findings.json`/`outputs/hybrid_evaluation_report.json` supersede or vice versa.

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
| 3     | Hybrid AI analyzer | Runs `cmd/orchestrator` then `scripts/hybrid.py` on its output - see [Standalone OSV vulnerability matcher](#standalone-osv-vulnerability-matcher) for what each does. |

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

The script has `set -e`, so it stops if any command other than `govulncheck` fails. `govulncheck` is allowed to exit non-zero (`|| true`), because it does so whenever it finds reachable vulnerabilities. Stage 3 checks for `OPENAI_API_KEY` itself before doing anything and exits immediately with a clear message if it's unset, rather than letting `hybrid.py` fail once per candidate against a missing key.

There is no "stage 3 on its own" command separate from the full script, since it's two steps now (the extractor's output needs the orchestrator's version-matching wrapped around it before `hybrid.py` can use it). The full sequence - what the extractor is given, what `hybrid.py` sends the model, what gets written where - is described in [Standalone OSV vulnerability matcher](#standalone-osv-vulnerability-matcher) below, including the two commands stage 3 now runs.

### Output

- Trivy prints a table to the terminal and writes `outputs/trivy-results.json`.
- govulncheck prints to the terminal only.
- Stage 3 writes `outputs/findings.json` (the orchestrator's candidates, version-checked against the OSV database) and then `outputs/hybrid_evaluation_report.json` (the LLM's triage of the subset flagged `needs_llm_triage`), printing its progress for each as it goes.

## Measured results

`outputs/trivy-results.json` and `outputs/hybrid-results.json` in this repo are real output from a run of this benchmark, not illustrative examples. Re-running the trial overwrites both.

| Tool | Result |
| --- | --- |
| Trivy | Reports 43 distinct vulnerability IDs across 6 packages (gin and its dependency tree), regardless of whether any of the code is called. |
| govulncheck | Reports 13 vulnerability IDs across 4 modules as affecting the code - all 13 traced back to the guarded, never-executed calls in FP9, FP10, FP11 and FP12. The rest (30 IDs across gin, x/net, x/sys and x/text) are reported as imported-but-not-called. |
| Hybrid analyzer | 25 candidates evaluated by `gpt-4o`. It correctly called all 12 FP cases unreachable (including FP6's short-circuit and FP10-FP12's cross-package calls govulncheck itself missed) and all 4 FN cases reachable. It also called Case7 and Case8 reachable - defensible for Case7 (the guarding env var could be set), more debatable for Case8 (no server is ever started in this program). |

Both vulnerability databases update continuously, so exact IDs may differ on a later run; `scripts/evaluation.py` (below) recomputes the precision numbers from whatever `outputs/*.json` you have on disk.

## Evaluation

[scripts/evaluation.py](scripts/evaluation.py) turns the current pipeline's output into a precision number:

```bash
python3 scripts/evaluation.py
```

It reads `outputs/findings.json` and `outputs/hybrid_evaluation_report.json` only - there is no separate hand-authored ground truth file, and this is a different pair of files from the `outputs/trivy-results.json`/`outputs/hybrid-results.json` in [Measured results](#measured-results) above, which are from the previous, now-replaced pipeline. "Trivy's claim" here is `findings.json`'s own `is_vulnerable_range` field: does the installed version fall in an advisory's affected range, with no regard for whether the code is ever called - the same thing a real Trivy run checks, just computed per candidate function instead of per package, since that's the granularity this pipeline actually has. Whether that claim holds is judged against the LLM's own `is_true_positive` verdict for that same candidate in `hybrid_evaluation_report.json`.

With the results currently committed in `outputs/`:

- **327** candidates were checked in total; **109** are version-flagged (all for `GO-2023-1737`, the only gin advisory `v1.9.0` actually falls inside the range of).
- Of those 109, **38** were excluded before the LLM ever ran, because the extractor's own reachability check already said unreachable - whether that exclusion is itself correct is a separate, unverified question (see [Known limitations](#known-limitations-of-stage-3)).
- The remaining **71** went to the LLM. **Version-only precision: 0.0141** (1 true positive out of 71) - recall is 1.0 by construction over this reviewed set, since flagging on version alone never excludes anything the LLM calls exploitable either.
- The one true positive is a real gin library internal (`(*RouterGroup).createStaticHandler`) serving files without filename sanitization - not one of `main.go`'s own test cases. All 39 of `main.go`'s own candidates that made it into this set were correctly called false positive.

This number is much lower than an earlier version of this script reported (0.44, over a hand-picked subset). That's not a regression: this run checks the full set of candidates the pipeline actually flags for one advisory, including the large number of unrelated gin-internal functions the extractor's over-broad candidate selection pulls in (see **Current status**), not a curated sample.

## Standalone OSV vulnerability matcher

A from-scratch re-implementation of the signature-matching step Trivy does for stage 1, extended into a full version-plus-reachability pipeline that `scripts/hybrid.py` sits on top of. This is now stage 3 of `scripts/run_trial.sh` (see **Current status** above); `trivy fs` itself is unaffected and still runs separately as stage 1.

- [data/vulndb/ID/](data/vulndb/ID/) - a vendored copy of the public [vuln.go.dev](https://vuln.go.dev) OSV database (4,613 JSON records at the time it was pulled).
- [pkg/osv](pkg/osv) - the OSV JSON schema as Go types (`types.go`), a parser for one file or a whole directory of them (`parser.go`), and `IsVersionAffected()`, which checks an installed version against an advisory's `SEMVER`/`ECOSYSTEM` ranges using `golang.org/x/mod/semver` (`matcher.go`).
- [pkg/vulndb/ingestor.go](pkg/vulndb/ingestor.go) - `VulnerabilityIndex`, an in-memory index of every parsed record keyed by `ecosystem:package_name`, built once and looked up repeatedly.
- [pkg/analyzer/orchestrator.go](pkg/analyzer/orchestrator.go) - `ParseGoMod()` (a line-based `go.mod` reader) plus `RunIntegratedOrchestrator()`, which: parses the target's `go.mod`; runs `pkg/static/extract_paths.go` as a subprocess (`go run <extractor> --dir <repo> --module <name>`) to get its reachability candidates; and for every candidate whose `target_symbol` matches an installed dependency, looks up *every* OSV record for that dependency and checks `IsVersionAffected()` - it does not check whether the candidate uses the specific symbol any one advisory names, only whether the package as a whole has a matching version range. Each result carries `needs_llm_triage = isVulnerableVersion && candidate.StaticReachable`.
- [cmd/orchestrator](cmd/orchestrator) - the CLI for the above; [cmd/test_ingestor](cmd/test_ingestor) and [cmd/test_parser](cmd/test_parser) exercise `pkg/vulndb` and `pkg/osv` on their own.
- [scripts/hybrid.py](scripts/hybrid.py) - the second stage: takes the orchestrator's JSON as a file path argument, keeps only the `needs_llm_triage: true` entries, and asks `gpt-4o` for each one whether it's a true or false positive, writing `hybrid_evaluation_report.json` (in the current directory, not `outputs/`) when done.

`scripts/run_trial.sh` now runs exactly this as its stage 3. To run it on its own, from the repository root:

```bash
go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go > outputs/findings.json
export OPENAI_API_KEY="your-openai-api-key"
cd outputs && uv run ../scripts/hybrid.py findings.json
```

`hybrid.py` writes `hybrid_evaluation_report.json` as a plain relative path in whatever directory you run it from, not somewhere fixed - the `cd outputs` above is there so both JSON files end up together, matching what's committed.

`--extractor`'s default value is `cmd/extractor/extract_paths.go`, which does not exist anywhere in this repo (the real path is `pkg/static/extract_paths.go`); the command fails without `--extractor` set explicitly as shown above. `--module` is also required and, like the extractor itself right now, only takes one package at a time.

The orchestrator's progress messages (and `pkg/vulndb`'s and `pkg/osv`'s) go to stderr, so a plain `> findings.json` redirect is the final JSON array only - I confirmed this by running it and checking the file parses. If you're on an older checkout where `cmd/orchestrator`, `pkg/vulndb/ingestor.go` or `pkg/osv/parser.go` still use `fmt.Print*` for status output instead of `fmt.Fprint*(os.Stderr, ...)`, redirecting stdout alone won't be valid JSON there.

I ran this for real: 327 findings, 71 flagged `needs_llm_triage: true`, and `hybrid.py` on that list. See **Current status** above for what came back; the short version is the LLM step is now reliable, the candidate queue feeding it still isn't.

`ParseGoMod()` is a plain text scan, not a real `go.mod` parser: it does not handle the `module`/`go`/`exclude`/`replace` directives, single-line `require` statements with a build-tag suffix, or anything `golang.org/x/mod/modfile` would already handle correctly. It works for the two-block `require (...)` shape `go mod tidy` produces, which is what both `go.mod` files in this repo have.

## Known limitations of stage 3

These describe the extractor as it stands now (see **Current status** above); several no longer match what's committed in `outputs/`, which predates this rewrite.

- `-module` only accepts one package import path per run (no comma list, no "match everything" empty-string mode). Testing more than one package means running the extractor once per package.
- Reachability comes from a DFS over a CHA call graph (`extractReachability()` in [pkg/static/extract_paths.go](pkg/static/extract_paths.go)), not from checking for a direct call in `main()`'s body. That should in principle be transitive enough to get FN1-FN4 right without special-casing them, but see **Current status** above: it currently also marks genuinely dead code (`Case2_DeadCode`, `Case5_UnusedMapKey`) as reachable, so its actual accuracy right now is unverified beyond "it still doesn't do control-flow analysis of guards" (the FP1-FP12 cases).
- Candidate matching is a plain substring check: a function is a candidate if the target module string literally appears in the text form of one of its SSA instructions (`strings.Contains(instrStr, targetModule)`). Because the whole loaded program is searched, not just the target's own file, this also matches library-internal functions (for example, dozens of `gin.Context` methods) that have nothing to do with the benchmark's own test cases.
- `readSourceLine()` (used for the extractor's `source_code` field) now returns a real window of source - 3 lines either side of the target line, with a `>` marker on it - not the function's full body. For a function longer than that window, the model only ever sees an excerpt.
- The `call_chain` field in the extractor's JSON is not populated by the new extractor at all (it was hardcoded to `["main"]` in the previous version).
- Methods are reported by their `RelString` form, including the receiver type, e.g. `(DynamicRouter).Register`, `(*SecurityHandler).ExecuteVulnerablePath` - different from the previous extractor's bare-name output (`Register`, `ExecuteVulnerablePath`).
- `hybrid.py` no longer does its own reference search or context-gathering around a candidate (that logic was removed - see **Current status** above); it sends the model only the OSV summary and the extractor's `source_code` window.
- The model is hardcoded to `gpt-4o` in `evaluate_with_openai()`.
- `scripts/evaluation.py`'s precision number is only as good as the hybrid tool's own verdicts (see [Evaluation](#evaluation)); it is not checked against independent ground truth.

## Layout

```
benchmarks/trial_run_repo/
  main.go          Target app: 25 candidate functions (9 reachability cases, 12 false-positive cases, 4 false-negative cases)
  go.mod, go.sum   Direct deps: gin, x/net, x/crypto, x/text, protobuf (all with known CVEs)
pkg/static/extract_paths.go   Static candidate extractor (Go, prints JSON); shared by both pipelines below
scripts/run_trial.sh           Runs all three trial stages, including the pipeline below for stage 3
scripts/evaluation.py          Computes version-only precision against outputs/hybrid_evaluation_report.json
pyproject.toml, uv.lock        Python dependencies for the scripts (managed with uv)
outputs/
  trivy-results.json             Trivy output from a past run, predating the current pipeline (see Measured results)
  hybrid-results.json            Old hybrid analyzer output from that same past run
  findings.json                  Real output of cmd/orchestrator against the benchmark (see Current status)
  hybrid_evaluation_report.json  Real output of scripts/hybrid.py run on findings.json

data/vulndb/ID/                Vendored vuln.go.dev OSV database, used by the pipeline below
pkg/osv/                        OSV types, parser, SemVer range matcher
pkg/vulndb/ingestor.go          In-memory vulnerability index built from pkg/osv
pkg/analyzer/orchestrator.go    go.mod parser + runs the extractor + cross-references both against the index
cmd/orchestrator, cmd/test_ingestor, cmd/test_parser   CLI entry points for the above
scripts/hybrid.py               Takes the orchestrator's JSON, sends needs_llm_triage candidates to gpt-4o
```
