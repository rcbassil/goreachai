# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable code is reached in a way that static call-graph tools miss.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), depends on `github.com/gin-gonic/gin v1.9.0`, which has known CVEs. Its [main.go](benchmarks/trial_run_repo/main.go) contains twenty-two functions that each register or call a gin route:

- **Cases 1-10** are reached from `main()` in a different way each time: a direct call, reflection, a map dispatch, an interface, a feature flag, and so on. Some are only reachable through paths that a static call graph does not follow.
- **Cases FP1-FP8** are all called directly from `main()`, so a tool that only checks whether a function is invoked marks all eight reachable. In each one, the `gin.Default()` call inside can never actually execute: a boolean guard that is always false, a short-circuited condition, an empty-slice loop, or a `defer` that is never registered because of an early return. These are false positives for that kind of tool, and are meant to test whether the model instead reasons about why the call can't run.
- **Cases FN1-FN4** are the mirror image: `main()` really does reach each `gin.Default()` call, but through an edge that breaks a static call graph (reflection, a type assertion on an `any` value, an `init()`-populated global map, a factory function chosen by a string). Comments in `main.go` label these as cases where govulncheck would say unreachable against a "ground truth" of reachable. They are false negatives for that kind of tool.

The trial checks whether an LLM given the surrounding code can tell which functions, and which code paths inside them, are really reachable.

## Test cases

The "Extractor `static_reachable`" column is from running the extractor against the current target. The "Intended AI verdict" column is my reading of the comments in `main.go`, not a measured result; the AI verdicts have not been run end to end.

### Cases 1-10: how the call reaches the function

Each is a function that calls `gin.Default()` (candidate names below match `hybrid.py`'s output, not always the `CaseN_...` source name).

| Case | How it is reached from `main()`                                                                      | Extractor `static_reachable` | Intended AI verdict          |
| ---- | ---------------------------------------------------------------------------------------------------- | ---------------------------- | ---------------------------- |
| 1    | Direct call                                                                                          | true                         | reachable                    |
| 2    | Never referenced (dead code)                                                                         | false                        | unreachable                  |
| 3    | `reflect.ValueOf(Case3_ReflectionCall).Call(nil)`                                                    | false                        | reachable                    |
| 4    | Map of funcs, `routes["case4"]()` is called                                                          | false                        | reachable                    |
| 5    | Same map, but the `case5` key is never called                                                        | false                        | unreachable                  |
| 6    | `DynamicRouter.Register()` called through the `RouteRegistrar` interface (candidate name `Register`) | false                        | reachable                    |
| 7    | Called directly, but the body is guarded by `os.Getenv("ENABLE_EXPERIMENTAL_GIN")`                   | true                         | reachable if the flag is set |
| 8    | Passed to `http.HandleFunc("/api", ...)`                                                             | false                        | reachable                    |
| 9    | Called inside `if cfg.ActiveModule == "case9"` after a JSON unmarshal                                | true                         | reachable                    |
| 10   | `init()`, which Go runs before `main()`                                                              | false                        | reachable                    |

Three of these deserve a second look:

- **Case 5** is a deliberate trap for the reference search. `Case5_UnusedMapKey` appears as a map value in `main()`, so the model sees a reference to it and has to notice that the key is never used.
- **Case 8** registers a handler with `http.HandleFunc`, but `main()` never starts a server, so nothing ever invokes it. Whether that counts as reachable is a judgement call.
- **Case 9**'s comment in `main.go` says the static result should be unreachable, but the extractor marks it reachable because `main()` calls it directly.

### Cases FP1-FP8: the vulnerable call can't actually run

All except FP3 are called unconditionally from `main()`, so the extractor's SSA check (which only asks whether `main()` calls the function) marks every one of them reachable. Inside each, the `gin.Default()` call is blocked in a different way. This is where the extractor over-reports reachability, and is the case the rewritten prompt in `hybrid.py` targets: it now asks the model to trace the guard condition, not just the call.

| Case | Why the `gin.Default()` call can't run                                                                    | Extractor `static_reachable` | Intended AI verdict                     |
| ---- | -------------------------------------------------------------------------------------------------------- | ----------------------------- | ---------------------------------------- |
| FP1  | `if EnableExperimentalGin` where `EnableExperimentalGin = false` is a compile-time constant                | true                          | unreachable                              |
| FP2  | `if err != nil` after a `bytes.Buffer.WriteString`, whose error is always nil                              | true                          | unreachable                              |
| FP3  | `UnusedMethod()` on `Service`, an interface method never called (`main()` only calls `ActiveMethod()`)      | false                         | unreachable                              |
| FP4  | `default` branch of a switch on `Environment`, but `main()` always passes `EnvProd`                        | true                          | unreachable                              |
| FP5  | `if os.Getenv("APP_ENV") == "local_integration_test_only"`                                                  | true                          | unreachable, unless that env var is set  |
| FP6  | `if alwaysFalse() && gin.Default() != nil`: `alwaysFalse()` returns `10 > 100`, and `&&` short-circuits before `gin.Default()` runs | true | unreachable |
| FP7  | `for _, item := range items` where `items` is declared as an empty `[]string`, so the loop body never runs | true                          | unreachable                              |
| FP8  | `if shouldExitEarly { return }` returns before the `defer` that would call `gin.Default()` is ever registered | true                        | unreachable                              |

FP3 is named differently from the rest: `main()` calls `s.ActiveMethod()` through the `Service` interface, never `UnusedMethod()` by name, so the extractor's direct-call check does not mark it reachable in the first place. It is the one FP case the naive extractor already gets right; the other seven need deeper analysis to get right. FP6 is the sharpest of those: the extractor's SSA check would see `gin.Default()` called directly inside the `if` condition itself, not behind a separate guard statement, so spotting that it is unreachable requires reasoning about `&&` short-circuit evaluation, not just "is there an `if` around it".

### Cases FN1-FN4: broken call-graph edges (false negatives)

`main()` calls all four of `CaseFN1_ReflectionDispatch()` ... `CaseFN4_FactoryStringDispatch()` directly, and each of those in turn reaches a `gin.Default()` call, so all four are genuinely reachable. The extractor still marks every one `false`, because none of them is a direct, statically-named call to the function that contains the `gin.Default()` line: the call is made through reflection, a type-asserted interface, a value put there by `init()`, or a closure chosen by a string. The candidate name in the table is the function that actually contains the `gin.Default()` call, not the `CaseFNn_...` wrapper `main()` calls.

| Case | Candidate (contains the `gin.Default()` call) | How `main()` really reaches it                                                                                          | Extractor `static_reachable` | Intended AI verdict |
| ---- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------- | -------------------- |
| FN1  | `ExecuteVulnerablePath` (method on `SecurityHandler`) | `CaseFN1_ReflectionDispatch` looks it up with `reflect.ValueOf(handler).MethodByName(...)` and calls it via `method.Call(nil)` | false                         | reachable            |
| FN2  | `Run` (method on `GinService`)                   | `CaseFN2_GenericCollectionInterface` stores a `GinService{}` in a `[]any`, then type-asserts each element to `VulnerableRunner` and calls `Run()` | false                         | reachable            |
| FN3  | `init` (the second one, populating `globalRegistry`) | This `init()` runs automatically before `main()` and stores a closure in `globalRegistry["/init-route"]`; `CaseFN3_GlobalInitSideEffect` looks that key up and calls it | false                         | reachable            |
| FN4  | `getFactory`                                     | `CaseFN4_FactoryStringDispatch` calls `getFactory("web")`, whose `switch` returns a closure containing the `gin.Default()` call, and calls the result | false                         | reachable            |

FN3 collides by name with case 10: `main.go` now has two functions both called `init`, at different lines, and the extractor's JSON tells them apart only by `file_path`/`line_number`, never by an unambiguous name. `hybrid.py`'s output and this table both have to use the line number to say which `init` is meant.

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

### What the model is given

The extractor only supplies the function's own source. So that the model can judge reachability, `hybrid.py` adds context for each candidate before calling OpenAI:

- **Containing file.** The whole file if it is under 12,000 characters. Otherwise the package and imports plus 40 lines either side of the function, with `// ... (lines omitted) ...` markers.
- **References.** Every `.go` file under the target directory is searched for the function's name. Each hit is listed with its file, line, enclosing function and two lines of code either side, up to 10 hits. This includes direct calls and uses as a value, such as the map entry in case 4. If nothing references the function, the prompt says so.
- **Static verdict and metadata.** The function name, the target library and the extractor's `static_reachable` flag.

The limits are constants at the top of [scripts/hybrid.py](scripts/hybrid.py). The reference search is textual: it can miss references built from strings and can match unrelated identifiers that share the name.

The prompt also instructs the model to trace guard conditions rather than treat "called from main()" as sufficient: booleans, prior return values, type assertions and switch branches, and to name the exact condition when it blocks execution. That instruction targets cases FP1-FP8 above. It does not mention loops or `defer` scheduling by name, so whether it catches FP7 and FP8 is untested. It also says nothing about the opposite failure mode in cases FN1-FN4, where the model has to conclude "reachable" despite no direct call and no `static_reachable: true` hint from the extractor.

### Output

- Trivy prints a table to the terminal and writes `benchmarks/trial_run_repo/trivy-results.json`. Because the script overwrites this file, it shows as modified in git after every run.
- govulncheck prints to the terminal only.
- `benchmarks/trial_run_repo/govulncheck.sarif` is **not** written by the script. It was generated separately. To regenerate it:

  ```bash
  cd benchmarks/trial_run_repo
  govulncheck -format sarif ./... > govulncheck.sarif
  ```

- Stage 3 prints the extractor JSON, then a results table with one row per candidate function: function, location (`file:line`), the extractor's static verdict, the AI verdict, its confidence and its reasoning. Long cells are word-wrapped to the terminal width, and a failed OpenAI call shows as `failed`.

### Expected results

These come from a scan and an extractor run on the current target. I have not run the OpenAI call end to end, and the model's output is not deterministic.

| Tool            | Result                                                                                                                                                                                                                                                                                                                                                                    |
| --------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Trivy           | Reports 43 distinct vulnerability IDs across gin and its dependencies, including CVE-2023-29401 in gin v1.9.0, whether or not the code is called.                                                                                                                                                                                                                         |
| govulncheck     | Reports 1 vulnerability as affecting the code (GO-2024-2687 in `golang.org/x/net`, reached through `fmt.Println` and gin's init). The gin finding, GO-2023-1737, is listed only as imported-but-not-called: the cases call `gin.Default()` and route registration, not the vulnerable gin function, so govulncheck's result does not depend on which cases are reachable. |
| Hybrid analyzer | Twenty-two candidate functions, one per case in [Test cases](#test-cases). The extractor marks cases 1, 7, 9, FP1, FP2, FP4, FP5, FP6, FP7 and FP8 reachable and the rest, including all of FN1-FN4, not. That over-reports every FP case except FP3, and under-reports all four FN cases. The AI verdicts are the part of the trial that has not been measured yet. |

Both vulnerability databases update continuously, so exact findings may differ from these.

## Known limitations of stage 3

- `isFunctionReachableFromMain()` in [pkg/static/extract_paths.go](pkg/static/extract_paths.go) only looks at direct, statically-named calls in the body of `main()`. It is not transitive and ignores function values, maps, interfaces and reflection, which is exactly what makes cases FN1-FN4 come out `false` despite being reachable.
- The `call_chain` field in the extractor's JSON is hardcoded to `["main"]` and does not describe a real call chain. `hybrid.py` does not use it.
- `init()` is never treated as reachable, so case 10 comes out `false` even though Go runs it before `main()`. `main.go` now has two functions named `init` (case 10 and FN3's registry populator); the extractor emits both as separate candidates but the JSON's `function_name` field can't tell them apart, only `file_path`/`line_number` can.
- The extractor does no control-flow or data-flow analysis inside a function, so it cannot see the guards in cases 7 and FP1-FP8. It reports whether `main()` calls the function, not whether the vulnerable line inside can actually run. Closing that gap is what the AI verdict is for.
- Candidate selection is a name match. A function is a candidate if it uses a selector whose receiver identifier contains `gin` (or matches the `-module` value). `main()` is not a candidate in the current target, and methods are reported by bare name (case 6 appears as `Register`, case FP3 as `UnusedMethod`, case FN1 as `ExecuteVulnerablePath`, case FN2 as `Run`).
- The reference search in `hybrid.py` is textual (see [What the model is given](#what-the-model-is-given)).
- The model is hardcoded to `gpt-4o` in `evaluate_with_openai()`.

## Layout

```
benchmarks/trial_run_repo/
  main.go                 Target app: 22 gin route functions (10 reachability cases, 8 false-positive cases, 4 false-negative cases)
  go.mod, go.sum          Pins gin v1.9.0
  trivy-results.json      Trivy output
pkg/static/extract_paths.go   Static candidate-path extractor (Go, prints JSON)
scripts/run_trial.sh          Runs the trial stages
scripts/hybrid.py             Calls the extractor, gathers context, asks OpenAI to judge each candidate
pyproject.toml, uv.lock       Python dependencies for hybrid.py (managed with uv)
```
