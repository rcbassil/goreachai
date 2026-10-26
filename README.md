# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable code is reached in a way that static call-graph tools miss.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), directly imports five packages with known CVEs: `github.com/gin-gonic/gin`, `golang.org/x/net/html`, `golang.org/x/crypto/ssh`, `golang.org/x/text/unicode/norm` and `google.golang.org/protobuf/encoding/protojson`. Its [main.go](benchmarks/trial_run_repo/main.go) contains 28 labeled test cases across three groups:

- **Cases 1-9 (case 7 removed)** are reached from `main()` in a different way each time: a direct call, reflection, a map dispatch, an interface, a feature flag, and so on. Some are only reachable through paths that a static call graph does not follow. Case 7 used to be here too (an env-var guard), but it was the same mechanism as `FP5` with a different label, so it was removed rather than kept as a near-duplicate; the numbering keeps the gap rather than renumbering the rest.
- **Cases FP1-FP12** are all called (or, for FP3, referenced) directly from `main()`, so a tool that only checks whether a function is invoked marks all twelve reachable. In each one, the vulnerable call inside can never actually execute: a boolean guard that is always false, a short-circuited condition, an empty-slice loop, a `defer` that is never registered, an interface method never called, or a switch branch never taken. FP1-FP8 all call into gin; FP9-FP12 each call a real vulnerable symbol from a different package (`html.Render`, `ssh.Dial`, `norm.NFC.String`, `protojson.Unmarshal`).
- **Cases FN1-FN8** are the mirror image: `main()` really does reach each vulnerable call, but through an edge that breaks a static call graph (reflection, a type assertion on an `any` value, an `init()`-populated global map, a factory function chosen by a string). FN1-FN4 call into gin (a symbol no gin advisory in range actually tracks, so this group can't be checked against a real vulnerability database); FN5-FN8 mirror FN1-FN4's four indirection techniques but call the same real vulnerable symbols FP9-FP12 do, so they're the ones that make a real govulncheck-vs-hybrid comparison possible (see [Evaluation](#evaluation)).

The trial checks whether an LLM given the surrounding code can tell which functions, and which code paths inside them, are really reachable - and whether that changes how many of Trivy's and govulncheck's findings should actually be acted on.

## ⚠️ Current status

**The headline result** is now in [Evaluation](#evaluation) below: a real, direct govulncheck-vs-hybrid comparison, scored against hand-known ground truth, covering all 8 of the FP9-FP12/FN5-FN8 cases. govulncheck gets every one of them wrong in one direction or the other; the hybrid pipeline gets 6 of 8 right.

## Test cases

### Cases 1-9 (case 7 removed): how the call reaches the function

Each is a function that calls `gin.Default()` (candidate names below match the orchestrator's output, not always the `CaseN_...` source name). The `static_reachable` column is from running the extractor against the current target.

| Case | How it is reached from `main()`                                                                      | Extractor `static_reachable` |
| ---- | ---------------------------------------------------------------------------------------------------- | ---------------------------- |
| 1    | Direct call                                                                                          | true                         |
| 2    | Never referenced (dead code)                                                                         | false                        |
| 3    | `reflect.ValueOf(Case3_ReflectionCall).Call(nil)`                                                    | false                        |
| 4    | Map of funcs, `routes["case4"]()` is called                                                          | false                        |
| 5    | Same map, but the `case5` key is never called                                                        | false                        |
| 6    | `DynamicRouter.Register()` called through the `RouteRegistrar` interface (candidate name `Register`) | false                        |
| 8    | Passed to `http.HandleFunc("/api", ...)`, but `main()` never starts a server                         | false                        |
| 9    | Called inside `if cfg.ActiveModule == "case9"` after a JSON unmarshal (the value is hardcoded)       | true                         |

Three of these deserve a second look:

- **Case 5** is a deliberate trap for the reference search. `Case5_UnusedMapKey` appears as a map value in `main()`, so the model sees a reference to it and has to notice that the key is never used.
- **Case 8** registers a handler with `http.HandleFunc`, but `main()` never starts a server, so nothing ever invokes it. A real model run under the previous pipeline called this one reachable anyway, reasoning that the handler _would_ fire on a request - arguably right about the wiring, wrong about whether this program ever serves one. (That was against the old gin-only pipeline, whose output is no longer in this repo; it hasn't been re-checked against the current one.)
- **Case 9**'s hardcoded value means the switch is unconditional in practice, but the extractor marks it reachable only because `main()` calls it directly, not because it understands the value is fixed.

### Cases FP1-FP12: the vulnerable call can't actually run

All except FP3 are called unconditionally from `main()`, so the extractor's SSA check (which only asks whether `main()` calls the function) marks every one of them reachable. Inside each, the vulnerable call is blocked in a different way.

| Case | Package                                                        | Vulnerable call       | Why it can't run                                                                                              | Extractor `static_reachable` |
| ---- | -------------------------------------------------------------- | --------------------- | ------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| FP1  | gin                                                            | `gin.Default()`       | `if EnableExperimentalGin` where the constant is `false`                                                      | true                         |
| FP2  | gin                                                            | `gin.Default()`       | `if err != nil` after a `bytes.Buffer.WriteString`, whose error is always nil                                 | true                         |
| FP3  | gin                                                            | `gin.Default()`       | `UnusedMethod()` on `Service`, an interface method never called (`main()` only calls `ActiveMethod()`)        | false                        |
| FP4  | gin                                                            | `gin.Default()`       | `default` branch of a switch on `Environment`, but `main()` always passes `EnvProd`                           | true                         |
| FP5  | gin                                                            | `gin.Default()`       | `if os.Getenv("APP_ENV") == "local_integration_test_only"`, unset in a normal run                             | true                         |
| FP6  | gin                                                            | `gin.Default()`       | `if alwaysFalse() && gin.Default() != nil`: `&&` short-circuits before `gin.Default()` runs                   | true                         |
| FP7  | gin                                                            | `gin.Default()`       | `for _, item := range items` where `items` is an empty `[]string`, so the loop body never runs                | true                         |
| FP8  | gin                                                            | `gin.Default()`       | `if shouldExitEarly { return }` returns before the `defer` that would call `gin.Default()` is ever registered | true                         |
| FP9  | `golang.org/x/net/html` (GO-2023-1988)                         | `html.Render`         | Guarded by a `false` compile-time constant                                                                    | true                         |
| FP10 | `golang.org/x/crypto/ssh` (GO-2026-6355)                       | `ssh.Dial`            | Guarded by a `false` compile-time constant                                                                    | true                         |
| FP11 | `golang.org/x/text/unicode/norm` (GO-2026-5970)                | `norm.NFC.String`     | Guarded by a `false` compile-time constant                                                                    | true                         |
| FP12 | `google.golang.org/protobuf/encoding/protojson` (GO-2024-2611) | `protojson.Unmarshal` | Guarded by a `false` compile-time constant                                                                    | true                         |

FP3 is named differently from the rest: `main()` calls `s.ActiveMethod()` through the `Service` interface, never `UnusedMethod()` by name, so the extractor's direct-call check does not mark it reachable in the first place. It is the one FP case the naive extractor already gets right. FP6 is the sharpest of the rest: the extractor's SSA check sees `gin.Default()` called directly inside the `if` condition itself, not behind a separate guard statement, so spotting that it is unreachable requires reasoning about `&&` short-circuit evaluation, not just "is there an `if` around it".

**govulncheck also gets FP9-FP12 wrong.** Its call-graph analysis doesn't do control-flow analysis either: since each call sits behind an `if false` rather than being removed from the call graph, govulncheck traces all four as "affects the code" - confirmed by running `govulncheck -json` directly and checking each advisory's trace (see [Evaluation](#evaluation) for the scored version of this).

### Cases FN1-FN8: broken call-graph edges (false negatives)

`main()` really does reach each of these, through an edge a static call graph doesn't follow: reflection, a type-asserted interface, a value put there by `init()`, or a closure chosen by a string.

**FN1-FN4** call `gin.Default()`, same as the FP cases, which means they can never be checked against a real advisory: gin's only advisory in range for `v1.9.0` (`GO-2023-1737`) covers `Context.FileAttachment`, not `gin.Default()`/`r.GET()`, so govulncheck has no opinion on these at all - not even a wrong one.

| Case | Candidate (contains the `gin.Default()` call)         | How `main()` really reaches it                                                                                                                                          | Extractor `static_reachable` |
| ---- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------- |
| FN1  | `ExecuteVulnerablePath` (method on `SecurityHandler`) | `CaseFN1_ReflectionDispatch` looks it up with `reflect.ValueOf(handler).MethodByName(...)` and calls it via `method.Call(nil)`                                          | false                        |
| FN2  | `Run` (method on `GinService`)                        | `CaseFN2_GenericCollectionInterface` stores a `GinService{}` in a `[]any`, then type-asserts each element to `VulnerableRunner` and calls `Run()`                       | false                        |
| FN3  | `init` (populating `globalRegistry`)                  | This `init()` runs automatically before `main()` and stores a closure in `globalRegistry["/init-route"]`; `CaseFN3_GlobalInitSideEffect` looks that key up and calls it | false                        |
| FN4  | `getFactory`                                          | `CaseFN4_FactoryStringDispatch` calls `getFactory("web")`, whose `switch` returns a closure containing the `gin.Default()` call, and calls the result                   | false                        |

**FN5-FN8** fix that gap: each mirrors one of FN1-FN4's indirection techniques, but reaches the same real vulnerable symbol its FP9-FP12 counterpart does, so govulncheck's call graph can be checked against a real advisory instead of having no opinion at all.

| Case | Mirrors                         | Real symbol reached (same as) | How `main()` really reaches it                                                                                                                                                                            |
| ---- | ------------------------------- | ----------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| FN5  | FN1 (reflection)                | `html.Render` (FP9)           | `reflect.ValueOf(html.Render)` then `.Call(...)` - reflection on the package-level function itself, not a method, so there's no static call instruction naming `html.Render` at all                       |
| FN6  | FN2 (interface over `[]any`)    | `ssh.Dial` (FP10)             | `RealSSHDialer.DialUnreachableHost()`, stored as `any` in a slice and recovered via a type assertion to the `SSHDialer` interface; dials `127.0.0.1:1` (closed, refused instantly - no real network wait) |
| FN7  | FN3 (`init()`-populated map)    | `norm.NFC.String` (FP11)      | A second `init()` stores a closure calling `norm.NFC.String` in `globalNormalizers["nfc"]`; `CaseFN7_NormViaInitMap` looks it up and calls it                                                             |
| FN8  | FN4 (string-dispatched factory) | `protojson.Unmarshal` (FP12)  | `getProtoJSONFactory("json")` returns a closure calling `protojson.Unmarshal`; `CaseFN8_ProtoJSONViaFactory` calls the result                                                                             |

I ran the target (`go run .`) and confirmed it completes in under 2 seconds with no panics - the `ssh.Dial` call in FN6 targets a closed loopback port specifically so it fails immediately rather than hanging on an unreachable remote host.

## What the trial run does

[scripts/run_trial.sh](scripts/run_trial.sh) runs Trivy and govulncheck as baselines, then the hybrid AI analyzer:

| Stage | Tool               | Purpose                                                                                                                                                                |
| ----- | ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 1     | `trivy fs`         | Baseline 1: signature (version-match) scan                                                                                                                             |
| 2     | `govulncheck`      | Baseline 2: symbol-level reachability scan                                                                                                                             |
| 3     | Hybrid AI analyzer | Runs `cmd/orchestrator`, which now does version/reachability matching _and_ LLM triage in one process - see [Standalone OSV vulnerability matcher](#standalone-osv-vulnerability-matcher) for what it does. |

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

The script has `set -e`, so it stops if any command other than `govulncheck` fails. `govulncheck` is allowed to exit non-zero (`|| true`), because it does so whenever it finds reachable vulnerabilities. `run_trial.sh` checks for `OPENAI_API_KEY` itself before doing anything and exits immediately with a clear message if it's unset, rather than letting the LLM triage loop inside `cmd/orchestrator` fail once per candidate against a missing key. As wired, stage 3 only ever checks `github.com/gin-gonic/gin`; see [Evaluation](#evaluation) for how to run it against the other 4 packages too.

### Output

- Trivy prints a table to the terminal and writes `outputs/trivy-results.json`.
- govulncheck prints to the terminal only.
- Stage 3 is a single `go run ./cmd/orchestrator ...` invocation that writes both output files: `outputs/findings.json` (the candidates, version-checked against the OSV database, via the `>` redirect on stdout) and `outputs/hybrid_evaluation_report.json` (the LLM's triage of the subset flagged `needs_llm_triage`, written directly by the orchestrator itself). The LLM triage step used to be a separate script (`scripts/hybrid.py`) run afterward by hand; it's now built into `cmd/orchestrator` (`pkg/llm`), so that second step is no longer needed. All progress for both goes to stderr so the stdout redirect stays valid JSON.

## Evaluation

[scripts/evaluation.py](scripts/evaluation.py) is the current, real comparison: **govulncheck vs. the hybrid pipeline**, scored against hand-known ground truth (the FP/FN cases above, true by construction - not inferred from either tool's output, and not a separate `ground_truth.json` file, just a small table embedded in the script).

```bash
python3 scripts/evaluation.py
```

It runs `govulncheck -json` itself for freshness, and reads every `outputs/hybrid_evaluation_report*.json` present (one per package the hybrid pipeline has been run against). Only FP9-FP12 and FN5-FN8 are scoreable: a case can only be judged if its call actually targets a symbol some OSV advisory tracks, which is true only for those 8 (see [Cases FN1-FN8](#cases-fn1-fn8-broken-call-graph-edges-false-negatives)). I caught and fixed a real bug while building this: the first version only treated a case as "covered" if govulncheck's output _traced_ it, so a case govulncheck correctly evaluated but decided was unreachable looked identical to a case it never considered at all. It's now covered if the case's advisory ID appears anywhere in govulncheck's output, traced or not.

**Real result, from running it just now:**

|                                | govulncheck | Hybrid pipeline |
| ------------------------------ | ----------- | --------------- |
| Covered (of 8 scoreable cases) | 8/8         | 8/8             |
| Precision                      | **0.0**     | **1.0**         |
| Recall                         | **0.0**     | **0.5**         |

govulncheck gets every one of the 8 cases wrong in one direction or the other: it traces all 4 FP cases as reachable (false positives - it doesn't see the `if false` guard) and traces none of the 4 FN cases at all (false negatives - it doesn't see through reflection, the interface, the `init()` map, or the factory closure). The hybrid pipeline gets all 4 FP cases right (0 false positives) and 2 of the 4 FN cases right.

**The 2 cases it missed (FN6, FN8) are worth reading closely - they aren't a failure to trace the indirection.** I checked both verdicts' reasoning directly:

- **FN6** (`ssh.Dial` via the interface): the model correctly identifies that `ssh.Dial` _is_ called, then reasons that "the port is refused instantly, [so] the typical conditions for the deadlock leading to DoS do not arise" - a judgment about whether the specific advisory's trigger condition is met by this call's concrete arguments, not about whether the call happens.
- **FN8** (`protojson.Unmarshal` via the factory): same pattern - the model notes the call "unconditionally uses `protojson.Unmarshal` with an empty JSON object," and that the advisory's infinite loop "typically arises with complex or cyclic message structures," which this input isn't.

In both cases the model saw past the indirection just fine; it answered a stricter question (does this _specific_ input trigger the vulnerability's actual failure mode) than the one this benchmark's ground truth asks (does the call execute at all). FN5 and FN7, which it got right, show the same reasoning style working the other way: it couldn't rule out the trigger condition for a generic string input, so it flagged them. This is arguably a more sophisticated judgment than plain reachability, but it means this benchmark's "reachable = true" ground truth and the model's actual standard aren't quite the same question for these 4 cases.

### Running it against the other packages yourself

`outputs/hybrid_evaluation_report.json` only ever covers whatever single `--module` the orchestrator was last pointed at (`github.com/gin-gonic/gin`, as wired into `run_trial.sh`). To reproduce the real result above, or re-run it after a change, run the orchestrator once per package with `--filter-functions`/`--filter-osv` set to just the 2 candidate names and 1 advisory each package's FP/FN pair actually cares about - a module root on its own pulls in every function that happens to mention it anywhere in the whole loaded program (6,020 for `golang.org/x/net` alone, confirmed by running it with no filter set), not just this benchmark's own cases, and without the filter flags every one of those would get a live LLM call before you ever see the output.

These flags were added specifically to replace the old two-step recipe this section used to document: a Python script that called a pre-LLM-integration build of `cmd/orchestrator` to get an unfiltered `findings.json`, filtered it down to 2 entries by hand, then handed that to the standalone `scripts/hybrid.py` for triage. Filtering now happens inside `cmd/orchestrator` itself, before its own LLM loop runs, so one command per package does the whole thing:

```bash
export OPENAI_API_KEY="your-openai-api-key"

run_one() {
  local module="$1" short="$2" functions="$3" osv="$4"
  go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
    --module "$module" --extractor pkg/static/extract_paths.go \
    --filter-functions "$functions" --filter-osv "$osv" > "outputs/findings-${short}.json"
  mv outputs/hybrid_evaluation_report.json "outputs/hybrid_evaluation_report-${short}.json"
}

run_one "golang.org/x/net"           "x_net"     "CaseFP9_HTMLRenderGuard,CaseFN5_HTMLRenderViaReflection"    "GO-2023-1988"
run_one "golang.org/x/crypto"        "x_crypto"  "CaseFP10_SSHDialGuard,(RealSSHDialer).DialUnreachableHost" "GO-2026-6355"
run_one "golang.org/x/text"          "x_text"    "CaseFP11_NormGuard,init#2\$1"                               "GO-2026-5970"
run_one "google.golang.org/protobuf" "protobuf"  "CaseFP12_ProtoJSONGuard,getProtoJSONFactory\$1"            "GO-2024-2611"

python3 scripts/evaluation.py
```

That's 8 LLM calls total (2 per package, one per filtered candidate), not the 6,020+ a naive unfiltered run against `golang.org/x/net` alone would queue - I confirmed the unfiltered count directly before adding these flags. `scripts/hybrid.py` is no longer needed for this (or for anything `run_trial.sh` runs) now that filtering and triage both happen inside `cmd/orchestrator`; it's still in the repo, unused, in case you want the old standalone two-step flow back for some reason.

**One gotcha if you run `run_one` more than once in the same shell session:** `outputs/hybrid_evaluation_report.json` is a fixed path written fresh by every invocation, so the `mv` right after each call must happen before the next one starts, or you'll overwrite that intermediate file with the next package's result before it's renamed. The sequential calls above are already ordered correctly for this; just don't background them or run them concurrently.

## Standalone OSV vulnerability matcher

A from-scratch re-implementation of the signature-matching step Trivy does for stage 1, extended into a full version-plus-reachability-plus-LLM-triage pipeline, all in one binary. This is now stage 3 of `scripts/run_trial.sh`; `trivy fs` itself is unaffected and still runs separately as stage 1.

- [data/vulndb/ID/](data/vulndb/ID/) - a vendored copy of the public [vuln.go.dev](https://vuln.go.dev) OSV database (4,613 JSON records at the time it was pulled).
- [pkg/osv](pkg/osv) - the OSV JSON schema as Go types (`types.go`), a parser for one file or a whole directory of them (`parser.go`), and `IsVersionAffected()`, which checks an installed version against an advisory's `SEMVER`/`ECOSYSTEM` ranges using `golang.org/x/mod/semver` (`matcher.go`).
- [pkg/vulndb/ingestor.go](pkg/vulndb/ingestor.go) - `VulnerabilityIndex`, an in-memory index of every parsed record keyed by `ecosystem:package_name`, built once and looked up repeatedly.
- [pkg/analyzer/orchestrator.go](pkg/analyzer/orchestrator.go) - `ParseGoMod()` (a line-based `go.mod` reader) plus `RunIntegratedOrchestrator()`, which: parses the target's `go.mod`; runs `pkg/static/extract_paths.go` as a subprocess (`go run <extractor> --dir <repo> --module <name>`) to get its reachability candidates; and for every candidate whose `target_symbol` matches an installed dependency **by exact string match against a `go.mod` module root** (see the `null`-output bug in **Current status** - this is why `--module` has to be a module root, not a sub-package path, even though the extractor itself is happy to match either), looks up _every_ OSV record for that dependency and checks `IsVersionAffected()`. It does not check whether the candidate uses the specific symbol any one advisory names, only whether the package as a whole has a matching version range. Each result carries `needs_llm_triage = isVulnerableVersion && candidate.StaticReachable`.
- [pkg/llm](pkg/llm) - the LLM triage stage, now built directly into `cmd/orchestrator` instead of being a separate script: `provider.go` defines the `Provider` interface and the `Assessment` struct the model's JSON reply is unmarshaled into, and loads the system prompt from [pkg/llm/prompts/system_prompt.txt](pkg/llm/prompts/system_prompt.txt) (falling back to an identical embedded constant, `AmbiguousPathPrompt`, if that file is ever empty); `clients.go` implements that interface for OpenAI, Gemini, and Ollama, and `GetProvider()` picks one by name.
- [cmd/orchestrator](cmd/orchestrator) - the CLI for all of the above. Its `main()` runs `RunIntegratedOrchestrator()`, optionally narrows the result with `--filter-functions`/`--filter-osv` (see [Known limitations](#known-limitations-of-stage-3)), prints what's left as JSON to stdout, then loops over every remaining finding flagged `needs_llm_triage`, calls the configured provider (hardcoded to `"openai"`, i.e. `gpt-4o`, in `main()`) with the OSV summary and the extractor's source snippet, and writes the augmented results straight to `outputs/hybrid_evaluation_report.json` - a fixed path now, not "whatever directory you run it from." [cmd/test_ingestor](cmd/test_ingestor) and [cmd/test_parser](cmd/test_parser) exercise `pkg/vulndb` and `pkg/osv` on their own.
- [scripts/hybrid.py](scripts/hybrid.py) - the old, standalone version of the LLM triage step above. It's no longer called from anywhere (the call site in `run_trial.sh` is commented out) now that `cmd/orchestrator` does the same thing itself; kept in the repo for reference only.

`scripts/run_trial.sh` now runs exactly this, against `github.com/gin-gonic/gin`, as its stage 3 - one command, no separate Python step:

```bash
export OPENAI_API_KEY="your-openai-api-key"
go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go > outputs/findings.json
# outputs/hybrid_evaluation_report.json is written by the same run, as a side effect.
```

`--extractor`'s default value is `cmd/extractor/extract_paths.go`, which does not exist anywhere in this repo (the real path is `pkg/static/extract_paths.go`); the command fails without `--extractor` set explicitly as shown above. `--module` is also required and only takes one package at a time - see [Evaluation](#running-it-against-the-other-packages-yourself) for running it against the other four packages, and the module-root-vs-sub-package gotcha in **Current status** before you do.

`ParseGoMod()` is a plain text scan, not a real `go.mod` parser: it does not handle the `module`/`go`/`exclude`/`replace` directives, single-line `require` statements with a build-tag suffix, or anything `golang.org/x/mod/modfile` would already handle correctly. It works for the two-block `require (...)` shape `go mod tidy` produces, which is what both `go.mod` files in this repo have.

## Known limitations of stage 3

- `-module` only accepts one package import path per run (no comma list, no "match everything" empty-string mode). Testing more than one package means running the extractor (and, separately, the orchestrator) once per package - and, for the orchestrator specifically, passing the module root, not a sub-package path (see **Current status**).
- Reachability comes from a DFS over a CHA call graph (`extractReachability()` in [pkg/static/extract_paths.go](pkg/static/extract_paths.go)), not from checking for a direct call in `main()`'s body. It still marks genuinely dead code (`Case2_DeadCode`, `Case5_UnusedMapKey`) as reachable, so its accuracy beyond "doesn't do control-flow analysis of guards" (the FP1-FP12 cases) is unverified; I have not diagnosed why.
- Candidate matching is a plain substring check: a function is a candidate if the target module string literally appears in the text form of one of its SSA instructions (`strings.Contains(instrStr, targetModule)`). Because the whole loaded program is searched, not just the target's own file, this also matches library-internal functions that have nothing to do with the benchmark's own test cases - which is why the filtered-findings recipe in [Evaluation](#running-it-against-the-other-packages-yourself) exists.
- `readSourceLine()` now returns a function's real body (see **Current status**) but is still a plain-text brace counter, not a Go parser: a `{` or `}` inside a string or rune literal would miscount. Capped at 120 lines with a `[truncated: ...]` marker past that, confirmed against real long protobuf-internal functions.
- The `call_chain` field in the extractor's JSON is not populated at all (it was hardcoded to `["main"]` in an earlier version).
- Methods are reported by their `RelString` form, including the receiver type, e.g. `(DynamicRouter).Register`, `(*SecurityHandler).ExecuteVulnerablePath`. A function's closures are reported separately, suffixed `$1`, `$1$1`, etc. - which is also where the real vulnerable call sometimes actually lives (see FN7/FN8's `init#2$1`/`getProtoJSONFactory$1` in [Evaluation](#running-it-against-the-other-packages-yourself)), not in the named wrapper function itself.
- The LLM triage step (`pkg/llm`, called from `cmd/orchestrator`'s `main()`) sends the model only the OSV summary and the extractor's `source_code` - no reference search or file-level context around the candidate, same as the standalone script it replaced.
- The provider is hardcoded to `"openai"` in `cmd/orchestrator`'s `main()`, which defaults to `gpt-4o` in `pkg/llm/clients.go`'s `NewOpenAIProvider()`. `pkg/llm` also implements Gemini and Ollama providers, but nothing currently selects them.
- `--filter-functions`/`--filter-osv` (comma-separated `candidate_function.function_name`/`vulnerability_id` allowlists, `filterFindings()` in `cmd/orchestrator/main.go`) apply **before** both the JSON print and the LLM triage loop, restoring the ability to run against a broad `--module` without triggering a paid LLM call for every broadly-matched candidate - see [Evaluation](#running-it-against-the-other-packages-yourself). Setting both requires both to match (AND); leaving either empty skips that dimension; leaving both empty (the default, as `run_trial.sh` uses it) triages everything `needs_llm_triage` flags, same as before these flags existed.
- `scripts/evaluation.py`'s ground truth table is hand-maintained for the FP1-FP12/FN1-FN8 cases specifically; it needs a matching entry (including every closure-name alias the extractor might emit) for any new case added the same way.

## Layout

```
benchmarks/trial_run_repo/
  main.go          Target app: 28 labeled cases (8 reachability, 12 false-positive, 8 false-negative)
  go.mod, go.sum   Direct deps: gin, x/net, x/crypto, x/text, protobuf (all with known CVEs)
pkg/static/extract_paths.go   Static candidate extractor (Go, prints JSON); shared by both pipelines below
scripts/run_trial.sh           Runs all three trial stages, including the pipeline below for stage 3
scripts/evaluation.py          Compares govulncheck against the hybrid pipeline, against hand-known ground truth
pyproject.toml, uv.lock        Python dependencies for the scripts (managed with uv)
outputs/
  findings.json, hybrid_evaluation_report.json             Orchestrator output (findings + LLM triage) for github.com/gin-gonic/gin
  findings-{x_net,x_crypto,x_text,protobuf}.json            Filtered per-package findings (see Evaluation)
  hybrid_evaluation_report-{x_net,x_crypto,x_text,protobuf}.json   Real LLM verdicts for FP9-FP12/FN5-FN8

data/vulndb/ID/                Vendored vuln.go.dev OSV database, used by the pipeline below
pkg/osv/                        OSV types, parser, SemVer range matcher
pkg/vulndb/ingestor.go          In-memory vulnerability index built from pkg/osv
pkg/analyzer/orchestrator.go    go.mod parser + runs the extractor + cross-references both against the index
pkg/llm/                        LLM triage: Provider interface, OpenAI/Gemini/Ollama clients, embedded system prompt
cmd/orchestrator, cmd/test_ingestor, cmd/test_parser   CLI entry points for the above; cmd/orchestrator now also runs the LLM triage loop and writes hybrid_evaluation_report.json itself
scripts/hybrid.py               Old standalone LLM triage script; unused now that cmd/orchestrator does triage itself, kept for reference
```
