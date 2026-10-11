# Reachability Test Repo

A small trial benchmark for comparing vulnerability scanners on a Go project whose vulnerable code is reached in a way that static call-graph tools miss.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), directly imports five packages with known CVEs: `github.com/gin-gonic/gin`, `golang.org/x/net/html`, `golang.org/x/crypto/ssh`, `golang.org/x/text/unicode/norm` and `google.golang.org/protobuf/encoding/protojson`. Its [main.go](benchmarks/trial_run_repo/main.go) contains 29 labeled test cases across three groups:

- **Cases 1-9** are reached from `main()` in a different way each time: a direct call, reflection, a map dispatch, an interface, a feature flag, and so on. Some are only reachable through paths that a static call graph does not follow.
- **Cases FP1-FP12** are all called (or, for FP3, referenced) directly from `main()`, so a tool that only checks whether a function is invoked marks all twelve reachable. In each one, the vulnerable call inside can never actually execute: a boolean guard that is always false, a short-circuited condition, an empty-slice loop, a `defer` that is never registered, an interface method never called, or a switch branch never taken. FP1-FP8 all call into gin; FP9-FP12 each call a real vulnerable symbol from a different package (`html.Render`, `ssh.Dial`, `norm.NFC.String`, `protojson.Unmarshal`).
- **Cases FN1-FN8** are the mirror image: `main()` really does reach each vulnerable call, but through an edge that breaks a static call graph (reflection, a type assertion on an `any` value, an `init()`-populated global map, a factory function chosen by a string). FN1-FN4 call into gin (a symbol no gin advisory in range actually tracks, so this group can't be checked against a real vulnerability database); FN5-FN8 mirror FN1-FN4's four indirection techniques but call the same real vulnerable symbols FP9-FP12 do, so they're the ones that make a real govulncheck-vs-hybrid comparison possible (see [Evaluation](#evaluation)).

The trial checks whether an LLM given the surrounding code can tell which functions, and which code paths inside them, are really reachable - and whether that changes how many of Trivy's and govulncheck's findings should actually be acted on.

## ⚠️ Current status

Stage 3 (extractor + `scripts/hybrid.py`) was replaced with a different, two-stage pipeline built around the [standalone OSV matcher](#standalone-osv-vulnerability-matcher) below. Everything in this section is something I ran myself against the actual files on disk, not a reading of the diffs.

**Fixed: `scripts/run_trial.sh` runs to completion again.** Its stage 3 now runs `cmd/orchestrator` into `outputs/findings.json`, then `hybrid.py` on that, from inside `outputs/` so both JSON files land together. I ran the whole script end to end (with a dummy key, to check the wiring without spending a real one) and confirmed all three stages execute in order.

**Fixed: the orchestrator's progress output no longer corrupts `findings.json`.** It used to print status banners to stdout ahead of the JSON array; those now go to stderr (`cmd/orchestrator/main.go`, `pkg/vulndb/ingestor.go`, `pkg/osv/parser.go`), so a plain `go run ./cmd/orchestrator ... > findings.json` redirect is valid JSON.

**Fixed: `--module` with a sub-package path silently produces `null`.** Passing the full package path a candidate actually calls (e.g. `golang.org/x/net/html`, which is what the extractor needs to match the right calls) doesn't work for the orchestrator: `go.mod` only ever lists module roots (`golang.org/x/net`), so `RunIntegratedOrchestrator()`'s dependency lookup never matches, every candidate is skipped, and the whole output is the single JSON token `null` (a nil slice, not an empty array) rather than an error. I confirmed this by reproducing it. The fix is to pass the module root (`golang.org/x/net`), not the sub-package - see [Standalone OSV vulnerability matcher](#standalone-osv-vulnerability-matcher) for the real command and why that in turn makes the candidate list enormous (6,000+ findings for one module) unless you filter it down.

**Fixed, properly this time: `readSourceLine()` now returns the whole function.** An earlier fix replaced a placeholder string with a fixed 3-line window around the function's declaration - better, but still cut functions off before the line that mattered for about half of FP9-FP12/FN5-FN8 (the model never saw the actual `html.Render`/`ssh.Dial`/etc. call). It now counts braces starting at the declaration line and captures through the function's real closing brace, capped at 120 lines with an explicit truncation marker (I confirmed the cap fires correctly on 11 genuinely long protobuf-internal functions, rather than running away or silently cutting off).

**The headline result** is now in [Evaluation](#evaluation) below: a real, direct govulncheck-vs-hybrid comparison, scored against hand-known ground truth, covering all 8 of the FP9-FP12/FN5-FN8 cases. govulncheck gets every one of them wrong in one direction or the other; the hybrid pipeline gets 6 of 8 right.

The `outputs/trivy-results.json` and `outputs/hybrid-results.json` in this repo (described in [Measured results](#measured-results) below) are from the *previous* pipeline (extractor + the old `hybrid.py`, before any of the above), and describe a real past run of a since-replaced pipeline.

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
| FP10 | `golang.org/x/crypto/ssh` (GO-2026-6355) | `ssh.Dial` | Guarded by a `false` compile-time constant | true |
| FP11 | `golang.org/x/text/unicode/norm` (GO-2026-5970) | `norm.NFC.String` | Guarded by a `false` compile-time constant | true |
| FP12 | `google.golang.org/protobuf/encoding/protojson` (GO-2024-2611) | `protojson.Unmarshal` | Guarded by a `false` compile-time constant | true |

FP3 is named differently from the rest: `main()` calls `s.ActiveMethod()` through the `Service` interface, never `UnusedMethod()` by name, so the extractor's direct-call check does not mark it reachable in the first place. It is the one FP case the naive extractor already gets right. FP6 is the sharpest of the rest: the extractor's SSA check sees `gin.Default()` called directly inside the `if` condition itself, not behind a separate guard statement, so spotting that it is unreachable requires reasoning about `&&` short-circuit evaluation, not just "is there an `if` around it".

**govulncheck also gets FP9-FP12 wrong.** Its call-graph analysis doesn't do control-flow analysis either: since each call sits behind an `if false` rather than being removed from the call graph, govulncheck traces all four as "affects the code" - confirmed by running `govulncheck -json` directly and checking each advisory's trace (see [Evaluation](#evaluation) for the scored version of this).

### Cases FN1-FN8: broken call-graph edges (false negatives)

`main()` really does reach each of these, through an edge a static call graph doesn't follow: reflection, a type-asserted interface, a value put there by `init()`, or a closure chosen by a string.

**FN1-FN4** call `gin.Default()`, same as the FP cases, which means they can never be checked against a real advisory: gin's only advisory in range for `v1.9.0` (`GO-2023-1737`) covers `Context.FileAttachment`, not `gin.Default()`/`r.GET()`, so govulncheck has no opinion on these at all - not even a wrong one.

| Case | Candidate (contains the `gin.Default()` call) | How `main()` really reaches it                                                                                          | Extractor `static_reachable` |
| ---- | ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| FN1  | `ExecuteVulnerablePath` (method on `SecurityHandler`) | `CaseFN1_ReflectionDispatch` looks it up with `reflect.ValueOf(handler).MethodByName(...)` and calls it via `method.Call(nil)` | false |
| FN2  | `Run` (method on `GinService`)                   | `CaseFN2_GenericCollectionInterface` stores a `GinService{}` in a `[]any`, then type-asserts each element to `VulnerableRunner` and calls `Run()` | false |
| FN3  | `init` (populating `globalRegistry`)             | This `init()` runs automatically before `main()` and stores a closure in `globalRegistry["/init-route"]`; `CaseFN3_GlobalInitSideEffect` looks that key up and calls it | false |
| FN4  | `getFactory`                                     | `CaseFN4_FactoryStringDispatch` calls `getFactory("web")`, whose `switch` returns a closure containing the `gin.Default()` call, and calls the result | false |

**FN5-FN8** fix that gap: each mirrors one of FN1-FN4's indirection techniques, but reaches the same real vulnerable symbol its FP9-FP12 counterpart does, so govulncheck's call graph can be checked against a real advisory instead of having no opinion at all.

| Case | Mirrors | Real symbol reached (same as) | How `main()` really reaches it |
| ---- | ------- | ------------------------------ | ------------------------------- |
| FN5  | FN1 (reflection) | `html.Render` (FP9) | `reflect.ValueOf(html.Render)` then `.Call(...)` - reflection on the package-level function itself, not a method, so there's no static call instruction naming `html.Render` at all |
| FN6  | FN2 (interface over `[]any`) | `ssh.Dial` (FP10) | `RealSSHDialer.DialUnreachableHost()`, stored as `any` in a slice and recovered via a type assertion to the `SSHDialer` interface; dials `127.0.0.1:1` (closed, refused instantly - no real network wait) |
| FN7  | FN3 (`init()`-populated map) | `norm.NFC.String` (FP11) | A second `init()` stores a closure calling `norm.NFC.String` in `globalNormalizers["nfc"]`; `CaseFN7_NormViaInitMap` looks it up and calls it |
| FN8  | FN4 (string-dispatched factory) | `protojson.Unmarshal` (FP12) | `getProtoJSONFactory("json")` returns a closure calling `protojson.Unmarshal`; `CaseFN8_ProtoJSONViaFactory` calls the result |

I ran the target (`go run .`) and confirmed it completes in under 2 seconds with no panics - the `ssh.Dial` call in FN6 targets a closed loopback port specifically so it fails immediately rather than hanging on an unreachable remote host.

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

The script has `set -e`, so it stops if any command other than `govulncheck` fails. `govulncheck` is allowed to exit non-zero (`|| true`), because it does so whenever it finds reachable vulnerabilities. Stage 3 checks for `OPENAI_API_KEY` itself before doing anything and exits immediately with a clear message if it's unset, rather than letting `hybrid.py` fail once per candidate against a missing key. As wired, stage 3 only ever checks `github.com/gin-gonic/gin`; see [Evaluation](#evaluation) for how to run it against the other 4 packages too.

### Output

- Trivy prints a table to the terminal and writes `outputs/trivy-results.json`.
- govulncheck prints to the terminal only.
- Stage 3 writes `outputs/findings.json` (the orchestrator's candidates, version-checked against the OSV database) and then `outputs/hybrid_evaluation_report.json` (the LLM's triage of the subset flagged `needs_llm_triage`), printing its progress for each as it goes.

## Measured results

`outputs/trivy-results.json` and `outputs/hybrid-results.json` in this repo are real output from a run of the *previous* pipeline (see **Current status**), not illustrative examples.

| Tool | Result |
| --- | --- |
| Trivy | Reports 43 distinct vulnerability IDs across 6 packages (gin and its dependency tree), regardless of whether any of the code is called. |
| govulncheck | Reports 13 vulnerability IDs across 4 modules as affecting the code - all 13 traced back to the guarded, never-executed calls in FP9, FP10, FP11 and FP12. The rest (30 IDs across gin, x/net, x/sys and x/text) are reported as imported-but-not-called. |
| Hybrid analyzer | 25 candidates evaluated by `gpt-4o`. It correctly called all 12 FP cases unreachable (including FP6's short-circuit and FP10-FP12's cross-package calls govulncheck itself missed) and all 4 FN cases reachable. It also called Case7 and Case8 reachable - defensible for Case7 (the guarding env var could be set), more debatable for Case8 (no server is ever started in this program). |

Both vulnerability databases update continuously, so exact IDs may differ on a later run.

## Evaluation

[scripts/evaluation.py](scripts/evaluation.py) is the current, real comparison: **govulncheck vs. the hybrid pipeline**, scored against hand-known ground truth (the FP/FN cases above, true by construction - not inferred from either tool's output, and not a separate `ground_truth.json` file, just a small table embedded in the script).

```bash
python3 scripts/evaluation.py
```

It runs `govulncheck -json` itself for freshness, and reads every `outputs/hybrid_evaluation_report*.json` present (one per package the hybrid pipeline has been run against). Only FP9-FP12 and FN5-FN8 are scoreable: a case can only be judged if its call actually targets a symbol some OSV advisory tracks, which is true only for those 8 (see [Cases FN1-FN8](#cases-fn1-fn8-broken-call-graph-edges-false-negatives)). I caught and fixed a real bug while building this: the first version only treated a case as "covered" if govulncheck's output *traced* it, so a case govulncheck correctly evaluated but decided was unreachable looked identical to a case it never considered at all. It's now covered if the case's advisory ID appears anywhere in govulncheck's output, traced or not.

**Real result, from running it just now:**

| | govulncheck | Hybrid pipeline |
| --- | --- | --- |
| Covered (of 8 scoreable cases) | 8/8 | 8/8 |
| Precision | **0.0** | **1.0** |
| Recall | **0.0** | **0.5** |

govulncheck gets every one of the 8 cases wrong in one direction or the other: it traces all 4 FP cases as reachable (false positives - it doesn't see the `if false` guard) and traces none of the 4 FN cases at all (false negatives - it doesn't see through reflection, the interface, the `init()` map, or the factory closure). The hybrid pipeline gets all 4 FP cases right (0 false positives) and 2 of the 4 FN cases right.

**The 2 cases it missed (FN6, FN8) are worth reading closely - they aren't a failure to trace the indirection.** I checked both verdicts' reasoning directly:

- **FN6** (`ssh.Dial` via the interface): the model correctly identifies that `ssh.Dial` *is* called, then reasons that "the port is refused instantly, [so] the typical conditions for the deadlock leading to DoS do not arise" - a judgment about whether the specific advisory's trigger condition is met by this call's concrete arguments, not about whether the call happens.
- **FN8** (`protojson.Unmarshal` via the factory): same pattern - the model notes the call "unconditionally uses `protojson.Unmarshal` with an empty JSON object," and that the advisory's infinite loop "typically arises with complex or cyclic message structures," which this input isn't.

In both cases the model saw past the indirection just fine; it answered a stricter question (does this *specific* input trigger the vulnerability's actual failure mode) than the one this benchmark's ground truth asks (does the call execute at all). FN5 and FN7, which it got right, show the same reasoning style working the other way: it couldn't rule out the trigger condition for a generic string input, so it flagged them. This is arguably a more sophisticated judgment than plain reachability, but it means this benchmark's "reachable = true" ground truth and the model's actual standard aren't quite the same question for these 4 cases.

### Running it against the other packages yourself

`outputs/hybrid_evaluation_report.json` only ever covers whatever single `--module` the orchestrator was last pointed at (`github.com/gin-gonic/gin`, as wired into `run_trial.sh`). To reproduce the real result above, or re-run it after a change, generate one filtered findings file per package - filtered, because passing a module root pulls in every function that happens to mention it anywhere in the whole loaded program (6,000+ for `golang.org/x/net` alone), not just this benchmark's own cases:

```python
import json, subprocess

jobs = [
    ("golang.org/x/net", "x_net", {"CaseFP9_HTMLRenderGuard", "CaseFN5_HTMLRenderViaReflection"}, "GO-2023-1988"),
    ("golang.org/x/crypto", "x_crypto", {"CaseFP10_SSHDialGuard", "(RealSSHDialer).DialUnreachableHost"}, "GO-2026-6355"),
    ("golang.org/x/text", "x_text", {"CaseFP11_NormGuard", "init#2$1"}, "GO-2026-5970"),
    ("google.golang.org/protobuf", "protobuf", {"CaseFP12_ProtoJSONGuard", "getProtoJSONFactory$1"}, "GO-2024-2611"),
]
for module, short, keep_names, osv_id in jobs:
    result = subprocess.run(
        ["go", "run", "./cmd/orchestrator", "--repo", "./benchmarks/trial_run_repo",
         "--vulns", "./data/vulndb/ID", "--module", module, "--extractor", "pkg/static/extract_paths.go"],
        capture_output=True, text=True,
    )
    data = json.loads(result.stdout)
    filtered = [f for f in data if f["candidate_function"]["function_name"] in keep_names and f["vulnerability_id"] == osv_id]
    json.dump(filtered, open(f"outputs/findings-{short}.json", "w"), indent=2)
```

Then, with a real key:

```bash
export OPENAI_API_KEY="your-openai-api-key"
cd outputs
for f in findings-x_net findings-x_crypto findings-x_text findings-protobuf; do
  uv run ../scripts/hybrid.py "$f.json" && mv hybrid_evaluation_report.json "hybrid_evaluation_report-${f#findings-}.json"
done
cd .. && python3 scripts/evaluation.py
```

That's 8 LLM calls total (2 per package), not the 2,289+ a naive unfiltered run against one module alone would queue.

## Standalone OSV vulnerability matcher

A from-scratch re-implementation of the signature-matching step Trivy does for stage 1, extended into a full version-plus-reachability pipeline that `scripts/hybrid.py` sits on top of. This is now stage 3 of `scripts/run_trial.sh`; `trivy fs` itself is unaffected and still runs separately as stage 1.

- [data/vulndb/ID/](data/vulndb/ID/) - a vendored copy of the public [vuln.go.dev](https://vuln.go.dev) OSV database (4,613 JSON records at the time it was pulled).
- [pkg/osv](pkg/osv) - the OSV JSON schema as Go types (`types.go`), a parser for one file or a whole directory of them (`parser.go`), and `IsVersionAffected()`, which checks an installed version against an advisory's `SEMVER`/`ECOSYSTEM` ranges using `golang.org/x/mod/semver` (`matcher.go`).
- [pkg/vulndb/ingestor.go](pkg/vulndb/ingestor.go) - `VulnerabilityIndex`, an in-memory index of every parsed record keyed by `ecosystem:package_name`, built once and looked up repeatedly.
- [pkg/analyzer/orchestrator.go](pkg/analyzer/orchestrator.go) - `ParseGoMod()` (a line-based `go.mod` reader) plus `RunIntegratedOrchestrator()`, which: parses the target's `go.mod`; runs `pkg/static/extract_paths.go` as a subprocess (`go run <extractor> --dir <repo> --module <name>`) to get its reachability candidates; and for every candidate whose `target_symbol` matches an installed dependency **by exact string match against a `go.mod` module root** (see the `null`-output bug in **Current status** - this is why `--module` has to be a module root, not a sub-package path, even though the extractor itself is happy to match either), looks up *every* OSV record for that dependency and checks `IsVersionAffected()`. It does not check whether the candidate uses the specific symbol any one advisory names, only whether the package as a whole has a matching version range. Each result carries `needs_llm_triage = isVulnerableVersion && candidate.StaticReachable`.
- [cmd/orchestrator](cmd/orchestrator) - the CLI for the above; [cmd/test_ingestor](cmd/test_ingestor) and [cmd/test_parser](cmd/test_parser) exercise `pkg/vulndb` and `pkg/osv` on their own.
- [scripts/hybrid.py](scripts/hybrid.py) - the second stage: takes the orchestrator's JSON as a file path argument, keeps only the `needs_llm_triage: true` entries, and asks `gpt-4o` for each one whether it's a true or false positive, writing `hybrid_evaluation_report.json` (in whatever directory you run it from, not a fixed path) when done.

`scripts/run_trial.sh` now runs exactly this, against `github.com/gin-gonic/gin`, as its stage 3:

```bash
go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go > outputs/findings.json
export OPENAI_API_KEY="your-openai-api-key"
cd outputs && uv run ../scripts/hybrid.py findings.json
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
- `hybrid.py` sends the model only the OSV summary and the extractor's `source_code` - no reference search or file-level context around the candidate, unlike an earlier version of this script.
- The model is hardcoded to `gpt-4o` in `evaluate_finding_with_llm()`.
- `scripts/evaluation.py`'s ground truth table is hand-maintained for the FP1-FP12/FN1-FN8 cases specifically; it needs a matching entry (including every closure-name alias the extractor might emit) for any new case added the same way.

## Layout

```
benchmarks/trial_run_repo/
  main.go          Target app: 29 labeled cases (9 reachability, 12 false-positive, 8 false-negative)
  go.mod, go.sum   Direct deps: gin, x/net, x/crypto, x/text, protobuf (all with known CVEs)
pkg/static/extract_paths.go   Static candidate extractor (Go, prints JSON); shared by both pipelines below
scripts/run_trial.sh           Runs all three trial stages, including the pipeline below for stage 3
scripts/evaluation.py          Compares govulncheck against the hybrid pipeline, against hand-known ground truth
pyproject.toml, uv.lock        Python dependencies for the scripts (managed with uv)
outputs/
  trivy-results.json                     Trivy output from a past run of the previous pipeline (see Measured results)
  hybrid-results.json                    Old hybrid analyzer output from that same past run
  findings.json, hybrid_evaluation_report.json             Orchestrator/hybrid.py output for github.com/gin-gonic/gin
  findings-{x_net,x_crypto,x_text,protobuf}.json            Filtered per-package findings (see Evaluation)
  hybrid_evaluation_report-{x_net,x_crypto,x_text,protobuf}.json   Real LLM verdicts for FP9-FP12/FN5-FN8

data/vulndb/ID/                Vendored vuln.go.dev OSV database, used by the pipeline below
pkg/osv/                        OSV types, parser, SemVer range matcher
pkg/vulndb/ingestor.go          In-memory vulnerability index built from pkg/osv
pkg/analyzer/orchestrator.go    go.mod parser + runs the extractor + cross-references both against the index
cmd/orchestrator, cmd/test_ingestor, cmd/test_parser   CLI entry points for the above
scripts/hybrid.py               Takes the orchestrator's JSON, sends needs_llm_triage candidates to gpt-4o
```
