# Reachability Test Repo

A benchmark for comparing vulnerability scanners on a Go project whose vulnerable code paths are reached in ways static call-graph tools don't follow - reflection, interface dispatch, `init()`-populated maps, string-dispatched factories - alongside the opposite case: code a naive scanner calls reachable that control flow never actually runs.

The target, [benchmarks/trial_run_repo](benchmarks/trial_run_repo), directly imports five packages with known CVEs: `github.com/gin-gonic/gin`, `golang.org/x/net/html`, `golang.org/x/crypto/ssh`, `golang.org/x/text/unicode/norm`, and `google.golang.org/protobuf/encoding/protojson`. Its [main.go](benchmarks/trial_run_repo/main.go) has 28 labeled test cases, in the three groups below.

Three approaches are compared against hand-known ground truth: `trivy` (signature/version scan), `govulncheck` (symbol-level call-graph reachability), and this repo's own hybrid pipeline (SSA reachability + version matching + LLM triage). See [Evaluation](#evaluation) for the measured result.

## Test cases

### Cases 1-9: how the call reaches the function

(Case 7 was removed - it used the same env-var-guard mechanism as `FP5` under a different label, so it was a near-duplicate rather than a distinct case. The numbering keeps the gap rather than renumbering the rest.)

Each case is a function that calls `gin.Default()`; candidate names below match the orchestrator's output, not always the `CaseN_...` source name. `static_reachable` is from running the extractor against the current target.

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

- **Case 5** is a trap for naive reference search: `Case5_UnusedMapKey` appears as a map value in `main()`, so anything that treats "is mentioned" as "is reachable" would get this wrong. The SSA extractor correctly doesn't (`static_reachable: false`).
- **Case 8** registers an HTTP handler, but `main()` never starts a server, so nothing actually invokes it - whether that counts as "reachable" (the handler *would* fire on a request) is a genuinely ambiguous judgment call, not just a tool limitation.
- **Case 9**'s hardcoded config value makes the switch unconditional in practice, but the extractor marks it reachable only because `main()` calls it directly, not because it understands the value is fixed.

### Cases FP1-FP12: the vulnerable call can't actually run

All except FP3 are called unconditionally from `main()`, so a tool that only checks "is this function called" marks every one of them reachable. Inside each, the vulnerable call is blocked a different way.

| Case | Package                                                        | Vulnerable call       | Why it can't run                                                                                               | Extractor `static_reachable` |
| ---- | -------------------------------------------------------------- | ---------------------- | --------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| FP1  | gin                                                             | `gin.Default()`        | `if EnableExperimentalGin` where the constant is `false`                                                        | true                          |
| FP2  | gin                                                             | `gin.Default()`        | `if err != nil` after a `bytes.Buffer.WriteString`, whose error is always nil                                   | true                          |
| FP3  | gin                                                             | `gin.Default()`        | `UnusedMethod()` on `Service`, an interface method never called (`main()` only calls `ActiveMethod()`)          | false                         |
| FP4  | gin                                                             | `gin.Default()`        | `default` branch of a switch on `Environment`, but `main()` always passes `EnvProd`                             | true                          |
| FP5  | gin                                                             | `gin.Default()`        | `if os.Getenv("APP_ENV") == "local_integration_test_only"`, unset in a normal run                               | true                          |
| FP6  | gin                                                             | `gin.Default()`        | `if alwaysFalse() && gin.Default() != nil`: `&&` short-circuits before `gin.Default()` runs                     | true                          |
| FP7  | gin                                                             | `gin.Default()`        | `for _, item := range items` where `items` is an empty `[]string`, so the loop body never runs                  | true                          |
| FP8  | gin                                                             | `gin.Default()`        | `if shouldExitEarly { return }` returns before the `defer` that would call `gin.Default()` is ever registered  | true                          |
| FP9  | `golang.org/x/net/html` (GO-2023-1988)                          | `html.Render`           | Guarded by a `false` compile-time constant                                                                      | true                          |
| FP10 | `golang.org/x/crypto/ssh` (GO-2026-6355)                        | `ssh.Dial`              | Guarded by a `false` compile-time constant                                                                      | true                          |
| FP11 | `golang.org/x/text/unicode/norm` (GO-2026-5970)                 | `norm.NFC.String`       | Guarded by a `false` compile-time constant                                                                      | true                          |
| FP12 | `google.golang.org/protobuf/encoding/protojson` (GO-2024-2611) | `protojson.Unmarshal`  | Guarded by a `false` compile-time constant                                                                      | true                          |

FP3 is the one case the naive extractor already gets right, since `main()` calls `s.ActiveMethod()` through the `Service` interface, never `UnusedMethod()` by name. FP6 is the sharpest of the rest: `gin.Default()` sits directly inside the `if` condition itself (`alwaysFalse() && gin.Default() != nil`), so ruling it out requires reasoning about `&&` short-circuiting, not just "is there an `if` around it."

**govulncheck gets FP9-FP12 wrong too.** It doesn't do control-flow analysis either, so it traces all four as affected despite the `if false` guard - confirmed via `govulncheck -json` (see [Evaluation](#evaluation) for the scored version).

### Cases FN1-FN8: broken call-graph edges (false negatives)

`main()` really does reach each of these, through an edge a static call graph doesn't follow: reflection, a type-asserted interface, an `init()`-populated map, or a string-dispatched factory closure.

**FN1-FN4** call `gin.Default()`, so they can never be checked against a real advisory: gin's only in-range advisory (`GO-2023-1737`) covers `Context.FileAttachment`, not `gin.Default()`, so govulncheck has no opinion on these at all - not even a wrong one.

| Case | Candidate (contains the `gin.Default()` call)         | How `main()` really reaches it                                                                                                                                          | Extractor `static_reachable` |
| ---- | ----------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------- |
| FN1  | `ExecuteVulnerablePath` (method on `SecurityHandler`) | `CaseFN1_ReflectionDispatch` looks it up with `reflect.ValueOf(handler).MethodByName(...)` and calls it via `method.Call(nil)`                                          | false                          |
| FN2  | `Run` (method on `GinService`)                        | `CaseFN2_GenericCollectionInterface` stores a `GinService{}` in a `[]any`, then type-asserts each element to `VulnerableRunner` and calls `Run()`                       | false                          |
| FN3  | `init` (populating `globalRegistry`)                  | This `init()` runs automatically before `main()` and stores a closure in `globalRegistry["/init-route"]`; `CaseFN3_GlobalInitSideEffect` looks that key up and calls it | false                          |
| FN4  | `getFactory`                                          | `CaseFN4_FactoryStringDispatch` calls `getFactory("web")`, whose `switch` returns a closure containing the `gin.Default()` call, and calls the result                   | false                          |

**FN5-FN8** mirror FN1-FN4's indirection techniques but call the same real vulnerable symbols FP9-FP12 do, which is what makes a real govulncheck-vs-hybrid comparison possible (see [Evaluation](#evaluation)).

| Case | Mirrors                         | Real symbol reached (same as) | How `main()` really reaches it                                                                                                                                                                            |
| ---- | -------------------------------- | ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| FN5  | FN1 (reflection)                 | `html.Render` (FP9)            | `reflect.ValueOf(html.Render)` then `.Call(...)` - reflection on the package-level function itself, so there's no static call instruction naming `html.Render` at all                                   |
| FN6  | FN2 (interface over `[]any`)     | `ssh.Dial` (FP10)              | `RealSSHDialer.DialUnreachableHost()`, stored as `any` in a slice and recovered via a type assertion to the `SSHDialer` interface; dials `127.0.0.1:1` (closed, refused instantly - no real network wait) |
| FN7  | FN3 (`init()`-populated map)     | `norm.NFC.String` (FP11)       | A second `init()` stores a closure calling `norm.NFC.String` in `globalNormalizers["nfc"]`; `CaseFN7_NormViaInitMap` looks it up and calls it                                                            |
| FN8  | FN4 (string-dispatched factory)  | `protojson.Unmarshal` (FP12)   | `getProtoJSONFactory("json")` returns a closure calling `protojson.Unmarshal`; `CaseFN8_ProtoJSONViaFactory` calls the result                                                                            |

`go run .` completes in under 2 seconds with no panics; FN6's `ssh.Dial` call targets a closed loopback port specifically so it fails immediately instead of hanging.

## Pipeline

[scripts/run_trial.sh](scripts/run_trial.sh) runs all three approaches:

| Stage | Tool               | What it does                                                            |
| ----- | ------------------ | ------------------------------------------------------------------------ |
| 1     | `trivy fs`          | Signature/version scan                                                  |
| 2     | `govulncheck`       | Symbol-level call-graph reachability scan                               |
| 3     | `cmd/orchestrator`  | SSA reachability + version matching + LLM triage, all in one binary     |

### Components

- [data/vulndb/ID/](data/vulndb/ID/) - a vendored copy of the public [vuln.go.dev](https://vuln.go.dev) OSV database (4,613 records).
- [pkg/osv](pkg/osv) - the OSV JSON schema as Go types, a parser for one file or a whole directory, and `IsVersionAffected()` (SemVer range check via `golang.org/x/mod/semver`).
- [pkg/vulndb](pkg/vulndb) - `VulnerabilityIndex`, an in-memory index of every parsed record keyed by `ecosystem:package_name`.
- [pkg/analyzer/orchestrator.go](pkg/analyzer/orchestrator.go) - `ParseGoMod()` (a line-based reader, not a full parser) plus `RunIntegratedOrchestrator()`: runs [pkg/static/extract_paths.go](pkg/static/extract_paths.go) as a subprocess to get SSA reachability candidates, matches each one's package against the vulnerability index by exact `go.mod` module root, and flags `needs_llm_triage = isVulnerableVersion && candidate.StaticReachable`. It checks the package as a whole against every advisory for it, not whether the candidate uses the specific symbol any one advisory names.
- [pkg/llm](pkg/llm) - the LLM triage stage. A `Provider` interface with OpenAI, Gemini, and Ollama implementations (`clients.go`), though only OpenAI (`gpt-4o`) is actually wired up in `cmd/orchestrator`. Two prompt strategies, chosen with `--prompt-mode`: `zero-shot` ([prompts/zero_shot_system_prompt.txt](pkg/llm/prompts/zero_shot_system_prompt.txt)) or `few-shot` ([prompts/few_shot_system_prompt.txt](pkg/llm/prompts/few_shot_system_prompt.txt) plus two worked examples in [prompts/examples/](pkg/llm/prompts/examples/)) - `few-shot` is the default.
- [cmd/orchestrator](cmd/orchestrator) - the CLI. Runs the above, optionally narrows the result with `--filter-functions`/`--filter-osv` (see [Known limitations](#known-limitations)), prints the findings as JSON to stdout, then triages every `needs_llm_triage` finding and writes `outputs/hybrid_evaluation_report.json` (a fixed path).
- [scripts/hybrid.py](scripts/hybrid.py) - the original standalone LLM triage script, from before this logic moved into `cmd/orchestrator`. No longer called by anything; kept for reference.

### Usage

```bash
export OPENAI_API_KEY="your-openai-api-key"
go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
  --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go > outputs/findings.json
```

`--extractor` has no usable default (its flag default, `cmd/extractor/extract_paths.go`, doesn't exist in this repo; the real path is shown above) and `--module` is required, taking one package per run. `outputs/hybrid_evaluation_report.json` is written as a side effect of the same command.

### Known limitations

- `--module` only takes one package per run, and must be a module root, not a sub-package path (candidate-to-dependency matching is by exact string match against `go.mod`).
- Reachability comes from a DFS over a CHA call graph, not direct-call checking, and still marks genuinely dead code (`Case2_DeadCode`, `Case5_UnusedMapKey`) as reachable - its accuracy beyond "doesn't analyze guard conditions" (the FP cases) is unverified.
- Candidate matching is a plain substring check against the text form of SSA instructions, searched across the whole loaded program, not just the target's own file. A broad `--module` pulls in thousands of unrelated library-internal candidates (6,020 for `golang.org/x/net` alone) - use `--filter-functions`/`--filter-osv` to narrow to specific candidates and advisories *before* LLM triage runs, so a broad module doesn't trigger a paid LLM call for each one. Setting both requires both to match (AND); see [Running it against other packages](#running-it-against-other-packages).
- The extractor's source-snippet reader is a plain-text brace counter, capped at 120 lines (marked `[truncated: ...]` past that) - a `{`/`}` inside a string or rune literal would miscount.
- The `call_chain` field in the extractor's JSON output is never populated.
- Methods are reported by `RelString` form (e.g. `(*SecurityHandler).ExecuteVulnerablePath`); a function's closures are reported separately, suffixed `$1`, `$1$1`, etc. - sometimes where the real vulnerable call actually lives (see FN7/FN8).
- The LLM prompt includes only the OSV summary and the extractor's source snippet - no repo-wide context or reference search.
- `--prompt-mode` was added after the result in [Evaluation](#evaluation) was measured; that result reflects the single prompt this pipeline used before `zero-shot`/`few-shot` existed as a choice, and hasn't been re-measured under either named mode (current default: `few-shot`).
- [scripts/evaluation.py](scripts/evaluation.py)'s ground truth table is hand-maintained for FP1-FP12/FN1-FN8 specifically; a new case needs a matching entry, including every closure-name alias the extractor might emit.

## Running the trial

### Prerequisites

- Go 1.27.1 or newer (matches `go.mod`)
- [Trivy](https://trivy.dev/): `brew install trivy`
- [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck): `go install golang.org/x/vuln/cmd/govulncheck@latest`, with `$(go env GOPATH)/bin` on `PATH`
- [uv](https://docs.astral.sh/uv/): `brew install uv` - installs Python deps from [pyproject.toml](pyproject.toml)/`uv.lock` automatically on first use
- An OpenAI API key: `export OPENAI_API_KEY="your-openai-api-key"`
- Network access (the scanners fetch their vulnerability databases; stage 3 calls the OpenAI API)

### Run it

From the repository root:

```bash
export OPENAI_API_KEY="your-openai-api-key"
./scripts/run_trial.sh
```

`set -e` stops the script on any failure except `govulncheck`, which is allowed to exit non-zero (`|| true`) since it does that whenever it finds a reachable vulnerability. The script checks for `OPENAI_API_KEY` up front, so it fails fast with one clear message instead of failing once per LLM call. As wired, stage 3 only checks `github.com/gin-gonic/gin` - see [Evaluation](#evaluation) for the other four packages.

### Output

- Trivy: a terminal table, plus `outputs/trivy-results.json`.
- govulncheck: terminal only.
- Stage 3: `outputs/findings.json` (via the stdout redirect) and `outputs/hybrid_evaluation_report.json` (written directly). All progress goes to stderr so both stay valid JSON.

## Evaluation

[scripts/evaluation.py](scripts/evaluation.py) compares **govulncheck vs. the hybrid pipeline**, scored against hand-known ground truth (the FP/FN cases above, true by construction - not inferred from either tool's output, and embedded directly in the script rather than a separate `ground_truth.json`).

```bash
python3 scripts/evaluation.py
```

It runs `govulncheck -json` itself for freshness and reads every `outputs/hybrid_evaluation_report*.json` present. Only FP9-FP12/FN5-FN8 are scoreable, since those are the only cases whose call targets a symbol an OSV advisory actually tracks. A case counts as "covered" by govulncheck if its advisory ID appears anywhere in govulncheck's output, traced or not - not only if govulncheck traced it to that specific candidate.

**Result** (measured before `--prompt-mode` existed - see [Known limitations](#known-limitations)):

|                                 | govulncheck | Hybrid pipeline |
| ------------------------------- | ----------- | ---------------- |
| Covered (of 8 scoreable cases)  | 8/8         | 8/8               |
| Precision                       | **0.0**     | **1.0**           |
| Recall                          | **0.0**     | **0.5**           |

govulncheck gets all 8 cases wrong: it traces all 4 FP cases as reachable (doesn't see the `if false` guards) and none of the 4 FN cases (doesn't see through reflection, the interface, the `init()` map, or the factory closure). The hybrid pipeline gets all 4 FP cases right and 2 of the 4 FN cases right.

**The 2 misses (FN6, FN8) aren't a failure to trace the indirection.** In both, the model correctly identifies that the vulnerable call happens, then reasons about whether *this specific input* triggers the advisory's actual failure condition - a stricter, different question than this benchmark's ground truth asks (does the call execute at all):

- **FN6** (`ssh.Dial`): the port is refused instantly, so "the typical conditions for the deadlock leading to DoS do not arise."
- **FN8** (`protojson.Unmarshal`): the call uses an empty JSON object, and the advisory's infinite loop "typically arises with complex or cyclic message structures."

FN5 and FN7, which it got right, show the same reasoning style the other way: it couldn't rule out the trigger condition for a generic input, so it flagged them.

### Running it against other packages

Reproducing the result above means running the orchestrator once per package, with `--filter-functions`/`--filter-osv` set to just the 2 candidates and 1 advisory each package's FP/FN pair cares about - a bare `--module golang.org/x/net` alone matches 6,020 candidates, and without the filter flags every one of those gets a live LLM call before you see any output.

```bash
export OPENAI_API_KEY="your-openai-api-key"

run_one() {
  local module="$1" short="$2" functions="$3" osv="$4"
  go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \
    --module "$module" --extractor pkg/static/extract_paths.go \
    --filter-functions "$functions" --filter-osv "$osv" > "outputs/findings-${short}.json"
  mv outputs/hybrid_evaluation_report.json "outputs/hybrid_evaluation_report-${short}.json"  # rename before the next call
}

run_one "golang.org/x/net"           "x_net"     "CaseFP9_HTMLRenderGuard,CaseFN5_HTMLRenderViaReflection"    "GO-2023-1988"
run_one "golang.org/x/crypto"        "x_crypto"  "CaseFP10_SSHDialGuard,(RealSSHDialer).DialUnreachableHost" "GO-2026-6355"
run_one "golang.org/x/text"          "x_text"    "CaseFP11_NormGuard,init#2\$1"                               "GO-2026-5970"
run_one "google.golang.org/protobuf" "protobuf"  "CaseFP12_ProtoJSONGuard,getProtoJSONFactory\$1"            "GO-2024-2611"

python3 scripts/evaluation.py
```

That's 8 LLM calls total (2 per package), not 6,020+.

## Layout

```
benchmarks/trial_run_repo/
  main.go          Target app: 28 labeled cases (8 reachability, 12 false-positive, 8 false-negative)
  go.mod, go.sum   Direct deps: gin, x/net, x/crypto, x/text, protobuf (all with known CVEs)
pkg/static/extract_paths.go   Static candidate extractor (Go, prints JSON)
pkg/osv/                      OSV types, parser, SemVer range matcher
pkg/vulndb/                   In-memory vulnerability index built from pkg/osv
pkg/analyzer/                 go.mod parser + runs the extractor + cross-references against the index
pkg/llm/                      LLM triage: Provider interface, OpenAI/Gemini/Ollama clients, zero-shot/few-shot prompts + examples
cmd/orchestrator/             CLI: extraction -> version/reachability match -> optional filter -> LLM triage
cmd/test_ingestor, cmd/test_parser   Exercise pkg/vulndb and pkg/osv on their own
data/vulndb/ID/                Vendored vuln.go.dev OSV database
scripts/run_trial.sh           Runs all three trial stages
scripts/evaluation.py          Compares govulncheck against the hybrid pipeline against hand-known ground truth
scripts/hybrid.py              Old standalone LLM triage script; unused, kept for reference
pyproject.toml, uv.lock        Python dependencies for the scripts (managed with uv)
outputs/
  findings.json, hybrid_evaluation_report.json                    Orchestrator output for github.com/gin-gonic/gin
  findings-{x_net,x_crypto,x_text,protobuf}.json                  Filtered per-package findings (see Evaluation)
  hybrid_evaluation_report-{x_net,x_crypto,x_text,protobuf}.json  Real LLM verdicts for FP9-FP12/FN5-FN8
```
