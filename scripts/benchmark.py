"""
scripts/benchmark.py - the one script for the benchmark.

Compares govulncheck against the hybrid pipeline (cmd/goreachai: SSA reachability +
version matching + LLM triage) on precision and recall against hand-known ground truth -
not against either tool's own output, and not against the other tool.

    python3 scripts/benchmark.py                 # score govulncheck and the hybrid (default)
    python3 scripts/benchmark.py verify          # check the ground truth by RUNNING every case
    python3 scripts/benchmark.py check-proofs    # constant propagation never proves a reachable case unreachable
    python3 scripts/benchmark.py run --set extended   # run the hybrid pipeline (LLM calls, costs money)

Comparing models and prompt modes. `run` with --provider / --model / --prompt-mode writes one
directory of SARIF per configuration under outputs/runs/, and `compare` scores them side by
side against govulncheck and the ground truth:

    python3 scripts/benchmark.py run --set extended --model gpt-4o,gpt-4o-mini --prompt-mode zero-shot,few-shot
    python3 scripts/benchmark.py run --set extended --model openai:gpt-4o,ollama:llama3 --prompt-mode few-shot
    python3 scripts/benchmark.py run --set extended --prompt-mode few-shot --repeat 3   # run-to-run variance
    python3 scripts/benchmark.py compare                          # every run under outputs/runs/
    python3 scripts/benchmark.py compare --plots outputs/plots    # ...and write the charts (needs matplotlib)
    python3 scripts/benchmark.py compare outputs/runs/a outputs/runs/b
    python3 scripts/benchmark.py evaluate --dir outputs/runs/a    # full report for one run

--model takes a comma-separated list; an entry is either a model name (used with --provider,
default openai) or provider:model. --prompt-mode is a comma-separated list of zero-shot and
few-shot. The run is the cross product of the two. Which provider, model and prompt mode
produced a SARIF is read back from the report itself (runs[].properties), so a directory can
be renamed freely.

Findings that constant propagation proves unreachable (properties.static_proof) never reach
the LLM. They count as the pipeline's own verdict and are reported separately, so a model
comparison is not credited, or blamed, for cases it never saw.

Ground truth lives in benchmarks/cases.json, one entry per case, in three sets:

  tuning    benchmarks/trial_run_repo   FP1-FP12, FN1-FN8. The LLM prompts were refined after
                                        reading the model's reasoning on these, so scores on
                                        them are optimistic.
  heldout   benchmarks/heldout_repo     FP13-FP16, FN9-FN12, written after the prompts were
                                        tuned, using different mechanisms.
  extended  benchmarks/extended_repo    E01-E30, neutral names (no "FP"/"FN" hinting the
                                        answer to the LLM), difficulty-labelled.

Why each case that must be scored separately is its own package: govulncheck reports ONE
call stack per vulnerable symbol, so two callers of the same symbol in one program make
"which case govulncheck is credited with" arbitrary (adding a second html.Render caller to
trial_run_repo changed its verdict on FP9). govulncheck is therefore run once per target
(see targets()), and a case's verdict comes only from the run that owns it.

Only cases whose call targets a symbol a real OSV advisory tracks can be scored. The gin
cases (FP1-FP8, FN1-FN4) call gin.Default()/r.GET(), which gin's only in-range advisory
(GO-2023-1737, Context.FileAttachment) does not cover, so govulncheck has no opinion on them
and they are listed but not scored.

How a SARIF result maps to a case: the function is taken from properties.function_name
(falling back to logicalLocations[].name); the result must be for the advisory the case
tracks (ruleId == osv_id), because one SARIF merges findings for several advisories and
properties.is_true_positive only answers "reachable?" for the advisory it was reported under.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
RUNS_DIR = OUTPUTS_DIR / "runs"
MANIFEST = PROJECT_ROOT / "benchmarks" / "cases.json"

# set name -> (report title, SARIF filename infix). The pipeline writes one SARIF per module:
# outputs/security_report-<infix><short>.sarif
SETS = {
    "tuning": ("TUNING SET (prompts were refined against these - optimistic)", ""),
    "heldout": ("HELD-OUT SET (never used to tune the prompts)", "heldout-"),
    "extended": ("EXTENDED SET (never used to tune the prompts)", "ext-"),
    "generated": ("GENERATED SET (templates: every mechanism x every symbol, as minimal pairs)", "gen-"),
}
UNBIASED = {"heldout", "extended"}
MODULE_SHORT = {
    "golang.org/x/net": "x_net",
    "golang.org/x/crypto": "x_crypto",
    "golang.org/x/text": "x_text",
    "google.golang.org/protobuf": "protobuf",
    "gopkg.in/yaml.v2": "yaml_v2",
    "github.com/buger/jsonparser": "jsonparser",
    "github.com/golang-jwt/jwt/v4": "jwt_v4",
    "github.com/tidwall/gjson": "gjson",
    "github.com/microcosm-cc/bluemonday": "bluemonday",
    "github.com/go-jose/go-jose/v3": "go_jose_v3",
}
CACHE_DIR = OUTPUTS_DIR / ".cache"
JOBS = min(8, os.cpu_count() or 4)


# --------------------------------------------------------------------------- ground truth

def load_cases() -> Dict[str, dict]:
    """label -> case, from benchmarks/cases.json. `function_names` lists every SSA-extracted
    name that can represent the case (the named function plus its closures, matched by a
    "$" suffix), since a case shows up under more than one name depending on which tool
    extracted it; for methods the bare name govulncheck reports is added automatically.
    `symbol`/`osv_id` are None when no tracked advisory covers the call."""
    cases = {}
    for c in json.loads(MANIFEST.read_text(encoding="utf-8")):
        names = list(c["function_names"])
        names += [n.rsplit(".", 1)[-1] for n in c["function_names"] if n.startswith("(")]
        cases[c["label"]] = {**c, "function_names": list(dict.fromkeys(names))}
    return cases


CASES = load_cases()


def labels_in(*sets: str) -> Set[str]:
    return {l for l, c in CASES.items() if c["set"] in sets}


def matches_case(candidate_name: str, case_names: List[str]) -> bool:
    """Whether an SSA-extracted name (possibly with $1, $1$1, ... closure suffixes, or a
    receiver prefix like "(DynamicRouter)." for a method) belongs to this case."""
    for base in case_names:
        if candidate_name == base or candidate_name.startswith(base + "$"):
            return True
    return False


def score(predicted_positive: Set[str], ground_truth: Dict[str, dict], covered: Set[str]) -> Dict[str, float]:
    """Precision/recall over `covered` cases only, where ground_truth[label]["reachable"]
    is the true label and predicted_positive is the set of cases the tool flagged."""
    true_positives = {l for l in covered if ground_truth[l]["reachable"]}
    tp = len(predicted_positive & true_positives)
    fp = len(predicted_positive - true_positives)
    fn = len(true_positives - predicted_positive)
    precision = tp / (tp + fp) if (tp + fp) > 0 else None
    recall = tp / (tp + fn) if (tp + fn) > 0 else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall}


def go_module_name(repo: Path) -> str:
    m = re.search(r"^module\s+(\S+)", (repo / "go.mod").read_text(), re.M)
    return m.group(1)


def targets(sets: Optional[Set[str]] = None) -> List[dict]:
    """The distinct (repo, package) programs the cases live in, with the labels each owns.
    `sets` limits it to the programs of those sets (default: all)."""
    groups: Dict[Tuple[str, str], dict] = {}
    for label, c in CASES.items():
        if sets is not None and c["set"] not in sets:
            continue
        key = (c["target"]["repo"], c["target"]["package"])
        g = groups.setdefault(key, {"repo": PROJECT_ROOT / key[0], "package": key[1], "labels": set()})
        g["labels"].add(label)
    for g in groups.values():
        module = go_module_name(g["repo"])
        rel = g["package"].removeprefix("./").strip("/")
        g["pattern"] = "./..." if g["package"] == "." else g["package"]
        # import path of the package, i.e. what govulncheck reports in a trace frame
        g["import_path"] = module if g["package"] == "." else f"{module}/{rel}"
        g["module"] = module
    return list(groups.values())


# --------------------------------------------------------------------------- govulncheck

def _target_fingerprint(target: dict) -> str:
    """Hash of everything govulncheck's answer for a target depends on locally: the package's
    source, the module files, and the govulncheck binary. The vulnerability database itself is
    not part of it, so pass --refresh when it has been updated."""
    h = hashlib.sha256()
    pkg_dir = target["repo"] / target["package"].removeprefix("./")
    files = sorted(pkg_dir.glob("*.go")) if target["package"] != "." else sorted(target["repo"].glob("*.go"))
    for f in [*files, target["repo"] / "go.mod", target["repo"] / "go.sum"]:
        h.update(f.name.encode() + b"\0" + (f.read_bytes() if f.exists() else b"") + b"\0")
    h.update(target["pattern"].encode())
    binary = shutil.which("govulncheck")
    h.update(str(Path(binary).stat().st_mtime if binary else 0).encode())
    return h.hexdigest()


def _govulncheck_raw(target: dict, refresh: bool) -> dict:
    """What govulncheck said about one target: the advisories it printed and, for each function of
    the target's own package that a finding's trace passes through, which advisories."""
    cache = CACHE_DIR / "govulncheck" / f"{_target_fingerprint(target)}.json"
    if not refresh and cache.exists():
        return json.loads(cache.read_text())
    result = subprocess.run(["govulncheck", "-json", target["pattern"]],
                            cwd=target["repo"], capture_output=True, text=True)
    decoder = json.JSONDecoder()
    text, idx, n = result.stdout, 0, len(result.stdout)
    traced_functions: Dict[str, Set[str]] = {}
    all_osv_ids_seen: Set[str] = set()
    while idx < n:
        while idx < n and text[idx] in " \t\r\n":
            idx += 1
        if idx >= n:
            break
        obj, idx = decoder.raw_decode(text, idx)
        finding = obj.get("finding")
        if not finding:
            continue
        all_osv_ids_seen.add(finding["osv"])
        for frame in finding.get("trace", []):
            if frame.get("package") == target["import_path"] and frame.get("function") != "main":
                traced_functions.setdefault(frame["function"], set()).add(finding["osv"])
    raw = {"osv_ids": sorted(all_osv_ids_seen),
           "traced": {fn: sorted(ids) for fn, ids in traced_functions.items()}}
    cache.parent.mkdir(parents=True, exist_ok=True)
    cache.write_text(json.dumps(raw))
    return raw


def _run_one_govulncheck(target: dict, refresh: bool = False) -> Tuple[Set[str], Set[str]]:
    raw = _govulncheck_raw(target, refresh)
    all_osv_ids_seen = set(raw["osv_ids"])
    traced_functions = {fn: set(ids) for fn, ids in raw["traced"].items()}
    evaluated, flagged = set(), set()
    for label in target["labels"]:
        case = CASES[label]
        if case["osv_id"] is None or case["osv_id"] not in all_osv_ids_seen:
            continue
        evaluated.add(label)
        for fn_name, osv_ids in traced_functions.items():
            if matches_case(fn_name, case["function_names"]) and case["osv_id"] in osv_ids:
                flagged.add(label)
    return evaluated, flagged


def run_govulncheck(sets: Optional[Set[str]] = None, refresh: bool = False) -> Tuple[Set[str], Set[str]]:
    """Runs govulncheck -json on every target (in parallel, and cached per target, see
    _target_fingerprint). Returns (evaluated, flagged):

    `evaluated` is every case whose osv_id appeared anywhere in govulncheck's output for the
    run that owns the case - govulncheck actually assessed that advisory for this program,
    whether or not it traced a call to it. For a case with a tracked symbol, silence is a
    real "doesn't appear to call" verdict, not just an untracked advisory.

    `flagged` is the subset of `evaluated` where some finding's trace reaches the case's own
    function - i.e. govulncheck calls it reachable.
    """
    evaluated, flagged = set(), set()
    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        for ev, fl in pool.map(lambda t: _run_one_govulncheck(t, refresh), targets(sets)):
            evaluated |= ev
            flagged |= fl
    return evaluated, flagged


# --------------------------------------------------------------------------- hybrid (SARIF)

def sarif_files(directory: Path = OUTPUTS_DIR) -> List[Path]:
    return sorted(directory.glob("security_report*.sarif"))


def result_function_names(result: dict) -> List[str]:
    names = []
    fn = result.get("properties", {}).get("function_name")
    if fn:
        names.append(fn)
    for loc in result.get("locations", []):
        for logical in loc.get("logicalLocations", []):
            if logical.get("name"):
                names.append(logical["name"])
    return names


def load_hybrid(paths: List[Path]) -> Tuple[Dict[str, bool], Set[str]]:
    """For each case with at least one matching SARIF result, whether any matching result has
    properties.is_true_positive set. Only cases with a tracked symbol are considered.

    A case with a failed LLM call (see triage_error_cases) is left out unless another of its
    results says reachable: the missing answer could have been the one that flags it.

    Also returns the cases decided by constant propagation alone: every matching result
    carries properties.static_proof, so no LLM saw them."""
    verdicts: Dict[str, bool] = {}
    judged_by_llm: Set[str] = set()
    seen: Set[str] = set()
    for path in paths:
        sarif = json.loads(path.read_text(encoding="utf-8"))
        for run in sarif.get("runs") or []:
            for result in run.get("results") or []:
                props = result.get("properties", {})
                if props.get("triage_error"):  # the LLM call failed: no verdict to score
                    continue
                names = result_function_names(result)
                for label, case in CASES.items():
                    if case["symbol"] is None or result.get("ruleId") != case["osv_id"]:
                        continue
                    if any(matches_case(n, case["function_names"]) for n in names):
                        seen.add(label)
                        verdicts[label] = verdicts.get(label, False) or bool(props.get("is_true_positive"))
                        if not props.get("static_proof"):
                            judged_by_llm.add(label)
    for label in triage_error_cases(paths):
        if not verdicts.get(label):
            verdicts.pop(label, None)
            seen.discard(label)
    return verdicts, seen - judged_by_llm


def run_metadata(paths: List[Path]) -> Dict[str, Optional[str]]:
    """Provider, model and prompt mode the SARIFs were produced with, from runs[].properties
    (falling back to the first result that names a model). None for reports written before
    the model was recorded, or when no finding went to an LLM."""
    meta: Dict[str, Optional[str]] = {"provider": None, "model": None, "prompt_mode": None}
    models = set()
    for path in paths:
        for run in json.loads(path.read_text(encoding="utf-8")).get("runs") or []:
            candidates = [run.get("properties", {})] + [r.get("properties", {}) for r in run.get("results") or []]
            for props in candidates:
                if props.get("llm_model"):
                    models.add((props.get("llm_provider"), props["llm_model"], props.get("prompt_mode")))
                    break
    if len(models) == 1:
        meta["provider"], meta["model"], meta["prompt_mode"] = next(iter(models))
    elif models:
        meta["model"] = "mixed: " + ", ".join(sorted(f"{p}/{m}" for p, m, _ in models))
    return meta


def describe_run(meta: Dict[str, Optional[str]]) -> str:
    if not meta["model"]:
        return "unknown model (report has no llm_model property)"
    who = f"{meta['provider']}/{meta['model']}" if meta["provider"] else meta["model"]
    return f"{who}, {meta['prompt_mode'] or 'unknown prompt mode'}"


def sarif_stem(set_name: str, module: str) -> str:
    return f"security_report-{SETS[set_name][1]}{MODULE_SHORT[module]}"


def sarif_name(set_name: str, module: str, osv: Optional[str] = None) -> str:
    """The report for one (set, module). A module with cases for several advisories (golang.org/x/net
    has html.Render and idna.ToASCII in the generated set) is run once per advisory, because a
    candidate is otherwise paired with every advisory that affects its module and each pair costs an
    LLM call; those reports get the advisory ID in the name."""
    return f"{sarif_stem(set_name, module)}{'-' + osv if osv else ''}.sarif"


def triage_error_cases(paths: List[Path]) -> Set[str]:
    """Cases with a result whose LLM call failed (properties.triage_error)."""
    errored: Set[str] = set()
    for path in paths:
        for run in json.loads(path.read_text(encoding="utf-8")).get("runs") or []:
            for result in run.get("results") or []:
                if not result.get("properties", {}).get("triage_error"):
                    continue
                names = result_function_names(result)
                errored |= {label for label, case in CASES.items()
                            if result.get("ruleId") == case["osv_id"]
                            and any(matches_case(n, case["function_names"]) for n in names)}
    return errored


def has_triage_errors(path: Path) -> bool:
    return any(r.get("properties", {}).get("triage_error")
               for run in json.loads(path.read_text(encoding="utf-8")).get("runs") or []
               for r in run.get("results") or [])


def mark_missing_as_not_flagged(verdicts: Dict[str, bool], sarifs: List[Path]) -> Set[str]:
    """A scorable case whose module WAS run through the pipeline but that has no result at all
    in that SARIF means the pipeline produced no finding for it (the extractor emitted no
    candidate, or it was not statically reachable, and the SARIF generator drops those). To a
    user that is the pipeline saying "not reachable", so it is scored as not flagged - but
    returned so it is listed explicitly."""
    ran = {p.name for p in sarifs}
    errored = triage_error_cases(sarifs)
    missing = set()
    for label, c in CASES.items():
        if c["symbol"] is None or label in verdicts or label in errored:
            continue
        stem = sarif_stem(c["set"], c["module"])
        if any(n == f"{stem}.sarif" or n.startswith(f"{stem}-GO-") for n in ran):
            verdicts[label] = False
            missing.add(label)
    return missing


# --------------------------------------------------------------------------- evaluate

def sets_to_check(covered: Set[str]) -> Set[str]:
    """Which sets govulncheck needs to run on: every set except the generated one (hundreds of
    programs), which is only worth the time when a run actually covers it."""
    sets = {name for name in SETS if name != "generated"}
    if any(CASES[l]["set"] == "generated" for l in covered):
        sets.add("generated")
    return sets


def evaluate_run(directory: Path) -> dict:
    """Everything the scoring needs from one directory of SARIFs."""
    sarifs = sarif_files(directory)
    if not sarifs:
        raise SystemExit(f"No security_report*.sarif found in {directory} - run the pipeline first.")
    verdicts, static_only = load_hybrid(sarifs)
    no_finding = mark_missing_as_not_flagged(verdicts, sarifs)
    return {
        "dir": directory, "sarifs": sarifs, "verdicts": verdicts, "no_finding": no_finding,
        "covered": set(verdicts), "flagged": {l for l, v in verdicts.items() if v},
        "static": static_only, "meta": run_metadata(sarifs),
        "unscored": triage_error_cases(sarifs) - set(verdicts),
    }


def _wrong_somewhere(label: str, gv_flagged: Set[str], gv_covered: Set[str],
                     hy_flagged: Set[str], hy_covered: Set[str]) -> bool:
    truth = CASES[label]["reachable"]
    return ((label in gv_covered and (label in gv_flagged) != truth)
            or (label in hy_covered and (label in hy_flagged) != truth))


def cmd_evaluate(args) -> int:
    directory = Path(args.dir) if args.dir else OUTPUTS_DIR
    run = evaluate_run(directory)
    sarifs, hybrid_hits, no_finding, static_only = run["sarifs"], run["verdicts"], run["no_finding"], run["static"]

    print("=" * 78)
    gv_sets = sets_to_check(run["covered"])
    print(f"Running govulncheck on {len(targets(gv_sets))} targets (one per program, see module docstring; "
          f"cached in {CACHE_DIR.relative_to(PROJECT_ROOT)}, --refresh to redo)...")
    gv_covered, gv_flagged = run_govulncheck(gv_sets, args.refresh)
    print(f"Hybrid run: {describe_run(run['meta'])}  [{directory}]")
    if no_finding:
        print(f"Cases with no pipeline finding at all (scored as 'not flagged'): {sorted(no_finding)}")
    if run["unscored"]:
        print(f"Cases NOT scored because an LLM call failed: {sorted(run['unscored'])}")
    print("Hybrid verdicts read from: " + ", ".join(p.name for p in sarifs))
    print("=" * 78)

    no_symbol = [l for l, c in CASES.items() if c["symbol"] is None]
    print(f"\n{len(no_symbol)} of {len(CASES)} cases call a symbol no OSV advisory in range covers, so "
          f"govulncheck can have no opinion on them regardless of reachability: {', '.join(no_symbol)}.")

    hybrid_covered = set(hybrid_hits)
    print(f"\nCases govulncheck evaluated (its advisory appears in its output at all): {sorted(gv_covered) or 'none'}")
    print(f"  ...of those, traced as reachable: {sorted(gv_flagged) or 'none'}")
    print(f"Cases the hybrid pipeline has an LLM verdict for: {sorted(hybrid_covered) or 'none'}")

    print("\nPer case:")
    print(f"{'Case':6} {'Set':9} {'Truth':12} {'Symbol tracked?':17} {'govulncheck':18} {'Hybrid':20}")
    hidden = 0
    for label, case in CASES.items():
        if case["set"] == "generated" and not _wrong_somewhere(label, gv_flagged, gv_covered, run["flagged"], run["covered"]):
            hidden += label in run["covered"] or label in gv_covered
            continue
        truth = "reachable" if case["reachable"] else "unreachable"
        tracked = "yes" if case["symbol"] else "no"
        gv = "flags reachable" if label in gv_flagged else ("not reachable" if label in gv_covered else "no opinion")
        hv = "no data"
        if label in hybrid_hits:
            hv = "reachable" if hybrid_hits[label] else "unreachable"
            if label in static_only:
                hv += " (static)"
        print(f"{label:6} {case['set']:9} {truth:12} {tracked:17} {gv:18} {hv:20}")

    if hidden:
        print(f"  ({hidden} generated cases where every tool is right are not listed)")
    hybrid_flagged = run["flagged"]
    if static_only:
        wrong_static = sorted(l for l in static_only if CASES[l]["reachable"])
        print(f"\nCleared by constant propagation without the LLM: {sorted(static_only)}")
        print(f"  ...of those, wrongly (the case is reachable): {wrong_static or 'none'}")

    print("\n" + "=" * 78)
    print("SCORES (govulncheck), over the cases it actually evaluated:")
    gs = score(gv_flagged, CASES, gv_covered)
    print(f"  Covered: {len(gv_covered)}/{len(CASES)}  TP={gs['tp']} FP={gs['fp']} FN={gs['fn']}")
    print(f"  Precision: {gs['precision']}")
    print(f"  Recall: {gs['recall']}")

    print("\nSCORES (hybrid pipeline, from SARIF), over the cases it has a verdict for:")
    if not hybrid_covered:
        print("  No cases covered. The SARIF files have no result for any case whose advisory is")
        print("  tracked. Run the pipeline (python3 scripts/benchmark.py run --set <set>) and re-run this.")
    else:
        hs = score(hybrid_flagged, CASES, hybrid_covered)
        print(f"  Covered: {len(hybrid_covered)}/{len(CASES)}  TP={hs['tp']} FP={hs['fp']} FN={hs['fn']}")
        print(f"  Precision: {hs['precision']}")
        print(f"  Recall: {hs['recall']}")

    overlap = gv_covered & hybrid_covered
    print("\n" + "=" * 78)
    print("HEAD TO HEAD, on the cases BOTH tools have an opinion on:")
    if not overlap:
        print("  No shared cases yet, so no like-for-like comparison is possible.")
        return 0

    fmt = lambda v: "n/a" if v is None else f"{v:.2f}"

    def correct(flagged: Set[str], label: str) -> bool:
        return (label in flagged) == CASES[label]["reachable"]

    def report(title: str, subset: Set[str]) -> None:
        print(f"\n  {title} ({len(subset)} cases): {sorted(subset)}")
        if not subset:
            print("    none of these have a verdict from both tools yet")
            return
        gv = score(gv_flagged & subset, CASES, subset)
        hy = score(hybrid_flagged & subset, CASES, subset)
        print(f"  {'':22} {'TP':>3} {'FP':>3} {'FN':>3} {'Precision':>10} {'Recall':>8}")
        print(f"  {'govulncheck':22} {gv['tp']:>3} {gv['fp']:>3} {gv['fn']:>3} {fmt(gv['precision']):>10} {fmt(gv['recall']):>8}")
        print(f"  {'hybrid pipeline':22} {hy['tp']:>3} {hy['fp']:>3} {hy['fn']:>3} {fmt(hy['precision']):>10} {fmt(hy['recall']):>8}")
        # The claim under test: the LLM step removes false positives without adding false
        # negatives. Recall is the number to check first - an LLM filter's risk is clearing
        # calls that really are reachable.
        neg = sum(1 for l in subset if not CASES[l]["reachable"])
        pos = len(subset) - neg
        print(f"  Unreachable cases flagged as reachable: govulncheck {gv['fp']}/{neg}, hybrid {hy['fp']}/{neg}")
        print(f"  Reachable cases found:                  govulncheck {gv['tp']}/{pos}, hybrid {hy['tp']}/{pos}")
        print(f"  False positives removed vs govulncheck: {gv['fp'] - hy['fp']:+d} ({gv['fp']} -> {hy['fp']})")
        print(f"  False negatives vs govulncheck: {hy['fn'] - gv['fn']:+d} ({gv['fn']} -> {hy['fn']}; negative = hybrid misses fewer)")
        missed = sorted(l for l in subset if CASES[l]["reachable"] and l not in hybrid_flagged)
        wrong = sorted(l for l in subset if not CASES[l]["reachable"] and l in hybrid_flagged)
        print(f"  Reachable cases the hybrid missed (false negatives): {missed or 'none'}")
        print(f"  Unreachable cases the hybrid flagged (false positives): {wrong or 'none'}")
        if hy["fn"] > gv["fn"]:
            print("  WARNING: the hybrid pipeline misses more reachable calls than govulncheck.")

    def breakdown(title: str, subset: Set[str]) -> None:
        print(f"\n  {title}, by category (correct verdicts / cases):")
        print(f"  {'category':28} {'n':>3} {'govulncheck':>12} {'hybrid':>8}")
        for field in ("reachable", "difficulty"):
            groups: Dict[str, List[str]] = {}
            for l in sorted(subset):
                truth = "reachable" if CASES[l]["reachable"] else "unreachable"
                key = truth.upper() if field == "reachable" else f"{truth} / {CASES[l]['difficulty']}"
                groups.setdefault(key, []).append(l)
            for key, ls in sorted(groups.items()):
                g = sum(correct(gv_flagged, l) for l in ls)
                h = sum(correct(hybrid_flagged, l) for l in ls)
                print(f"  {key:28} {len(ls):>3} {g:>9}/{len(ls):<2} {h:>5}/{len(ls)}")
        wrong = [l for l in sorted(subset) if not correct(hybrid_flagged, l)]
        if wrong:
            print("\n  Cases the hybrid got wrong:")
            for l in wrong:
                c = CASES[l]
                print(f"    {l:5} truth={'reachable' if c['reachable'] else 'unreachable':11} {c['difficulty']:12} {c['mechanism']}")

    for name, (title, _) in SETS.items():
        report(title, overlap & labels_in(name))
    breakdown("Extended set", overlap & labels_in("extended"))
    report("UNBIASED SET (held-out + extended: never used to tune the prompts) - the headline result",
           overlap & labels_in(*UNBIASED))
    report("ALL SHARED CASES", overlap)
    return 0


# --------------------------------------------------------------------------- compare

def minimal_pairs(subset: Set[str]) -> Dict[str, Dict[str, str]]:
    """pair id -> {"R": label, "U": label} for every minimal pair with both twins in `subset`."""
    pairs: Dict[str, Dict[str, str]] = {}
    for l in subset:
        p = CASES[l].get("pair")
        if p:
            pairs.setdefault(p, {})["R" if CASES[l]["reachable"] else "U"] = l
    return {p: v for p, v in pairs.items() if len(v) == 2}


def pair_outcomes(flagged: Set[str], pairs: Dict[str, Dict[str, str]]) -> Dict[str, int]:
    """How a contender answered the two twins of each pair. The twins are the same program with
    one token changed and opposite truth, so the only right answer is flagged-reachable for R and
    cleared for U. "Flags both" and "clears both" are verdicts that ignore the one token that
    matters: a tool leaning on 'there is a guard' or 'there is a call' lands there."""
    out = {"both right": 0, "flags both": 0, "clears both": 0, "inverted": 0}
    for v in pairs.values():
        r, u = v["R"] in flagged, v["U"] in flagged
        out["both right" if r and not u else "flags both" if r and u else "clears both" if not r and not u else "inverted"] += 1
    return out


def pair_table(contenders, subset: Set[str], width: int) -> None:
    pairs = minimal_pairs(subset)
    if not pairs:
        return
    print(f"\n  MINIMAL PAIRS ({len(pairs)} pairs: the same program with one token changed, one twin reachable and one not)")
    print(f"  {'':{width}} {'both right':>11} {'flags both':>11} {'clears both':>12} {'inverted':>9}")
    for name, flagged, _ in contenders:
        o = pair_outcomes(flagged, pairs)
        print(f"  {name:{width}} {o['both right']:>11} {o['flags both']:>11} {o['clears both']:>12} {o['inverted']:>9}")


def comparison_group(runs: List[dict], gv_covered: Set[str], labels: Set[str]) -> Optional[Tuple[List[dict], Set[str]]]:
    """The runs that cover any case of `labels`, and the cases of `labels` govulncheck and all of
    those runs have a verdict for. None when no run covers the group at all."""
    active = [r for r in runs if r["covered"] & labels]
    if not active:
        return None
    return active, (gv_covered & labels).intersection(*(r["covered"] for r in active))


def cmd_compare(args) -> int:
    """Scores several runs (directories of SARIF) side by side, and against govulncheck, on the
    cases every one of them has a verdict for - otherwise a run that covered more cases would
    look better or worse for that reason alone."""
    if args.dirs:
        dirs = [Path(d) for d in args.dirs]
    else:
        dirs = sorted(d for d in RUNS_DIR.glob("*") if d.is_dir() and sarif_files(d)) if RUNS_DIR.is_dir() else []
    if not dirs:
        raise SystemExit(f"No runs to compare. Produce some with `run --model ... --prompt-mode ...` "
                         f"(they land in {RUNS_DIR}), or pass directories.")

    runs = []
    for i, d in enumerate(dirs, 1):
        r = evaluate_run(d)
        r["id"] = f"R{i}"
        runs.append(r)
    if args.set:
        keep = labels_in(*(UNBIASED if args.set == "unbiased" else {args.set}))
        for r in runs:
            r["covered"] = r["covered"] & keep
        runs = [r for r in runs if r["covered"]]
        if not runs:
            raise SystemExit(f"No run covers any case of the {args.set} set.")
        print(f"Scoring only the {args.set} set.")

    print("=" * 78)
    gv_sets = sets_to_check(set().union(*(r["covered"] for r in runs)))
    print(f"Running govulncheck on {len(targets(gv_sets))} targets (cached, --refresh to redo)...")
    gv_covered, gv_flagged = run_govulncheck(gv_sets, args.refresh)
    print("=" * 78)
    print("\nRuns:")
    for r in runs:
        print(f"  {r['id']:4} {describe_run(r['meta'])}   [{r['dir']}]")
        if r["unscored"]:
            print(f"       not scored because an LLM call failed: {sorted(r['unscored'])}")

    fmt = lambda v: "n/a" if v is None else f"{v:.2f}"

    def run_name(r: dict) -> str:
        return (f"{r['id']} {r['meta']['model'] or r['dir'].name}"
                + (f" ({r['meta']['prompt_mode']})" if r["meta"]["prompt_mode"] else ""))

    def correct(flagged: Set[str], label: str) -> bool:
        return (label in flagged) == CASES[label]["reachable"]

    # Runs do not have to cover the same sets (one may be the extended set, another the generated
    # one). Each group of cases is scored on the runs that cover it, and only on the cases govulncheck
    # and all of those runs have a verdict for, so a run that covered more is not favoured.
    groups = [("UNBIASED SET (held-out + extended) - the headline result", labels_in(*UNBIASED))]
    groups += [(title, labels_in(name)) for name, (title, _) in SETS.items()]

    print("\n" + "=" * 78)
    print("SCORES  (Static = cases cleared by constant propagation alone, no LLM involved;")
    print("         Silent = cases with no candidate function, so no finding: scored 'not flagged')")
    any_scored = False
    printed: Dict[Tuple[frozenset, Tuple[str, ...]], str] = {}
    for title, labels in groups:
        group = comparison_group(runs, gv_covered, labels)
        if group is None:
            continue
        active, shared = group
        any_scored = any_scored or bool(shared)
        signature = (frozenset(shared), tuple(r["id"] for r in active))
        if shared and signature in printed:   # e.g. no held-out runs, so "unbiased" is the extended set
            print(f"\n  {title}: the same {len(shared)} cases and runs as {printed[signature].split(' (')[0]} above")
            continue
        printed[signature] = title
        contenders = [("govulncheck", gv_flagged, set(), set())] + [
            (run_name(r), r["flagged"], r["static"], r["no_finding"]) for r in active]
        width = max(len(c[0]) for c in contenders)
        neg = sum(1 for l in shared if not CASES[l]["reachable"])
        pos = len(shared) - neg
        print(f"\n  {title} ({len(shared)} cases: {pos} reachable, {neg} unreachable)")
        if len(active) < len(runs):
            print(f"  runs covering it: {', '.join(r['id'] for r in active)}")
        if not shared:
            print("    no case has a verdict from govulncheck and every one of those runs")
            continue
        print(f"  {'':{width}} {'TP':>3} {'FP':>3} {'FN':>3} {'Prec':>6} {'Recall':>7} {'Unreach. cleared':>17} {'Static':>7} {'Silent':>7}")
        for name, flagged, static, silent in contenders:
            sc = score(flagged & shared, CASES, shared)
            print(f"  {name:{width}} {sc['tp']:>3} {sc['fp']:>3} {sc['fn']:>3} {fmt(sc['precision']):>6} "
                  f"{fmt(sc['recall']):>7} {f'{neg - sc['fp']}/{neg}':>17} {len(static & shared):>7} {len(silent & shared):>7}")
        pair_table([(n, f, st) for n, f, st, _ in contenders], shared, width)

        wrong = sorted((l for l in shared if any(not correct(f, l) for _, f, _, _ in contenders)),
                       key=lambda l: (len(l), l))
        if not wrong:
            print("    every contender is right on every one of these cases")
            continue
        note = ""
        if len(wrong) > MAX_WRONG_ROWS:
            # too many to read: keep the cases a hybrid run gets wrong (govulncheck is wrong on most
            # of the unreachable ones, which the table above already says)
            only_runs = [l for l in wrong if any(not correct(f, l) for _, f, _, _ in contenders[1:])]
            note = (f" ({len(wrong)} have a wrong contender; showing {min(len(only_runs), MAX_WRONG_ROWS)} of the "
                    f"{len(only_runs)} that a hybrid run gets wrong; with --plots, chart 5 shows them by mechanism)")
            wrong = only_runs[:MAX_WRONG_ROWS]
        print(f"\n  Cases where at least one contender is wrong{note}")
        print("  ok = correct, MISS = reachable but not flagged, FALSE+ = unreachable but flagged; (s) = static proof")
        print(f"  {'Case':5} {'Truth':12} " + " ".join(f"{h:>11}" for h in ['govulncheck'] + [r['id'] for r in active])
              + "  Mechanism")
        for l in wrong:
            cells = []
            for _, flagged, static, _ in contenders:
                cell = "ok" if correct(flagged, l) else ("MISS" if CASES[l]["reachable"] else "FALSE+")
                cells.append(cell + (" (s)" if l in static else ""))
            truth = "reachable" if CASES[l]["reachable"] else "unreachable"
            print(f"  {l:5} {truth:12} " + " ".join(f"{c:>11}" for c in cells) + f"  {CASES[l]['mechanism']}")
        if len(active) > 1:
            disagree = sorted(l for l in shared if len({l in r["flagged"] for r in active}) > 1)
            print(f"\n  Cases the runs disagree on: {disagree[:30] or 'none'}{' ...' if len(disagree) > 30 else ''}")

    if not any_scored:
        print("\nNo set has a case that govulncheck and every run that covers it all have a verdict for.")
    if args.plots:
        print()
        for path in make_plots(Path(args.plots), runs, gv_flagged, gv_covered):
            print(f"wrote {path}")
    return 0 if any_scored else 1


# --------------------------------------------------------------------------- verify

def _function_region(lines: List[str], pattern: Optional[str], occurrence: int) -> Optional[Tuple[int, int]]:
    """1-based (start, end) lines of the occurrence-th function whose header matches `pattern`
    (a top-level func ends at the next line that is exactly "}"). None pattern = whole file."""
    if pattern is None:
        return 1, len(lines)
    seen = 0
    for i, line in enumerate(lines, 1):
        if re.search(pattern, line):
            seen += 1
            if seen == occurrence:
                for j in range(i, len(lines) + 1):
                    if lines[j - 1] == "}":
                        return i, j
    return None


def _covered_blocks(profile: Path, suffix: str) -> List[Tuple[int, int, int]]:
    blocks = []
    for line in profile.read_text().splitlines()[1:]:
        m = re.match(r"(.+):(\d+)\.\d+,(\d+)\.\d+ \d+ (\d+)", line)
        if m and m.group(1).endswith(suffix):
            blocks.append((int(m.group(2)), int(m.group(3)), int(m.group(4))))
    return blocks


def _verify_target(t: dict) -> Tuple[List[str], int, int, int]:
    """Builds and runs one program with coverage and checks each of its cases. Returns the lines
    to print and (checked, failures, skipped), so targets can be verified in parallel."""
    out: List[str] = []
    checked = failures = skipped = 0
    repo = t["repo"]
    build_pkg = "." if t["package"] == "." else t["package"]
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        binary, covdir, prof = tmp / "bin", tmp / "cov", tmp / "prof.txt"
        covdir.mkdir()
        build = subprocess.run(["go", "build", "-cover", "-o", str(binary), build_pkg],
                               cwd=repo, capture_output=True, text=True)
        if build.returncode:
            return [f"{t['import_path']}: build failed: {build.stderr.strip()}"], 0, len(t["labels"]), 0
        run = subprocess.run([str(binary)], cwd=repo, capture_output=True, text=True,
                             env={**os.environ, "GOCOVERDIR": str(covdir)}, timeout=120)
        subprocess.run(["go", "tool", "covdata", "textfmt", "-i", str(covdir), "-o", str(prof)],
                       cwd=repo, capture_output=True, check=True)
        for label in sorted(t["labels"], key=lambda l: (len(l), l)):
            c = CASES[label]
            v = c["verify"]
            if v["method"] == "by-construction":
                skipped += 1
                out.append(f"{label:5} skip  (call is inside a short-circuit condition; "
                           f"expected={'reachable' if c['reachable'] else 'unreachable'}, by construction)")
                continue
            src = repo / v["file"]
            lines = src.read_text().splitlines()
            region = _function_region(lines, v["function"], v["occurrence"])
            call_lines = []
            if region:
                call_lines = [i for i in range(region[0], region[1] + 1) if re.search(v["call"], lines[i - 1])]
            if not call_lines:
                out.append(f"{label:5} FAIL  could not find the vulnerable call in {v['file']} (function={v['function']})")
                failures += 1
                continue
            blocks = _covered_blocks(prof, f"{t['module']}/{v['file']}")
            executed = any(cnt > 0 and a <= ln <= b for ln in call_lines for a, b, cnt in blocks)
            ok = executed == c["reachable"] and run.returncode == 0
            checked += 1
            failures += not ok
            out.append(f"{label:5} {'ok   ' if ok else 'FAIL '} expected={'reachable' if c['reachable'] else 'unreachable':11} "
                       f"executed={executed!s:5} exit={run.returncode}  [{c['mechanism']}]")
            if run.returncode:
                out.append("       " + run.stderr.strip()[:300])
    return out, checked, failures, skipped


def cmd_verify(args) -> int:
    """Builds every program with `go build -cover`, runs it, and checks that the line(s)
    holding each case's vulnerable call executed exactly when the manifest says the case is
    reachable. This is what justifies "ground truth confirmed by running the target" instead
    of "true by construction". A case whose call sits inside a short-circuit condition cannot
    be told apart by line coverage (the condition line runs either way), so those are marked
    method=by-construction in the manifest and reported as skipped, not as passing.

    Programs are verified in parallel; `--set` limits it to one set (the generated set is
    hundreds of programs)."""
    sets = None if args.set in (None, "all") else {args.set}
    failures = checked = skipped = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=JOBS) as pool:
        for lines, c, f, sk in pool.map(_verify_target, targets(sets)):
            if args.quiet and not f:
                pass
            else:
                print("\n".join(lines))
            checked += c
            failures += f
            skipped += sk
    print(f"\n{checked - failures}/{checked} checked cases match their ground truth; {skipped} skipped (by construction)")
    return 1 if failures else 0


# --------------------------------------------------------------------------- check-proofs

def _extract(repo: str, modules: List[str]) -> dict:
    """One extractor run for all of a repo's modules, as cmd/goreachai does it."""
    done = subprocess.run(["go", "run", "pkg/static/extract_paths.go", "--dir", repo, "--modules", ",".join(modules)],
                          cwd=PROJECT_ROOT, capture_output=True, text=True)
    try:
        return json.loads(done.stdout)
    except json.JSONDecodeError:
        return {"error": done.stderr.strip()[-400:]}


def cmd_check_proofs(args) -> int:
    """The soundness check for the static stage (no LLM, free): runs the extractor once per
    repo, over every module its cases use, and checks every candidate that constant propagation proved
    unreachable against the ground truth. A reachable case that is proven unreachable is a bug
    that cannot be caught downstream, because the LLM never sees the finding, so this exits 1 on
    any. It also lists the cases that get no candidate at all (the pipeline is silent on them)."""
    sets = None if args.set in (None, "all") else {args.set}
    pairs = sorted({(c["target"]["repo"], c["module"]) for c in CASES.values()
                    if c["symbol"] and (sets is None or c["set"] in sets)})
    names: Dict[Tuple[str, str], Dict[str, str]] = {}
    for label, c in CASES.items():
        if c["symbol"] and (sets is None or c["set"] in sets):
            for n in c["function_names"]:
                names.setdefault((c["target"]["repo"], c["module"]), {})[n.split("$")[0]] = label
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, JOBS // 2)) as pool:
        by_repo: Dict[str, List[str]] = {}
        for repo, module in pairs:
            by_repo.setdefault(repo, []).append(module)
        results = list(pool.map(lambda rm: _extract(*rm), by_repo.items()))
    proven: Set[str] = set()
    seen: Set[str] = set()
    unsound: List[Tuple[str, str]] = []
    for repo, res in zip(by_repo, results):
        error = res.get("error") or res.get("failed_modules")
        if error:
            print(f"extractor failed on {repo}: {error}")
            return 1
        for cand in res["candidates"] or []:
            label = names.get((repo, cand["target_symbol"]), {}).get(cand["function_name"].split("$")[0])
            if not label:
                continue
            seen.add(label)
            if cand.get("proven_unreachable"):
                proven.add(label)
                if CASES[label]["reachable"]:
                    unsound.append((label, cand.get("unreachable_reason", "")))
    scored = {l for l, c in CASES.items() if c["symbol"] and (sets is None or c["set"] in sets)}
    silent = sorted(scored - seen)
    by_set = {name: len(proven & labels_in(name)) for name in SETS}
    print(f"{len(scored)} cases with a tracked symbol; {len(seen)} have a candidate function, "
          f"{len(silent)} have none (the pipeline is silent on them).")
    print("Proven unreachable by constant propagation: " + ", ".join(f"{n} {k}" for n, k in by_set.items() if k)
          + f"  ({len(proven)} in total)")
    if silent:
        print(f"No candidate (all unreachable?): {silent[:12]}{' ...' if len(silent) > 12 else ''}")
        reachable_silent = [l for l in silent if CASES[l]["reachable"]]
        if reachable_silent:
            print(f"  NOTE: reachable cases with no candidate (the pipeline cannot find them): {reachable_silent}")
    if unsound:
        print("\nUNSOUND: reachable cases proven unreachable:")
        for label, reason in unsound:
            print(f"  {label}: {reason}")
        return 1
    print("Sound: no reachable case is proven unreachable.")
    return 0


# --------------------------------------------------------------------------- run

API_KEYS = {"openai": "OPENAI_API_KEY", "gemini": "GEMINI_API_KEY", "ollama": None}
PROMPT_MODES = ("zero-shot", "few-shot")


def slug(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "-", text).strip("-") or "default"


def run_configs(args) -> List[dict]:
    """The (provider, model, prompt mode, repeat) combinations `run` should execute. Empty
    when none of --provider/--model/--prompt-mode was given: the old single run that writes
    flat into outputs/ with whatever goreachai defaults (and any pass-through flags) say."""
    if not (args.provider or args.model or args.prompt_mode):
        return []
    default_provider = args.provider or "openai"
    models = [m for m in (args.model or "").split(",") if m.strip()] or [""]
    modes = [m.strip() for m in (args.prompt_mode or "few-shot").split(",") if m.strip()]
    for mode in modes:
        if mode not in PROMPT_MODES:
            raise SystemExit(f"--prompt-mode: {mode!r} is not one of {', '.join(PROMPT_MODES)}")
    configs = []
    for entry in models:
        # "provider:model", but only when the prefix is a provider: ollama tags are
        # themselves "name:tag" (llama3:8b).
        head, sep, tail = entry.strip().partition(":")
        provider, model = (head, tail) if sep and head in API_KEYS else (default_provider, entry.strip())
        if provider not in API_KEYS:
            raise SystemExit(f"--provider {provider!r} is not one of {', '.join(API_KEYS)}")
        for mode in modes:
            for rep in range(1, args.repeat + 1):
                tag = f"{provider}-{model or 'default'}-{mode}" + (f"-r{rep}" if args.repeat > 1 else "")
                configs.append({"provider": provider, "model": model, "mode": mode, "tag": slug(tag)})
    return configs


def cmd_run(args) -> int:
    """Runs cmd/goreachai once per (set, module), filtered to just that module's scorable cases
    so only one LLM call per case is made. Without --provider/--model/--prompt-mode it writes
    outputs/security_report-<infix><short>.sarif. With them it runs every combination and
    writes each to its own directory, outputs/runs/<provider>-<model>-<mode>/, which `compare`
    then reads."""
    configs = run_configs(args)
    if not configs:
        configs = [{"provider": None, "model": None, "mode": None, "tag": None}]
        if not args.dry_run and "--provider" not in args.extra and not os.environ.get("OPENAI_API_KEY"):
            raise SystemExit("OPENAI_API_KEY is not set (or pass --provider gemini|ollama).")
    elif not args.dry_run:
        for provider in sorted({c["provider"] for c in configs}):
            key = API_KEYS[provider]
            if key and not os.environ.get(key):
                raise SystemExit(f"{key} is not set (needed for provider {provider}).")

    wanted = list(SETS) if args.set == "all" else [args.set]
    for cfg in configs:
        out_dir = Path("outputs") / "runs" / cfg["tag"] if cfg["tag"] else Path("outputs")
        if cfg["tag"]:
            print(f"\n##### {cfg['provider']} / {cfg['model'] or 'default model'} / {cfg['mode']}  ->  {out_dir}", flush=True)
            if not args.dry_run:
                (PROJECT_ROOT / out_dir).mkdir(parents=True, exist_ok=True)
        for set_name in wanted:
            for module in MODULE_SHORT:
                mine = [c for c in CASES.values() if c["set"] == set_name and c["module"] == module and c["symbol"]]
                by_osv: Dict[str, List[dict]] = {}
                for c in mine:
                    by_osv.setdefault(c["osv_id"], []).append(c)
                for osv, group in sorted(by_osv.items()):
                    repos = {c["target"]["repo"] for c in group}
                    names = [n for c in group for n in c["function_names"]]
                    # closures are reported as <name>$1, <name>$2...; include those variants
                    names += [f"{n}${i}" for n in names if "$" not in n for i in (1, 2)]
                    out = out_dir / sarif_name(set_name, module, osv if len(by_osv) > 1 else None)
                    if args.resume and (PROJECT_ROOT / out).exists() and not has_triage_errors(PROJECT_ROOT / out):
                        print(f"=== [{set_name}] {module}: {out} exists, skipping (--resume)", flush=True)
                        continue
                    cmd = ["go", "run", "./cmd/goreachai", "--repo", f"./{repos.pop()}",
                           "--vulns", "./data/vulndb/ID", "--modules", module,
                           "--extractor", "pkg/static/extract_paths.go",
                           "--filter-functions", ",".join(dict.fromkeys(names)),
                           "--filter-osv", osv,
                           "--output", str(out)]
                    if cfg["tag"]:
                        cmd += ["--provider", cfg["provider"], "--prompt-mode", cfg["mode"]]
                        if cfg["model"]:
                            cmd += ["--model", cfg["model"]]
                    cmd += args.extra
                    print(f"=== [{set_name}] {module} {osv}: {len(group)} cases -> {out}", flush=True)
                    if args.dry_run:
                        print("   ", " ".join(cmd))
                        continue
                    subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)
    if not args.dry_run:
        if any(c["tag"] for c in configs):
            print("\nDone. Compare the runs with: python3 scripts/benchmark.py compare")
        else:
            print("\nDone. Score it with: python3 scripts/benchmark.py")
    return 0


# --------------------------------------------------------------------------- plots

# Palette: the validated categorical order (blue, orange, aqua, ...; first three pass the
# all-pairs colour-blind gates) with the neutral/status tokens. A configuration (model +
# prompt mode) keeps its colour AND its marker shape in every chart, and anything past the
# first three also relies on direct labels, since colour alone no longer separates it.
INK, INK2, MUTED = "#0b0b0b", "#52514e", "#8a8984"
SURFACE, GRID = "#fcfcfb", "#e6e5e1"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300", "#6250d6", "#e34948"]
MARKERS = ["o", "s", "^", "D", "P", "X", "v", "*"]
GOVULNCHECK = "#6f6e69"                 # the baseline is not a configuration: neutral, not a series colour
OK_CELL, MISS_CELL, FALSEPOS_CELL = "#e6e5e1", "#d03b3b", "#ec835a"   # recessive "correct"; status critical / serious
STATIC_FILL, LLM_FILL = "#184f95", "#86b6ef"                          # blue ramp steps 600 / 250: who cleared it
MAX_CONFIGS = len(SERIES)
MAX_HEATMAP_CASES = 60
MAX_WRONG_ROWS = 60


def _pyplot():
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        raise SystemExit("--plots needs matplotlib: run `uv sync` (it is a project dependency) or `pip install matplotlib`.")
    plt.rcParams.update({
        "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
        "text.color": INK, "axes.labelcolor": INK2, "xtick.color": INK2, "ytick.color": INK2,
        "axes.edgecolor": GRID, "font.size": 10, "axes.titlesize": 12,
    })
    return plt


def _head(fig, title: str, subtitle: str) -> None:
    """Title and subtitle at a fixed distance from the top edge, so tall figures do not drift."""
    import textwrap
    h = fig.get_figheight()
    subtitle = "\n".join(textwrap.wrap(subtitle, width=max(40, int(fig.get_figwidth() * 12))))
    fig.text(0.015, 1 - 0.15 / h, title, ha="left", va="top", fontsize=13, fontweight="bold", color=INK)
    fig.text(0.015, 1 - 0.5 / h, subtitle, ha="left", va="top", fontsize=9.5, color=INK2, linespacing=1.4)


def _clean(ax, grid_axis: str = "x") -> None:
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(GRID)
    ax.tick_params(length=0)
    ax.set_axisbelow(True)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.8)


def _save(plt, fig, out_dir: Path, name: str) -> List[Path]:
    paths = []
    for ext in ("png", "svg"):
        path = out_dir / f"{name}.{ext}"
        fig.savefig(path, dpi=200)
        paths.append(path)
    plt.close(fig)
    return paths


def _configs(runs: List[dict]) -> List[dict]:
    """Group runs that share a model and prompt mode (the repeats of one configuration), in the
    order they first appear, and give each its colour and marker."""
    groups: Dict[Tuple[str, str], dict] = {}
    for r in runs:
        m = r["meta"]
        key = (m["model"] or r["dir"].name, m["prompt_mode"] or "")
        g = groups.setdefault(key, {"label": " ".join(p for p in key if p), "runs": []})
        g["runs"].append(r)
    configs = list(groups.values())
    if len(configs) > MAX_CONFIGS:
        print(f"Plots: {len(configs)} configurations, only the first {MAX_CONFIGS} are drawn.")
        configs = configs[:MAX_CONFIGS]
    for i, c in enumerate(configs):
        c["color"], c["marker"] = SERIES[i], MARKERS[i]
    return configs


def plot_precision_recall(plt, out_dir, configs, gv_flagged, subset, scope, tag=""):
    """One dot per run, a ring at each configuration's mean: shows both the gap to govulncheck
    and how much of any gap between configurations is just run-to-run noise."""
    from matplotlib.lines import Line2D
    pts = []   # (recall, precision, color, marker, label)
    g = score(gv_flagged & subset, CASES, subset)
    pts.append((g["recall"], g["precision"], GOVULNCHECK, "o", "govulncheck"))
    for c in configs:
        c["scores"] = [score(r["flagged"] & subset, CASES, subset) for r in c["runs"]]
        for s in c["scores"]:
            pts.append((s["recall"], s["precision"], c["color"], c["marker"], c["label"]))
    xs, ys = [p[0] for p in pts], [p[1] for p in pts]
    fig, ax = plt.subplots(figsize=(7.6, 5.6))
    fig.subplots_adjust(top=0.84, left=0.1, right=0.97, bottom=0.12)
    _clean(ax, "both")
    lo_x, lo_y = max(0.0, min(xs) - 0.1), max(0.0, min(ys) - 0.1)
    ax.set_xlim(lo_x, 1.03)
    ax.set_ylim(lo_y, 1.03)
    ax.set_xlabel("Recall: reachable cases found")
    ax.set_ylabel("Precision: flagged cases that are reachable")

    stacked: Dict[Tuple[float, float, str], int] = {}
    for x, y, color, marker, label in pts:
        stacked[(round(x, 4), round(y, 4), label)] = stacked.get((round(x, 4), round(y, 4), label), 0) + 1
    drawn = set()
    for x, y, color, marker, label in pts:
        k = (round(x, 4), round(y, 4), label)
        if k in drawn:
            continue
        drawn.add(k)
        ax.scatter([x], [y], s=95, color=color, marker=marker, edgecolors=SURFACE, linewidths=2, zorder=3)
        if stacked[k] > 1:   # several runs landed on exactly the same point
            ax.annotate(f"×{stacked[k]}", (x, y), xytext=(8, -12), textcoords="offset points", fontsize=8.5, color=INK2)
    for c in configs:
        if len(c["scores"]) > 1:
            mx = sum(s["recall"] for s in c["scores"]) / len(c["scores"])
            my = sum(s["precision"] for s in c["scores"]) / len(c["scores"])
            ax.scatter([mx], [my], s=330, facecolors="none", edgecolors=c["color"], linewidths=1.6, marker="o", zorder=2)
    ax.annotate("govulncheck", (g["recall"], g["precision"]), xytext=(-8, 10), textcoords="offset points",
                ha="right", fontsize=9.5, color=INK2)
    handles = [Line2D([], [], marker="o", color="none", markerfacecolor=GOVULNCHECK, markeredgecolor=SURFACE,
                      markersize=9, label="govulncheck")]
    handles += [Line2D([], [], marker=c["marker"], color="none", markerfacecolor=c["color"], markeredgecolor=SURFACE,
                       markersize=9, label=f"{c['label']} (n={len(c['runs'])})") for c in configs]
    if any(len(c["runs"]) > 1 for c in configs):
        handles.append(Line2D([], [], marker="o", color="none", markerfacecolor="none", markeredgecolor=INK2,
                              markersize=14, label="mean of a configuration's runs"))
    ax.legend(handles=handles, loc="lower left", frameon=False, fontsize=9, labelcolor=INK2)
    _head(fig, "Precision against recall", f"{scope}. One dot per run; top right is best.")
    return _save(plt, fig, out_dir, "1_precision_recall" + tag)


def plot_case_heatmap(plt, out_dir, configs, gv_flagged, subset, scope):
    """Every case against every contender. Correct cells recede; the two kinds of error carry
    the colour, and a dot marks a verdict made by constant propagation with no LLM involved."""
    from matplotlib.patches import Rectangle
    cols = [("govulncheck", gv_flagged, set(), GOVULNCHECK)]
    for c in configs:
        for i, r in enumerate(c["runs"], 1):
            cols.append((f"{r['id']}", r["flagged"], r["static"], c["color"]))

    def wrong(flagged, l):
        return (l in flagged) != CASES[l]["reachable"]

    def errors(l):
        return sum(wrong(f, l) for _, f, _, _ in cols[1:])

    blocks = []
    for reachable, title in ((True, "Reachable: should be flagged"), (False, "Unreachable: should be cleared")):
        ls = sorted((l for l in subset if CASES[l]["reachable"] == reachable), key=lambda l: (-errors(l), len(l), l))
        blocks.append((title, ls))
    n_rows = sum(len(ls) for _, ls in blocks) + len(blocks)
    fig_h = 2.3 + 0.27 * n_rows
    fig, ax = plt.subplots(figsize=(9.0, fig_h))
    fig.subplots_adjust(top=1 - 1.25 / fig_h, left=0.4, right=0.98, bottom=0.75 / fig_h)
    ax.set_xlim(0, len(cols))
    ax.set_ylim(n_rows, -0.4)
    for s_ in ax.spines.values():
        s_.set_visible(False)
    ax.set_yticks([])
    ax.xaxis.tick_top()
    ax.set_xticks([i + 0.5 for i in range(len(cols))])
    ax.set_xticklabels([c[0] for c in cols], fontsize=8.5)
    ax.tick_params(length=0, pad=2)

    # a coloured band over each configuration's columns, named, so R1..R6 are not anonymous
    bands = [("govulncheck", GOVULNCHECK, 0, 1)]
    col = 1
    for c in configs:
        bands.append((c["label"], c["color"], col, col + len(c["runs"])))
        col += len(c["runs"])
    for label, color, a, b in bands:
        ax.plot([a + 0.04, b - 0.04], [-1.15, -1.15], color=color, linewidth=3, solid_capstyle="butt", clip_on=False)
        if label != "govulncheck":
            ax.text((a + b) / 2, -1.45, label, ha="center", va="bottom", fontsize=8.5, color=INK2, clip_on=False)

    import textwrap
    row = 0
    for title, ls in blocks:
        ax.text(-0.02, row + 0.5, title, transform=ax.get_yaxis_transform(), ha="right", va="center",
                fontsize=9, fontweight="bold", color=INK)
        row += 1
        for l in ls:
            mech = textwrap.shorten(CASES[l]["mechanism"], width=42, placeholder="...")
            ax.text(-0.02, row + 0.5, f"{l}  {mech}", transform=ax.get_yaxis_transform(),
                    ha="right", va="center", fontsize=8.3, color=INK2)
            for j, (_, flagged, static, _) in enumerate(cols):
                bad = wrong(flagged, l)
                color = (MISS_CELL if CASES[l]["reachable"] else FALSEPOS_CELL) if bad else OK_CELL
                ax.add_patch(Rectangle((j + 0.04, row + 0.06), 0.92, 0.88, facecolor=color, edgecolor="none"))
                if bad:
                    ax.text(j + 0.5, row + 0.52, "MISS" if CASES[l]["reachable"] else "FP", ha="center", va="center",
                            fontsize=7.5, fontweight="bold", color="white" if CASES[l]["reachable"] else INK)
                elif l in static:
                    ax.scatter([j + 0.5], [row + 0.5], s=14, color=STATIC_FILL, zorder=3)
            row += 1
    handles = [Rectangle((0, 0), 1, 1, facecolor=OK_CELL, label="correct"),
               Rectangle((0, 0), 1, 1, facecolor=MISS_CELL, label="MISS: reachable, not flagged"),
               Rectangle((0, 0), 1, 1, facecolor=FALSEPOS_CELL, label="FP: unreachable, flagged")]
    from matplotlib.lines import Line2D
    handles.append(Line2D([], [], marker="o", color="none", markerfacecolor=STATIC_FILL, markersize=5,
                          label="cleared by constant propagation, no LLM"))
    fig.legend(handles=handles, loc="lower left", bbox_to_anchor=(0.015, 0.004), ncol=2, frameon=False, fontsize=8.3,
               labelcolor=INK2, columnspacing=1.4)
    _head(fig, "Where each contender is right and wrong", f"{scope}. Sorted by how many runs get the case wrong.")
    return _save(plt, fig, out_dir, "2_case_heatmap")


def plot_verdict_sources(plt, out_dir, configs, gv_flagged, subset, scope, tag=""):
    """For the unreachable cases only: how each contender disposed of them. Separates what the
    free, deterministic stage cleared from what depended on the model."""
    neg = {l for l in subset if not CASES[l]["reachable"]}
    bars = [("govulncheck", {"gv": len(neg - gv_flagged), "fp": len(neg & gv_flagged)})]
    colors_of_label = [GOVULNCHECK]
    for c in configs:
        for r in c["runs"]:
            wrong = neg & r["flagged"]
            cleared = neg - wrong
            static = cleared & r["static"]
            silent = (cleared & r["no_finding"]) - static   # no candidate function: the model was never asked
            bars.append((f"{r['id']}  {c['label']}", {"static": len(static), "llm": len(cleared) - len(static) - len(silent),
                                                      "silent": len(silent), "fp": len(wrong)}))
            colors_of_label.append(c["color"])
    fig_h = 2.3 + 0.42 * len(bars)
    fig, ax = plt.subplots(figsize=(8.4, fig_h))
    fig.subplots_adjust(top=1 - 1.75 / fig_h, left=0.27, right=0.97, bottom=0.12)
    _clean(ax, "x")
    order = [("static", STATIC_FILL, "Cleared by constant propagation (no LLM)", "white"),
             ("llm", LLM_FILL, "Cleared by the LLM", INK),
             ("silent", "#c9c8c3", "No finding reported (not flagged, no LLM call)", INK),
             ("gv", GOVULNCHECK, "Cleared by govulncheck", "white"),
             ("fp", FALSEPOS_CELL, "Wrongly flagged as reachable", INK)]
    for y, (name, parts) in enumerate(bars):
        left = 0
        for key, color, _, text_color in order:
            n = parts.get(key, 0)
            if n:
                ax.barh(y, n, left=left, height=0.62, color=color, edgecolor=SURFACE, linewidth=2)
                ax.text(left + n / 2, y, str(n), ha="center", va="center", fontsize=8.5, color=text_color)
                left += n
    ax.set_yticks(range(len(bars)))
    ax.set_yticklabels([b[0] for b in bars], fontsize=8.8)
    ax.invert_yaxis()
    ax.set_xlim(0, len(neg))
    step = next((t for t in (1, 5, 10, 25, 50) if len(neg) / t <= 10), 100)   # about ten ticks at most
    ax.set_xticks(range(0, len(neg) + 1, step))
    ax.set_xlabel(f"Unreachable cases (out of {len(neg)})")
    from matplotlib.patches import Patch
    used = {k for _, p in bars for k in p if p[k]}
    ax.legend(handles=[Patch(facecolor=c, label=lab) for k, c, lab, _ in order if k in used], frameon=False,
              fontsize=8.5, labelcolor=INK2, loc="lower center", bbox_to_anchor=(0.45, 1.0), ncol=2)
    _head(fig, "How the unreachable cases were cleared", f"{scope}. Dark blue is deterministic and identical for every model.")
    return _save(plt, fig, out_dir, "3_verdict_sources" + tag)


def plot_category_accuracy(plt, out_dir, configs, gv_flagged, subset, scope, tag=""):
    """Share of cases each contender gets right, by kind of case. For a configuration with
    repeats the bar is the mean and the whisker spans its best and worst run."""
    cats: Dict[str, List[str]] = {}
    for l in sorted(subset):
        c = CASES[l]
        cats.setdefault(f"{'reachable' if c['reachable'] else 'unreachable'} / {c['difficulty']}", []).append(l)
    names = sorted(cats)
    entities = [("govulncheck", GOVULNCHECK, [gv_flagged])] + [(c["label"], c["color"], [r["flagged"] for r in c["runs"]])
                                                              for c in configs]

    def rate(flagged, ls):
        return sum((l in flagged) == CASES[l]["reachable"] for l in ls) / len(ls)

    k = len(entities)
    height = 0.8 / k
    fig_h = 1.9 + 0.52 * len(names) * max(1, k * 0.55)
    fig, ax = plt.subplots(figsize=(8.4, fig_h))
    fig.subplots_adjust(top=1 - 1.3 / fig_h, left=0.27, right=0.97, bottom=0.1)
    _clean(ax, "x")
    for i, name in enumerate(names):
        for j, (label, color, flags) in enumerate(entities):
            rs = [rate(f, cats[name]) for f in flags]
            y = i - 0.4 + height * (j + 0.5)
            mean = sum(rs) / len(rs)
            ax.barh(y, mean, height=height * 0.86, color=color, edgecolor=SURFACE, linewidth=1.5)
            if mean == 0:   # a zero-length bar is indistinguishable from a missing one
                ax.text(0.008, y, "0%", ha="left", va="center", fontsize=8.5, color=INK2)
            if len(rs) > 1 and max(rs) != min(rs):
                ax.plot([min(rs), max(rs)], [y, y], color=INK, linewidth=1.3, solid_capstyle="butt", zorder=4)
                for e in (min(rs), max(rs)):
                    ax.plot([e, e], [y - height * 0.22, y + height * 0.22], color=INK, linewidth=1.3, zorder=4)
    ax.set_yticks(range(len(names)))
    ax.set_yticklabels([f"{n}  (n={len(cats[n])})" for n in names], fontsize=8.8)
    ax.invert_yaxis()
    ax.set_xlim(0, 1.0)
    ax.set_xticks([0, 0.25, 0.5, 0.75, 1.0])
    ax.set_xticklabels(["0%", "25%", "50%", "75%", "100%"])
    ax.set_xlabel("Cases judged correctly")
    from matplotlib.patches import Patch
    ax.legend(handles=[Patch(facecolor=c, label=n) for n, c, _ in entities], frameon=False, fontsize=8.5,
              labelcolor=INK2, loc="lower center", bbox_to_anchor=(0.45, 1.0), ncol=min(k, 3))
    sub = f"{scope}. Whisker: best and worst run of a configuration." if any(len(c["runs"]) > 1 for c in configs) else f"{scope}."
    _head(fig, "Accuracy by kind of case", sub)
    return _save(plt, fig, out_dir, "4_category_accuracy" + tag)


def _mix(a: str, b: str, t: float) -> str:
    """Colour t of the way from hex a to hex b."""
    ca = [int(a[i:i + 2], 16) for i in (1, 3, 5)]
    cb = [int(b[i:i + 2], 16) for i in (1, 3, 5)]
    return "#" + "".join(f"{round(x + (y - x) * t):02x}" for x, y in zip(ca, cb))


def plot_family_matrix(plt, out_dir, configs, gv_flagged, subset):
    """For the generated set: per mechanism, how many of its cases each contender gets WRONG,
    separately for the reachable twins and the unreachable twins. A mechanism that is red on only
    one side is one the tool answers the same way whatever the twin says."""
    from matplotlib.patches import Rectangle
    cols = [("govulncheck", gv_flagged)] + [(r["id"], r["flagged"]) for c in configs for r in c["runs"]]
    fams: Dict[str, str] = {}
    for l in sorted(subset):
        fams.setdefault(CASES[l]["family"], CASES[l]["mechanism"].split(":")[0])
    fam_keys = list(fams)
    n_cols = len(cols)
    fig_w = max(10.5, 3.6 + 2 * (0.52 * n_cols + 0.4))
    key = [f"{', '.join(r['id'] for r in c['runs'])}   {c['label']}" for c in configs]
    foot = 0.3 + 0.2 * (len(key) + 1)
    fig_h = 2.1 + 0.3 * len(fam_keys) + foot
    fig = plt.figure(figsize=(fig_w, fig_h))
    left = 3.2 / fig_w
    panel_w = (1 - left - 0.015) / 2 - 0.02
    axes = []
    for k, (title, reachable) in enumerate((("Reachable twins\n(should be flagged)", True),
                                            ("Unreachable twins\n(should be cleared)", False))):
        ax = fig.add_axes([left + k * (panel_w + 0.04), (0.2 + foot) / fig_h, panel_w, 1 - (1.75 / fig_h) - (0.2 + foot) / fig_h])
        ax.set_xlim(0, n_cols)
        ax.set_ylim(len(fam_keys), 0)
        for sp in ax.spines.values():
            sp.set_visible(False)
        ax.set_yticks([])
        ax.xaxis.tick_top()
        ax.set_xticks([i + 0.5 for i in range(n_cols)])
        ax.set_xticklabels([c[0] if c[0] != "govulncheck" else "gv" for c in cols], fontsize=8)
        ax.tick_params(length=0, pad=2)
        ax.set_title(title, fontsize=9, color=INK2, pad=24, loc="left", linespacing=1.3)
        for r_i, fam in enumerate(fam_keys):
            ls = [l for l in subset if CASES[l]["family"] == fam and CASES[l]["reachable"] == reachable]
            for c_i, (_, flagged) in enumerate(cols):
                wrong = sum((l in flagged) != reachable for l in ls)
                share = wrong / len(ls) if ls else 0
                ax.add_patch(Rectangle((c_i + 0.04, r_i + 0.06), 0.92, 0.88,
                                       facecolor=_mix("#e6e5e1", MISS_CELL, share), edgecolor="none"))
                ax.text(c_i + 0.5, r_i + 0.52, f"{wrong}/{len(ls)}", ha="center", va="center", fontsize=7.5,
                        color="white" if share > 0.55 else INK2, fontweight="bold" if wrong else "normal")
        axes.append(ax)
    for r_i, fam in enumerate(fam_keys):
        axes[0].text(-0.03, r_i + 0.5, fams[fam], transform=axes[0].get_yaxis_transform(), ha="right", va="center",
                     fontsize=8.3, color=INK2)
    fig.text(0.015, (foot - 0.15) / fig_h, "Runs", ha="left", va="top", fontsize=8.5, fontweight="bold", color=INK2)
    for k, line in enumerate(["gv   govulncheck"] + key):
        fig.text(0.015, (foot - 0.15 - 0.2 * (k + 1)) / fig_h, line, ha="left", va="top", fontsize=8.5, color=INK2)
    n_sym = len({CASES[l]["symbol"] for l in subset})
    _head(fig, "Generated set: wrong answers by mechanism",
          f"{len(subset)} cases = {len(fam_keys)} mechanisms x {n_sym} symbols x a reachable and an unreachable twin. "
          "Each cell is wrong / cases, darker red meaning more wrong. gv is govulncheck.")
    return _save(plt, fig, out_dir, "5_generated_by_mechanism")


def plot_confusion(plt, out_dir, configs, gv_flagged, subset, scope, tag=""):
    """One 2x2 panel per contender: TP, FN (reachable cases) over FP, TN (unreachable cases),
    as counts. Rows are the truth, columns what the tool said. A case with no finding counts as
    not flagged."""
    from matplotlib.patches import Rectangle
    pos = {l for l in subset if CASES[l]["reachable"]}
    neg = subset - pos
    panels = [("govulncheck", GOVULNCHECK, gv_flagged & subset)]
    for c in configs:
        for r in c["runs"]:
            panels.append((f"{r['id']}  {c['label']}", c["color"], r["flagged"] & subset))
    cols = min(3, len(panels))
    rows = -(-len(panels) // cols)
    fig_w, fig_h = 3.3 * cols + 0.9, 1.9 + 3.0 * rows
    fig, axes = plt.subplots(rows, cols, figsize=(fig_w, fig_h), squeeze=False)
    fig.subplots_adjust(top=1 - 1.3 / fig_h, left=0.09, right=0.98, bottom=0.03, hspace=0.45, wspace=0.12)
    for i, ax in enumerate(axes.flat):
        if i >= len(panels):
            ax.axis("off")
            continue
        name, color, flagged = panels[i]
        tp, fn = len(flagged & pos), len(pos - flagged)
        fp, tn = len(flagged & neg), len(neg - flagged)
        cells = [(0, 0, "TP", tp, OK_CELL, INK), (1, 0, "FN", fn, MISS_CELL if fn else OK_CELL, "white" if fn else INK),
                 (0, 1, "FP", fp, FALSEPOS_CELL if fp else OK_CELL, INK), (1, 1, "TN", tn, OK_CELL, INK)]
        for x, y, lab, n, fill, ink in cells:
            ax.add_patch(Rectangle((x, 1 - y), 1, 1, facecolor=fill, edgecolor=SURFACE, linewidth=3))
            ax.text(x + 0.5, 1 - y + 0.58, str(n), ha="center", va="center", fontsize=17, fontweight="bold", color=ink)
            ax.text(x + 0.5, 1 - y + 0.28, lab, ha="center", va="center", fontsize=9, color=ink)
        ax.set_xlim(0, 2)
        ax.set_ylim(0, 2)
        ax.set_xticks([0.5, 1.5])
        ax.set_xticklabels(["flagged", "not flagged"], fontsize=8.5, color=INK2)
        ax.xaxis.tick_top()
        ax.set_yticks([1.5, 0.5])
        ax.set_yticklabels([f"reachable\n({len(pos)})", f"unreachable\n({len(neg)})"] if i % cols == 0 else ["", ""],
                           fontsize=8.5, color=INK2)
        ax.tick_params(length=0)
        for side in ax.spines.values():
            side.set_visible(False)
        ax.set_title(name, fontsize=9.5, color=INK, loc="left", pad=22)
    _head(fig, "Confusion matrices", f"{scope}. TP = reachable and flagged, FN = reachable but missed, "
                                     f"FP = unreachable but flagged, TN = unreachable and cleared.")
    return _save(plt, fig, out_dir, "6_confusion_matrix" + tag)


def write_summary_csv(path: Path, scored) -> None:
    """One row per contender and scope. `scored` is a list of (scope name, configs, subset, gv_flagged)."""
    rows = [("scope", "cases", "contender", "run", "tp", "fp", "fn", "tn", "precision", "recall",
             "cleared_by_constant_propagation", "silent")]
    for scope, configs, subset, gv_flagged in scored:
        g = score(gv_flagged & subset, CASES, subset)
        rows.append((scope, len(subset), "govulncheck", "", g["tp"], g["fp"], g["fn"], len(subset) - g["tp"] - g["fp"] - g["fn"], g["precision"], g["recall"], 0, 0))
        for c in configs:
            for r in c["runs"]:
                sc = score(r["flagged"] & subset, CASES, subset)
                rows.append((scope, len(subset), c["label"], r["id"], sc["tp"], sc["fp"], sc["fn"], len(subset) - sc["tp"] - sc["fp"] - sc["fn"], sc["precision"],
                             sc["recall"], len(r["static"] & subset), len(r["no_finding"] & subset)))
    path.write_text("\n".join(",".join("" if v is None else str(v) for v in row) for row in rows) + "\n")


def _configs_for(all_configs: List[dict], active: List[dict]) -> List[dict]:
    """The configurations restricted to the runs in `active`, keeping each one's colour and marker
    so a configuration looks the same in every chart even when different runs cover different sets."""
    ids = {id(r) for r in active}
    out = []
    for c in all_configs:
        runs = [r for r in c["runs"] if id(r) in ids]
        if runs:
            out.append({**c, "runs": runs})
    return out


def make_plots(out_dir: Path, runs: List[dict], gv_flagged: Set[str], gv_covered: Set[str]) -> List[Path]:
    """The charts of `compare --plots`, as PNG and SVG, plus summary.csv as the table view.
    Charts 1-4 use the held-out and extended cases (or, when no run covers them, the other
    non-generated cases); charts 1, 3, 4 and 6 are drawn again for the generated set (files ending
    _generated), and chart 5 is the generated set's mechanism matrix. Each is drawn from the runs that cover
    its cases, so runs of different sets can sit in the same directory."""
    plt = _pyplot()
    out_dir.mkdir(parents=True, exist_ok=True)
    all_configs = _configs(runs)
    written: List[Path] = []
    scored = []

    generated_only = not any(r["covered"] - labels_in("generated") for r in runs)
    main = None
    for labels, scope_name in ((labels_in(*UNBIASED), "unbiased"),
                               (labels_in(*(n for n in SETS if n != "generated")), "non-generated")):
        g = comparison_group(runs, gv_covered, labels)
        if g and g[1]:
            main = (scope_name, *g)
            break
    if main:
        scope_name, active, subset = main
        configs = _configs_for(all_configs, active)
        scope = (f"{len(subset)} cases never used to tune the prompts" if scope_name == "unbiased"
                 else f"{len(subset)} shared cases")
        for fn in (plot_precision_recall, plot_confusion, plot_case_heatmap, plot_verdict_sources, plot_category_accuracy):
            if fn is plot_case_heatmap and len(subset) > MAX_HEATMAP_CASES:
                continue   # one row per case stops being readable
            written += fn(plt, out_dir, configs, gv_flagged, subset, scope)
        scored.append((scope_name, configs, subset, gv_flagged))
    else:
        if not generated_only:
            print("Plots: no run covers the held-out, extended or tuning cases, so charts 1-4 are skipped.")

    g = comparison_group(runs, gv_covered, labels_in("generated"))
    if g and g[1]:
        active, generated = g
        configs = _configs_for(all_configs, active)
        scope = f"{len(generated)} generated cases (every mechanism x every symbol, as minimal pairs)"
        for fn in (plot_precision_recall, plot_confusion, plot_verdict_sources, plot_category_accuracy):
            written += fn(plt, out_dir, configs, gv_flagged, generated, scope, tag="_generated")
        written += plot_family_matrix(plt, out_dir, configs, gv_flagged, generated)
        scored.append(("generated", configs, generated, gv_flagged))
    if scored:
        write_summary_csv(out_dir / "summary.csv", scored)
        written.append(out_dir / "summary.csv")
    return written


# --------------------------------------------------------------------------- cli

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")
    ev = sub.add_parser("evaluate", help="score govulncheck and the hybrid against ground truth (default)")
    ev.add_argument("--dir", help="directory of SARIF reports to score (default: outputs/)")
    ev.add_argument("--refresh", action="store_true", help="ignore the cached govulncheck results (use after the vulnerability database changed)")
    cmp_ = sub.add_parser("compare", help="score several runs (models / prompt modes) side by side")
    cmp_.add_argument("dirs", nargs="*", help="run directories (default: every directory under outputs/runs/)")
    cmp_.add_argument("--set", choices=[*SETS, "unbiased"], help="score only this set (unbiased = heldout + extended); "
                      "use it with --plots to get one chart folder per set")
    cmp_.add_argument("--refresh", action="store_true", help="ignore the cached govulncheck results")
    cmp_.add_argument("--plots", metavar="DIR", help="also write four charts (PNG + SVG) and summary.csv to DIR")
    cp = sub.add_parser("check-proofs", help="check that constant propagation never proves a reachable case unreachable (free)")
    cp.add_argument("--set", choices=[*SETS, "all"], default="all")
    vf = sub.add_parser("verify", help="check the ground truth in cases.json by running every case")
    vf.add_argument("--set", choices=[*SETS, "all"], default="all", help="verify only this set (default: all)")
    vf.add_argument("--quiet", action="store_true", help="print only the programs with a failure, and the total")
    run = sub.add_parser("run", help="run the hybrid pipeline (paid LLM calls) to produce SARIF reports")
    run.add_argument("--set", choices=[*SETS, "all"], default="extended")
    run.add_argument("--dry-run", action="store_true", help="print the commands without running them")
    run.add_argument("--provider", help="default provider for --model entries without one: openai, gemini, ollama")
    run.add_argument("--model", help="comma-separated models, each `name` or `provider:name` (default: the provider's default)")
    run.add_argument("--prompt-mode", help="comma-separated: zero-shot, few-shot (default few-shot when any of these flags is used)")
    run.add_argument("--repeat", type=int, default=1, help="run each configuration this many times, to measure run-to-run variance")
    run.add_argument("--resume", action="store_true", help="skip a module whose SARIF already exists in the run directory")
    # anything not recognised after `run` (e.g. --max-llm-calls 50) is passed to goreachai
    args, unknown = parser.parse_known_args(sys.argv[1:] or ["evaluate"])
    args.extra = unknown
    if args.command in (None, "evaluate"):
        args.dir = getattr(args, "dir", None)
    return {"evaluate": cmd_evaluate, "compare": cmd_compare, "verify": cmd_verify,
            "check-proofs": cmd_check_proofs, "run": cmd_run}[args.command or "evaluate"](args)


if __name__ == "__main__":
    sys.exit(main())
