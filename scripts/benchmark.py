"""
scripts/benchmark.py - the one script for the benchmark.

Compares govulncheck against the hybrid pipeline (cmd/govulnpath: SSA reachability +
version matching + LLM triage) on precision and recall against hand-known ground truth -
not against either tool's own output, and not against the other tool.

    python3 scripts/benchmark.py                 # score govulncheck and the hybrid (default)
    python3 scripts/benchmark.py verify          # check the ground truth by RUNNING every case
    python3 scripts/benchmark.py run --set extended   # run the hybrid pipeline (LLM calls, costs money)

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
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"
MANIFEST = PROJECT_ROOT / "benchmarks" / "cases.json"

# set name -> (report title, SARIF filename infix). The pipeline writes one SARIF per module:
# outputs/security_report-<infix><short>.sarif
SETS = {
    "tuning": ("TUNING SET (prompts were refined against these - optimistic)", ""),
    "heldout": ("HELD-OUT SET (never used to tune the prompts)", "heldout-"),
    "extended": ("EXTENDED SET (never used to tune the prompts)", "ext-"),
}
UNBIASED = {"heldout", "extended"}
MODULE_SHORT = {
    "golang.org/x/net": "x_net",
    "golang.org/x/crypto": "x_crypto",
    "golang.org/x/text": "x_text",
    "google.golang.org/protobuf": "protobuf",
}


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


def targets() -> List[dict]:
    """The distinct (repo, package) programs the cases live in, with the labels each owns."""
    groups: Dict[Tuple[str, str], dict] = {}
    for label, c in CASES.items():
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

def _run_one_govulncheck(target: dict) -> Tuple[Set[str], Set[str]]:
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


def run_govulncheck() -> Tuple[Set[str], Set[str]]:
    """Runs govulncheck -json on every target. Returns (evaluated, flagged):

    `evaluated` is every case whose osv_id appeared anywhere in govulncheck's output for the
    run that owns the case - govulncheck actually assessed that advisory for this program,
    whether or not it traced a call to it. For a case with a tracked symbol, silence is a
    real "doesn't appear to call" verdict, not just an untracked advisory.

    `flagged` is the subset of `evaluated` where some finding's trace reaches the case's own
    function - i.e. govulncheck calls it reachable.
    """
    evaluated, flagged = set(), set()
    for t in targets():
        ev, fl = _run_one_govulncheck(t)
        evaluated |= ev
        flagged |= fl
    return evaluated, flagged


# --------------------------------------------------------------------------- hybrid (SARIF)

def sarif_files() -> List[Path]:
    return sorted(OUTPUTS_DIR.glob("security_report*.sarif"))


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


def load_hybrid_verdicts(paths: List[Path]) -> Dict[str, bool]:
    """For each case with at least one matching SARIF result, whether any matching result has
    properties.is_true_positive set. Only cases with a tracked symbol are considered."""
    verdicts: Dict[str, bool] = {}
    for path in paths:
        sarif = json.loads(path.read_text(encoding="utf-8"))
        for run in sarif.get("runs") or []:
            for result in run.get("results") or []:
                verdict = result.get("properties", {}).get("is_true_positive")
                names = result_function_names(result)
                for label, case in CASES.items():
                    if case["symbol"] is None or result.get("ruleId") != case["osv_id"]:
                        continue
                    if any(matches_case(n, case["function_names"]) for n in names):
                        verdicts[label] = verdicts.get(label, False) or bool(verdict)
    return verdicts


def sarif_name(set_name: str, module: str) -> str:
    return f"security_report-{SETS[set_name][1]}{MODULE_SHORT[module]}.sarif"


def mark_missing_as_not_flagged(verdicts: Dict[str, bool], sarifs: List[Path]) -> Set[str]:
    """A scorable case whose module WAS run through the pipeline but that has no result at all
    in that SARIF means the pipeline produced no finding for it (the extractor emitted no
    candidate, or it was not statically reachable, and the SARIF generator drops those). To a
    user that is the pipeline saying "not reachable", so it is scored as not flagged - but
    returned so it is listed explicitly."""
    ran = {p.name for p in sarifs}
    missing = set()
    for label, c in CASES.items():
        if c["symbol"] is None or label in verdicts:
            continue
        if sarif_name(c["set"], c["module"]) in ran:
            verdicts[label] = False
            missing.add(label)
    return missing


# --------------------------------------------------------------------------- evaluate

def cmd_evaluate(args) -> int:
    sarifs = sarif_files()
    if not sarifs:
        raise SystemExit(f"No security_report*.sarif found in {OUTPUTS_DIR} - run the pipeline first.")

    print("=" * 78)
    print(f"Running govulncheck on {len(targets())} targets (one per program, see module docstring)...")
    gv_covered, gv_flagged = run_govulncheck()
    hybrid_hits = load_hybrid_verdicts(sarifs)
    no_finding = mark_missing_as_not_flagged(hybrid_hits, sarifs)
    if no_finding:
        print(f"Cases with no pipeline finding at all (scored as 'not flagged'): {sorted(no_finding)}")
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
    print(f"{'Case':6} {'Set':9} {'Truth':12} {'Symbol tracked?':17} {'govulncheck':18} {'Hybrid':10}")
    for label, case in CASES.items():
        truth = "reachable" if case["reachable"] else "unreachable"
        tracked = "yes" if case["symbol"] else "no"
        gv = "flags reachable" if label in gv_flagged else ("not reachable" if label in gv_covered else "no opinion")
        hv = "no data"
        if label in hybrid_hits:
            hv = "reachable" if hybrid_hits[label] else "unreachable"
        print(f"{label:6} {case['set']:9} {truth:12} {tracked:17} {gv:18} {hv:10}")

    hybrid_flagged = {l for l, v in hybrid_hits.items() if v}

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


def cmd_verify(args) -> int:
    """Builds every program with `go build -cover`, runs it, and checks that the line(s)
    holding each case's vulnerable call executed exactly when the manifest says the case is
    reachable. This is what justifies "ground truth confirmed by running the target" instead
    of "true by construction". A case whose call sits inside a short-circuit condition cannot
    be told apart by line coverage (the condition line runs either way), so those are marked
    method=by-construction in the manifest and reported as skipped, not as passing."""
    failures = checked = skipped = 0
    for t in targets():
        repo = t["repo"]
        build_pkg = "." if t["package"] == "." else t["package"]
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            binary, covdir, prof = tmp / "bin", tmp / "cov", tmp / "prof.txt"
            covdir.mkdir()
            build = subprocess.run(["go", "build", "-cover", "-o", str(binary), build_pkg],
                                   cwd=repo, capture_output=True, text=True)
            if build.returncode:
                print(f"{t['import_path']}: build failed: {build.stderr.strip()}")
                failures += len(t["labels"])
                continue
            run = subprocess.run([str(binary)], cwd=repo, capture_output=True, text=True,
                                 env={**os.environ, "GOCOVERDIR": str(covdir)}, timeout=120)
            subprocess.run(["go", "tool", "covdata", "textfmt", "-i", str(covdir), "-o", str(prof)],
                           cwd=repo, capture_output=True, check=True)
            for label in sorted(t["labels"], key=lambda l: (len(l), l)):
                c = CASES[label]
                v = c["verify"]
                if v["method"] == "by-construction":
                    skipped += 1
                    print(f"{label:5} skip  (call is inside a short-circuit condition; "
                          f"expected={'reachable' if c['reachable'] else 'unreachable'}, by construction)")
                    continue
                src = repo / v["file"]
                lines = src.read_text().splitlines()
                region = _function_region(lines, v["function"], v["occurrence"])
                call_lines = []
                if region:
                    call_lines = [i for i in range(region[0], region[1] + 1) if re.search(v["call"], lines[i - 1])]
                if not call_lines:
                    print(f"{label:5} FAIL  could not find the vulnerable call in {v['file']} (function={v['function']})")
                    failures += 1
                    continue
                blocks = _covered_blocks(prof, f"{t['module']}/{v['file']}")
                executed = any(cnt > 0 and a <= ln <= b for ln in call_lines for a, b, cnt in blocks)
                ok = executed == c["reachable"] and run.returncode == 0
                checked += 1
                failures += not ok
                print(f"{label:5} {'ok   ' if ok else 'FAIL '} expected={'reachable' if c['reachable'] else 'unreachable':11} "
                      f"executed={executed!s:5} exit={run.returncode}  [{c['mechanism']}]")
                if run.returncode:
                    print("      ", run.stderr.strip()[:300])
    print(f"\n{checked - failures}/{checked} checked cases match their ground truth; {skipped} skipped (by construction)")
    return 1 if failures else 0


# --------------------------------------------------------------------------- run

def cmd_run(args) -> int:
    """Runs cmd/govulnpath once per (set, module), filtered to just that module's scorable cases
    so only one LLM call per case is made. Writes outputs/security_report-<infix><short>.sarif."""
    if not args.dry_run and "--provider" not in args.extra and not os.environ.get("OPENAI_API_KEY"):
        raise SystemExit("OPENAI_API_KEY is not set (or pass --provider gemini|ollama).")
    wanted = list(SETS) if args.set == "all" else [args.set]
    for set_name in wanted:
        for module in MODULE_SHORT:
            mine = [c for c in CASES.values() if c["set"] == set_name and c["module"] == module and c["symbol"]]
            if not mine:
                continue
            repos = {c["target"]["repo"] for c in mine}
            names = [n for c in mine for n in c["function_names"]]
            # closures are reported as <name>$1, <name>$2...; include those variants
            names += [f"{n}${i}" for n in names if "$" not in n for i in (1, 2)]
            out = f"outputs/{sarif_name(set_name, module)}"
            cmd = ["go", "run", "./cmd/govulnpath", "--repo", f"./{repos.pop()}",
                   "--vulns", "./data/vulndb/ID", "--module", module,
                   "--extractor", "pkg/static/extract_paths.go",
                   "--filter-functions", ",".join(dict.fromkeys(names)),
                   "--filter-osv", ",".join(sorted({c["osv_id"] for c in mine})),
                   "--output", out, *args.extra]
            print(f"=== [{set_name}] {module}: {len(mine)} cases -> {out}", flush=True)
            if args.dry_run:
                print("   ", " ".join(cmd))
                continue
            subprocess.run(cmd, cwd=PROJECT_ROOT, check=True)
    if not args.dry_run:
        print("\nDone. Score it with: python3 scripts/benchmark.py")
    return 0


# --------------------------------------------------------------------------- cli

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[1], formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("evaluate", help="score govulncheck and the hybrid against ground truth (default)")
    sub.add_parser("verify", help="check the ground truth in cases.json by running every case")
    run = sub.add_parser("run", help="run the hybrid pipeline (paid LLM calls) to produce SARIF reports")
    run.add_argument("--set", choices=[*SETS, "all"], default="extended")
    run.add_argument("--dry-run", action="store_true", help="print the commands without running them")
    # anything not recognised after `run` (e.g. --prompt-mode zero-shot) is passed to govulnpath
    args, unknown = parser.parse_known_args(sys.argv[1:] or ["evaluate"])
    args.extra = unknown
    return {"evaluate": cmd_evaluate, "verify": cmd_verify, "run": cmd_run}[args.command or "evaluate"](args)


if __name__ == "__main__":
    sys.exit(main())
