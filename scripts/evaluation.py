"""
scripts/evaluation.py
Compares govulncheck against the hybrid pipeline (cmd/orchestrator + scripts/hybrid.py)
on precision AND recall, against hand-known ground truth - not against either tool's
own output, and not against the other tool.

Both govulncheck and the hybrid pipeline build on the same idea (SSA/call-graph
reachability); the question this script answers is whether the hybrid pipeline's LLM
step reduces false positives (correctly clearing guarded, never-executed calls)
*without* introducing false negatives (incorrectly clearing calls that are genuinely
reachable through reflection, interfaces, stored function values, etc.) relative to
govulncheck's own call-graph analysis.

Ground truth is the FP1-FP12 / FN1-FN4 cases in benchmarks/trial_run_repo/main.go,
hand-built so the true answer is known by construction (see CASES below) - not
hand-authored separately in a ground_truth.json file, and not inferred from either
tool's output.

Important limitation, visible in the numbers this script prints: govulncheck (and the
hybrid pipeline) can only be scored on a case if that case's call actually targets a
symbol a real OSV advisory tracks. github.com/gin-gonic/gin's only advisory in range
for v1.9.0 doesn't cover gin.Default()/r.GET(), so FP1-FP8 and FN1-FN4 (all gin calls)
are invisible to govulncheck - it has no opinion on them, not a correct "unreachable"
verdict - and are excluded from scoring entirely, for both tools.

FP9-FP12 and FN5-FN8 are the cases that are actually checkable: each pair targets the
same real, tracked vulnerable symbol (html.Render, ssh.Dial, norm.NFC.String,
protojson.Unmarshal) - FP9-FP12 behind a guard that never opens (ground truth:
unreachable), FN5-FN8 reaching the same symbol through reflection, an interface, an
init()-populated map or a string-dispatched factory (ground truth: reachable, confirmed
by actually running the target - see benchmarks/trial_run_repo/main.go). I confirmed by
running govulncheck directly that it traces all four FP9-FP12 as "affects the code"
(a real false positive on each) and traces none of FN5-FN8 at all (a real false
negative on each, since the calls do execute).
"""

import json
import re
import subprocess
from pathlib import Path
from typing import Dict, List, Optional, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TRIAL_REPO = PROJECT_ROOT / "benchmarks" / "trial_run_repo"
OUTPUTS_DIR = PROJECT_ROOT / "outputs"

# Hand-known ground truth. `reachable` is whether the guarded call actually executes
# when the program runs normally. `function_names` lists every SSA-extracted name that
# can represent this case (the named function plus its closures, e.g. "$1" suffixes),
# since a case shows up under more than one name depending on which tool extracted it.
# `symbol`/`osv_id` identify the real vulnerable symbol and advisory the case's call
# reaches, when there is one govulncheck tracks; `None` means no OSV advisory covers the
# symbol this case actually calls (gin.Default()/r.GET() are not covered by GO-2023-1737,
# gin's only advisory in range for v1.9.0), so govulncheck has no opinion on the case at
# all - not even silently "unreachable". For a case with an osv_id, govulncheck's
# silence (no finding naming the case's function) *does* mean something: it evaluated
# that advisory and put it in its "doesn't appear to call" bucket.
CASES = {
    "FP1": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP1_DisabledByConstant"]},
    "FP2": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP2_ImpossibleError"]},
    "FP3": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["UnusedMethod", "(MyService).UnusedMethod"]},
    "FP4": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP4_DefensiveDefault"]},
    "FP5": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP5_TestEnvGuard"]},
    "FP6": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP6_ShortCircuitGuard"]},
    "FP7": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP7_EmptySliceLoop"]},
    "FP8": {"reachable": False, "symbol": None, "osv_id": None, "function_names": ["CaseFP8_UnregisteredDefer"]},
    "FP9": {"reachable": False, "symbol": "golang.org/x/net/html.Render", "osv_id": "GO-2023-1988", "function_names": ["CaseFP9_HTMLRenderGuard"]},
    "FP10": {"reachable": False, "symbol": "golang.org/x/crypto/ssh.Dial", "osv_id": "GO-2026-6355", "function_names": ["CaseFP10_SSHDialGuard"]},
    "FP11": {"reachable": False, "symbol": "golang.org/x/text/unicode/norm", "osv_id": "GO-2026-5970", "function_names": ["CaseFP11_NormGuard"]},
    "FP12": {"reachable": False, "symbol": "google.golang.org/protobuf/encoding/protojson.Unmarshal", "osv_id": "GO-2024-2611", "function_names": ["CaseFP12_ProtoJSONGuard"]},
    "FN1": {"reachable": True, "symbol": None, "osv_id": None, "function_names": ["ExecuteVulnerablePath", "(*SecurityHandler).ExecuteVulnerablePath"]},
    "FN2": {"reachable": True, "symbol": None, "osv_id": None, "function_names": ["Run", "(GinService).Run"]},
    "FN3": {"reachable": True, "symbol": None, "osv_id": None, "function_names": ["init"]},
    "FN4": {"reachable": True, "symbol": None, "osv_id": None, "function_names": ["getFactory"]},
    "FN5": {"reachable": True, "symbol": "golang.org/x/net/html.Render", "osv_id": "GO-2023-1988", "function_names": ["CaseFN5_HTMLRenderViaReflection"]},
    "FN6": {"reachable": True, "symbol": "golang.org/x/crypto/ssh.Dial", "osv_id": "GO-2026-6355", "function_names": ["DialUnreachableHost", "(RealSSHDialer).DialUnreachableHost"]},
    # FN7's actual norm.NFC.String call is inside the closure stored by its init(), not
    # in CaseFN7_NormViaInitMap itself (which never names the norm package), so the
    # extractor reports it under the closure's own name - "init#2$1" today, but that
    # numbering depends on how many other init()s and closures precede it in the file.
    "FN7": {"reachable": True, "symbol": "golang.org/x/text/unicode/norm.NFC.String", "osv_id": "GO-2026-5970", "function_names": ["CaseFN7_NormViaInitMap", "init#2$1"]},
    "FN8": {"reachable": True, "symbol": "google.golang.org/protobuf/encoding/protojson.Unmarshal", "osv_id": "GO-2024-2611", "function_names": ["getProtoJSONFactory"]},
}


def matches_case(candidate_name: str, case_names: List[str]) -> bool:
    """Whether an SSA-extracted name (possibly with $1, $1$1, ... closure suffixes, or a
    receiver prefix like "(DynamicRouter)." for a method) belongs to this case."""
    for base in case_names:
        if candidate_name == base or candidate_name.startswith(base + "$"):
            return True
    return False


def run_govulncheck() -> "tuple[Set[str], Set[str]]":
    """Runs govulncheck -json against the benchmark target. Returns (evaluated, flagged):

    `evaluated` is every case label whose osv_id appeared anywhere in govulncheck's
    output at all - meaning govulncheck actually assessed that advisory for this
    target, whether or not it traced a call to it. This is the right "did govulncheck
    have an opinion" check for a case with a tracked symbol: silence here is a real
    "doesn't appear to call" verdict, not just an untracked advisory (see CASES).

    `flagged` is the subset of `evaluated` where some finding's trace actually reaches
    the case's own function - i.e. govulncheck calls it reachable.
    """
    result = subprocess.run(
        ["govulncheck", "-json", "./..."],
        cwd=TRIAL_REPO, capture_output=True, text=True,
    )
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
            if frame.get("package") == "trial_run_repo" and frame.get("function") != "main":
                traced_functions.setdefault(frame["function"], set()).add(finding["osv"])

    evaluated, flagged = set(), set()
    for label, case in CASES.items():
        if case["osv_id"] is None or case["osv_id"] not in all_osv_ids_seen:
            continue
        evaluated.add(label)
        for fn_name, osv_ids in traced_functions.items():
            if matches_case(fn_name, case["function_names"]) and case["osv_id"] in osv_ids:
                flagged.add(label)
    return evaluated, flagged


def load_hybrid_verdicts() -> Dict[str, Optional[bool]]:
    """Reads every outputs/hybrid_evaluation_report*.json (one per module the pipeline
    has been run against so far) and returns, for each case label with at least one
    matching, LLM-reviewed candidate, whether any of them came back is_true_positive.

    Only cases with a tracked `symbol` are considered (see CASES): is_true_positive
    answers "is this a true positive for the specific advisory the orchestrator queued
    it under", which is a meaningful stand-in for "is this guarded call reachable" only
    when that advisory's symbol is the one the case actually calls. For FP1-FP8 and
    FN1-FN4, none of which call gin's one tracked symbol (Context.FileAttachment),
    is_true_positive is trivially false regardless of reachability, so including them
    here would silently score the hybrid pipeline against the wrong question.
    """
    case_verdicts: Dict[str, Optional[bool]] = {}
    for report_path in sorted(OUTPUTS_DIR.glob("hybrid_evaluation_report*.json")):
        report = json.loads(report_path.read_text(encoding="utf-8"))
        for finding in report:
            name = finding["candidate_function"]["function_name"]
            verdict = finding.get("llm_assessment", {}).get("is_true_positive")
            for label, case in CASES.items():
                if case["symbol"] is None:
                    continue
                if matches_case(name, case["function_names"]):
                    case_verdicts[label] = case_verdicts.get(label, False) or bool(verdict)
    return case_verdicts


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


def main():
    print("=" * 78)
    print("Running govulncheck against benchmarks/trial_run_repo...")
    govulncheck_covered, govulncheck_flagged = run_govulncheck()
    hybrid_hits = load_hybrid_verdicts()
    print("=" * 78)

    no_symbol = [l for l, c in CASES.items() if c["symbol"] is None]
    print(f"\n{len(no_symbol)} of {len(CASES)} cases call a symbol no OSV advisory in range "
          f"covers, so govulncheck can have no opinion on them regardless of reachability: "
          f"{', '.join(no_symbol)}.")

    hybrid_covered = set(hybrid_hits)

    print(f"\nCases govulncheck evaluated (its advisory appears in its output at all): "
          f"{sorted(govulncheck_covered) or 'none'}")
    print(f"  ...of those, traced as reachable: {sorted(govulncheck_flagged) or 'none'}")
    print(f"Cases the hybrid pipeline has an LLM verdict for: {sorted(hybrid_covered) or 'none'}")

    print("\nPer case:")
    print(f"{'Case':6} {'Truth':12} {'Symbol tracked?':17} {'govulncheck':18} {'Hybrid':10}")
    for label, case in CASES.items():
        truth = "reachable" if case["reachable"] else "unreachable"
        tracked = "yes" if case["symbol"] else "no"
        if label in govulncheck_flagged:
            gv = "flags reachable"
        elif label in govulncheck_covered:
            gv = "not reachable"
        else:
            gv = "no opinion"
        hv = {True: "reachable", False: "unreachable", None: "no data"}[hybrid_hits.get(label)] if label in hybrid_hits else "no data"
        print(f"{label:6} {truth:12} {tracked:17} {gv:18} {hv:10}")

    hybrid_flagged = {l for l, v in hybrid_hits.items() if v}

    print("\n" + "=" * 78)
    print("SCORES (govulncheck), over the cases it actually evaluated:")
    gv_scores = score(govulncheck_flagged, CASES, govulncheck_covered)
    print(f"  Covered: {len(govulncheck_covered)}/{len(CASES)}  TP={gv_scores['tp']} FP={gv_scores['fp']} FN={gv_scores['fn']}")
    print(f"  Precision: {gv_scores['precision']}")
    print(f"  Recall: {gv_scores['recall']}")

    print("\nSCORES (hybrid pipeline), over the cases it has an LLM verdict for:")
    if not hybrid_covered:
        print("  No cases yet. The current outputs/ only has a run against github.com/gin-gonic/gin,")
        print("  which covers none of FP9-FP12 (different packages). Run the pipeline against the")
        print("  other 4 packages to populate this - e.g.:")
        print("\n    go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \\")
        print("      --module golang.org/x/net/html --extractor pkg/static/extract_paths.go \\")
        print("      > outputs/findings-x_net_html.json")
        print("    cd outputs && uv run ../scripts/hybrid.py findings-x_net_html.json \\")
        print("      && mv hybrid_evaluation_report.json hybrid_evaluation_report-x_net_html.json")
        print("\n  Repeat for golang.org/x/crypto/ssh, golang.org/x/text/unicode/norm and")
        print("  google.golang.org/protobuf/encoding/protojson, then re-run this script.")
    else:
        hy_scores = score(hybrid_flagged, CASES, hybrid_covered)
        print(f"  Covered: {len(hybrid_covered)}/{len(CASES)}  TP={hy_scores['tp']} FP={hy_scores['fp']} FN={hy_scores['fn']}")
        print(f"  Precision: {hy_scores['precision']}")
        print(f"  Recall: {hy_scores['recall']}")

    overlap = govulncheck_covered & hybrid_covered
    if overlap:
        print(f"\nDirectly comparable cases (both tools have an opinion): {sorted(overlap)}")
    else:
        print("\nNo cases are covered by both tools yet, so there is no case where this script "
              "can show the hybrid pipeline and govulncheck disagreeing head to head - only each "
              "tool's own score against ground truth, separately, above.")


if __name__ == "__main__":
    main()
