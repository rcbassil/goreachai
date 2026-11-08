"""
scripts/evaluation2.py
Same evaluation as scripts/evaluation.py (govulncheck vs. the hybrid pipeline, scored
on precision and recall against the hand-known FP/FN ground truth in CASES), but the
hybrid pipeline's verdicts are read from the SARIF report the Go CLI produces
(outputs/security_report*.sarif) instead of from scripts/hybrid.py's
hybrid_evaluation_report*.json files.

Ground truth (CASES), case-name matching, the govulncheck run and the scoring all come
from evaluation.py so the two scripts can't drift apart.

How a SARIF result maps to a case:
  - the function is taken from properties.function_name (falling back to
    locations[].logicalLocations[].name);
  - the result must be for the advisory the case tracks (ruleId == case["osv_id"]),
    because the SARIF merges findings for several advisories, and
    properties.is_true_positive only answers "reachable?" for the advisory it was
    reported under;
  - as in evaluation.py, only cases with a tracked symbol are considered.
"""

import json
from pathlib import Path
from typing import Dict, Optional

from evaluation import CASES, matches_case, run_govulncheck, score

PROJECT_ROOT = Path(__file__).resolve().parent.parent
OUTPUTS_DIR = PROJECT_ROOT / "outputs"


def result_function_names(result: dict) -> list:
    names = []
    fn = result.get("properties", {}).get("function_name")
    if fn:
        names.append(fn)
    for loc in result.get("locations", []):
        for logical in loc.get("logicalLocations", []):
            if logical.get("name"):
                names.append(logical["name"])
    return names


def sarif_files() -> list:
    """security_report.sarif plus any security_report-<module>.sarif (one per module run,
    since the CLI writes a single SARIF per invocation)."""
    return sorted(OUTPUTS_DIR.glob("security_report*.sarif"))


def load_hybrid_verdicts(paths: Optional[list] = None) -> Dict[str, Optional[bool]]:
    """Returns, for each case label with at least one matching SARIF result across all
    given files, whether any matching result has properties.is_true_positive set."""
    case_verdicts: Dict[str, Optional[bool]] = {}
    for path in paths if paths is not None else sarif_files():
        sarif = json.loads(path.read_text(encoding="utf-8"))
        for run in sarif.get("runs", []):
            for result in run.get("results", []):
                verdict = result.get("properties", {}).get("is_true_positive")
                names = result_function_names(result)
                for label, case in CASES.items():
                    if case["symbol"] is None or result.get("ruleId") != case["osv_id"]:
                        continue
                    if any(matches_case(n, case["function_names"]) for n in names):
                        case_verdicts[label] = case_verdicts.get(label, False) or bool(verdict)
    return case_verdicts


def main():
    sarifs = sarif_files()
    if not sarifs:
        raise SystemExit(f"No security_report*.sarif found in {OUTPUTS_DIR} - run the pipeline first.")

    print("=" * 78)
    print("Running govulncheck against benchmarks/trial_run_repo...")
    govulncheck_covered, govulncheck_flagged = run_govulncheck()
    hybrid_hits = load_hybrid_verdicts(sarifs)
    print("Hybrid verdicts read from: " + ", ".join(p.name for p in sarifs))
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
        hv = "no data"
        if label in hybrid_hits:
            hv = "reachable" if hybrid_hits[label] else "unreachable"
        print(f"{label:6} {truth:12} {tracked:17} {gv:18} {hv:10}")

    hybrid_flagged = {l for l, v in hybrid_hits.items() if v}

    print("\n" + "=" * 78)
    print("SCORES (govulncheck), over the cases it actually evaluated:")
    gv_scores = score(govulncheck_flagged, CASES, govulncheck_covered)
    print(f"  Covered: {len(govulncheck_covered)}/{len(CASES)}  TP={gv_scores['tp']} FP={gv_scores['fp']} FN={gv_scores['fn']}")
    print(f"  Precision: {gv_scores['precision']}")
    print(f"  Recall: {gv_scores['recall']}")

    print("\nSCORES (hybrid pipeline, from SARIF), over the cases it has an LLM verdict for:")
    if not hybrid_covered:
        print("  No cases covered. the SARIF files have no result for any case whose")
        print("  advisory is tracked (GO-2023-1988, GO-2026-6355, GO-2026-5970, GO-2024-2611), e.g.")
        print("  because it only contains the gin-gonic/gin run. Re-run the Go CLI against the")
        print("  other modules so their findings appear in the SARIF, then re-run this script.")
    else:
        hy_scores = score(hybrid_flagged, CASES, hybrid_covered)
        print(f"  Covered: {len(hybrid_covered)}/{len(CASES)}  TP={hy_scores['tp']} FP={hy_scores['fp']} FN={hy_scores['fn']}")
        print(f"  Precision: {hy_scores['precision']}")
        print(f"  Recall: {hy_scores['recall']}")

    overlap = govulncheck_covered & hybrid_covered
    print("\n" + "=" * 78)
    print("HEAD TO HEAD, on the cases BOTH tools have an opinion on:")
    if not overlap:
        print("  No shared cases yet, so no like-for-like comparison is possible. Each tool's")
        print("  score above is over a different case set and must not be compared directly.")
        print("  Add SARIF results for FP9-FP12 / FN5-FN8 (see above) to populate this.")
        return

    print(f"  Shared cases ({len(overlap)}): {sorted(overlap)}")
    gv = score(govulncheck_flagged & overlap, CASES, overlap)
    hy = score(hybrid_flagged & overlap, CASES, overlap)
    fmt = lambda v: "n/a" if v is None else f"{v:.2f}"
    print(f"\n  {'':22} {'TP':>3} {'FP':>3} {'FN':>3} {'Precision':>10} {'Recall':>8}")
    print(f"  {'govulncheck':22} {gv['tp']:>3} {gv['fp']:>3} {gv['fn']:>3} {fmt(gv['precision']):>10} {fmt(gv['recall']):>8}")
    print(f"  {'hybrid pipeline':22} {hy['tp']:>3} {hy['fp']:>3} {hy['fn']:>3} {fmt(hy['precision']):>10} {fmt(hy['recall']):>8}")

    # The claim under test: the LLM step removes false positives without adding
    # false negatives. Recall is the number to check first - an LLM filter's risk is
    # clearing calls that really are reachable.
    print(f"\n  False positives removed vs govulncheck: {gv['fp'] - hy['fp']:+d} ({gv['fp']} -> {hy['fp']})")
    print(f"  False negatives introduced vs govulncheck: {hy['fn'] - gv['fn']:+d} ({gv['fn']} -> {hy['fn']})")
    wrongly_cleared = sorted(l for l in overlap if CASES[l]["reachable"] and l not in hybrid_flagged)
    print(f"  Reachable cases the hybrid missed (false negatives): {wrongly_cleared or 'none'}")
    if hy["fn"] > gv["fn"]:
        print("  WARNING: the hybrid pipeline misses more reachable calls than govulncheck.")


if __name__ == "__main__":
    main()
