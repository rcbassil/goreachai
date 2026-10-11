"""
scripts/evaluation.py
Evaluates a naive "flag it on version alone" scanner (Trivy's approach) against the
hybrid pipeline's own LLM verdicts, using the current cmd/orchestrator + hybrid.py
pipeline's own output - outputs/findings.json and outputs/hybrid_evaluation_report.json.

Each entry in findings.json is one (candidate function, OSV advisory) pair. Its
is_vulnerable_range field is exactly what a signature scanner checks: does the
installed version fall in the advisory's affected range, with no regard for whether
the code is ever called. That is the claim being evaluated here as "Trivy's", since a
real Trivy run has no notion of "this specific candidate function" to compare against
one-for-one - only the orchestrator's own version check does, now that it also computes
reachability per candidate. (Trivy and this version check don't always agree on exactly
which IDs apply - see the README - so treat this as an approximation of Trivy, not Trivy
itself.)

The reference for whether that claim holds is the LLM's own is_true_positive verdict in
hybrid_evaluation_report.json, which only exists for entries the orchestrator decided
were worth sending to the model (is_vulnerable_range AND static_reachable). This script
does not independently know which candidates are really exploitable; it measures how
much a version-only flag disagrees with the LLM review, and separately reports how many
version-flagged candidates the extractor excluded before the LLM ever saw them.
"""

import json
from pathlib import Path
from typing import Dict, List, Optional, Tuple

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FINDINGS_FILE = PROJECT_ROOT / "outputs" / "findings.json"
DEFAULT_HYBRID_REPORT_FILE = PROJECT_ROOT / "outputs" / "hybrid_evaluation_report.json"


def finding_key(finding: dict) -> Tuple[str, int, str]:
    """A (function, line, vulnerability ID) key unique enough to match an entry in
    findings.json back to its counterpart in hybrid_evaluation_report.json."""
    cand = finding.get("candidate_function", {})
    return (cand.get("function_name", ""), cand.get("line_number", -1), finding.get("vulnerability_id", ""))


def load_llm_verdicts(hybrid_report: List[dict]) -> Dict[Tuple[str, int, str], Optional[bool]]:
    """Maps each triaged entry's key to the LLM's is_true_positive verdict."""
    return {finding_key(f): f.get("llm_assessment", {}).get("is_true_positive") for f in hybrid_report}


def main(findings_file_path: str, hybrid_report_file_path: str):
    if not Path(findings_file_path).exists():
        print(f"{Path(findings_file_path).relative_to(PROJECT_ROOT)} does not exist yet.")
        print("Generate it first (see README's Standalone OSV vulnerability matcher section), e.g.:\n")
        print("    go run ./cmd/orchestrator --repo ./benchmarks/trial_run_repo --vulns ./data/vulndb/ID \\")
        print("      --module github.com/gin-gonic/gin --extractor pkg/static/extract_paths.go "
              "> outputs/findings.json")
        return
    if not Path(hybrid_report_file_path).exists():
        print(f"{Path(hybrid_report_file_path).relative_to(PROJECT_ROOT)} does not exist yet.")
        print("Run this first, with a real OPENAI_API_KEY, then re-run this script:\n")
        print("    export OPENAI_API_KEY=\"your-openai-api-key\"")
        print("    cd outputs && uv run ../scripts/hybrid.py findings.json")
        return

    findings = json.loads(Path(findings_file_path).read_text(encoding="utf-8"))
    hybrid_report = json.loads(Path(hybrid_report_file_path).read_text(encoding="utf-8"))
    llm_verdicts = load_llm_verdicts(hybrid_report)

    # "Trivy's claim": every (candidate, advisory) pair whose installed version falls in
    # the advisory's affected range, regardless of reachability.
    version_flagged = [f for f in findings if f["is_vulnerable_range"]]

    print("=" * 78)
    print(f"Candidates checked: {len(findings)}")
    print(f"Flagged by version alone (Trivy's claim): {len(version_flagged)}")
    print("=" * 78)

    true_positives, false_positives, errored, excluded_unreachable = [], [], [], []
    for f in version_flagged:
        name = f["candidate_function"]["function_name"]
        vuln_id = f["vulnerability_id"]
        label = f"{name} ({vuln_id})"

        if not f["needs_llm_triage"]:
            # Version was vulnerable, but the extractor itself said this candidate isn't
            # reachable, so the orchestrator never sent it to the LLM at all.
            excluded_unreachable.append(label)
            continue

        verdict = llm_verdicts.get(finding_key(f))
        if verdict is None:
            errored.append(label)
        elif verdict is True:
            true_positives.append(label)
        else:
            false_positives.append(label)

    scored = len(true_positives) + len(false_positives)
    precision = len(true_positives) / scored if scored > 0 else 0.0

    print(f"\nOf the {len(version_flagged)} version-flagged candidates:")
    print(f"  Excluded - extractor already says unreachable, never sent to the LLM: "
          f"{len(excluded_unreachable)}")
    print(f"  Excluded - sent to the LLM but it errored: {len(errored)}")
    print(f"  Reviewed by the LLM: {scored}")
    print(f"    True positive (LLM agrees it's exploitable):  {len(true_positives)}")
    print(f"    False positive (LLM says it can't actually run): {len(false_positives)}")
    if false_positives:
        print(f"      -> {', '.join(sorted(false_positives))}")

    print(f"\nVersion-only precision (against the LLM's own verdicts): {precision:.4f}")
    print(
        "Recall against the same reference is 1.0 by construction over the reviewed set: "
        "flagging on version alone never excludes anything the LLM calls exploitable "
        "either. Precision is where it loses: every reviewed candidate above that the LLM "
        "called unreachable is a false positive a version-only check has no way to exclude."
    )
    if excluded_unreachable:
        print(
            f"\nSeparately, {len(excluded_unreachable)} version-flagged candidates were "
            "already excluded before the LLM ever ran, by the extractor's own reachability "
            "check. Whether those exclusions are themselves correct is a different question "
            "this script doesn't answer (see the README's Known limitations)."
        )


if __name__ == "__main__":
    main(str(DEFAULT_FINDINGS_FILE), str(DEFAULT_HYBRID_REPORT_FILE))
