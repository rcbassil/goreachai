"""
scripts/evaluation.py
Evaluates Trivy against the hybrid tool's own per-candidate reachability verdicts.

This script counts,for every candidate the hybrid tool (scripts/hybrid.py) produced an AI verdict for,
how often Trivy would have flagged something the model determined can't actually be reached.

"""

import json
from pathlib import Path
from typing import Dict, Set

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_TRIVY_FILE = PROJECT_ROOT / "outputs" / "trivy-results.json"
DEFAULT_HYBRID_FILE = PROJECT_ROOT / "outputs" / "hybrid-results.json"


def extract_trivy_flagged_packages(trivy_data: dict) -> Set[str]:
    """Extracts the set of package (module) names Trivy reports as vulnerable.

    Trivy is a signature scan: it flags a package whenever an installed version
    matches a known CVE, regardless of whether the vulnerable code is ever called.
    """
    packages = set()
    for result in trivy_data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []) or []:
            pkg_name = vuln.get("PkgName")
            if pkg_name:
                packages.add(pkg_name)
    return packages


def package_is_flagged(target_symbol: str, trivy_flagged_packages: Set[str]) -> bool:
    """Whether target_symbol (a full package import path, e.g. golang.org/x/net/html)
    falls under a module Trivy flagged (Trivy's PkgName is the module root, e.g.
    golang.org/x/net, not the specific sub-package a candidate actually imports)."""
    return any(
        target_symbol == pkg or target_symbol.startswith(pkg + "/")
        for pkg in trivy_flagged_packages
    )


def main(trivy_file_path: str, hybrid_file_path: str):
    if not Path(hybrid_file_path).exists():
        print(f"{Path(hybrid_file_path).relative_to(PROJECT_ROOT)} does not exist yet.")
        print("Run this first, with a real OPENAI_API_KEY, then re-run this script:")
        print("\n    uv run scripts/hybrid.py")
        return

    trivy_data = json.loads(Path(trivy_file_path).read_text(encoding="utf-8"))
    hybrid_data = json.loads(Path(hybrid_file_path).read_text(encoding="utf-8"))

    trivy_flagged_packages = extract_trivy_flagged_packages(trivy_data)
    candidates = hybrid_data.get("candidates", [])

    print("=" * 78)
    print(f"Trivy-flagged packages: {sorted(trivy_flagged_packages)}")
    print(f"Candidates the hybrid tool evaluated: {len(candidates)}")
    print("=" * 78)

    true_positives, false_positives, skipped_no_ai, skipped_not_flagged = [], [], [], []
    for c in candidates:
        name = c["function_name"]
        target_symbol = c.get("target_symbol", "")
        flagged = package_is_flagged(target_symbol, trivy_flagged_packages)

        if not flagged:
            skipped_not_flagged.append(name)
            continue
        # Trivy implicitly claims every candidate in a flagged package is vulnerable.
        # Whether that claim holds is judged against the hybrid tool's own verdict.
        if c.get("error") or c.get("ai_reachable") is None:
            skipped_no_ai.append(name)
            continue
        if c["ai_reachable"] is True:
            true_positives.append(name)
        else:
            false_positives.append(name)

    scored = len(true_positives) + len(false_positives)
    precision = len(true_positives) / scored if scored > 0 else 0.0

    print(f"\nOf the candidates in Trivy-flagged packages with a usable AI verdict ({scored}):")
    print(f"  Trivy's flag agreed with the AI (candidate is reachable):     {len(true_positives)}")
    print(f"  Trivy's flag disagreed with the AI (candidate is unreachable, "
          f"i.e. a false positive): {len(false_positives)}")
    if false_positives:
        print(f"    -> {', '.join(sorted(false_positives))}")
    print(f"\nTrivy precision (against the hybrid tool's own verdicts): {precision:.4f}")
    print(
        "Trivy's recall against the same reference is 1.0 by construction: it flags "
        "every candidate in a package it knows about, so it never misses one the AI "
        "calls reachable either. Precision is where it loses: every candidate above "
        "that the AI marked unreachable is a false positive Trivy has no way to exclude, "
        "since it never looks past the dependency version."
    )

    if skipped_no_ai:
        print(f"\nExcluded ({len(skipped_no_ai)}) - no usable AI verdict (errored during "
              f"the OpenAI call): {sorted(skipped_no_ai)}")
    if skipped_not_flagged:
        print(f"Excluded ({len(skipped_not_flagged)}) - Trivy does not flag this "
              f"candidate's package: {sorted(skipped_not_flagged)}")


if __name__ == "__main__":
    main(str(DEFAULT_TRIVY_FILE), str(DEFAULT_HYBRID_FILE))
