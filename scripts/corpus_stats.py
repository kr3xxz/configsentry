"""Scan one or more corpus folders and write the numbers used in docs/VALIDATION.md.

    python -I scripts/corpus_stats.py corpora/terragoat corpora/kubernetes-goat --out reports/corpus_stats.json

For every folder: files, resources, findings by state, severity and rule, notices by kind, scan
time. With `--findings DIR` the full JSON report of each corpus is written there as well (used to
draw the review sample). The corpora are read as data only; run this from the project root.
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any

from configsentry import Config, scan
from configsentry.output.report import build_report, state_of


def stats_for(folder: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    """Summary numbers and the full report for one corpus."""
    config = Config()
    started = time.perf_counter()
    result = scan(folder, config)
    elapsed = time.perf_counter() - started
    states = Counter(state_of(finding) for finding in result.findings)
    open_findings = [finding for finding in result.findings if state_of(finding) == "open"]
    review = [finding for finding in result.findings if state_of(finding) == "needs_review"]
    summary = {
        "corpus": folder.name,
        "files": result.stats["files"],
        "terraform_files": result.stats["terraform_files"],
        "kubernetes_files": result.stats["kubernetes_files"],
        "resources": result.stats["resources"],
        "scan_seconds": round(elapsed, 2),
        "findings": len(result.findings),
        "open": states.get("open", 0),
        "needs_review": states.get("needs_review", 0),
        "open_by_severity": dict(Counter(finding.severity.value for finding in open_findings)),
        "open_by_rule": dict(sorted(Counter(finding.rule_id for finding in open_findings).items())),
        "needs_review_by_rule": dict(sorted(Counter(finding.rule_id for finding in review).items())),
        "notices_by_kind": dict(sorted(Counter(notice.kind for notice in result.notices).items())),
        "notices": [
            {"kind": notice.kind, "file": notice.file, "line": notice.line, "message": notice.message}
            for notice in result.notices
        ],
        "internet_exposed": sum(1 for risk in result.risks if risk.exposure == "internet"),
        "highest_risk": max((risk.score for risk in result.risks), default=0.0),
    }
    return summary, build_report(result, config, excerpts=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("folders", nargs="+", type=Path)
    parser.add_argument("--out", type=Path, required=True, help="JSON file for the summary numbers")
    parser.add_argument("--findings", type=Path, help="folder for one full JSON report per corpus")
    arguments = parser.parse_args()
    summaries = []
    for folder in arguments.folders:
        if not folder.is_dir():
            print(f"not a folder: {folder}", file=sys.stderr)
            return 2
        summary, report = stats_for(folder)
        summaries.append(summary)
        if arguments.findings is not None:
            arguments.findings.mkdir(parents=True, exist_ok=True)
            target = arguments.findings / f"{folder.name}.json"
            target.write_text(json.dumps(report, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
        severities = ", ".join(f"{name} {count}" for name, count in sorted(summary["open_by_severity"].items()))
        print(
            f"{summary['corpus']}: {summary['files']} files, {summary['resources']} resources, "
            f"{summary['open']} open ({severities}), {summary['needs_review']} need review, "
            f"notices {summary['notices_by_kind']}, {summary['scan_seconds']} s"
        )
    arguments.out.parent.mkdir(parents=True, exist_ok=True)
    arguments.out.write_text(json.dumps(summaries, indent=1, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
