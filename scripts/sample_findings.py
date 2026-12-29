"""Draw a reproducible random sample of open findings from saved corpus reports and print it for review.

    python -I scripts/sample_findings.py reports/corpora_before/terragoat.json \
        reports/corpora_before/kubernetes-goat.json --size 50 --seed 7

Each finding is printed with the source lines around it, so that it can be judged true or false
positive by reading. `--out` also writes the sample as JSON (rule, resource, file, line) so that the
judgement table in docs/VALIDATION.md can be checked against it.
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("reports", nargs="+", type=Path)
    parser.add_argument("--size", type=int, default=50)
    parser.add_argument("--seed", type=int, default=7)
    parser.add_argument("--out", type=Path)
    arguments = parser.parse_args()

    population = []
    for report_file in arguments.reports:
        report = json.loads(report_file.read_text(encoding="utf-8"))
        for finding in report["findings"]:
            if finding["state"] == "open":
                population.append((report_file.stem, finding))
    population.sort(key=lambda item: (item[0], item[1]["fingerprint"]))
    sample = random.Random(arguments.seed).sample(population, min(arguments.size, len(population)))
    sample.sort(key=lambda item: (item[0], item[1]["file"], item[1]["line"], item[1]["rule_id"]))
    print(f"population {len(population)} open findings, sample {len(sample)}, seed {arguments.seed}")
    listed = []
    for number, (corpus, finding) in enumerate(sample, start=1):
        print(f"\n#{number} [{corpus}] {finding['rule_id']} {finding['severity']} {finding['resource']}")
        print(f"   {finding['file']}:{finding['line']}  {finding['message']}")
        if finding["evidence"]:
            print(f"   evidence: {finding['evidence'][:200]}")
        for row in finding.get("excerpt", []):
            marker = ">" if row["hit"] else " "
            print(f"   {marker}{row['line']:4d} {row['text'][:150]}")
        listed.append(
            {
                "number": number,
                "corpus": corpus,
                "rule_id": finding["rule_id"],
                "severity": finding["severity"],
                "resource": finding["resource"],
                "file": finding["file"],
                "line": finding["line"],
                "fingerprint": finding["fingerprint"],
            }
        )
    if arguments.out is not None:
        arguments.out.write_text(json.dumps(listed, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
