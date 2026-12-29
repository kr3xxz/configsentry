"""Compare ConfigSentry findings with Checkov's failed checks, per resource (Phase 7, developer tool).

    python -I scripts/compare_checkov.py terraform reports/corpora_after/terragoat.json reports/checkov/terragoat.json \
        --prefix terraform/aws/

The mapping below pairs checks by what they are about. It was written by reading both tools' output
on the corpora; no rule logic or text of Checkov is used. Resources are compared by address.
"""

from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path

# ConfigSentry rule -> Checkov check ids that look at the same thing (my reading of what each covers).
TERRAFORM = {
    "CS-AWS-003": ["CKV2_AWS_6"],
    "CS-AWS-004": ["CKV_AWS_145", "CKV_AWS_19"],
    "CS-AWS-005": ["CKV_AWS_21"],
    "CS-AWS-006": ["CKV_AWS_18"],
    "CS-AWS-010": ["CKV_AWS_24"],
    "CS-AWS-020": ["CKV_AWS_17"],
    "CS-AWS-021": ["CKV_AWS_16", "CKV_AWS_96"],
    "CS-AWS-022": ["CKV_AWS_133"],
    "CS-AWS-023": ["CKV_AWS_139", "CKV_AWS_293"],
    "CS-AWS-030": ["CKV_AWS_3"],
    "CS-AWS-032": ["CKV_AWS_79"],
    "CS-AWS-034": ["CKV_AWS_8"],
    "CS-AWS-046": [
        "CKV_AWS_355",
        "CKV_AWS_356",
        "CKV_AWS_290",
        "CKV_AWS_289",
        "CKV_AWS_288",
        "CKV_AWS_287",
        "CKV_AWS_286",
        "CKV_AWS_111",
        "CKV_AWS_109",
    ],
    "CS-AWS-060": ["CKV_AWS_7"],
    "CS-AWS-070": ["CKV_AWS_38"],
    "CS-AWS-071": ["CKV_AWS_58"],
    "CS-AWS-072": ["CKV_AWS_37"],
    "CS-AWS-093": ["CKV_AWS_376"],
    "CS-AWS-110": ["CKV_AWS_51"],
    "CS-AWS-111": ["CKV_AWS_163"],
    "CS-AWS-120": ["CKV_AWS_5"],
    "CS-AWS-121": ["CKV_AWS_283"],
    "CS-AWS-126": ["CKV_AWS_44"],
    "CS-AWS-127": ["CKV2_AWS_11"],
    "CS-AWS-129": ["CKV_AWS_130"],
    "CS-SEC-001+002": ["CKV_AWS_46", "CKV_AWS_41", "CKV_AWS_45", "CKV_SECRET_2"],
}
KUBERNETES = {
    "CS-K8S-001": ["CKV_K8S_16"],
    "CS-K8S-002": ["CKV_K8S_20"],
    "CS-K8S-003+004": ["CKV_K8S_23", "CKV_K8S_40"],
    "CS-K8S-006": ["CKV_K8S_28", "CKV_K8S_37"],
    "CS-K8S-007": ["CKV_K8S_19"],
    "CS-K8S-008": ["CKV_K8S_17"],
    "CS-K8S-009": ["CKV_K8S_18"],
    "CS-K8S-011": ["CKV_K8S_27"],
    "CS-K8S-013": ["CKV_K8S_22"],
    "CS-K8S-014": ["CKV_K8S_31"],
    "CS-K8S-015": ["CKV_K8S_11", "CKV_K8S_13"],
    "CS-K8S-017": ["CKV_K8S_14"],
    "CS-K8S-018": ["CKV_K8S_43"],
    "CS-K8S-021": ["CKV_K8S_38"],
    "CS-K8S-022": ["CKV_K8S_21"],
    "CS-K8S-025": ["CKV_K8S_49"],
    "CS-K8S-030": ["CKV_K8S_8"],
    "CS-K8S-031": ["CKV_K8S_9"],
    "CS-K8S-035": ["CKV_SECRET_6"],
    "CS-K8S-005": ["CKV_K8S_25"],
}


def _kubernetes_address(resource: str) -> str:
    """Checkov writes `Deployment.namespace.name`; ConfigSentry `Deployment/namespace/name`."""
    parts = resource.split(".", 2)
    return "/".join(parts) if len(parts) == 3 else resource


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("kind", choices=["terraform", "kubernetes"])
    parser.add_argument("configsentry", type=Path)
    parser.add_argument("checkov", type=Path)
    parser.add_argument("--prefix", default="", help="only files below this folder")
    parser.add_argument("--out", type=Path)
    arguments = parser.parse_args()
    mapping = TERRAFORM if arguments.kind == "terraform" else KUBERNETES

    ours: dict[str, set[str]] = defaultdict(set)
    ours_by_file: dict[str, set[str]] = defaultdict(set)
    report = json.loads(arguments.configsentry.read_text(encoding="utf-8"))
    for finding in report["findings"]:
        if finding["state"] == "open" and finding["file"].startswith(arguments.prefix):
            resource = finding["resource"]
            if arguments.kind == "terraform" and resource.startswith("data."):
                resource = resource[len("data.") :]
            ours[finding["rule_id"]].add(resource)
            ours_by_file[finding["rule_id"]].add(finding["file"])

    theirs: dict[str, set[str]] = defaultdict(set)
    names: dict[str, str] = {}
    data = json.loads(arguments.checkov.read_text(encoding="utf-8", errors="replace"))
    for run in data if isinstance(data, list) else [data]:
        for check in run.get("results", {}).get("failed_checks", []):
            path = check.get("file_path", "").replace(chr(92), "/").lstrip("/")
            if not path.startswith(arguments.prefix):
                continue
            resource = check.get("resource", "")
            if run.get("check_type") == "secrets":
                resource = path  # the secrets scan reports per file, not per resource
            elif arguments.kind == "kubernetes":
                resource = _kubernetes_address(resource)
            theirs[check["check_id"]].add(resource)
            names[check["check_id"]] = check.get("check_name", "")

    rows = []
    mapped_ours: set[str] = set()
    mapped_theirs: set[str] = set()
    for label, check_ids in mapping.items():
        rule_ids = label.replace("CS-K8S-003+004", "CS-K8S-003,CS-K8S-004").replace(
            "CS-SEC-001+002", "CS-SEC-001,CS-SEC-002"
        )
        rule_ids = rule_ids.split(",")
        mapped_ours.update(rule_ids)
        mapped_theirs.update(check_ids)
        per_file = all(check.startswith("CKV_SECRET") for check in check_ids)
        source = ours_by_file if per_file else ours
        mine = set().union(*(source.get(rule, set()) for rule in rule_ids))
        other = set().union(*(theirs.get(check, set()) for check in check_ids))
        present = [check for check in check_ids if check in theirs]
        rows.append(
            {
                "configsentry": label,
                "checkov": present or check_ids,
                "both": len(mine & other),
                "configsentry_only": sorted(mine - other),
                "checkov_only": sorted(other - mine),
            }
        )
        shown = ",".join(present or check_ids)[:44]
        counts = f"both={len(mine & other):3d} cs_only={len(mine - other):3d} ckv_only={len(other - mine):3d}"
        print(f"{label:16s} {shown:44s} {counts}")
        for name in sorted(mine - other)[:6]:
            print(f"      configsentry only: {name}")
        for name in sorted(other - mine)[:6]:
            print(f"      checkov only:      {name}")
    unmapped_ours = {rule: len(resources) for rule, resources in sorted(ours.items()) if rule not in mapped_ours}
    unmapped_theirs = {
        check: len(resources) for check, resources in sorted(theirs.items()) if check not in mapped_theirs
    }
    print("\nConfigSentry rules without a mapped Checkov check:", unmapped_ours)
    print(
        "Checkov checks without a mapped ConfigSentry rule:",
        len(unmapped_theirs),
        "ids,",
        sum(unmapped_theirs.values()),
        "resource results",
    )
    if arguments.out is not None:
        arguments.out.write_text(
            json.dumps(
                {"rows": rows, "configsentry_unmapped": unmapped_ours, "checkov_unmapped": unmapped_theirs}, indent=1
            )
            + "\n",
            encoding="utf-8",
            newline="\n",
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
