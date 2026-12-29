# ConfigSentry

ConfigSentry reads Terraform (`.tf`, AWS provider) and Kubernetes manifests and reports
misconfigurations: what is wrong, in which file and line, why it matters, and how to fix it. It also
works out which resources are reachable from the internet and ranks every resource by risk.

It is a static analyser of files and nothing else:

- no cloud account, API key or token; it never calls AWS or a cluster;
- no network at scan time; it never runs `terraform`, `kubectl` or `helm`;
- nothing in the scanned files is executed.

![The HTML report for examples/demo, dark theme](docs/img/report.png)

## Quick start

Requirements: Python 3.11 or newer. Developed and tested with Python 3.12.10 on Windows 11; other
Python versions, Linux and macOS are **NOT VERIFIED**.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip install --no-deps -e .
.venv\Scripts\configsentry.exe scan examples\demo
```

`examples/demo` is a small, deliberately insecure stack. The command prints (real output, middle
part left out):

<!-- sample-output -->
```
ConfigSentry 0.1.0 - D:/DOWNLOAD/New folder/configsentry/examples/demo
2 files, 4 resources, 97 rules, 0.152 s

CRITICAL (1)
+----------------------------------------------------------------------------------------------------------------------+
| Rule       | Resource            | Location    | Finding                                                             |
|------------+---------------------+-------------+---------------------------------------------------------------------|
| CS-K8S-001 | Deployment/shop/web | web.yaml:18 | container 'web' in Deployment/shop/web runs privileged              |
|            |                     |             | Fix: Remove privileged mode. If the workload needs one specific     |
|            |                     |             | kernel feature, grant only that capability; if it needs a device,   |
|            |                     |             | use a device plugin instead of privileged mode.                     |
+----------------------------------------------------------------------------------------------------------------------+

HIGH (2)
+----------------------------------------------------------------------------------------------------------------------+
| Rule       | Resource               | Location   | Finding                                                           |
|------------+------------------------+------------+-------------------------------------------------------------------|
| CS-AWS-010 | aws_security_group.web | main.tf:10 | aws_security_group.web allows SSH (TCP 22) from 0.0.0.0/0         |
|            |                        |            | Fix: Restrict the source to known address ranges or to a bastion  |
|            |                        |            | security group, or remove the rule and use AWS Systems Manager    |
|            |                        |            | Session Manager instead of direct SSH.                            |
|------------+------------------------+------------+-------------------------------------------------------------------|
| CS-AWS-033 | aws_instance.web       | main.tf:17 | aws_instance.web is reachable from the internet:                  |
|            |                        |            | associate_public_ip_address = true, and aws_security_group.web    |
|            |                        |            | allows 0.0.0.0/0 on tcp 22                                        |
|            |                        |            | Fix: Put the instance in a private subnet behind a load balancer, |
|            |                        |            | or restrict the security group to the sources that need it. If    |
|            |                        |            | the instance must be public, open only the one port that serves   |
|            |                        |            | users and keep administration ports closed.                       |
+----------------------------------------------------------------------------------------------------------------------+
...
Highest-risk resources
+----------------------------------------------------------------------------------------------------------------------+
| Score | Exposure | Resource               | Why                                                                      |
|-------+----------+------------------------+--------------------------------------------------------------------------|
|  64.5 | internet | aws_instance.web       | aws_instance.web (associate_public_ip_address = true) <-                 |
|       |          |                        | aws_security_group.web (0.0.0.0/0 on tcp 22)                             |
|  61.2 | internal | Deployment/shop/web    | Deployment/shop/web: no Service or Ingress exposes it                    |
|  35.0 | internal | aws_security_group.web |                                                                          |
|  31.0 | internal | aws_s3_bucket.logs     | aws_s3_bucket.logs: no public ACL or policy; sensitive: data bucket      |
+----------------------------------------------------------------------------------------------------------------------+

Summary: 16 open (1 critical, 2 high, 4 medium, 7 low, 2 info) | needs review: 0 | suppressed: 0 | in baseline: 0
Result: FAIL - 3 findings at or above HIGH
```

The exit code is 1, because findings are at or above the default threshold (`high`).

For the report in the screenshot:

```powershell
.venv\Scripts\configsentry.exe scan examples\demo --format html --output report.html
```

## Commands

```
configsentry scan <path> [--format table|json|sarif|html|junit] [--output FILE]
                         [--fail-on critical|high|medium|low|info|none] [--baseline FILE]
                         [--config FILE] [--no-config] [--rules-dir DIR] [--unknown-fails]
                         [--plan FILE] [--jobs N]
configsentry baseline create <path> [--output FILE] [--plan FILE] [--jobs N]
configsentry rules [--format table|json]
```

### With a Terraform plan

Files leave things open: a variable without a default, a data source, `count`, a remote module. A
plan knows them. Make one in the folder of the module, then give it to the scan of that folder:

```
terraform plan -out tfplan
terraform show -json tfplan > plan.json
configsentry scan <folder> --plan plan.json
```

"Needs review" then becomes a finding or goes away, every instance of `count` and `for_each` is
checked, and so are the resources of remote modules. Findings still point at the line in the `.tf`
file, and ignore comments still work. `configsentry scan plan.json` reads a plan on its own; its
findings point at the plan, which has no line numbers of its own.

ConfigSentry never runs Terraform. A plan holds secret values in plain text: do not commit it.
Values that were passed in are masked in every report and are not called "hard-coded", also where
they stand inside a longer text (a number, or a text under four characters, that Terraform marks as
sensitive can still appear in a finding). Terraform writes the blocks of a set in an order of its
own; they are matched with those of the files by their values. A plan that cannot be read ends the
scan with exit code 2. **Not verified:** plan support was built from the
documented format and tested with plans written by hand; no plan made by Terraform was available.

`--jobs` says how many worker processes may parse files: `0` (the default) lets ConfigSentry decide,
`1` keeps the scan in one process. Workers are only used for large scans (from about 0.5 MB of
files), cost memory (about 40 MB each, at most six automatically) and never change the result.

| Exit code | Meaning |
|-----------|---------|
| 0 | no finding at or above `--fail-on` |
| 1 | at least one finding at or above `--fail-on` |
| 2 | usage or configuration error |
| 3 | scan error |

The report goes to stdout or to `--output`; messages go to stderr, so
`configsentry scan . --format json > report.json` gives a clean document.

The same from Python:

```python
from configsentry import Config, scan

result = scan("infra/", Config())
for finding in result.active_findings:
    print(finding.severity, finding.rule_id, finding.location.file, finding.location.start_line, finding.message)
```

`scan()` works in one process unless you pass `jobs` (`jobs=0` decides automatically, like the
command line). A program that asks for worker processes must call `scan()` from under
`if __name__ == "__main__":`, as with any use of Python's `multiprocessing` on Windows and macOS.

## What you get

- **Findings.** 97 rules: 53 for AWS in Terraform, 34 for Kubernetes, 5 for secrets in either, and
  5 combined-risk rules. Each finding has a rule id, severity, exact file and line, the resource,
  the value that triggered it, why it matters, how to fix it with a snippet, and references. The
  rules are listed in [docs/RULES_CATALOG.md](docs/RULES_CATALOG.md), which is generated from the
  rule definitions.
- **Needs review.** When the answer depends on a value that is not in the files (a variable without
  a default, a data source, a remote module), the finding is reported as "needs review" instead of
  as a failure. It does not change the exit code unless you pass `--unknown-fails`. A Terraform plan
  answers most of these (`--plan`).
- **Exposure and risk.** For instances, databases, buckets, load balancers, EKS, Lambda URLs and
  Kubernetes workloads ConfigSentry follows the files to decide whether the internet can reach the
  resource, shows the path, and gives each resource a score from 0 to 100. Dangerous combinations
  (for example an internet-facing workload with a privileged container) become findings of their
  own. See [docs/RISK_MODEL.md](docs/RISK_MODEL.md).
- **Five report formats** from one model: terminal table, JSON with a published schema, SARIF 2.1.0
  for code-scanning dashboards, JUnit XML, and a single self-contained HTML file with filters,
  search, a map of exposure against risk, charts, a per-resource view, code excerpts and fix
  snippets, in a dark and a light theme, for wide and narrow screens. See
  [docs/OUTPUTS.md](docs/OUTPUTS.md).

## Configuration

`.configsentry.yaml` in the scanned directory is read automatically (`--config` names another file,
`--no-config` ignores it):

```yaml
fail_on: high                 # critical | high | medium | low | info | none
unknown_fails: false          # let "needs review" findings fail the scan too
disabled_rules: [CS-K8S-018]
severity_overrides:
  CS-AWS-004: medium
skip_paths: [examples, "vendor/**"]
trusted_registries: [registry.example.com]
rules_dir: policy/rules       # your own YAML rules, relative to the scanned directory
baseline: .configsentry-baseline.json
ignore:
  - rule: CS-AWS-001
    resource: aws_s3_bucket_acl.site
    reason: public website bucket, reviewed by security
    expires: 2027-06-30
```

## Accepting a finding, and starting with a backlog

A suppression names the rule and gives a reason; without a reason it is not applied, and after its
expiry date the finding comes back.

```hcl
resource "aws_s3_bucket" "site" {
  bucket = "example-public-site"
  acl    = "public-read" # configsentry:ignore CS-AWS-001 reason="public website, reviewed" expires=2027-06-30
}
```

```yaml
metadata:
  annotations:
    configsentry.io/ignore: "CS-K8S-001: node agent needs host access"
```

A baseline records what exists today so that the scan only fails on what is new:

```powershell
.venv\Scripts\configsentry.exe baseline create infra
.venv\Scripts\configsentry.exe scan infra --baseline infra\.configsentry-baseline.json
```

Findings in the baseline still count in the risk score. Details, including what makes a finding
"the same" after code moves: [docs/SUPPRESSIONS.md](docs/SUPPRESSIONS.md).

## Writing your own rule

Rules are data. Put YAML files in a folder and pass it with `--rules-dir` (or `rules_dir` in the
config file). A rule states the violation:

<!-- custom-rule -->
```yaml
id: CS-ORG-001
title: S3 bucket has no Owner tag
severity: low
category: Availability/Hygiene
source: terraform
resource_types: [aws_s3_bucket]
description: Every bucket must name the team that owns it.
rationale: Without an owner nobody answers when the bucket turns out to be public or full.
remediation: Add an Owner tag with the name of the team.
fix_snippet: |
  tags = {
    Owner = "platform-team"
  }
references:
  - "Internal tagging policy, section 2"
fail_when:
  path: tags.Owner
  missing: true
```

Conditions can be combined with `all`, `any` and `not`, iterate over nested blocks or containers
(`for_each`), look at related resources, and compare with `equals`, `in`, `regex`, `gt`, `contains`,
`cidr_contains_any` and others. The rule language is described in
[docs/TECHNICAL_DESIGN.md](docs/TECHNICAL_DESIGN.md), section 7, and the 79 built-in YAML rules
under `src/configsentry/rules/builtin/` are working examples. A rules folder may contain YAML only;
no code is ever loaded from it.

## Continuous integration

- [examples/github-actions.yml](examples/github-actions.yml): installs ConfigSentry from the
  repository, scans the folder named in `SCAN_PATH` (the demo stack until you change it), and
  uploads SARIF to GitHub code scanning with the built-in token only. No secret is needed. It
  runs on a Windows runner, the system the tool was tested on.
- [examples/.pre-commit-hooks.yaml](examples/.pre-commit-hooks.yaml): a pre-commit hook, with a
  local variant in its comments.

Both files are checked for syntax and structure by the test suite. Running them on GitHub and under
pre-commit is **NOT VERIFIED**.

## Limits

- **Static only.** ConfigSentry sees files, not accounts or clusters: nothing about live state,
  drift, admission controllers or, without a plan, what a variable is set to at deploy time.
- **AWS only for Terraform rules.** The secret rules apply to any Terraform.
- **Remote modules are not downloaded.** Registry and git module sources are listed as "not scanned"
  unless a plan is given; local modules inside the scanned directory are followed.
- **Helm templates must be rendered first** (`helm template`); unrendered templates are listed as
  "not scanned".
- Without a plan, `count` and `for_each` resources are checked as one representative instance. Policy text with
  interpolated values (as opposed to `jsonencode`) is not parsed into statements. Both lead to
  "needs review", not to wrong findings.
- A plan on its own does not know a policy that contains the ARN of a resource still to be created,
  and has no `locals`. Scanned together with the folder, the files fill that in.
- **Several environments in one repository.** When the same Kubernetes objects stand in several
  folders (overlays, copies per environment), each folder is taken for a cluster of its own: a
  Service reaches the workloads of the nearest folder. Gateway API routes are not followed.
- **Kustomize is not run.** A file that a kustomization names as a patch is not scanned on its own,
  and an image tag that `images:` sets counts; the rest of the build is not reproduced.
- A finding says the configuration is risky, not that it is exploited; the risk score is a ranking
  aid, not a probability.

## Scanning code you do not trust

The scanner treats every scanned file as hostile input: size, depth and work limits, no code
execution, no path outside the scanned directory, output that cannot inject into a terminal or a
browser, secrets masked. The threats, controls and tests are in
[docs/SECURITY.md](docs/SECURITY.md).

One thing is by design: a `.configsentry.yaml` inside the scanned repository can switch rules off.
For pull requests from people outside your team, run with `--no-config`.

## How well it works

Measured on six public repositories on 2026-12-02 and again after the fixes of 2026-12-22, details
and all numbers in [docs/VALIDATION.md](docs/VALIDATION.md) (section 11 gives the cause of every
finding that changed):

- TerraGoat and Kubernetes Goat (insecure on purpose): 82 and 210 open findings, exit code 1.
  After the fixes of 2026-12-22: 80 and 210.
- A random sample of 50 findings, read against the source: 45 correct before the fixes of that
  phase, 50 of 50 on a fresh sample afterwards. The judge was the author of the rules.
- Three maintained module repositories and a hardened demo: one finding at or above `high` in
  total (a password written into an example); the rest is low-severity hygiene, explained per rule.
  After the fixes of 2026-12-22: five at or above `high`, all passwords written into examples (four
  `password_wo = "..."` values were not recognised before), two example databases with
  `storage_encrypted = false` (MEDIUM) and 20 example buckets without an encryption setting (LOW).
- Compared with Checkov per resource on the checks both tools have: the same 65 resources on
  TerraGoat's AWS code and 148 workload results on Kubernetes Goat; every difference is listed with
  a decision. Checkov covers many more topics. After the fixes of 2026-12-22: 64 and 148; the one
  less is a policy document that is now judged as the resource policy it is.
- 1,000 files (2.3 MB) from the command line: 2.6 s on a fast processor core and 5.0 to 5.4 s on a
  slow one (the efficiency cores of the test machine), with six worker processes and 460 MB for
  all of them together. In one process (`--jobs 1`, or `scan()` without `jobs`): 5.4 to 5.8 s and
  10.9 to 11.9 s, 182 MB. The target of 10 s is met by the default on both kinds of cores.
  After the fixes of 2026-12-22 the scanner does more per resource: 4.0 to 4.2 s and 7.9 s by
  default, 6.7 s and 13.9 to 15.1 s in one process (section 9.3 of
  [docs/VALIDATION.md](docs/VALIDATION.md)). The default still meets the target.

Not verified: Linux and macOS (including worker processes, which Linux starts in a different way),
Python versions other than 3.12, the HTML report on paper (its print layout was looked at in Chrome
with print emulated, not printed), Safari, a screen reader in
use (the names and roles it is given were read in Chrome), a real upload to GitHub code scanning, the pre-commit hook in use, and a plan written by Terraform
itself.

## Development

```powershell
powershell -File scripts\run_all.ps1
```

creates `.venv`, installs the pinned requirements, runs ruff, mypy and the tests with coverage, and
writes sample reports of `tests\fixtures` to `reports\`. It stops at the first failing step.
PowerShell must be allowed to run local scripts (execution policy `RemoteSigned` or less strict;
with the Windows default, `Restricted`, the command is refused).

| Path | Content |
|------|---------|
| `src/configsentry/` | the package: discovery, parsers, worker processes, rule engine, rules, risk, suppressions, report writers, CLI |
| `tests/` | over 1,500 tests; `tests/fixtures/<terraform or kubernetes>/<rule id>/` has failing, passing and near-miss input for each of the 92 rules that look at resources, `tests/fixtures/risk/` the scenarios for the 5 combined-risk rules |
| `docs/` | design, rule catalogue, risk model, outputs, suppressions, validation, security, progress log |
| `examples/` | CI examples and the demo input |
| `scripts/` | `run_all.ps1`, the catalogue generator and the tools used for the validation |
| `DECISIONS.md` | every decision that was made without asking, with its reason |

The public test corpora and the Checkov environment used for the comparison are not part of the
repository (`corpora/SOURCES.md` lists the corpora with commits and licences).
