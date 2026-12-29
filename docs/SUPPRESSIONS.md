# Suppressions and the baseline

Two different tools for two different jobs:

- A **suppression** says "we looked at this finding and accept it", with a reason and, if you want,
  an expiry date. It lives next to the code or in the config file.
- A **baseline** says "these findings existed when we started; show me only what is new". It is a
  generated file.

## 1. Suppressing a finding

A suppression always names the rule and gives a reason. Without a reason it is not applied.

### In a comment (Terraform and YAML)

```hcl
resource "aws_s3_bucket" "site" {
  bucket = "example-public-site"
  acl    = "public-read" # configsentry:ignore CS-AWS-001 reason="public website, reviewed by security" expires=2027-06-30
}
```

```yaml
containers:
  # configsentry:ignore CS-K8S-001 reason="node agent, needs host access"
  - name: agent
    securityContext:
      privileged: true
```

- Terraform comments start with `#` or `//`; YAML comments with `#`. Text inside a string is never
  read as a comment. A heredoc is a string too: for a finding inside a policy written as a heredoc,
  put the comment on a line of its own above the attribute (`policy = <<POLICY`), which covers what
  lies inside it. A JSON policy cannot hold a comment, and AWS refuses one that has it.
- A script or YAML text in a heredoc (`user_data = <<EOT ... EOT`) may hold its own
  `# configsentry:ignore` line; it covers the findings inside that text only.
- Several rules: `configsentry:ignore CS-AWS-004, CS-AWS-005 reason="scratch bucket"`.
- `reason` is quoted (`"..."` or `'...'`) or runs to the end of the line. `expires=YYYY-MM-DD` is
  optional; the suppression works up to and including that day.

**Where to put it.** A comment at the end of a line applies to that line. A comment on a line of its
own applies to the next line of code. It covers:

1. findings reported on that line (the report shows `file:line` for every finding), and
2. findings reported inside whatever starts on that line: a nested block (`ingress {`), a list item
   (`- name: agent`), or the whole resource when the line is the first line of the resource
   (`resource "..." "..." {`, or the first key of a Kubernetes document).

It only ever covers the rules it names.

### In a Kubernetes annotation

```yaml
metadata:
  annotations:
    configsentry.io/ignore: "CS-K8S-001: node agent needs host access; CS-K8S-013: writes its state expires=2027-06-30"
```

Entries are separated by `;`. Each is `RULE: reason`, optionally followed by `expires=YYYY-MM-DD`. The
annotation on an object's own `metadata` covers the listed rules for that whole object; on the
`metadata` of a part (the pod template of a Deployment) it covers that part.

### In the config file

```yaml
# .configsentry.yaml
ignore:
  - rule: CS-AWS-001
    resource: aws_s3_bucket_acl.site     # glob on the resource address (optional); with a Terraform
                                         # plan it holds for every instance (site[0], site["a"])
    path: "legacy/*.tf"                  # glob on the file path (optional)
    reason: public website bucket, reviewed by security
    expires: 2027-06-30                  # optional
```

`rule` and `reason` are required. `resource` matches the address shown in reports
(`aws_s3_bucket.site`, `Deployment/shop/web`) with `*` and `?` as the only special characters, so the
brackets of `site["a"]` are plain text; `path` matches the file path relative to the scan root, with
the same matching as `skip_paths` (`./legacy` is `legacy`, `**/` stands for any number of folders,
none included).

### What a suppression does

- The finding stays in every report, marked *suppressed* with its reason (the "Suppressed" tab of the
  HTML report, `state: "suppressed"` in JSON, `suppressions` in SARIF, `skipped` in JUnit).
- It no longer fails the scan and no longer counts in the risk score of its resource.
- A combined-risk finding (`CS-RISK-*`) that is built on it is no longer reported. A combined-risk
  finding can also be suppressed itself; then it adds nothing to the score either.
- Exposure is a fact about the configuration, so a resource stays "internet-exposed" in the
  resources view when you accept the finding that says so.

### When a suppression is not applied

| Problem | What happens |
|---------|--------------|
| no reason | the finding is reported, with the note `... was not applied: it has no reason`; a warning notice names the file and line |
| the expiry date has passed | the finding is reported again, with the note `... expired on 2025-01-31 (<reason>); the finding is reported again` |
| `expires` is not a date | not applied; warning notice |
| a word that is not a rule id | not applied; warning notice |
| a rule id that no rule has (`CS-AWS-999`) | not applied; warning notice `configsentry:ignore names CS-AWS-999: there is no such rule` |

Real output for a file with one valid, one expired and one incomplete suppression (JSON format,
shortened to the relevant fields):

```json
{ "rule_id": "CS-AWS-001", "state": "suppressed", "line": 3,
  "suppression_reason": "public website, reviewed by security", "suppressed_by": "comment",
  "notes": ["suppressed by ignore comment at line 3 until 2027-06-30"] }
{ "rule_id": "CS-AWS-021", "state": "open", "line": 12,
  "notes": ["ignore comment at line 6 expired on 2025-01-31 (test data only); the finding is reported again",
            "ignore comment at line 12 was not applied: it has no reason (add reason=\"...\")"] }
```

## 2. The baseline

```
configsentry baseline create infra/                  # writes infra/.configsentry-baseline.json
configsentry scan infra/ --baseline infra/.configsentry-baseline.json
```

or name it once in the config file (`baseline: .configsentry-baseline.json`, relative to the scan root).

- `baseline create` records every current finding that is not suppressed, including the "needs
  review" ones. Those are written with `"status": "unknown"` and cover the question only: when the
  value becomes known and the finding fails, it is new.
- With a baseline, recorded findings are marked *in baseline*: they do not fail the scan and are not
  listed as open. Anything else is new.
- Findings in the baseline **still count in the risk score**. The risk exists whether or not it is
  new, so the resources view keeps ranking it.
- The file is small, sorted and has no timestamps, so it diffs well in version control:

```json
{
  "version": 1,
  "tool": "configsentry",
  "findings": [
    { "fingerprint": "390cc42ecf37dec595903dcd226e366b", "rule_id": "CS-AWS-020",
      "resource": "aws_db_instance.public_db", "file": "main.tf" }
  ]
}
```

### What identifies a finding

The fingerprint is a hash of the rule id, the resource id, the attribute path without list positions,
and the item the rule looked at (for example the port of a security group rule). It contains **no line
number**: moving code inside a file, adding comments or reordering list items does not make a known
finding look new.

Where one item can hold several bad values, each value is a finding of its own and part of its
identity: an added capability (`SYS_ADMIN` is not the recorded `NET_RAW`), a host port, an escalation
verb. A host path volume is known by its name and its path, an RBAC rule by what it says, a policy
statement by what it says. So a baseline never takes a new bad value for the one it recorded.
Baselines made before 22 December 2026 (Phase 14) bring such findings back once; run
`baseline create` again.

It does change when the resource itself changes identity:

- a Terraform resource is renamed or moved to another module directory;
- a Kubernetes object is renamed, moved to another namespace, or its manifest file is renamed (the
  file path is part of a Kubernetes resource id, because two files may define an object with the
  same name).

Re-run `baseline create` after such a refactoring.

With a Terraform plan (`--plan`) every instance of a `count` or `for_each` resource has findings of its
own, so a baseline made from the files alone does not cover them. Give `baseline create` the same
`--plan` as the scan.

## 3. Which state wins

A finding has exactly one state: `suppressed` > `baselined` > `needs_review` > `open`. A suppressed
finding is never written to a baseline.
