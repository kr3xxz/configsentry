# ConfigSentry - technical design

ConfigSentry is a static analyser. It reads Terraform (`.tf`, AWS provider) and Kubernetes manifests
from disk and reports misconfigurations. It never calls a cloud or cluster API, never runs
`terraform`, `kubectl` or `helm`, never executes scanned content and never uses the network.

## 1. Pipeline

```
discovery -> parse -> evaluate references -> build graph -> run rules
          -> suppress (inline + config) -> risk score (+ combined-risk findings) -> baseline -> output
```

| Stage | Module | Input -> output |
|-------|--------|-----------------|
| discovery | `discovery.py` | scan path -> list of candidate files, plus notices for skipped files |
| parse | `parsers/terraform.py`, `parsers/kubernetes.py`, `parallel.py` | file text -> `Resource` objects with a line for every attribute; the part that needs one file can run in worker processes |
| evaluate references | `parsers/tf_eval.py` | `var.x`, `local.y`, resource references, simple functions -> values or `Unknown` |
| build graph | `graph.py` | resources -> `networkx.DiGraph` of relationships |
| run rules | `engine.py`, `rules/` | resources + graph -> `Finding` objects (`fail` or `unknown`) |
| suppress | `suppress.py` | inline ignores, config ignores -> findings marked `suppressed` |
| risk | `risk.py` | findings + graph -> exposure, 0-100 score per resource, combined-risk findings |
| baseline | `suppress.py` | findings + baseline file -> findings marked `baselined` |
| output | `output/*.py` | `ScanResult` -> table, JSON, SARIF, JUnit, HTML |

The prompt lists "risk score -> suppress". Inline and config suppressions are applied *before* scoring
so that an accepted finding does not raise a score or feed a combined-risk finding; combined-risk
findings created by the risk stage then go through the same suppression step (decision D-012).

## 2. Data models (`models.py`, pydantic)

```
Location(file, start_line, end_line)                      # file is relative to the scan root, "/" separators
Resource(id, address, kind, type, name, attributes, location,
         source: terraform|kubernetes, module_path,
         namespace, line_map, refs)
Finding(rule_id, title, severity, category, resource_id, resource, resource_type, location,
        message, evidence, remediation, fix_snippet, references,
        status: fail|unknown, suppressed: bool, suppression_reason,
        suppressed_by: comment|annotation|config, baselined: bool,
        fingerprint, path, notes, parts)
Rule(id, title, severity, category, source, resource_types, description, rationale,
     remediation, fix_snippet, references, check)
ResourceRisk(resource_id, score, exposure: internet|internal|unknown, exposure_path,
             sensitive, factors, combined)
Notice(kind, file, line, message)                          # parse_error, not_scanned, skipped, warning
ScanResult(root, tool_version, started_at, duration_s, findings, resources, risks, notices, stats,
           rules, sources, secrets)                        # the last three are not serialised
```

- `Resource.id` is unique inside one scan. Terraform: `[<module directory>:]<address>`, for example
  `envs/prod:module.net.aws_security_group.web`. Kubernetes: `<file>:<Kind>/<namespace>/<name>`.
  `Resource.address` is the short form used in messages (`aws_s3_bucket.logs`, `Deployment/shop/web`).
- `Resource.type` is what rules match on: `aws_s3_bucket`, `data.aws_iam_policy_document`,
  `provider.aws`, `variable`, `Deployment`. `Resource.kind` is the block class: `resource`, `data`,
  `provider`, `variable`, `locals`, `module`, `output` for Terraform and `manifest` for Kubernetes.
- `attributes` is a plain nested dict/list. Terraform nested blocks are lists of dicts (`ingress[0]`),
  arguments are values. A value that cannot be known statically is an `Unknown` object.
- `line_map` maps a concrete attribute path (`ingress[1].cidr_blocks`,
  `spec.template.spec.containers[0].securityContext.privileged`) to its line. A finding uses the line of
  the attribute that triggered it, then the nearest parent with a known line, then the resource line.
- `refs` is the list of `(attribute path, target resource id)` pairs found while evaluating.
- `Finding.parts` lists the member findings of a combined-risk finding.
- `Finding.fingerprint` = the first 32 hex characters of SHA-256 over rule id, resource id, the
  attribute path without list positions, the item key the rule looked at (for example a port), and a
  counter when the same combination occurs twice. It contains no line number, so it survives edits
  that only move code (`engine.make_fingerprint`; see `docs/SUPPRESSIONS.md` for what does change it).
- `Finding.notes` explains things about this one finding, for example why an ignore comment was not
  applied. `ScanResult.secrets` holds the raw secret values found, only so that reports can mask them
  in source excerpts; it never leaves the process.

## 3. Severity scale

| Severity | Definition (used for every rule) |
|----------|----------------------------------|
| CRITICAL | Compromise needs no other weakness: unauthenticated internet access to data or to an admin interface, full administrative privilege, a container that can take over its node, or a cloud secret key committed to source. |
| HIGH | One step from compromise or data exposure: a management or database port open to the internet, a data store flagged public, a privilege that enables escalation, a live credential in source. |
| MEDIUM | A protective layer is missing and matters once another weakness exists: no encryption at rest or in transit, no audit log, missing hardening that limits blast radius. |
| LOW | Hygiene or resilience gap with limited direct security impact. |
| INFO | Worth knowing; no direct security impact on its own. |

## 4. Categories

Network Exposure, Encryption, Identity & Access, Logging & Monitoring, Data Protection/Backup, Secrets,
Workload Hardening, Supply Chain, Availability/Hygiene. Combined-risk findings use the extra category
Combined Risk.

## 5. Modules (one line each)

| Module | Responsibility |
|--------|----------------|
| `config.py` | Defaults, limits, severity weights, `.configsentry.yaml` loading and validation. |
| `models.py` | The pydantic models above, the `Unknown` sentinel and the severity enum. |
| `cidr.py` | Answers whether address ranges together cover a target. Used by the rule language and by the graph, so that a finding and an exposure path cannot differ. |
| `sanitize.py` | Strips control and bidi characters from untrusted text; masks secrets; switches Python warnings off while a third-party parser runs. |
| `discovery.py` | Walks the scan path with skip-folder, symlink and size guards. |
| `parsers/terraform.py` | Walks python-hcl2's parse tree, loads modules, builds Terraform resources. |
| `parsers/tf_eval.py` | Evaluates HCL expression nodes with three-valued `Unknown` semantics. |
| `parsers/tf_files.py`, `hcl_text.py` | Reading and parsing `.tf` and `.tfvars` files, module folders, override files; the second reading of a file with rewritten text where the HCL library refuses a valid form. |
| `parsers/tf_values.py`, `tf_types.py`, `tf_functions.py`, `tf_policy.py` | Values and their limits, type conversion and `optional()`, the built-in functions, and `aws_iam_policy_document` rendered into a policy. |
| `parsers/plan_blocks.py` | Pairs the blocks of a plan with those of the files by their values, and moves lines and references with them. |
| `parsers/kubernetes.py` | Composes YAML safely, converts nodes to dicts with lines, builds Kubernetes resources. |
| `parallel.py` | Decides whether a scan is large enough for worker processes, runs the per-file parse functions in them and leaves to the caller whatever they did not deliver. The only module that starts processes. |
| `parsers/plan.py` | Reads a Terraform plan in JSON into resources, and puts them in the place of the resources parsed from the files. |
| `graph.py` | Builds the relationship graph and answers "what is attached to what"; keeps views such as `Network` and `Cluster`, worked out once per scan. |
| `names.py` | Links resources that name each other by literal names (buckets, roles, profiles, groups, functions, clusters, ...), and says when two names may be the same. |
| `public_access.py` | The public access blocks of a bucket and of its account, added up. |
| `reach.py` | AWS reachability: the ways into an instance or database (addresses per family, security groups, routes), load balancers and their targets. |
| `kube.py` | Kubernetes identity and reachability: who a pod runs as, whether it holds a token, which Services and Ingresses reach it, folders as clusters. |
| `comments.py`, `paths.py`, `redact.py` | Comments in Terraform and YAML, paths inside the scan root, masking of known secret values and of lines by position. |
| `engine.py` | Loads and validates rules, runs each on matching resource types, times them. |
| `rules/dsl.py` | JSON schema of the YAML rule format and its three-valued evaluator. |
| `rules/items.py`, `rules/policies.py`, `rules/partial.py`, `rules/secret_search.py` | What a rule iterates over; policy statements and the conditions that narrow a principal; what is certain about a partly known text; finding secrets in a text. |
| `rules/selectors.py` | Normalised views used by rules: containers, pod spec, security-group rules, policy statements. |
| `rules/catalog.py` | Renders `docs/RULES_CATALOG.md` from rule metadata. |
| `rules/builtin/**.yaml` | Declarative rules. |
| `rules/builtin/**/complex_*.py` | Rules that need Python (graph walks, secrets). |
| `rules/builtin/secrets.py` | Secret detectors (known key formats + entropy on suspicious names). |
| `risk.py` | Exposure analysis, risk score, combined-risk findings. |
| `suppress.py` | Ignore comments, the ignore annotation, config ignores, and the baseline. |
| `scanner.py` | The public `scan(path, config, jobs=1) -> ScanResult` pipeline. |
| `output/report.py` | The report model: the one place where scanned text is cleaned, secrets are masked and the gate is decided. |
| `output/table.py`, `json_out.py`, `sarif.py`, `junit.py`, `html.py` | One writer per format, each fed by the report model. |
| `output/templates/` | The HTML template with its one stylesheet and one script. What the page shows, how it moves and when it does not: `docs/OUTPUTS.md` section 6. |
| `output/schemas/report.schema.json` | JSON Schema of the JSON report. |
| `cli.py`, `__main__.py` | Typer commands (`scan`, `baseline create`, `rules`) and exit codes. |

## 6. Parsing design

### Terraform
- `hcl2.parses_to_tree(text)` gives a Lark tree (`body`, `block`, `attribute`, expression nodes) with
  line numbers on every node. The walker turns it into resources; expression nodes are kept and
  evaluated lazily by `tf_eval`.
- One directory is one module. A directory is a *root* unless another scanned module calls it with a
  local `source = "./..."`; called modules are evaluated once per call with the caller's inputs and
  their resources get `module_path` (`module.net`). Remote module sources are listed as
  "not scanned (remote module)". A local source that resolves outside the scan root is refused.
- Values: `var.x` (caller input, then `terraform.tfvars` / `*.auto.tfvars`, then default), `local.y`,
  string interpolation, operators, conditionals, a set of pure functions (`jsonencode`, `merge`,
  `concat`, `lookup`, `coalesce`, `try`, `lower`, ...), references to another resource's literal
  argument. Everything else is `Unknown` with a reason.
- A reference to a computed attribute (`aws_security_group.web.id`) is an `Unknown` that remembers its
  target, which becomes a graph edge.
- `count` / `for_each`: one representative instance; `count.index`, `each.key`, `each.value` are
  `Unknown`. A resource whose `count` is known to be `0` (or `for_each` known empty) is not created
  and is skipped. `dynamic` blocks expand per element when `for_each` is known, otherwise into one
  representative block with `Unknown` iterator values.
- `data "aws_iam_policy_document"` is evaluated into a policy document so that
  `policy = data.aws_iam_policy_document.x.json` can be checked.

### Terraform plans (Phase 12)
- `read_plan` turns `resource_changes` into resources: what exists after the apply, one per instance.
  Data sources that Terraform read while planning come from `prior_state`.
- An attribute counts as set when the configuration part of the plan mentions it or the plan knows
  its value. Unknown until the apply and not mentioned means that the provider decides it: absent,
  as in the files. Null, an empty list and an empty text are absent too.
- References come from the expressions of the configuration part and are followed through module
  variables and outputs to instances: of the same module instance, and of the same key when `each`
  or `count` is used.
- `merge_with_source` (`--plan`) replaces the resources of the scanned folder's own module. File,
  line and line map come from the source resource, or from the module call for a remote module. The
  source is evaluated with the variables of the plan and fills what the plan leaves open, such as a
  policy with the ARN of a new bucket. Zero planned instances of a resource with `count` or
  `for_each` means none; any other resource the plan does not know keeps its source version.
- What the provider copies into a parent after the first apply (rules into a security group, a
  policy into its bucket) is dropped when the resource it comes from is in the plan.
- Texts that came from outside the configuration are handed to the secret rules, which mask them
  but do not report them, also where they stand inside a longer text.
- Terraform writes the blocks of a set in an order of its own. The blocks of a plan are paired with
  the expressions of its configuration part and with the blocks of the files by their values
  (`parsers/plan_blocks.py`): first the pairs that agree in everything the files say, then the best
  fitting ones; a block of a `dynamic` block in the files may be paired with any number of planned
  blocks. The result is in the order of the files, and lines and references move with the blocks.
- What the provider copies into a parent is dropped only from an object that exists before the
  apply; with the files, an attribute that only `dynamic` blocks write is taken from the files.

### Kubernetes
- `YAML(typ="safe", pure=True).compose_all()` produces nodes with marks; ConfigSentry converts them to
  plain data itself, recording a line for every key and list item and enforcing a node budget and a
  depth limit (this is what stops alias bombs).
- The depth limit (`max_depth`, 100 levels, honoured up to 200) is also given to the library as
  `YAML.max_depth`. The library builds its nodes by recursion; with a limit of its own it stops by
  count, and never because Python's recursion limit is reached. A file with a document past the
  limit is dropped as a whole, with one notice. `kind: List` documents inside each other and
  chains of merge keys count towards the limit (decision D-086).
- The library is called with Python warnings switched off (`sanitize.library_warnings_off`): its
  warnings quote the file on stderr as it is. An exception of the library that is not one of its
  own error classes becomes a `parse_error` notice for that file, and a tagged value it cannot
  construct (`!!bool maybe`) stays text. The settings file and rule files are read with the same
  two guards and nesting limits of 32 and 64 levels (decision D-087).
- Multi-document files and `kind: List` are flattened. Documents without `apiVersion`/`kind` are
  skipped with a notice. Files that look like Go/Helm templates (`{{ ... }}` that breaks YAML, or
  any `{{` inside a chart's `templates/` folder) are reported as "unrendered Helm template, not scanned".
- Unknown tags are never constructed; the scalar text is kept as a string.
- Booleans written as strings (`"true"`, `yes`) are compared as booleans by the rule operators.
- Since Phase 14: the items of a typed list (`PodList`) get the list's kind and API version; a tab
  after a value is read as a blank (the file is parsed again with that one tab replaced, up to 100
  times); several JSON objects in one `.json` file are read as documents; a byte order mark before
  a later document is ignored; two JSON escapes for one character are joined; a document that is a
  list, or that has `$patch`, is other YAML. A kind of Kubernetes itself in another API group gets
  that group in its name (`Ingress.config.openshift.io`), so the rules for the built-in kind do not
  apply to it. A `kustomization.yaml` becomes a resource of type `Kustomization`; the files it names
  as patches are not scanned on their own (a `not_scanned` notice says so).

A parse error in one file becomes a `parse_error` notice; every other file is still scanned, and the
documents of that file before the broken one keep their findings.

### One file at a time, and worker processes (Phase 10)
- Each parser has a function for one file: `parsers.terraform.parse_file` returns a
  `TerraformFile` (text, blocks with unevaluated expressions, notices) and
  `parsers.kubernetes.parse_file` a `ManifestFile` (text, finished resources, notices). Nothing in
  either needs a second file. `parse_terraform` and `parse_kubernetes` accept such results made
  ahead and call the same function for every file they did not get.
- `parallel.parse_ahead` runs these functions in a pool of worker processes
  (`concurrent.futures.ProcessPoolExecutor`) when `scan(..., jobs=N)` allows it. Files go out in
  chunks of up to 16 consecutive files or 64 KiB; results are collected in file order.
- What needs more than one file stays in the calling process: module loading, expression
  evaluation and its work budget (`tf_eval.Budget`, one per scan), the graph, the rules,
  suppressions and the risk stage. That is why the limits of `docs/SECURITY.md` section 3 did not
  have to change.
- `jobs`: 1 = no worker (the default of `scan()`), N = up to N workers, 0 = automatic (the default
  of the command line): no worker below 512 KiB of files, then one per 128 KiB up to six and up to
  the number of processors. It is not a field of `Config`, so a `.configsentry.yaml` cannot set it.
- A pool that cannot start, a worker that dies and a result that cannot be pickled (a Terraform
  file nested hundreds of levels deep) are not errors: those files are parsed by the caller.
  Nothing about the mode appears in a report; `ScanResult.stats` has `parse_workers` and
  `files_from_workers`.
- While results arrive the cyclic garbage collector is paused, and one collection runs when the
  last one is in. Both are measured in `docs/VALIDATION.md` section 9.2; without them the workers
  save little.
- `configsentry/__init__.py` loads `scan`, `Config` and the other public names on first use, so a
  worker that imports `configsentry.parallel` loads the two parsers and nothing else of the package.
- What a file gives must not depend on the process that parsed it. Two things once did, and were
  removed after the review of Phase 10. First, the YAML library recursed without a limit of its
  own, so a document nested 462 to 490 levels ended in ConfigSentry's depth check or in Python's
  recursion limit, depending on how deep the call stack already was, and a worker calls the
  parser from a different depth than the command line does. The two outcomes differed in more
  than the wording of the notice: after the recursion limit the documents before the deep one
  were kept, with their findings, and after the depth check the whole file was dropped. Second,
  the library's own warnings appeared on stderr once per process. Both are closed by the two
  guards described under "Kubernetes" above. `tests/test_parsers_kubernetes.py` parses the same
  inputs from call stacks of three depths; `tests/test_parallel.py` compares the whole JSON
  report, and everything printed on stderr, between `--jobs 1` and `--jobs 4`.

## 7. Declarative rule format (YAML)

One YAML document per rule (a file may hold several documents). Every rule is validated when it is
loaded, in two steps: the JSON schema `RULE_SCHEMA` in `rules/dsl.py` checks the document (required
fields, id pattern, severity, category, source, types), then the condition compiler checks `for_each`,
`fail_when` and `unless` and reports the exact position, for example
`broken.yaml: CS-USR-001: fail_when.all[1]: unknown operator or option 'frobnicates'`. A bad rule stops
the load, and the message always starts with the file name.

```yaml
id: CS-AWS-010
title: Security group allows SSH from the internet
severity: HIGH
category: Network Exposure
source: terraform                      # terraform | kubernetes
resource_types: [aws_security_group, aws_security_group_rule, aws_vpc_security_group_ingress_rule]
description: An inbound rule permits TCP port 22 from every address.
rationale: Internet-wide SSH invites password guessing and exploitation of the SSH service.
remediation: Limit the source to known addresses, or use Session Manager and remove the rule.
fix_snippet: |
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["203.0.113.0/24"]
  }
references:
  - "CIS AWS Foundations Benchmark: Networking (remote server administration ports)"
for_each: "@sg_ingress"                # what one finding is about
fail_when:                             # the violation; true -> fail, unknown -> needs review
  all:
    - {path: cidrs, cidr_contains_any: ["0.0.0.0/0", "::/0"]}
    - port_range_overlaps: {from: from_port, to: to_port, protocol: protocol, ports: [22]}
unless:                                # optional exemption, evaluated on the same item
  {path: all_ports, equals: true}
message: "{resource} allows SSH (22) from {value}"
```

### Iteration: `for_each`
- omitted: the resource itself, once.
- a path with wildcards (`rules[*]`, `spec.rules[*]`): one item per element.
- a selector, optionally followed by a path (`@containers`, `@pod_spec.volumes[*]`). Selectors are
  small Python views that normalise shapes which differ between resource types:

| Selector | Yields |
|----------|--------|
| `@containers` | every container, initContainer and ephemeralContainer of a Pod or pod template, with `effective.*` security-context values (container setting, else pod setting) |
| `@pod_spec` | the pod spec of a Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController, Job or CronJob |
| `@sg_ingress` | inbound rules from `aws_security_group` `ingress` blocks (block or attribute form), `aws_security_group_rule` and `aws_vpc_security_group_ingress_rule`, as `{cidrs, from_port, to_port, protocol, all_ports, ports}` |
| `@effective_sg_ingress` | the same, and one entry more for rules of a security group that only together admit the whole internet (two blocks or two rule resources with one half each). It is reported on the first of them; the message names the other resources and the evidence every rule that takes part. Used by CS-AWS-010 to 013 |
| `@policy_statements` | IAM policy statements from JSON strings, `jsonencode(...)`, heredocs and `aws_iam_policy_document`, as `{sid, effect, actions, not_actions, resources, not_resources, principals, has_condition}`. An attribute that takes its value from a policy document in the same scan is skipped; the document is checked as a resource of its own |
| `@resolved_policy_statements` | the same, but following policy documents from the resource that uses them (bucket policies, trust policies) |
| `@host_volumes` | the hostPath volumes of a pod, with `path` (as the node reads it: `//etc/./` is `/etc`), `read_only` (every mount `readOnly`, also written `yes`) and `mounted`; known by name and path |
| `@rbac_rules` | the rules of a Role or ClusterRole, each known by a digest of what it says |

A statement carries, besides its lists, `narrowed` (a condition restricts who acts: organisation,
account, principal or source ARN, VPC or endpoint, small address ranges, external id), `kind`
(`resource` when it names principals), `granted` and `scope` (what and on what, in words for the
message), and `pass_role_actions`. A container carries `pod_os` (`windows` for a Windows pod),
`kustomize_tag` (a kustomization of the scan sets its tag) and the limits of the whole pod in
`resources.limits` where it sets none of its own.

A selector takes arguments in parentheses: `@policy_statements(policy, inline_policy.policy)` names the
attributes to read, `@containers(containers)` limits the container lists.

### Paths
`a.b.c`, `a[0]`, `a[*]`, and `a["key.with/dots"]`. Stepping through a list without an index visits
every element, so `metadata_options.http_tokens` works on a Terraform block. A path is relative to the
current item.

### Conditions
| Form | Meaning |
|------|---------|
| `{path, equals: v}` / `not_equals` | value equals `v` (booleans and numbers written as strings are coerced) |
| `{path, in: [..]}` / `not_in` | value is one of the list |
| `{path, exists: true}` / `{path, missing: true}` | attribute present / absent (`null` counts as absent) |
| `{path, contains: v}` | list has the element, string has the substring, or map has the key |
| `{path, regex: r}` / `not_regex` | regular expression search; on a list, any element |
| `{path, gt|gte|lt|lte: n}` | numeric comparison |
| `{path, cidr_contains_any: [..]}` | one of the attribute's CIDRs equals or covers one of the listed CIDRs |
| `{path, cidr_covers_any: [..]}` | the union of the attribute's CIDRs covers one of the listed CIDRs, even when no single range does |
| `{port_range_overlaps: {from, to, protocol, ports}}` | the port range (or protocol "all") covers one of the ports |
| `{all: [..]}`, `{any: [..]}`, `{not: c}` | three-valued and / or / not |
| `{related: {type, via, where}}` | another resource of `type` points at this one through attribute `via` (and satisfies `where`) |
| `{references: {type, via, where}}` | this resource points at a resource of `type` through its own attribute `via` (and that one satisfies `where`) |
| `{any_resource: {type, where}}` | some resource of `type` exists in the same Terraform root, or the same folder for Kubernetes (and satisfies `where`) |
| `{any_item: {path, where}}` | at least one element found at `path` satisfies `where` on its own (per-block checks such as "a block without `encrypted`") |

Leaf options: `if_missing: safe | unsafe | unknown` (default `safe`: an absent attribute does not
trigger the leaf), `ignore_case: true`, `quantifier: any | all` when the path yields several values,
and `if_computed: safe`, which treats a reference to another resource's computed attribute (a VPC's
CIDR, a policy's ARN) as "cannot be the literal this rule looks for" instead of unknown. A path that
starts with `$.` is read from the resource itself even when the rule iterates over items.

Rule-level keys next to `fail_when`: `unless` (an exemption evaluated on the same item, asked only when
`fail_when` does not already say no; if it is unknown the finding becomes "needs review"), `locate`
(report the line of this path instead of the first matching one), `each: true` (one finding for every
value that fails, with the value in its identity, instead of one for the first) and `message` with the
placeholders `{resource}`, `{label}`, `{value}`, `{path}` and `{item.<path>}`.

Options added in Phase 14: `references` takes `if_outside: safe | unsafe | unknown` for an attribute
that names something outside the files; `any_resource` takes `same: [provider, region, ...]`, which the
other resource must share. For Terraform an empty text or list counts as not set in `exists`,
`missing` and where `if_missing` is written; `if_computed: safe` holds only for a bare reference (not
for a text that is put together around one); the options of a value that can be one of several count
only when all of them agree; a block that may not be there (a `dynamic` block over an unknown
collection) makes its presence a question. A rule file whose conditions can never work is refused
when it is loaded, with the line and the reason.

Every finding carries evidence taken from the condition that fired: the attribute and value that
matched, `<attribute> is not set` for a missing attribute, or a sentence for a negated condition
(`enabled_cluster_log_types does not include audit`, `no aws_flow_log refers to this resource`).

### Python rules
A Python rule is a function with the same metadata and the signature
`check(resource, ctx) -> Iterable[Match]`, where `Match(status, path, message, evidence)`. YAML rules
compile to exactly this interface. Python is used only when a rule needs a graph walk or the secret
detectors. User rule folders may contain YAML rules only (no code is loaded from a rules folder).

## 8. Unknown-value policy

A check has three outcomes: `fail`, `pass`, `unknown`.

- A value is `Unknown` when it depends on a variable without a default, a data source, a remote
  module, a computed attribute, `count.index` / `each.*`, or an expression ConfigSentry does not evaluate.
- An operator that needs an `Unknown` value returns `unknown`. `all` is `false` if any part is false,
  otherwise `unknown` if any part is unknown; `any` is `true` if any part is true, otherwise `unknown`
  if any part is unknown.
- `unknown` results are reported separately as **needs review**. They never change the exit code
  unless `unknown_fails: true` (config) or `--unknown-fails` is set.
- Partial knowledge is used: a list with one known bad element fails even if other elements are
  unknown; an interpolated string with fixed parts can still be known *not* to equal a value.

Examples:

```hcl
variable "ssh_cidr" {}                      # no default
resource "aws_security_group" "a" {
  ingress { from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = [var.ssh_cidr] }
}                                           # CS-AWS-010 -> unknown (needs review)

variable "ssh_cidr2" { default = "0.0.0.0/0" }
resource "aws_security_group" "b" {
  ingress { from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = [var.ssh_cidr2] }
}                                           # CS-AWS-010 -> fail (default resolves)

resource "aws_security_group" "c" {
  ingress { from_port = 22, to_port = 22, protocol = "tcp", cidr_blocks = [var.ssh_cidr, "0.0.0.0/0"] }
}                                           # CS-AWS-010 -> fail (one known bad element is enough)

resource "aws_iam_policy" "p" {
  policy = jsonencode({ Statement = [{ Effect = "Allow", Action = "*",
                                       Resource = "arn:aws:s3:::${var.bucket}/*" }] })
}                                           # CS-AWS-040 -> pass (the resource cannot be exactly "*")
```

## 9. Draft rule list

This is the Phase 1 draft. The implemented rules are documented in `docs/RULES_CATALOG.md`, which is
generated from the rule metadata and is authoritative. All 88 drafted rules were implemented with the
ids and severities below. The most visible changes to conditions made while writing fixtures:

- CS-AWS-122 reports "needs review" when `publicly_accessible` is absent (its default differs between
  AWS provider versions) and fails only on an explicit `true`.
- CS-AWS-046 also reports `NotAction` with effect Allow on resource `*`.
- CS-K8S-021 does not report a workload whose ServiceAccount is bound to a role in the scan.
- CS-K8S-022 reports only an explicit `namespace: default` (changed in Phase 7; a manifest without a
  namespace is not reported).

Changed by the validation on real code in Phase 7 (details in `docs/VALIDATION.md`), not reflected in
the draft tables below: four rules were added (CS-AWS-093 classic load balancer over HTTP, CS-AWS-121
search-domain policy for any principal, CS-K8S-034 sensitive host path mounted read-only, CS-K8S-035
Secret manifest with literal values), CS-K8S-011 is limited to writable mounts and runtime sockets,
and CS-K8S-002, 006 and 014 skip privileged containers. The catalogue lists 97 rules: 53 AWS,
34 Kubernetes, 5 secrets, 5 combined.

Impl: Y = declarative YAML, P = Python. "Missing" means the attribute is absent.

### 9.1 Terraform - AWS (51 rules)

| ID | Title | Sev | Category | Resource types | Fails when | Safe version | Impl |
|----|-------|-----|----------|----------------|------------|--------------|------|
| CS-AWS-001 | S3 bucket ACL grants public access | HIGH | Network Exposure | aws_s3_bucket, aws_s3_bucket_acl | `acl` is `public-read`, `public-read-write` or `authenticated-read` | `acl = "private"` or no ACL | Y |
| CS-AWS-002 | S3 bucket policy allows any principal | HIGH | Network Exposure | aws_s3_bucket_policy, aws_s3_bucket | an Allow statement has principal `*` and no condition | named principals, or a condition | Y |
| CS-AWS-003 | S3 bucket has no complete public access block | MEDIUM | Network Exposure | aws_s3_bucket | no `aws_s3_bucket_public_access_block` points at the bucket, or one of its four flags is not `true` (an account-level block in the same root counts) | all four flags `true` | P |
| CS-AWS-004 | S3 bucket has no explicit encryption configuration | LOW | Encryption | aws_s3_bucket | no inline `server_side_encryption_configuration` and no `aws_s3_bucket_server_side_encryption_configuration` for the bucket | an SSE configuration (SSE-KMS or SSE-S3) | Y |
| CS-AWS-005 | S3 bucket versioning is not enabled | LOW | Data Protection/Backup | aws_s3_bucket | inline `versioning.enabled` not true and no `aws_s3_bucket_versioning` with status `Enabled` | versioning enabled | Y |
| CS-AWS-006 | S3 bucket access logging is not configured | LOW | Logging & Monitoring | aws_s3_bucket | no inline `logging` block and no `aws_s3_bucket_logging` for the bucket | a logging target bucket | Y |
| CS-AWS-010 | Security group allows SSH from the internet | HIGH | Network Exposure | SG resources | inbound rule, or rules of one group together, from all of `0.0.0.0/0` or `::/0` covering TCP 22 (all-port rules are left to CS-AWS-012) | a restricted source range | Y |
| CS-AWS-011 | Security group allows RDP from the internet | HIGH | Network Exposure | SG resources | same for TCP/UDP 3389 | a restricted source range | Y |
| CS-AWS-012 | Security group allows all ports from the internet | CRITICAL | Network Exposure | SG resources | inbound rule from the internet with protocol `-1` or ports 0-65535 | only the ports that are needed | Y |
| CS-AWS-013 | Security group allows a database port from the internet | HIGH | Network Exposure | SG resources | inbound rule from the internet covering 1433, 1521, 3306, 5432, 5439, 6379, 9042, 9200, 9300, 11211, 27017 or 27018 | database reachable only from application security groups | Y |
| CS-AWS-020 | RDS instance is publicly accessible | HIGH | Network Exposure | aws_db_instance, aws_rds_cluster_instance | `publicly_accessible = true` | `false` or absent | Y |
| CS-AWS-021 | RDS storage is not encrypted | MEDIUM | Encryption | aws_db_instance, aws_rds_cluster | `storage_encrypted` missing or false (replicas and snapshot restores exempt) | `storage_encrypted = true` | Y |
| CS-AWS-022 | RDS backup retention is below 7 days | MEDIUM | Data Protection/Backup | aws_db_instance, aws_rds_cluster | `backup_retention_period` missing or < 7 (replicas exempt) | 7 or more | Y |
| CS-AWS-023 | RDS deletion protection is off | LOW | Data Protection/Backup | aws_db_instance, aws_rds_cluster | `deletion_protection` missing or false | `true` | Y |
| CS-AWS-030 | EBS volume is not encrypted | MEDIUM | Encryption | aws_ebs_volume | `encrypted` missing or false, unless created from a snapshot or default encryption is enabled in the same root | `encrypted = true` | Y |
| CS-AWS-031 | EBS encryption by default is switched off | MEDIUM | Encryption | aws_ebs_encryption_by_default | `enabled = false` | `enabled = true` | Y |
| CS-AWS-032 | Instance metadata service allows IMDSv1 | MEDIUM | Workload Hardening | aws_instance, aws_launch_template, aws_launch_configuration | `metadata_options.http_tokens` is not `required` (and the endpoint is not disabled) | `http_tokens = "required"` | Y |
| CS-AWS-033 | Instance has a public IP and a security group open to the internet | HIGH | Network Exposure | aws_instance | graph: public IP (own flag, subnet flag or EIP) and an attached security group open to the internet by one inbound rule or by several together | private subnet, or restricted security group | P |
| CS-AWS-034 | Instance block device is not encrypted | MEDIUM | Encryption | aws_instance, aws_launch_configuration | `root_block_device.encrypted` or an `ebs_block_device.encrypted` missing or false, unless default encryption is enabled in the same root | `encrypted = true` | Y |
| CS-AWS-040 | IAM policy allows all actions on all resources | CRITICAL | Identity & Access | aws_iam_policy, data.aws_iam_policy_document | Allow statement with action `*` and resource `*` | scoped actions and resources | Y |
| CS-AWS-041 | IAM policy allows iam:PassRole on all resources | HIGH | Identity & Access | IAM policy resources | Allow statement with `iam:PassRole` (or `iam:*`, `iam:Pass*`) and resource `*` | PassRole limited to named role ARNs | Y |
| CS-AWS-042 | Inline IAM policy grants full administrative access | CRITICAL | Identity & Access | aws_iam_role_policy, aws_iam_user_policy, aws_iam_group_policy, aws_iam_role | inline Allow statement with action `*` and resource `*` | scoped inline policy | Y |
| CS-AWS-043 | IAM user has a long-lived access key | MEDIUM | Identity & Access | aws_iam_access_key | the resource exists (and is not `Inactive`) | roles / short-lived credentials | Y |
| CS-AWS-044 | AdministratorAccess managed policy is attached | HIGH | Identity & Access | IAM attachment resources, aws_iam_role | `policy_arn` / `managed_policy_arns` ends with `:policy/AdministratorAccess` | a least-privilege policy | Y |
| CS-AWS-045 | IAM role can be assumed by any AWS principal | CRITICAL | Identity & Access | aws_iam_role | trust policy Allow statement with principal `*` and no condition | named principals | Y |
| CS-AWS-046 | IAM policy grants a whole service on all resources | MEDIUM | Identity & Access | IAM policy resources | Allow statement with `<service>:*` (other than `iam:*`) and resource `*` | the specific actions needed | Y |
| CS-AWS-050 | CloudTrail trail is not multi-region | MEDIUM | Logging & Monitoring | aws_cloudtrail | `is_multi_region_trail` missing or false | `true` | Y |
| CS-AWS-051 | CloudTrail log file validation is off | MEDIUM | Logging & Monitoring | aws_cloudtrail | `enable_log_file_validation` missing or false | `true` | Y |
| CS-AWS-052 | CloudTrail logging is switched off | HIGH | Logging & Monitoring | aws_cloudtrail | `enable_logging = false` | `true` or absent | Y |
| CS-AWS-053 | CloudTrail logs are not encrypted with a KMS key | LOW | Encryption | aws_cloudtrail | `kms_key_id` missing | a KMS key | Y |
| CS-AWS-060 | KMS key rotation is not enabled | MEDIUM | Encryption | aws_kms_key | `enable_key_rotation` missing or false on a symmetric encryption key | `enable_key_rotation = true` | Y |
| CS-AWS-070 | EKS API endpoint is open to the internet | HIGH | Network Exposure | aws_eks_cluster | public endpoint access not disabled and `public_access_cidrs` missing or adding up to `0.0.0.0/0` | private endpoint or restricted CIDRs | Y |
| CS-AWS-071 | EKS secrets are not envelope-encrypted | MEDIUM | Encryption | aws_eks_cluster | no `encryption_config` block | `encryption_config` for `secrets` | Y |
| CS-AWS-072 | EKS audit logging is not enabled | MEDIUM | Logging & Monitoring | aws_eks_cluster | `enabled_cluster_log_types` missing or without `audit` | list including `audit` | Y |
| CS-AWS-080 | Lambda environment variable holds a secret | HIGH | Secrets | aws_lambda_function | an environment variable has a secret-looking name with a literal value, or a known key format | Secrets Manager / Parameter Store reference | P |
| CS-AWS-081 | Lambda function URL has no authentication | HIGH | Network Exposure | aws_lambda_function_url | `authorization_type = "NONE"` | `AWS_IAM` | Y |
| CS-AWS-090 | Load balancer listener serves plain HTTP | MEDIUM | Encryption | aws_lb_listener, aws_alb_listener | protocol `HTTP` and the default action is not a redirect to HTTPS | redirect to HTTPS | Y |
| CS-AWS-091 | Load balancer listener uses an outdated TLS policy | MEDIUM | Encryption | aws_lb_listener, aws_alb_listener | HTTPS/TLS listener whose `ssl_policy` is missing or allows TLS 1.0/1.1 | a TLS 1.2+ policy | Y |
| CS-AWS-092 | CloudFront distribution allows plain HTTP | MEDIUM | Encryption | aws_cloudfront_distribution | a cache behaviour has `viewer_protocol_policy = "allow-all"` | `redirect-to-https` or `https-only` | Y |
| CS-AWS-100 | SQS queue encryption is switched off | MEDIUM | Encryption | aws_sqs_queue | `sqs_managed_sse_enabled = false` and no `kms_master_key_id` | SSE-SQS or a KMS key | Y |
| CS-AWS-101 | SNS topic is not encrypted | LOW | Encryption | aws_sns_topic | `kms_master_key_id` missing | a KMS key | Y |
| CS-AWS-102 | DynamoDB point-in-time recovery is not enabled | MEDIUM | Data Protection/Backup | aws_dynamodb_table | `point_in_time_recovery.enabled` missing or false | `enabled = true` | Y |
| CS-AWS-103 | DynamoDB table is not encrypted with a KMS key | LOW | Encryption | aws_dynamodb_table | `server_side_encryption.enabled` missing or false | `enabled = true` | Y |
| CS-AWS-110 | ECR repository allows mutable image tags | LOW | Supply Chain | aws_ecr_repository | `image_tag_mutability` missing or `MUTABLE` | `IMMUTABLE` | Y |
| CS-AWS-111 | ECR image scanning on push is off | LOW | Supply Chain | aws_ecr_repository | `image_scanning_configuration.scan_on_push` missing or false | `scan_on_push = true` | Y |
| CS-AWS-120 | OpenSearch domain is not encrypted at rest | MEDIUM | Encryption | aws_opensearch_domain, aws_elasticsearch_domain | `encrypt_at_rest.enabled` missing or false | `enabled = true` | Y |
| CS-AWS-122 | Redshift cluster is publicly accessible | HIGH | Network Exposure | aws_redshift_cluster | `publicly_accessible` missing (provider default is true) or true | `false` | Y |
| CS-AWS-124 | EFS file system is not encrypted | MEDIUM | Encryption | aws_efs_file_system | `encrypted` missing or false | `encrypted = true` | Y |
| CS-AWS-126 | Neptune or DocumentDB cluster is not encrypted | MEDIUM | Encryption | aws_neptune_cluster, aws_docdb_cluster | `storage_encrypted` missing or false | `storage_encrypted = true` | Y |
| CS-AWS-127 | VPC has no flow logs | LOW | Logging & Monitoring | aws_vpc | no `aws_flow_log` points at the VPC | a flow log | Y |
| CS-AWS-129 | Subnet assigns public IPs automatically | LOW | Network Exposure | aws_subnet | `map_public_ip_on_launch = true` | `false` | Y |

### 9.2 Secrets (5 rules, Terraform and Kubernetes)

| ID | Title | Sev | Fails when | Impl |
|----|-------|-----|------------|------|
| CS-SEC-001 | AWS access key ID in source | HIGH | a string value contains `AKIA`/`ASIA` followed by 16 key characters | P |
| CS-SEC-002 | AWS secret access key in source | CRITICAL | an attribute named like `secret_key` / `aws_secret_access_key` holds a literal 40-character key | P |
| CS-SEC-003 | Private key embedded in source | HIGH | a value contains a PEM `PRIVATE KEY` header | P |
| CS-SEC-004 | Hard-coded password, secret or token | HIGH | an attribute named like password/secret/token/api_key holds a literal value that is not a placeholder and passes the entropy check | P |
| CS-SEC-005 | Service token with a known format | HIGH | a value matches a GitHub, Slack, Stripe or Google API key pattern | P |

Secrets are masked everywhere: only the first four characters are shown.

### 9.3 Kubernetes (32 rules)

Workload rules apply to Pod and to the pod template of Deployment, StatefulSet, DaemonSet, ReplicaSet,
ReplicationController, Job and CronJob; container rules apply to `containers`, `initContainers` and
`ephemeralContainers`.

| ID | Title | Sev | Category | Kinds | Fails when | Safe version | Impl |
|----|-------|-----|----------|-------|------------|--------------|------|
| CS-K8S-001 | Container runs privileged | CRITICAL | Workload Hardening | workloads | `securityContext.privileged: true` | `privileged: false` | Y |
| CS-K8S-002 | Privilege escalation is not disabled | MEDIUM | Workload Hardening | workloads | `allowPrivilegeEscalation` missing or true | `allowPrivilegeEscalation: false` | Y |
| CS-K8S-003 | Container runs as root | HIGH | Workload Hardening | workloads | effective `runAsUser: 0` | a non-zero UID | Y |
| CS-K8S-004 | Container is not forced to run as non-root | MEDIUM | Workload Hardening | workloads | effective `runAsNonRoot` not true and no non-zero `runAsUser` | `runAsNonRoot: true` | Y |
| CS-K8S-005 | Dangerous capability added | HIGH | Workload Hardening | workloads | `capabilities.add` has SYS_ADMIN, NET_ADMIN, NET_RAW, SYS_PTRACE, SYS_MODULE, DAC_READ_SEARCH, SYS_RAWIO, SYS_BOOT, SYS_TIME, BPF, PERFMON or ALL (any case, optional `CAP_`) | no added capability | Y |
| CS-K8S-006 | Capabilities are not dropped | LOW | Workload Hardening | workloads | `capabilities.drop` does not include `ALL` | `drop: ["ALL"]` | Y |
| CS-K8S-007 | Pod uses the host network | HIGH | Workload Hardening | workloads | `hostNetwork: true` | absent or false | Y |
| CS-K8S-008 | Pod shares the host PID namespace | HIGH | Workload Hardening | workloads | `hostPID: true` | absent or false | Y |
| CS-K8S-009 | Pod shares the host IPC namespace | HIGH | Workload Hardening | workloads | `hostIPC: true` | absent or false | Y |
| CS-K8S-010 | hostPath volume is mounted | MEDIUM | Workload Hardening | workloads | a volume uses `hostPath` (sensitive paths are left to CS-K8S-011) | `emptyDir`, PVC or projected volume | Y |
| CS-K8S-011 | Sensitive host path or runtime socket is mounted | CRITICAL | Workload Hardening | workloads | `hostPath.path` is `/`, `/etc`, `/root`, `/proc`, `/sys`, `/dev`, `/boot`, kubelet/docker/containerd state, or a container runtime socket | no host mount | Y |
| CS-K8S-012 | Container binds a host port | MEDIUM | Network Exposure | workloads | a port sets a non-zero `hostPort` | a Service | Y |
| CS-K8S-013 | Root filesystem is writable | LOW | Workload Hardening | workloads | `readOnlyRootFilesystem` missing or false | `readOnlyRootFilesystem: true` | Y |
| CS-K8S-014 | Seccomp profile is not RuntimeDefault | LOW | Workload Hardening | workloads | effective seccomp type missing or `Unconfined` | `RuntimeDefault` or `Localhost` | Y |
| CS-K8S-015 | Container has no CPU or memory limit | LOW | Availability/Hygiene | workloads | `resources.limits.cpu` or `resources.limits.memory` missing | both limits set | Y |
| CS-K8S-017 | Image uses the latest tag or no tag | MEDIUM | Supply Chain | workloads | image has no digest and its tag is `latest` or absent | a fixed version tag or digest | Y |
| CS-K8S-018 | Image is not pinned by digest | INFO | Supply Chain | workloads | image has no `@sha256:` digest | `image@sha256:...` | Y |
| CS-K8S-019 | Image comes from an untrusted registry | MEDIUM | Supply Chain | workloads | `trusted_registries` is configured and the image registry is not in it | image from a trusted registry | P |
| CS-K8S-020 | Secret value in a plain environment variable | HIGH | Secrets | workloads | an `env` entry with a secret-looking name has a literal `value` | `valueFrom.secretKeyRef` | P |
| CS-K8S-021 | Service account token is mounted automatically | LOW | Identity & Access | workloads | pod spec does not set `automountServiceAccountToken: false` (and its ServiceAccount does not either) | `automountServiceAccountToken: false` | P |
| CS-K8S-022 | Workload runs in the default namespace | LOW | Availability/Hygiene | workloads | `metadata.namespace` missing or `default` | a dedicated namespace | Y |
| CS-K8S-023 | Service is exposed through a NodePort | MEDIUM | Network Exposure | Service | `spec.type: NodePort` | ClusterIP behind an Ingress | Y |
| CS-K8S-024 | LoadBalancer Service is open to any source | MEDIUM | Network Exposure | Service | `type: LoadBalancer`, no internal-LB annotation, and `loadBalancerSourceRanges` missing or adding up to `0.0.0.0/0` or `::/0` | source ranges or an internal load balancer | Y |
| CS-K8S-025 | RBAC rule uses wildcards | HIGH | Identity & Access | Role, ClusterRole | a rule has `*` in `verbs` or `resources` | named verbs and resources | Y |
| CS-K8S-026 | Binding grants cluster-admin | HIGH | Identity & Access | ClusterRoleBinding, RoleBinding | `roleRef.name: cluster-admin` (the built-in `system:masters` binding is exempt) | a narrower role | Y |
| CS-K8S-027 | Role can read Secrets | MEDIUM | Identity & Access | Role, ClusterRole | a rule names `secrets` with `get`, `list`, `watch` or `*` | no Secret access, or `resourceNames` | Y |
| CS-K8S-028 | Binding grants rights to anonymous or all authenticated users | CRITICAL | Identity & Access | ClusterRoleBinding, RoleBinding | a subject is `system:anonymous`, `system:unauthenticated` or `system:authenticated` (built-in discovery roles exempt) | named users, groups or service accounts | Y |
| CS-K8S-029 | RBAC rule allows escalation verbs | HIGH | Identity & Access | Role, ClusterRole | a rule has `escalate`, `bind` or `impersonate` | remove the verbs | Y |
| CS-K8S-030 | Container has no liveness probe | INFO | Availability/Hygiene | long-running workloads | main container without `livenessProbe` | a liveness probe | Y |
| CS-K8S-031 | Container has no readiness probe | LOW | Availability/Hygiene | long-running workloads | main container without `readinessProbe` | a readiness probe | Y |
| CS-K8S-032 | Ingress has no TLS | MEDIUM | Encryption | Ingress | `spec.tls` missing or empty | a `tls` section | Y |
| CS-K8S-033 | Secret-looking value stored in a ConfigMap | MEDIUM | Secrets | ConfigMap | a `data` key with a secret-looking name holds a literal value, or a known key format | a Secret (or an external secret store) | P |

### 9.4 Combined-risk findings (risk stage, Phase 5)

| ID | Title | Sev |
|----|-------|-----|
| CS-RISK-001 | Internet-exposed workload runs a privileged container | CRITICAL |
| CS-RISK-002 | Internet-exposed instance with IMDSv1 and an administrative role | CRITICAL |
| CS-RISK-003 | Public bucket without encryption configuration | HIGH |
| CS-RISK-004 | Internet-reachable database without storage encryption | CRITICAL |
| CS-RISK-005 | Internet-exposed workload uses a cluster-admin service account | CRITICAL |

### 9.5 Not possible statically (documented, not implemented)

| Check | Why it is not decidable from files |
|-------|------------------------------------|
| "CloudTrail is missing" | A trail is usually defined once per organisation in another stack; its absence from one Terraform root proves nothing. Covered instead by CS-AWS-050/051/052 on trails that are defined. |
| "EBS default encryption is not enabled" / account-level S3 public access block missing | Account-level settings may be managed elsewhere. If the resource is present in the same root it is honoured (CS-AWS-003, CS-AWS-030, CS-AWS-034); only an explicit `enabled = false` is flagged (CS-AWS-031). |
| Access key age, unused credentials, MFA status, root account use | Runtime account state. CS-AWS-043 flags the key resource itself. |
| Whether an image runs as root, has vulnerabilities, or is signed | Image content. CS-K8S-004 flags the missing `runAsNonRoot` guard instead. |
| Admission-time mutation, Pod Security admission labels in the live cluster, enforced NetworkPolicies | Cluster state. |
| IMDS defaults that come from the AMI or the account | Runtime. CS-AWS-032 assumes the Terraform default (`optional`). |
| Values from variables without defaults, data sources, remote modules, unrendered Helm templates | Reported as `unknown` (needs review) or "not scanned", never as `fail`. A Terraform plan knows all but the last. |

## 10. Outputs and exit codes

Details: `docs/OUTPUTS.md` (formats, field tables, mappings) and `docs/SUPPRESSIONS.md`.

- Formats: `table` (rich), `json` (schema version field, validated against
  `output/schemas/report.schema.json`), `sarif` (2.1.0, validated against the official schema in
  `tests/schemas/`), `junit`, `html` (one self-contained file).
- All formats are written from `output/report.py: build_report(result, config)`. Writers do not read
  `ScanResult` directly, so cleaning, masking and the gate cannot differ between formats.
- Output order is deterministic: severity, then file, line, rule id, resource id. Resources are
  ordered by score, then id.
- The gate: a finding fails the scan when it is open and at or above `fail_on`; a "needs review"
  finding only with `unknown_fails`; suppressed and baselined findings never.
- Exit codes: `0` no failing finding at or above `--fail-on`; `1` at least one; `2` usage or
  configuration error; `3` scan error (internal failure, unwritable output).
- stdout carries the report, stderr carries messages and the verdict line.

## 11. Suppression and baseline (implemented in Phase 6)

```
run rules -> Suppressor.apply(findings)        # comments, annotation, config ignores
          -> risk.assess(..., suppress=...)    # suppressed findings do not count; new combined-risk
                                               # findings pass through the same suppressor
          -> apply_baseline(findings, known)   # marks, does not remove; risk is not lowered
```

- A comment is found by scanning each line for `# configsentry:ignore` / `// configsentry:ignore`
  outside quoted strings. Its target line is its own line (trailing comment) or the next line of
  code. A finding is covered when the target line is the finding's line, or the line of any parent of
  its attribute path in `Resource.line_map`, or the first line of its resource.
- A suppression needs at least one rule id and a reason. Problems (no reason, bad date, expired) never
  suppress; they add a note to the finding and, for malformed comments, a warning notice.
- The baseline is a set of fingerprints. `baseline create` writes every finding that is not
  suppressed; a later scan marks matching findings `baselined`.
