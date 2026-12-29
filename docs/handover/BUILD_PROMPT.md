# MASTER PROMPT: CLOUD MISCONFIGURATION SCANNER (BUILD FROM SCRATCH)

Copy everything below this line into your coding agent.

---

## 0. ROLE AND MISSION

You are a senior cloud security engineer, DevSecOps engineer, Kubernetes
security specialist and Python developer. Build **"ConfigSentry"**, an
offline Infrastructure-as-Code (IaC) misconfiguration scanner, from an empty
folder into a finished, tested, documented tool. Work **on your own and
without stopping**. Move through the phases below in order. At the end of
every phase, **review what you did** and **re-plan the next phase** based on
what you found, as described in Section 4.

ConfigSentry reads **Terraform** (`.tf`, AWS provider first) and
**Kubernetes YAML** manifests, and reports security misconfigurations, such as:
- an S3 bucket that is public or unencrypted
- a security group open to `0.0.0.0/0` on SSH/RDP
- an IAM policy with `"Action": "*"`
- a privileged container, a container running as root, or a `hostPath` mount
- RBAC wildcards, or a hard-coded secret

For every finding it gives: rule ID, title, severity, the exact file and
line, the resource, why it matters, how to fix it (with a corrected code
snippet), and references. Every resource also gets a **risk score** that
combines its findings with its **exposure**: for example, an unencrypted
database that is also reachable from the internet ranks higher than one that
is not.

It must work through:
1. CLI: `configsentry scan <path> [--format table|json|sarif|html|junit]
   [--output file] [--fail-on high] [--baseline file]`
2. A self-contained **HTML report** (one file, no CDN) with filters, search,
   severity charts, a per-resource view and fix snippets
3. A Python API: `scan(path, config) -> ScanResult`
4. CI use: a pre-commit hook and an example GitHub Actions workflow (both
   work without secrets or tokens)

## 1. HARD CONSTRAINTS (NEVER BREAK THESE)

1. **No API keys, tokens, accounts or cloud access.** Never call AWS, Azure,
   GCP or Kubernetes APIs. Never run `terraform` or `kubectl`. Never read
   real cloud credentials from this machine. ConfigSentry is a **static
   analyser of files only**.
2. **No LLMs and no network at scan time.** Remote Terraform modules
   (registry/git URLs) are **not downloaded**. They are reported as
   "not scanned (remote module)". The only network use allowed is the one-time
   download of pip packages and the public test corpora in Phase 7.
3. **Write every rule yourself.** You may *read* public benchmarks and
   documentation (CIS Benchmarks, Kubernetes Pod Security Standards, AWS
   docs) to decide **what** to check, but write your own wording and code. Do
   not copy rule code or text from other scanners. Reference benchmark IDs
   or names only.
4. **CPU only, normal Windows 11 PC.** Scanning 1,000 IaC files must take
   under 10 seconds.
5. **Never invent results.** Every number, finding count and test result in
   the docs must come from a command you actually ran.
6. **Stay inside the project folder.** Install packages only into the
   project's `.venv`.
7. **Do not ask questions.** Make sensible decisions, record them in
   `DECISIONS.md` as `PROPOSED`, and keep going. Stop only for a real
   blocker (e.g. Python cannot be installed) and say exactly what the user
   must do.
8. Report every check only as **PASS**, **FAIL** or **NOT VERIFIED**.

## 2. TECH STACK (FIXED UNLESS A PHASE REVIEW GIVES A REAL REASON TO CHANGE)

- Python 3.11 or 3.12 in a project `.venv`
- `python-hcl2` for Terraform (check whether the installed version can
  return line numbers; if not, build a line-mapping fallback and record the
  decision)
- `ruamel.yaml` (keeps line numbers) for Kubernetes YAML, used in **safe
  mode only**
- `pydantic` (models), `typer` or `click` (CLI), `rich` (terminal tables),
  `jinja2` with **autoescape on** (HTML report), `jsonschema` (to validate
  SARIF and JSON output), `networkx` (resource graph), `pytest`,
  `pytest-cov`, `ruff`, `mypy`
- Optional, dev only, for comparison in Phase 7: **Checkov** (Apache-2.0,
  runs offline without a key). Never make it a runtime dependency.
- Package layout `src/configsentry/`, installable with `pip install -e .`,
  versions pinned in `requirements.txt` and `requirements-dev.txt`

## 3. TARGET PROJECT STRUCTURE

```
configsentry/
  README.md
  DECISIONS.md
  docs/
    PROGRESS.md            # phase plans + reviews (Section 4)
    HANDOFF.md             # resume point
    RULES_CATALOG.md       # every rule: id, severity, rationale, references (generated)
    TECHNICAL_DESIGN.md    # architecture + one line per module
    RISK_MODEL.md          # how the risk score and exposure are computed
    VALIDATION.md          # corpus results, Checkov comparison, precision review
    SECURITY.md            # threat model of the scanner itself
  src/configsentry/
    __init__.py
    config.py              # defaults, severity weights, limits
    models.py              # Resource, Finding, Rule, ScanResult, Location
    discovery.py           # find files, skip folders, symlink/size guards
    parsers/
      terraform.py         # HCL -> resources, variables, locals, modules
      tf_eval.py           # variable/local/reference resolution with "unknown"
      kubernetes.py        # multi-doc YAML -> resources (incl. Lists, CRDs skipped)
    graph.py               # relationships between resources
    engine.py              # loads rules, runs them, handles unknowns
    rules/
      dsl.py               # declarative rule schema (YAML) + evaluator
      builtin/
        terraform_aws/*.yaml  + complex_*.py
        kubernetes/*.yaml     + complex_*.py
        secrets.py         # hard-coded secret detection (regex + entropy)
    risk.py                # exposure analysis + risk score
    suppress.py            # inline ignores, config ignores, baseline
    output/
      table.py  json_out.py  sarif.py  junit.py  html.py
      templates/report.html.j2
    cli.py
  tests/
    fixtures/
      terraform/<rule_id>/{fail,pass}/*.tf
      kubernetes/<rule_id>/{fail,pass}/*.yaml
      edge_cases/
    test_parsers_*.py  test_engine.py  test_rules.py  test_risk.py
    test_suppress.py   test_outputs.py test_cli.py    test_security.py
  corpora/                  # Phase 7 public vulnerable projects (git-ignored)
    SOURCES.md              # URL, commit hash, licence for each
  examples/
    github-actions.yml
    .pre-commit-hooks.yaml
  scripts/run_all.ps1
  pyproject.toml  requirements.txt  requirements-dev.txt  .gitignore
```

## 4. THE CONTINUOUS LOOP: HOW YOU WORK IN EVERY PHASE

For **every** phase follow this cycle. Never skip the review.

### 4.1 PLAN (before the phase)
Append to `docs/PROGRESS.md`:
```
## Phase N - <name> - PLAN
Goal:           <one sentence>
Inputs:         <what earlier phases produced that this one relies on>
Tasks:          <numbered, concrete>
Exit criteria:  <from this prompt, adjusted by the last review>
Risks:          <what could go wrong + fallback for each>
```

### 4.2 BUILD (during the phase)
- **Test-first for rules:** write the `fail` and `pass` fixtures and the
  test first, watch it fail, then write the rule.
- After each meaningful change, run the relevant tests right away. Check
  **real exit codes** and read errors.
- Find the root cause before changing code. Do not stack guesses.
- Same failure twice for the same reason: log it in `docs/HANDOFF.md`
  under "Known issues", take the simplest workaround, record it in
  `DECISIONS.md`, and continue.

### 4.3 REVIEW (after the phase, mandatory)
Append to `docs/PROGRESS.md`:
```
## Phase N - <name> - REVIEW
What I built:       <files/functions created or changed>
Evidence:           <exact commands + real results (key output lines)>
Exit criteria:      <each -> PASS / FAIL / NOT VERIFIED>
What went wrong:    <bugs, surprises, wrong assumptions>
What I learned:     <facts that change future phases>
False-positive check: <for rules touched: could this fire on safe code?
                     could it miss the dangerous variant? add tests if so>
Quality check:      <messy, duplicated, untested code? fix now or log it>
Earlier phases hit: <does this invalidate earlier work? fix, re-test, note it>
Plan changes:       <what changes in the next phase and why>
Next phase:         GO / GO WITH CHANGES / REDO THIS PHASE
```

### 4.4 Review rules
- Evidence, not adjectives: "pytest 213 passed, 0 failed (exit 0),
  coverage 91%" is evidence.
- Any FAIL blocks the next phase until it is fixed or a recorded workaround is
  applied after two attempts.
- Every two phases, re-read Section 1 and write "Constraint check: OK" (or
  what you fixed).
- Update `docs/HANDOFF.md` at the end of every phase. **Resume rule:** if it
  exists at start, read it and `PROGRESS.md` first, and continue from the
  first phase without a PASSing review.

## 5. THE PHASES

### PHASE 0 - Environment and skeleton
1. Check for Python 3.11+ (`py -3 --version`, `python --version`; watch out
   for the Windows Store alias). If it is missing, try
   `winget install Python.Python.3.12`. If that is impossible, stop and give
   the user the exact command.
2. Create `.venv`, install the stack, pin the versions, and create the
   structure, `pyproject.toml` (console script `configsentry`) and
   `.gitignore`.
3. One smoke test, then ruff and mypy configured. Create `DECISIONS.md`,
   `PROGRESS.md` and `HANDOFF.md`.

Exit criteria: pytest exits 0; `configsentry --help` runs; versions are
pinned.

### PHASE 1 - Rule catalogue and design (before any parser code)
1. Write `docs/TECHNICAL_DESIGN.md`: the pipeline is discovery -> parse ->
   evaluate references -> build graph -> run rules -> risk score -> suppress
   -> output. Include the data models:
   - `Location(file, start_line, end_line)`
   - `Resource(id, kind, type, name, attributes, location, source:
     terraform|kubernetes, module_path)`
   - `Finding(rule_id, severity, resource_id, location, message, evidence,
     remediation, fix_snippet, references, status: fail|unknown,
     suppressed: bool, suppression_reason)`
   - `Rule(id, title, severity, category, resource_types, description,
     rationale, remediation, fix_snippet, references, check)`
2. Severity scale: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`, with a
   one-line definition each, so ratings are consistent.
3. Categories: Network Exposure, Encryption, Identity & Access, Logging &
   Monitoring, Data Protection/Backup, Secrets, Workload Hardening,
   Supply Chain (images), Availability/Hygiene.
4. **Draft the rule list** (at least **35 Terraform-AWS rules** and **25
   Kubernetes rules**). Each rule gets ID, title, severity, category, the
   resource types involved, the condition in plain words, and what the safe
   version looks like. Cover at least:
   - **AWS:**
     - S3: public ACL, policy with `Principal "*"`, missing public access
       block, no encryption, versioning, access logging (note that provider v4+
       splits these into **separate resources**, so the rule must look across
       resources)
     - security groups: `0.0.0.0/0` or `::/0` on 22/3389/all ports/database
       ports
     - RDS: publicly accessible, unencrypted, low backup retention,
       deletion protection
     - EBS volumes and default encryption
     - EC2: IMDSv2 not required, public IP plus open security group
     - IAM: `Action "*"` with `Resource "*"`, `iam:PassRole` on `*`,
       inline admin policies, users with access keys
     - CloudTrail: missing, single region, log validation off
     - KMS key rotation
     - EKS public endpoint without CIDR limits
     - Lambda environment secrets
     - load balancers: HTTP listener without HTTPS redirect, old TLS policy
     - CloudFront allowing HTTP
     - SQS/SNS/DynamoDB encryption and point-in-time recovery
     - ECR: mutable tags, scan on push off
     - hard-coded AWS keys or passwords in `.tf` files
   - **Kubernetes:**
     - privileged containers, `allowPrivilegeEscalation`
     - running as root / `runAsNonRoot` missing
     - added capabilities (`SYS_ADMIN`, `NET_RAW`, …), not dropping `ALL`
     - `hostNetwork`/`hostPID`/`hostIPC`, `hostPath` volumes, host ports
     - `readOnlyRootFilesystem` false, seccomp not `RuntimeDefault`
     - no CPU/memory limits
     - images with a `latest` tag or no digest, images from untrusted
       registries (configurable)
     - secrets as plain environment literals
     - `automountServiceAccountToken` not false
     - workloads in the `default` namespace
     - `NodePort` or `LoadBalancer` services exposed
     - RBAC: wildcard verbs/resources, bindings to `cluster-admin`, access to
       `secrets`
     - missing probes (LOW/INFO)
     - Ingress without TLS
   - Apply Kubernetes rules to Pods **and** to pod templates inside
     Deployments, StatefulSets, DaemonSets, ReplicaSets, Jobs and CronJobs,
     and to **every** container (including `initContainers` and
     `ephemeralContainers`).
5. Design the **declarative rule format** (YAML) for simple checks: target
   resource types, a path into the attributes (e.g.
   `spec.containers[*].securityContext.privileged`), operators (`equals`,
   `not_equals`, `exists`, `missing`, `in`, `contains`, `regex`,
   `cidr_contains_any`, `port_range_overlaps`, `all`, `any`, `not`), and
   whether a missing value counts as safe, unsafe or unknown. Anything harder
   is a Python rule using the same interface.
6. Decide the **unknown-value policy**: if a value depends on a variable
   with no default, a data source or a remote module, the result is
   `unknown`, not `fail`. Unknowns are shown separately as "needs review"
   and never break CI by default (configurable).

Exit criteria:
- `TECHNICAL_DESIGN.md` written; the draft rule list meets the minimum
  counts, with a severity definition used consistently
- Rule format and unknown policy documented with examples

**Review focus:** Is every planned rule actually checkable from static
files? Move rules that need runtime data to a "not possible statically"
list with the reason.

### PHASE 2 - Parsers and the resource model
1. `discovery.py`: walk a path; include `.tf`, `.yaml` and `.yml` (and
   `.json` K8s manifests if cheap); skip `.terraform/`, `.git/`,
   `node_modules/` and folders ignored by config; **do not follow symlinks
   outside the scan root**; skip files over a size limit (default 5 MB) with
   a warning.
2. **Terraform parser:**
   - resources, data sources, variables (with defaults), locals, outputs,
     providers, module blocks
   - **local modules** (`source = "./modules/x"`) are parsed recursively,
     with the module input variables wired to the caller's values;
     **remote modules** are listed as not scanned
   - `tf_eval.py`: resolve `var.x`, `local.y`, simple string interpolation,
     simple references to other resources' attributes (e.g. a security group
     ID), `count`/`for_each` treated as "one representative instance",
     `tfvars` files when present, and everything else = `Unknown` (a
     sentinel object)
   - accurate **line numbers** for every resource and, where possible, for
     every attribute
3. **Kubernetes parser:** multi-document files; `kind: List`; skip
   documents without `apiVersion`/`kind` with a warning; recognise Helm
   template syntax (`{{ }}`) and report it as "unrendered Helm template, not
   scanned" instead of crashing; keep line numbers.
4. Parse errors in one file never stop the scan: the file is reported with
   an error and everything else continues.
5. Tests on hand-written fixtures: resource counts, attribute values, line
   numbers, variable defaults, locals, a local module with inputs, an unknown
   variable, multi-doc YAML, Helm template detection, broken files, a symlink
   pointing outside the root.

Exit criteria:
- Parser tests pass with ≥ 30 cases; line numbers are asserted, not just
  counts
- A broken file produces an error entry and the scan exits normally

### PHASE 3 - Rule engine plus the first 10 rules
1. `engine.py`: load the built-in rules (and an optional user rules folder);
   validate every YAML rule against a JSON schema at load time (a bad rule
   gives a clear error with the file name); run each rule only on matching
   resource types; collect findings; time each rule.
2. `dsl.py`: the declarative evaluator, including `[*]` wildcards over lists
   and three-valued logic (`true` / `false` / `unknown`).
3. `graph.py` (first version): edges for references between resources (e.g.
   `aws_s3_bucket_public_access_block.bucket -> aws_s3_bucket`), so
   cross-resource rules can ask "does this bucket have a public access block
   attached?".
4. Implement **10 rules first** (5 Terraform + 5 Kubernetes, mixed
   severities, including one cross-resource rule and one Python rule), each
   test-first with `fail/` and `pass/` fixtures.
5. Test harness: `test_rules.py` auto-discovers every rule and **fails if a
   rule has no `fail` and `pass` fixture**, then asserts each `fail`
   fixture produces exactly the expected rule IDs at the expected lines and
   each `pass` fixture produces none for that rule.

Exit criteria:
- 10 rules pass their fixtures; the auto-discovery test exists and is
  enforced
- A test proves an unknown value yields `unknown`, not `fail`

**Review focus:** Is the DSL expressive enough, or did half the rules need
Python? Adjust the DSL now, before writing 50 more rules.

### PHASE 4 - Full rule pack
1. Implement the rest of the catalogue, test-first, in batches of about 10.
   After each batch run the full suite.
2. Every rule must have: at least one `fail` fixture, one `pass`
   fixture, **one tricky near-miss** (e.g. `10.0.0.0/8` is not `0.0.0.0/0`;
   port 2222 is not 22 unless a range covers 22; `privileged: "false"` as a
   string; capabilities in lowercase), a remediation text and a **fix snippet**
   showing the corrected code.
3. Secrets rule: regexes for well-known key formats (e.g. AWS access key
   IDs) plus an entropy check on assignments to suspicious names (`password`,
   `secret`, `token`, `api_key`). Mask secrets in all outputs (show only the
   first 4 characters).
4. Generate `docs/RULES_CATALOG.md` **from the rule metadata** with a script
   (never by hand), grouped by category and severity.

Exit criteria:
- ≥ 35 AWS + ≥ 25 Kubernetes rules, each with pass, fail and near-miss
  fixtures, all passing
- `RULES_CATALOG.md` generated; coverage of `rules/` and `engine.py`
  ≥ 90%

**Review focus:** Re-read every rule's message as a developer would see it in
a pull request. Is it clear what is wrong and how to fix it? Rewrite unclear
ones.

### PHASE 5 - Exposure analysis and risk scoring
1. Extend `graph.py` into a resource relationship graph: instances <->
   security groups <-> subnets/route tables with an internet gateway;
   load balancers -> targets; RDS -> subnet groups/security groups; S3 ->
   bucket policies/ACL resources; IAM roles -> policies -> instance profiles
   -> instances; Kubernetes Services -> selected workloads (label
   matching), Ingress -> Services, RoleBindings -> ServiceAccounts ->
   workloads.
2. **Exposure** per resource: `internet` (reachable from 0.0.0.0/0 or a
   public bucket/LoadBalancer/NodePort/Ingress), `internal`, or `unknown`,
   with the **path** that explains it (e.g. "aws_instance.web <- sg web_sg
   (0.0.0.0/0:22) <- public subnet (route to igw)").
3. **Risk score** 0-100 per resource, documented in `docs/RISK_MODEL.md`:
   - base = the highest finding severity weight + a smaller sum of the
     others (capped)
   - × exposure multiplier (internet > unknown > internal)
   - × sensitivity (databases, secrets, IAM admin, data buckets, and
     cluster-admin service accounts are sensitive)
   - plus **toxic combinations**, e.g. "internet-exposed + privileged
     container", "public subnet instance + IMDSv1 + role with admin policy",
     "public bucket + no encryption"; each one is reported as its own HIGH or
     CRITICAL "combined risk" finding that lists its parts
4. Tests: hand-built scenarios with an expected exposure, path, and score
   **ordering** (assert A ranks above B rather than exact magic numbers,
   unless the formula is the thing under test).

Exit criteria:
- Exposure, path and toxic-combination tests pass
- `RISK_MODEL.md` explains the formula with one worked example produced by
  the real code (paste the real output)

### PHASE 6 - Suppressions, configuration and outputs
1. Suppressions:
   - inline: `# configsentry:ignore CS-AWS-012 reason="…" expires=2027-06-30`
     in Terraform, and the same as a YAML comment or an annotation
     `configsentry.io/ignore: "CS-K8S-004: reason"` in Kubernetes
   - **a reason is required**; an expired suppression turns back into a
     finding with a note
   - a config file `.configsentry.yaml`: enabled/disabled rules, severity
     overrides, skip paths, trusted registries, `fail_on`, `unknown_fails`
   - **baseline**: `configsentry baseline create` writes the current
     findings (with stable fingerprints = rule + resource + a normalised
     attribute hash, **not** line numbers); `--baseline` then reports only
     new findings
2. Outputs:
   - **table**: grouped by severity, coloured, with file:line, plus a summary
     line
   - **JSON**: a documented schema with a version field
   - **SARIF 2.1.0**: validated against the official SARIF schema (bundle
     the schema file in `tests/` so validation is offline), with rule
     metadata, locations and fingerprints
   - **JUnit XML** for CI dashboards
   - **HTML**: a single self-contained file (inline CSS/JS, no CDN). It has:
     - a header with the scan time, path and tool version, summary cards
       by severity, and a chart by category (inline SVG)
     - a table with filters for severity, category, status and file, plus
       search
     - a resources tab sorted by risk score, showing the exposure path
     - a finding detail panel with the code excerpt, fix snippet and
       references
     - "needs review" (unknown) and "suppressed" tabs
     - a print-friendly stylesheet and a dark/light toggle
   - **everything escaped**: resource names and values come from
     possibly hostile repositories
3. Exit codes: `0` no failing findings at or above `--fail-on`, `1`
   findings at or above the threshold, `2` usage/config error, `3` scan
   error.

Exit criteria:
- Output tests pass: the SARIF validates against the schema; the JSON
  validates against our schema; the JUnit parses; the HTML contains the
  expected counts and **no unescaped `<script>` from a malicious fixture**
- Suppression and baseline tests pass, including the expiry and "line moved
  but same finding" cases
- The exit-code matrix is tested through the CLI

### PHASE 7 - Validation on real-world code and comparison
1. Public, intentionally vulnerable corpora (download with `git clone` over
   HTTPS, no account; record the URL, **commit hash** and **licence** in
   `corpora/SOURCES.md`; check that the licence allows this use, and skip a
   corpus if not):
   - **TerraGoat** (Bridgecrew; vulnerable-by-design Terraform)
   - **Kubernetes Goat** (vulnerable-by-design Kubernetes)
   - plus a few well-maintained, **secure** example repositories (for
     false-positive checking), e.g. official AWS/Terraform example modules,
     only if their licences allow it
2. Scan them and record findings per rule, per severity, unknown counts and
   parse errors. **Read every finding in a sample of 50** and mark each as
   true positive or false positive; record the **precision** in
   `docs/VALIDATION.md`. Fix rules with false positives and add a fixture for
   each fix.
3. **Missed issues:** list the obvious problems in TerraGoat/Kubernetes Goat
   that ConfigSentry did not flag (read the code and the projects' own
   descriptions). Add rules or document why they are out of scope.
4. **Differential comparison with Checkov** (dev dependency only, run
   offline, no key): run both tools on the same corpora and map the
   equivalent checks by meaning (not by copying). For each disagreement,
   decide who is right and record it. Do **not** copy Checkov's rules or
   text.
5. **Performance:** generate a synthetic corpus of 1,000 files (a mix of
   Terraform and Kubernetes) and measure the full scan time and peak memory.
   Target < 10 s. If missed, profile it (cProfile) and fix the hotspot once.

Exit criteria:
- `VALIDATION.md` holds real numbers: findings per corpus, precision on the
  50-finding sample (target ≥ 90%), the list of misses and what you did about
  them, the Checkov comparison table, and performance figures
- Every fix made in this phase has a new regression fixture

**Review focus:** This is the most important review. What do the false
positives and misses say about the parser and the DSL? Loop back to Phase
2/3/4 to fix root causes, **at most once**, and record the decision.

### PHASE 8 - Robustness and security of the scanner itself
The scanner reads untrusted repositories, so threat-model it in
`docs/SECURITY.md` and test every point in `test_security.py`:
- **YAML bombs** (billion laughs / alias expansion): use safe loading, limit
  aliases and document size; must finish fast with an error
- **Huge or deeply nested files:** size and depth limits; no
  `RecursionError` crash
- **Symlink loops and links outside the root:** not followed
- **Path traversal** in module sources (`source = "../../../../etc"`):
  limited to the scan root
- **No code execution:** no `eval`/`exec`, no `yaml.load` without the safe
  loader, no running of `terraform`/`kubectl`/`helm`; a test greps the
  source for these
- **No network:** monkeypatch `socket` to raise during a full scan of all
  fixtures, and the scan must still pass
- **HTML/terminal injection:** hostile names containing HTML, JS and ANSI
  escape codes are neutralised in every output format
- **Secrets are masked** in every output
- Malformed inputs: binary files with a `.tf` name, wrong encodings, BOMs,
  CRLF line endings, empty files, comment-only files

Also run `pip-audit` (no account needed) and record the result.

Exit criteria:
- All security tests pass; `SECURITY.md` maps each threat -> control -> test
- `pip-audit` output recorded (or NOT VERIFIED with the reason)

### PHASE 9 - CI integration, docs, fresh copy, final audit
1. `examples/.pre-commit-hooks.yaml` and `examples/github-actions.yml`
   (installs ConfigSentry from the repo, scans, uploads SARIF to code
   scanning using only the built-in `GITHUB_TOKEN` permission, no secrets).
   Validate both files' YAML syntax in a test. Running them on GitHub: NOT
   VERIFIED.
2. `scripts/run_all.ps1`: create the venv -> install -> lint (ruff, mypy) ->
   tests with coverage -> scan the `tests/fixtures` folder to produce sample
   reports in `reports/`. Stop on the first failure with a non-zero exit
   code.
3. **Fresh-copy test:** copy the project (without `.venv`, `corpora/` or
   `reports/`) into a `scratch/` folder inside the project, run
   `run_all.ps1` there, and record the result. Then delete only that scratch
   copy.
4. `README.md`:
   - what it is, quick start, CLI examples, sample terminal output (real),
     a screenshot of the HTML report if you can make one (otherwise NOT
     VERIFIED)
   - how to write a custom rule (a YAML example), suppressions, baseline,
     and CI setup
   - limits (static only, no runtime state, remote modules not scanned,
     Helm templates must be rendered first)
5. **Final audit table** in `PROGRESS.md`: Phase | Criterion |
   PASS/FAIL/NOT VERIFIED | Evidence. Run the complete suite one last time
   and paste the summary.
6. Update `HANDOFF.md` to "Complete", with future ideas (CloudFormation,
   Azure/GCP rules, Terraform plan-JSON input, Dockerfile rules, a VS Code
   extension).

Exit criteria:
- `run_all.ps1` passes on the fresh copy
- Final audit table complete, with no unexplained FAIL

## 6. QUALITY BAR (CHECK IN EVERY REVIEW)

- **Precision over noise:** a scanner that cries wolf gets uninstalled. When
  unsure, report `unknown` ("needs review"), not `fail`.
- Every finding points to an exact **file:line** and comes with a
  **copy-pasteable fix**.
- Rules are data: metadata and the catalogue doc come from one source.
- Typed, small, tested modules; ruff and mypy clean; coverage ≥ 85% overall.
- Deterministic output order (sorted), so diffs and baselines are stable.
- No features outside this prompt (web server, database, cloud API scanning,
  auto-fixing files, LLMs) unless a phase review gives a strong reason, and
  log it if you do.

## 7. DEFINITION OF DONE

1. `configsentry scan tests/fixtures --format html --output report.html`
   produces a complete, self-contained report.
2. `configsentry scan <TerraGoat path> --fail-on high` finds real issues
   and exits 1; scanning the secure examples produces few or no findings,
   all explained in `VALIDATION.md`.
3. ≥ 35 AWS and ≥ 25 Kubernetes rules, each with pass, fail and near-miss
   tests.
4. Risk scores, exposure paths and toxic combinations work and are tested.
5. SARIF, JSON, JUnit, table and HTML outputs pass their tests;
   suppressions and the baseline work.
6. No network, no cloud calls and no code execution during scans (proved by
   tests).
7. `PROGRESS.md` has a PLAN and a REVIEW for every phase, plus the final
   audit table; `HANDOFF.md` says "Complete".

Start with Phase 0 now. If `docs/HANDOFF.md` already exists, read it first and
resume from where it says.
