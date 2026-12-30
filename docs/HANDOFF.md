# ConfigSentry - handoff

**Status: Complete.** Phase 14, a check of every feature and all logic of the finished tool (the
owner: "see if any errors are there test evry feature and logic and fix them after that if had
any"), was done on 22 December 2026. 163 findings came from my own probes and from five
independent reviewers; each was reproduced first. 160 are fixed, each with a test that failed
before the fix (four of them leave a documented rest), and 3 are documented limits or not a
defect, with the reason. What was found and its state: `reports/phase14/findings*.md`; the
review with the evidence: the last section of `docs/PROGRESS.md`; the choices: D-097 to D-108,
approved by the owner the same day ("Approve them"). Checked at the end: 2,871 tests pass, `ruff check`, `ruff format --check` and `mypy` are
clean, and `scripts/run_all.ps1` passes on a fresh copy (567 files, coverage 94%, "ALL STEPS PASSED
in 446 s"; `reports/phase14/fresh-copy.log`).

Afterwards, on the owner's "Update the docs": `docs/VALIDATION.md` section 11 gives the results of
the six corpora after Phase 14 and the cause of every finding that differs from 2 December, so the
maintained repositories' findings are all explained again (definition of done 2). The README's
numbers follow. The reports of that day are in `reports/phase14/corpora/` and
`reports/phase14/checkov/`; the review is the last section of `docs/PROGRESS.md`.

If work starts again, write what is being done into this file first (see the lesson about this
file below).

## Handover (20 December 2026): start here
The owner asked for the chat to be exported so that another agent can continue, and then for
everything to be in the docs folder ("have everything docs folder"). It is all in
`docs/handover/`: a brief (`CONTINUE_HERE.md`, the file to read first, with a prompt to give the
next agent), both chats in readable form (`chat_export_build.md`, `chat_export.md`), a copy of
the build prompt (`BUILD_PROMPT.md`), seven pictures of the HTML report, the output of the last
checks, the complete records of both chats (`raw/`; e-mail addresses are masked in them, and
the folder is kept out of Git all the same), and the two scripts that made them (`tools/`).
Decision D-090 covers the handover. The same points in short, for the agent that continues:
- Nothing is half done. Checked on 22 December 2026 after Phase 14: 2,871 tests pass, `ruff check`,
  `ruff format --check` and `mypy` are clean, and `scripts/run_all.ps1` passes on a fresh copy (last
  sections of `docs/PROGRESS.md`, raw output in `reports/phase13/`).
- Read this file, then the last sections of `docs/PROGRESS.md` (Phase 11 to Phase 14). `DECISIONS.md` has every choice that was made without asking.
- The design and motion of the HTML report (D-095) are approved: the owner was asked "Do you approve
  the new design (D-095)?" and answered "Approve the design" on 22 December 2026. It replaces parts
  of D-088 and D-089, which are approved too, like D-094 ("aprooved and go ahead", the same day). The lists "Not verified" below say
  what no session could check.
- The choices of Phase 14 (D-097 to D-108) are approved: the owner was asked "Do you approve
  decisions D-097 to D-108?" and answered "Approve them" on 22 December 2026.
- A server that a session starts ends with it. To show the sample reports again, start the one named under "Where things
  are" (port 8643) and open `http://127.0.0.1:8643/`; `reports/localhost/` already holds the three
  reports in their final design.
- The rules the owner set for this project, all still in force: stay inside this folder; no
  questions, record choices in `DECISIONS.md` as PROPOSED; tests first; every number from a
  command; results only as PASS, FAIL or NOT VERIFIED; no commit or push unless the owner asks.
- Both chats are in `docs/handover/`: readable, and as raw logs of 27 and 33 MB. Read the
  readable ones if you want the story; unpack a raw log only to look up what a command printed.

## Final state (22 December 2026)
- 97 rules: 53 for AWS in Terraform, 34 for Kubernetes, 5 for secrets, 5 combined-risk rules. Each of
  the 92 rules that look at resources has fail, pass and near-miss fixtures;
  `docs/RULES_CATALOG.md` is generated from the rule metadata.
- The HTML report was redesigned on 6 December (Phase 11) and again on 22 December (Phase 13, below). The CIDR follow-up of 20 to 22
  December changed six rules, CS-AWS-033 and the exposure paths. Phase 12 (22 December) added
  Terraform plans as input; a scan without a plan gives what it gave before.
- Suite, lint, types, coverage and the run of `scripts/run_all.ps1` on a fresh copy: the last
  sections of `docs/PROGRESS.md` have the numbers of the final state.
- Validation on six public repositories, the comparison with Checkov and the performance figures are
  in `docs/VALIDATION.md`; the security review of the scanner itself is in `docs/SECURITY.md`.

## What Phase 10 changed
The final audit of Phase 9 ended with one FAIL: 1,000 files took 11 to 12 s on a slow processor
core (the efficiency cores of the test machine, an Intel Core i7-14700K), against a limit of 10 s.
The owner approved building parallel parsing (decision D-079). Now:
- A scan that is large enough parses its files in worker processes (`src/configsentry/parallel.py`).
  The command line decides by itself (`--jobs 0`, the default); `--jobs 1` keeps one process.
- Measured on the 1,000-file corpus: 2.6 s on a fast core and 5.0 to 5.4 s on a slow one, where one
  process takes 5.4 to 5.8 s and 10.9 to 11.9 s. All processes together need 460 MB instead of
  182 MB. Tables: `docs/VALIDATION.md` section 9.2.
- The result is the same with and without workers: compared on the six corpora, the fixture tree
  and the 1,000-file corpus (`scripts/compare_jobs.py`), and by tests.
- `scan()` in Python still uses one process unless it is given `jobs`, so a program that calls it
  without `jobs` on a slow core still needs about 11 s for 1,000 files. This is deliberate (D-081).

## What the review after Phase 10 changed
An independent re-check reproduced the suite and asked for one fix: deeply nested YAML must give
the same report in both modes. The review of Phase 10 had called that a difference in the wording
of one notice. It was more: for a file whose second document was nested 462 to 490 levels, one mode
dropped the file and the other kept its first document with its findings.
- The YAML library is now given the nesting limit and stops by count (D-086). Before, it recursed
  until Python's recursion limit, and where that struck depended on the caller's call stack.
  `max_depth` in a configuration is honoured up to 200 levels.
- `scripts/compare_jobs.py` always compares one more tree, which it writes itself: YAML nested 462
  to 490 levels and `kind: List` documents inside each other.
- Not asked for, found by probing while checking the fix (D-087): the YAML library's own warnings
  no longer reach the terminal (they quoted scanned files as they are, once per process), and an
  error of the library that is not one of its own classes no longer ends a scan. This holds in the
  three places that read YAML: manifests, the settings file, rule files.
- Timings and corpus results are unchanged; `docs/VALIDATION.md` section 9.2 has both
  measurements. Raw output of everything: `reports/phase10-review/`.
- A second independent re-check passed the fix, and the owner then approved both of its decisions,
  D-086 and D-087, on 3 December 2026.

## What Phase 11 changed
On 6 December 2026 the owner looked at the sample reports in a browser and asked: "improve the UI
UX add animations make the like a professional UI UX dev". Only the HTML report changed: its
stylesheet, its script and its template (`src/configsentry/output/templates/`).
- A bar that stays at the top (name, a small verdict, the theme switch), tabs that stay below it,
  table headings that stay visible, cards instead of table rows on a narrow screen, `/` and Escape
  for the search field, an empty state with "Clear filters", a way back to the top.
- Motion: the page builds up when it is opened, bars grow, a detail folds open, the tab marker
  slides, the theme opens as a circle. Everything runs once. It is off with
  `prefers-reduced-motion` and on paper, and the build-up plays only in a visible, focused window,
  so a capture taken right after loading is complete. `docs/OUTPUTS.md` section 6 has the rules.
- What did not change: one self-contained ASCII file, the content policy with the two hashes, no
  inline styles, no markup built from data, the chart colours, every number real from the first
  byte, readable without JavaScript.
- Three flaws of the new design were found late, by checks made for the review and not by the
  tests: on a narrow screen "No findings match these filters." stood under full lists, the theme
  could change seconds after the click where the browser was not drawing, and tiles turned grey
  for a moment while the theme changed. All three are fixed and have a test now.
- All choices are decision D-088, approved on 22 December 2026. Evidence, pictures and raw numbers: `reports/phase11/`
  and the review of Phase 11 in `docs/PROGRESS.md`.
- The follow-up, the same day: the owner saw the report on a screen about 2,000 pixels wide, in a
  column of 1,280 with empty margins, and asked for the whole screen ("would be best if it covers
  full screen with co compromise"). The page has no largest width any more. From 1,700 pixels on
  the six numbers stand beside the two charts, a detail panel shows its four parts side by side
  and the filters are one row; rule cards stand in columns. The category chart was rebuilt for
  it: every bar is an SVG of its own whose width is a share in per cent, and the names and
  numbers are text, so the bars grow with the card and the text keeps its size (before, the
  chart was one drawing 560 units wide). Decision D-089, approved on 22 December 2026; pictures at six widths in
  `reports/phase11/wide/`.

## What the CIDR follow-up changed
`0.0.0.0/1` and `128.0.0.0/1` together are the whole internet. Until 20 December only a literal
`/0` counted.
- Another agent added the check inside one list of ranges (D-091) from a WSL shell, where the test
  suite cannot run, and wrote "Complete". The suite passed later, the type check did not.
- The session of 21 and 22 December finished it (D-092): ranges are added up over all inbound rules
  of a security group and over the routes of a route table. Before, two standalone rules with one
  half each gave no finding, and the exposure path said that nothing admits the internet.
- One module does the arithmetic (`src/configsentry/cidr.py`). Rules iterate over
  `@effective_sg_ingress` for it; `@sg_ingress` is unchanged.
- What is not added up: `docs/RISK_MODEL.md` section 6. The six public repositories give the same
  findings as before.

## What Phase 12 changed
The owner was asked "Should I build Terraform plan support next?" and answered "Go" (D-093).
- `configsentry scan <folder> --plan plan.json`, and `configsentry scan plan.json` for a plan alone.
  The file comes from `terraform show -json`; ConfigSentry never runs Terraform.
- `src/configsentry/parsers/plan.py` reads the plan and puts its resources in the place of the parsed
  ones; `docs/TECHNICAL_DESIGN.md` section 6 says how, D-094 why.
- On the fixture `tests/fixtures/plan/shop` the files alone give 15 findings and 7 "needs review",
  the plan alone 23 and 1, both together 25 and 0 (`reports/phase12/shop-compare.txt`).
- The largest open point: **no plan made by Terraform was ever read.** The format is from memory. The
  first real plan should be tried by the owner, and what goes wrong turned into a fixture.
  `tests/planfile.py` builds plans for tests; `python tests/planfile.py` rewrites the fixture.
- The graph now works out the inbound rules of a security group once per group.

## What Phase 13 changed
The owner wrote "improve the UI much better than with more animations and modern animations". Only
the HTML report changed (`src/configsentry/output/html.py` and `output/templates/`).
- The report is a blueprint marked in red pencil: a drawing grid, ruled boxes, the verdict very large
  and circled, Bahnschrift for headings and numbers, new surfaces and a new dark severity ramp.
- A new chart, "Exposure and risk": one dot per resource with a finding, in three bands of exposure
  against the risk score. A click leads to the resources. `_exposure_map` in `html.py` computes it.
- Motion that explains: a build-up that any click or key ends, rows that glide to their new place,
  panels that come from the side of their tab, severities linked to categories, exposure paths that
  are drawn. Everything scripted goes through `move()` in `report.js`; `glide()` moves rows.
- The rules of Phase 11 still hold: no number counts up, nothing loops, still with reduced motion
  and on paper, finished at once for a capture, one file, the same content policy.
- With more than 400 rows only the first 14 move and nothing is measured. Keep it that way: the cost
  was measured (`reports/phase13/speed-2091-findings.txt`).
- `reports/phase13/tools/` has the scripts that drive a headless Chrome and a
  `README.txt` that says how to use them. Use them after a change: `fit.mjs` finds numbers that are cut off,
  `slide.mjs` a page that becomes wider than the screen, `states.mjs` reduced motion, keyboard,
  print and the page without JavaScript. The design before this phase is in `reports/phase13/before/`.
- `browsers.mjs` runs twelve checks in Firefox, Edge, Brave or Chrome, `real.mjs` counts frames in a
  real window (its second pass is the one that counts, and it must run alone), `spoken.mjs` writes
  down what a screen reader is given.
- All choices are decision D-095. The owner approved it on 22 December 2026: "Approve the design".
  D-096 holds three changes that the checks after it led to, PROPOSED.

## What Phase 14 changed
The owner asked for every feature and all logic to be tested and every error fixed. Nothing was
added that the owner did not ask for; what changed is what a check showed to be wrong.
- Settings and targets: a gate no longer passes because of a typing mistake or because nothing was
  read; a settings file in the scanned repository can raise the limits only up to a cap (D-097).
- Terraform is read as Terraform reads it: types and `optional()`, instances as lists and maps,
  override files, `.tfvars.json`, `count` as text, `try()`, the work limits (D-098).
- Secrets: one finding where a secret is written, values from outside are not hard-coded,
  encrypted forms and references are not secrets (D-099). A finding is known by the value it found,
  so a baseline no longer takes a new bad value for an old one (D-100); old baselines bring such
  findings back once.
- AWS rules and exposure: policies (conditions, NotPrincipal, resource policies), names that link
  resources, partly known texts, IPv4 and IPv6 apart, routes and gateways, balancers behind
  balancers, Aurora, buckets (D-102 to D-105). New modules `names.py`, `public_access.py`, `reach.py`.
- Kubernetes: a new module `kube.py` for who a pod runs as and who reaches it, with folders taken as
  clusters when names repeat (D-106); typed lists, tabs, JSON streams, other API groups, Kustomize
  patches and image tags, host paths, more providers' annotations, Windows pods (D-107).
- Plans: blocks paired by values, copies dropped only from objects that exist, secrets from outside
  inside longer texts, plans that hold manifests (D-108).
- Speed: a scan of the 1,000-file corpus takes about 1.5 times as long as after Phase 10 and still
  meets the 10 s target with the default settings (4.1 s and 7.9 s; `docs/VALIDATION.md` 9.3).
- The probes I wrote are kept in `reports/phase14/tools/` with a `README.txt`; the reviewers' cases
  were in `scratch/audit/`, which was deleted at the end, as planned.
- On the public corpora (`docs/VALIDATION.md` section 11): TerraGoat 82 -> 80, terraform-aws-rds
  32 -> 38 (four `password_wo` example passwords and two example databases with encryption off),
  terraform-aws-s3-bucket 36 -> 54 open (20 buckets without an encryption setting) and 21 -> 12
  needing review, terraform-aws-vpc 15 -> 14; each change is traced to its cause there. To compare
  again later, scan with `scripts/corpus_stats.py` and compare with `reports/phase14/corpora/`.

## Decisions that need the owner's eye
`DECISIONS.md` has D-001 to D-108. D-097 to D-108 are the choices of Phase 14; read them first,
they change what the tool reports. The owner approved them on 22 December 2026: asked "Do you
approve decisions D-097 to D-108?", the owner answered "Approve them". D-095 holds the design and motion of the HTML report and is
approved; D-088 and D-089 are its predecessors, approved as well. D-090 says
what the handover folder holds and why its raw logs are kept out of Git. D-091 and D-092 are the
CIDR follow-up. D-094 holds the design of plan support. The owner has approved twenty-two: the
twelve of Phase 14 as above; D-088, D-089 and D-094 with "aprooved and go ahead" (22 December 2026), the answer to a message that named these
three as still PROPOSED. D-095 is the
design of the HTML report ("Approve the design", 22 December 2026), D-093 the go-ahead for plan support, D-079 the one for parallel parsing. The other four were approved on 3 December 2026, each pair with the words "Yes, approve both": D-081 and D-082 (worker processes are on by default on the command line and
off by default in `scan()`, a `.configsentry.yaml` cannot set `jobs`, and automatic mode uses up
to six workers from 512 KiB of files), and, after an independent re-check of the review fix,
D-086 and D-087 (the YAML library is given the nesting limit, and a `max_depth` above 200 is
capped at 200; while a YAML file is parsed, Python warnings are switched off for the whole
process, and an error of the library no longer ends a scan). All others are marked PROPOSED.
These depart from the letter of the build prompt or settle something it left open:
- D-034: the official SARIF schema in `tests/schemas/` was downloaded once from the OASIS site. The
  prompt asks to bundle it, but its network rule names only pip packages and the Phase 7 corpora.
- D-049: Checkov (used for the comparison only) lives in a second environment, `.venv-checkov`,
  because it would have downgraded a pinned package in `.venv`.
- D-074: `tests/test_outputs.py` of the target structure is six modules here, and
  `tests/fixtures/edge_cases/` holds only a pointer to where the edge-case inputs are.
- D-076: the example workflow runs on `windows-latest` and scans `examples/demo` until `SCAN_PATH`
  is changed, because nothing was tested on Linux.
- D-084: `docs/SECURITY.md` no longer says that the package never starts a process. It starts
  worker processes of its own interpreter, in one module, and nothing else.
- There is no licence file. Choosing a licence is the owner's decision.
- Git repository (since 29 December 2026, on the owner's request): branch `main`, remote
  `origin` = `https://kr3xxz@github.com/kr3xxz/configsentry.git`, pushed as the GitHub account
  kr3xxz. `.gitignore` keeps out `reports/`, `scratch/`, `corpora/` (except `SOURCES.md`), the
  virtual environments, `docs/handover/raw/` and the readable chat exports. Commit and push only
  when the owner asks.

## Not verified (needs a person, an account or another machine)
- A plan written by Terraform itself, of any version. The plans in the tests were written by hand
  from memory of the documented format; Checkov 3.4.14 reads the fixture and sees the same 13
  resources, which is a second opinion and not a proof.
- The GitHub Actions workflow on GitHub, the pre-commit hook under pre-commit, and a real upload of
  the SARIF file to code scanning.
- Linux and macOS, and Python versions other than 3.12.10. The WSL distribution on the build machine
  has Python 3.14.4 without `pip`, `venv` or `ensurepip`, so the suite could not be run there. This
  includes worker processes: Windows starts a worker by loading the main module again, Linux forks.
- The effect of `.gitattributes`, and `scripts/run_all.ps1` under the Windows default execution
  policy `Restricted` (the build machine has `RemoteSigned`).
- Newer versions of the dependencies inside the ranges of `pyproject.toml`: pip resolved exactly the
  pinned versions when this was checked.
- The HTML report, in its design of Phase 13: real screens of 2,000 pixels and more (those
  widths were emulated), paper (the print layout was looked at with print emulated in Chrome 159,
  page breaks were not), Safari, a real phone, the "Copied" answer of the copy buttons (trying it
  would overwrite the clipboard of the person at the machine) and a screen reader in use (what it is
  given was read, not heard). Firefox, Edge and Brave were checked, and the frames were counted in
  a real window (`docs/OUTPUTS.md` section 6). Also
  colours in a real Windows console.
- Precision as an independent reviewer would judge it: the marks in VALIDATION.md are the author's.
- Fuzzing of the two third-party parsers, memory under real pressure, and timings on a machine whose
  processors are all busy.
- From the review fix: that no other input gives something else in a worker than in the main
  process (the probes cover seven YAML and thirteen Terraform shapes); versions of the YAML library
  after 0.19.1; Python started with `-O`; a program with threads of its own while a scan runs.

## Future ideas
1. Run the suite on Linux, then switch the example workflow to a Linux runner.
2. CloudFormation templates as a third input format.
3. Azure and GCP rules for Terraform.
4. Dockerfile rules.
5. A VS Code extension that shows findings while editing.
6. Speed, if more is wanted. Measured and not built in Phase 10 (`docs/VALIDATION.md` section 9.2):
   a leaner encoding of the Terraform expression trees for the trip between processes; pausing
   Python's cyclic collector during a single-process scan, which costs 14% of it but would let the
   garbage of failed parses pile up; a compiled YAML parser.
7. Smaller items: `--plan` for more than one module in one scan; prefix lists, LimitRange defaults and `NotResource` (deliberate gaps from the
   Phase 4 review); more than one representative instance for `count` and `for_each` without a plan; splitting
   `parsers/tf_eval.py`, the largest
   module (722 statements) and the least covered (74%); a time limit for a worker process.

## Where things are
- Project root: `D:/DOWNLOAD/New folder/configsentry` (note the space in the path). The parent folder
  holds other, unrelated projects: do not touch them. The `docs/HANDOFF.md` one level up belongs to
  another project. The build prompt is saved one level up as `CLOUD_MISCONFIG_SCANNER_PROMPT.md`.
- `README.md` is the entry point for a user; `docs/TECHNICAL_DESIGN.md` for a developer.
- Ignored by Git and not needed to build or test: `corpora/` (six public repositories, listed with
  commit and licence in `corpora/SOURCES.md`), `.venv-checkov/`, `reports/` (sample reports, the raw
  data behind VALIDATION.md, the logs of the fresh-copy runs, `reports/final-audit/`,
  `reports/phase10/`, `reports/phase10-review/`, `reports/phase11/` to `reports/phase13/`), and `scratch/` (only
  `perf-corpus/`, the 1,000-file synthetic corpus; `scripts/make_synthetic_corpus.py` makes it
  again).
- `reports/localhost/` holds three sample reports (the demo, TerraGoat, the fixture tree) and a
  page of links. To look at them: `.venv/Scripts/python.exe -m http.server 8643 --bind 127.0.0.1
  --directory reports/localhost`, then `http://127.0.0.1:8643/`. A report file can also be opened
  directly. The server that the session of 6 December started ends with that session.
- Both chats are in `docs/handover/` (readable form, and the raw logs packed in `raw/`). Where
  the raw logs came from: they are session logs outside the project, in
  the session log folder of the user profile: `f7b19972-2ba1-4bee-bd3d-e252a7f638e1.jsonl`
  (Phases 0 to 10 and the first half of the review fix) and
  `28d2cb3a-ff51-4a9a-b6e5-52757ac8e813.jsonl` (the rest of the review fix, the approvals, Phase 11
  and its follow-up; it also holds the three report templates as they were before Phase 11). The
  second one was exported for the owner on 20 December 2026 as
  `C:\Users\pc\Downloads\session-export-1797767508653.zip` (33 MB; the same log is inside as
  `transcript.jsonl`). One line of such a log is one message or tool result in JSON.
- Other sessions run on this machine and share the system temp folder. Never clean anything outside
  this folder. pytest's temporary folders are in `.pytest-tmp/` (see `tests/conftest.py`), which
  pytest empties at the start of every run.

## How to run things
From the project root, in PowerShell:

```powershell
powershell -File scripts/run_all.ps1            # environment, lint, types, tests, sample reports
.venv/Scripts/python.exe -m pytest -q           # test suite
.venv/Scripts/python.exe -m ruff check .        # lint
.venv/Scripts/python.exe -m ruff format .       # format
.venv/Scripts/python.exe -m mypy                # types
.venv/Scripts/configsentry.exe scan examples/demo
.venv/Scripts/configsentry.exe scan tests/fixtures --format html --output reports/fixtures.html
.venv/Scripts/python.exe scripts/measure_performance.py scratch/perf-corpus --jobs 0
.venv/Scripts/python.exe -I scripts/compare_jobs.py corpora/terragoat tests/fixtures
```

- Python 3.12.10 through `py -3.12`; always use `.venv/Scripts/python.exe` (plain `python` is the
  Microsoft Store alias on this machine).
- Python API: `from configsentry import Config, scan`; `configsentry.output.render(fmt, result, config)`.
  `scan(path, config, jobs=0)` allows worker processes and must then be called from under
  `if __name__ == "__main__":`.
- After changing any rule metadata run `.venv/Scripts/python.exe scripts/gen_rules_catalog.py`; a test
  fails otherwise.
- A changed HTML template, stylesheet or script should be looked at in a browser, not only tested:
  three layout defects in Phase 6, three flaws in Phase 11 and five in Phase 13 were invisible to
  the tests, one of them a headline number with its last digit cut off. Look at
  it wide and narrow, to the end of a list, with print and with reduced motion emulated, on the
  report of `tests/fixtures` (more than 2,000 findings), at the width of a large screen as well (2,000
  pixels and more: the first version of Phase 11 was never looked at wider than 1,280 and had a
  fixed width nobody wanted), and watch the motion in a browser that draws
  (single frames from a headless Chrome or Edge will do; the pane of the assistant's desktop
  application does not draw while it is off screen).

## How rules are added (test first)
1. Create `tests/fixtures/<terraform|kubernetes>/<RULE-ID>/fail/` and `pass/` with at least one file
   each and one file with `near_miss` in its path. Mark expected lines with `# expect: RULE-ID`
   (`# expect-unknown: RULE-ID` for needs-review, `# expect: RULE-ID +N` for N lines below).
2. Run `pytest tests/test_rules.py`: it fails because the folder names a rule that does not exist.
3. Add the rule: a YAML document in `src/configsentry/rules/builtin/<group>/*.yaml`, or a Python rule
   in a `complex_*.py` module there (listed in its `RULES`).
4. Run the suite again, then regenerate the catalogue.

## Lessons for whoever continues
- After moving or adding a module in `src/`, run `ruff check --no-cache .`: ruff keeps its verdict on a
  file that did not change, also when what decides the order of its imports did (Phase 14).
- The project can only be checked on Windows: `.venv` is a Windows environment. An agent in a WSL or
  Linux shell can edit but not verify, and must not leave the status at "Complete".
- When a check is made for one list, ask where else the same facts can be written. A security group
  is one thing to AWS and up to a thousand blocks and resources in the files.
- A statement such as "nothing admits the internet" is a finding too. Test the false reassurance,
  not only the missed alarm.
- Time the scan on the kind of core you care about. On a processor with fast and slow cores the same
  single-process scan takes 5.4 s or 11.9 s, and Windows chooses.
- When something in Python is slow in proportion to the number of live objects, measure it once with
  the cyclic garbage collector paused before blaming the data. Phase 9 gave up on worker processes
  because unpacking their results took 1.5 s; with the collector paused it takes 0.26 s.
- A "same result" test for a fall-back path must also assert that the main path ran. The tests of
  Phase 10 check how many files came from workers; without that they would pass with none.
- A copy of the files is not a clone and not an installation: line endings, empty folders and package
  data each needed a check of their own (D-075, D-074, D-077).
- Never compare the output of two separate scans byte for byte: the printed duration differs. Build
  one report and render it twice, or take the time fields out first.
- Write a number into a document only after the command that prints it has run, and let a command do
  the adding up. Hand-made totals were wrong four times in this project.
- An exit code read after a pipe is the exit code of the last command in the pipe.
- Do not patch files with inline Python inside a shell here-document when the text contains
  backslashes, and do not type an escape sequence for a control or invisible character into a file
  through an editor tool. `tests/test_source_hygiene.py` fails if a source file or document contains
  such a character.
- A limit that a library keeps by running out of stack is not a limit: where it strikes depends on
  who calls. Give the library a count, and test from more than one depth of the call stack.
- "The same in both modes" has to be asked of everything a process can emit, stderr included, and
  two outcomes that both say "error" are equal only if they keep the same of a file.
- Probe a library with values as well as with syntax: `!!bool maybe` is valid YAML, and the YAML
  library answers it with a `KeyError`.
- Update this file before a piece of work starts, not after it. The first session of the review fix
  ended in the middle while this file said "Complete"; the state had to be taken from its log.
- An entrance animation is a state in which the page is incomplete. Anything that captures the page
  right after loading (a screenshot tool, a headless browser) catches it, and headless Edge reports
  neither `navigator.webdriver` nor a hidden page. The report therefore builds up only in a
  visible, focused window; keep it that way.
- In a stylesheet `display` beats the `hidden` attribute. A layout that changes how rows are
  displayed shows the hidden ones again unless the stylesheet says that hidden wins.
- Never put a change of state inside the callback of an animation. A browser that is not drawing
  calls it seconds late.
- Compare two versions by turns, never one after the other. In Phase 11 the same two pages gave
  "the new one is faster" when each was measured on its own and "the new one is slower" when they
  were measured by turns later the same day.
- Print and reduced motion can be emulated through the DevTools protocol of a headless Edge with
  the standard library alone. In Phase 11 that found a defect that looking at the screen had not.
- Whole runs of the command line vary with what else the computer does: for a few minutes on
  6 December every Python process started 0.8 s late. Pin the cores, pause between runs, and time
  the step in one process when two versions are compared.
- A check can go blind when the thing it checks changes. The test page for the sliding panel stopped
  sliding, and the check still reported success. Let a check assert that its subject happened.
- Look at the report with large numbers (four digits and more), not only with the demo.
- On Windows a headless Chrome starts itself again under another process id. Close it through its
  debugging port, or it stays behind and holds the port and its profile.
- Turn the fixtures of every rule into the new input format and compare the results. In Phase 12 that
  was one test over 121 folders, and it covers every Terraform rule without a new fixture for each.
- Try a new input with many small things that refer to each other, not only with one large thing. 700
  instances with 700 groups each took 21 s in a part of the graph that no earlier test had stressed.

## Known limits of the tool
- Without a plan, `for_each` and `count` resources are one representative instance with unknown `each.*` and
  `count.index`; policy text built by string interpolation is not parsed into statements. Both lead
  to "needs review", not to wrong findings.
- The HTML report is about 2.6 KB per finding (5.5 MB for the 2,091 findings of the fixture tree).
  A report of that size reacts within about 0.2 s to a filter or a tab on the fast cores, and
  about 0.5 s was seen when Windows chose the cores; the theme takes 0.1 to 0.25 s; its tables have fixed column widths, so a long name wraps.
- The HTML report has no largest width. On a very wide screen a table row is one long line; prose
  stays at 75 characters a line and the search field at 640 pixels.
- Remote Terraform modules (without a plan) and unrendered Helm templates are listed as "not scanned".
- `--plan` belongs to the one module that lies directly in the scanned folder. Other modules in the
  same scan are read from their files.
- A plan alone has no line numbers and no `locals`, and a policy that contains the ARN of a resource
  still to be created is unknown to it. With the folder, the files fill these in.
- Findings of planned instances (`x[0]`, `x["a"]`) have other fingerprints than findings of the files
  alone. Make and use a baseline with the same choice about `--plan`.
- A plan whose keys were re-sorted by another tool is recognised when it is named, not when it only
  lies in a scanned folder.
- Worker processes multiply memory (about 40 MB each) and have no time limit; `--jobs 1` switches
  them off.
- A YAML file with a document nested more than 100 levels (`max_depth`, at most 200) is dropped as
  a whole, with one notice.
- While a YAML file is parsed, Python warnings are off for the whole process (`docs/SECURITY.md`
  section 4).
