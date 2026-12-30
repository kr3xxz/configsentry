# ConfigSentry - continue here

Written on 20 December 2026 for whoever takes this project over, a person or another agent. The
owner asked for the chat to be exported "so that other agent can continue" and then for everything
to be in the docs folder. This folder is that: the brief you are reading, both chats in readable
form, the prompt the project was built from, pictures, and the complete records of both chats.

## The state

- ConfigSentry is an offline command-line scanner for Terraform (AWS) and Kubernetes files. It has
  97 rules, a risk score per resource and five report formats (table, JSON, SARIF, JUnit, HTML).
  Version 0.1.0, Python 3.12, Windows.
- Everything that was started is finished and reviewed: the nine phases of the build prompt,
  parallel parsing (Phase 10), a review fix after it, the redesign of the HTML report (Phase 11)
  and its follow-up, the report that uses the whole width of the screen.
- The CIDR follow-up (address ranges that together cover the internet; D-091 and D-092) was begun by
  another agent on 20 December 2026 and finished on 22 December.
- Phase 12, Terraform plan files as input (`--plan`; D-093 and D-094), was built on 22 December. No
  plan made by Terraform was available; the first real one should be tried by the owner.
- Phase 13, a new design and modern motion for the HTML report (D-095), was built on 22 December
  because the owner asked for a much better page. The owner approved it the same day ("Approve
  the design").
- Phase 14, a check of every feature and all logic with five independent reviewers (the owner:
  "see if any errors are there test evry feature and logic and fix them after that if had any"),
  was done on 22 December. Every defect was reproduced, tested first and fixed, or written down
  with the reason (`reports/phase14/`); its choices are D-097 to D-108, which the owner approved
  the same day ("Approve them"). `docs/VALIDATION.md` section 11 explains how the results on the
  six public corpora changed with it.
- Checked on 22 December 2026 after Phase 14: 2,871 tests pass, `ruff check`, `ruff format --check`
  and `mypy` are clean, and `scripts/run_all.ps1` passes on a fresh copy (last section of
  `docs/PROGRESS.md`). `state-check.txt` in this folder is the check of 20 December, before Phases
  12 to 14.
- Nothing is in progress. A new piece of work needs the owner's words.
- A server ends with the session that started it. "How to run things" below has the command that shows the sample reports.

## Read in this order

1. This file.
2. `docs/HANDOFF.md`: what each phase changed, what is not verified, lessons, known limits, how to
   add a rule. It is the file to keep current.
3. `docs/PROGRESS.md`, from "Phase 11 - HTML report: design and motion - PLAN" to the end: the
   last pieces of work with their evidence, and the audit rows. The whole file is the history
   of the project, one PLAN and one REVIEW per phase.
4. `DECISIONS.md` in the project root: every choice that was made without asking, D-001 to D-108.
5. `README.md` for what the tool does, `docs/TECHNICAL_DESIGN.md` for how it is built,
   `docs/OUTPUTS.md` section 6 for the HTML report.

## What is in this folder

| File | What it is |
|------|------------|
| `CONTINUE_HERE.md` | This brief |
| `BUILD_PROMPT.md` | The prompt the project was built from, with its hard rules (section 1), the phases and the definition of done. A copy of `CLOUD_MISCONFIG_SCANNER_PROMPT.md` from the folder one level up |
| `chat_export_build.md` | The first chat (2 and 3 December 2026) in readable form: the build, Phases 0 to 10, and the first half of the review fix |
| `chat_export.md` | The second chat (3 to 20 December 2026) in readable form: the rest of the review fix, the owner's approvals, the sample reports on localhost, Phase 11 and its follow-up, this handover |
| `state-check.txt` | Output of the checks of 20 December 2026 |
| `pictures/` | Seven pictures of the HTML report in its design of 22 December: 2,000 pixels wide in both themes, a severity linked to the categories, a finding opened, 3,440 pixels, a phone, and one frame of the build-up. Newer than the chats |
| `raw/chat-1-build-f7b19972.zip` | The complete record of the first chat: its log (one JSON object per line: every message, every action and what it returned) and its side folder |
| `raw/chat-2-continuation-28d2cb3a.zip` | The complete record of the second chat, the same way. It ends a few minutes before the end of that chat, because a chat cannot pack its own last lines |
| `tools/chat_to_markdown.py`, `tools/pack_masked.py` | The two scripts that made the readable chats and the packed records. They read a log as data and need nothing but Python |

The two readable files hold what the owner typed, what the assistant answered, the summaries the
application wrote when the context was full, and one line per action. They leave out the output of
the actions and the assistant's reasoning. For those, unpack a complete record and search it; do
not try to read one whole: unpacked, the two logs are 27 and 33 MB.

E-mail addresses are masked in everything in this folder, the complete records included (each
zip was read back: every log line still parses and no address is left). The records still hold
paths of this computer and notes about the owner's other projects, and they are 27 MB, so `raw/`
is listed in `.gitignore`: they are for the next agent, not for publishing. The desktop
application's own export of the second chat, unmasked, is in the owner's Downloads folder
(`session-export-1797767508653.zip`); nothing here depends on it.

To bring the second chat's two files up to its very end, run the scripts again on its log (the
first line shows what would be kept as typed by the owner, without writing anything):

```powershell
.venv\Scripts\python.exe -I docs\handover\tools\chat_to_markdown.py "<session log folder>\28d2cb3a-ff51-4a9a-b6e5-52757ac8e813.jsonl" docs\handover\chat_export.md "ConfigSentry: the second chat (3 to 20 December 2026) in readable form" stats
.venv\Scripts\python.exe -I docs\handover\tools\chat_to_markdown.py "<session log folder>\28d2cb3a-ff51-4a9a-b6e5-52757ac8e813.jsonl" docs\handover\chat_export.md "ConfigSentry: the second chat (3 to 20 December 2026) in readable form"
.venv\Scripts\python.exe -I docs\handover\tools\pack_masked.py "<session log folder>\28d2cb3a-ff51-4a9a-b6e5-52757ac8e813.jsonl" docs\handover\raw\chat-2-continuation-28d2cb3a.zip
```

## What is open

- Twenty-two decisions are approved by the owner (D-079, D-081, D-082, D-086, D-087, D-088, D-089,
  D-093, D-094, D-095, and D-097 to D-108); all others are PROPOSED.
- Never checked by anyone, because it needs a person, an account or another machine: the lists
  "Not verified" in `docs/HANDOFF.md` and at the end of the reviews in `docs/PROGRESS.md`. The
  largest items: a plan written by Terraform itself, Linux and macOS, the GitHub workflow on GitHub,
  real screens of 2,000 pixels and more, Safari, a screen reader in use.
- One known FAIL that was explained and left: 1,000 files in one process on a slow processor core
  take 13.9 to 15.1 s against a limit of 10 s (about 11 s before Phase 14); the default command
  line uses worker processes and takes 7.9 s there (D-081; `docs/VALIDATION.md` 9.3).
- Ideas nobody asked for yet: "Future ideas" in `docs/HANDOFF.md`.

## Rules the owner set

The first eight are the hard constraints of the build prompt (`BUILD_PROMPT.md`, section 1, in the
same order). The last four come from how the work was done. All are still in force.

1. No API keys, no accounts, no cloud access. Never run `terraform` or `kubectl`. The tool is a
   static analyser of files only.
2. No language model and no network at scan time. Only pip packages may be downloaded, at build time.
3. Every rule is written here, in its own words and code. Nothing is copied from another scanner.
4. CPU only, on a normal Windows 11 PC. A scan of 1,000 files must take under 10 seconds.
5. Never invent a result. Every number comes from a command that was run.
6. Stay inside this project folder. Packages only in `.venv`. The parent folder holds three other
   projects of the owner: do not read more of them than a listing, and change nothing there.
7. Do not ask questions and do not interview the owner. Make a reasonable choice, record it in
   `DECISIONS.md` as PROPOSED, and never mark anything approved that the owner did not approve in
   words. One question at the end of finished work was accepted twice.
8. Report results only as PASS, FAIL or NOT VERIFIED.
9. Tests first: write the test, watch it fail, then change the code.
10. Write what you are about to do into `docs/HANDOFF.md` before you start, and keep it current.
11. No commit or push unless the owner asks. The repository is https://github.com/kr3xxz/configsentry
    (branch `main`, pushed as kr3xxz); `reports/` and the chat exports are not in it.
12. Work in phases with a PLAN and a REVIEW in `docs/PROGRESS.md`, and run `scripts/run_all.ps1`
    on a fresh copy of the tree before calling a phase done.

How the owner works, as seen in the two chats: short messages, sometimes with a typing slip
("co compromise" meant "no compromise"); a second chat of the owner's writes the prompts and
re-checks each closing message ("Independent re-check: ..."), so a closing message should stand on
its own and name PASS, FAIL and NOT VERIFIED plainly. The owner looks at pages on a screen about
2,000 pixels wide and wants them to fill it.

## How to run things

From the project root, `D:\DOWNLOAD\New folder\configsentry`, in PowerShell:

```powershell
.venv\Scripts\python.exe -m pytest -q
.venv\Scripts\python.exe -m ruff check .
.venv\Scripts\python.exe -m ruff format --check .
.venv\Scripts\python.exe -m mypy
.venv\Scripts\configsentry.exe scan examples\demo
.venv\Scripts\configsentry.exe scan examples\demo --format html --output report.html
powershell -File scripts\run_all.ps1
.venv\Scripts\python.exe -m http.server 8643 --bind 127.0.0.1 --directory reports\localhost
```

The last line serves three sample reports and a page of links at `http://127.0.0.1:8643/`. A scan
that finds something at or above the threshold ends with exit code 1; that is the expected result
for `examples\demo` and for `tests\fixtures`.

## Things that trip people up here

- The path has a space in it. Quote it.
- Plain `python` is the Microsoft Store alias on this computer. Always use `.venv\Scripts\python.exe`.
- Other sessions work in the sibling folders at the same time and share the temp folder. Never
  clean anything outside this folder, never stop a process you did not start, and never start a
  preview server "by name": the launch file one level up belongs to another project. Start a server
  by hand on a port of its own, as above.
- The processor has fast and slow cores (an Intel Core i7-14700K) and Windows chooses. A timing
  means nothing unless the process is pinned to one kind and the runs are spaced; compare two
  versions by turns in one process.
- The browser pane of the assistant's desktop application does not draw while it is off screen:
  animations stand still and screenshots lie. Pictures, print and reduced-motion checks were made
  with a headless Chrome or Edge over its DevTools port; `docs/HANDOFF.md` says how.
- A changed HTML template, stylesheet or script has to be looked at in a browser: narrow, wide
  (2,000 pixels and more), printed, with reduced motion, and on the report of `tests\fixtures`
  with its 2,091 findings. Eleven defects of the report were invisible to the tests. The scripts in
  `reports\phase13\tools\` do these checks.
- Do not patch a file with a script written inside a shell here-document when the text contains
  backslashes, and do not type an escape sequence for a control character into a file.
  `tests\test_source_hygiene.py` fails on such a character in sources and in the documents of
  `docs\`.
- After changing rule metadata run `scripts\gen_rules_catalog.py`; a test fails otherwise.
- The installed ruff also formats Python code blocks inside Markdown files. A document with a
  Python block that is not laid out the way ruff wants makes `ruff format --check .` fail, and with
  it `scripts\run_all.ps1`. It happened with the first version of `chat_export.md`.

## A prompt for the next agent

```text
Continue the ConfigSentry project in D:\DOWNLOAD\New folder\configsentry (Windows, Python 3.12; always use .venv\Scripts\python.exe).
Read docs\handover\CONTINUE_HERE.md first, then docs\HANDOFF.md and the last sections of docs\PROGRESS.md.
The project is complete and verified (2,871 tests pass, ruff and mypy clean). The checks run on Windows only, not from WSL.
Nothing is in progress.
Rules: stay inside this folder (the parent folder holds other projects); do not ask questions, record choices in DECISIONS.md as PROPOSED; write tests first; every number must come from a command; report results only as PASS, FAIL or NOT VERIFIED; write what you are about to do into docs\HANDOFF.md before you start; no commit or push unless asked (repository: github.com/kr3xxz/configsentry).
Both earlier chats are in docs\handover\ in readable form (chat_export_build.md, chat_export.md); their complete records are in docs\handover\raw\ and are only for looking something up.
My next task for you is: <write the task here>
```
