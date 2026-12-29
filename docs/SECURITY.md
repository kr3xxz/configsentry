# Security of ConfigSentry itself

ConfigSentry reads repositories it knows nothing about, often inside a CI system that holds
credentials. This document says what it defends against, how, and which test proves each defence.
All tests named here are in `tests/test_security.py` unless another file is given.

## 1. What is trusted and what is not

| Input | Trust | Why |
|-------|-------|-----|
| Files under the scan path (`.tf`, `.yaml`, `.yml`, `.json`), including their names | **untrusted** | A pull request from a stranger is the normal case. |
| `.configsentry.yaml` inside the scan path | untrusted for safety, **trusted for the verdict** | It is parsed defensively, but it can switch rules off. See section 4. |
| A rules folder named in that file | untrusted for safety (YAML only, inside the scan path), **trusted for the verdict and for speed** | A rule's regular expression runs on every resource. |
| Command-line flags, `--config`, `--rules-dir`, `--baseline` given by the person running the tool | trusted | |
| The installed package and its pinned dependencies | trusted; checked with `pip-audit` (section 5) | |

What an attacker who controls the scanned files might want: run code on the machine that scans;
read files outside the repository; make the scan hang or exhaust memory; make the report lie or
attack the person who opens it (terminal, browser, CI dashboard); get a secret printed into a log.

## 2. Threats, controls, tests

| # | Threat | Control | Test |
|---|--------|---------|------|
| 1 | **Code execution through file content**: YAML tags that construct objects, expression evaluation, plug-in code | YAML is only ever loaded with `YAML(typ="safe", pure=True)`; unknown tags stay text. Terraform is parsed into a tree and evaluated by ConfigSentry's own evaluator, which has a fixed table of pure functions and no access to the system. No `eval`, `exec`, `compile`, `subprocess`, `os.system` or `ctypes` anywhere in the package, and no import of `pickle` or `multiprocessing`. `terraform`, `kubectl`, `helm` and shells are never started; the only processes ConfigSentry ever starts are workers of its own interpreter (row 16). | `test_source_never_executes_code_or_starts_a_tool`, `test_external_tools_are_never_invoked`, `test_yaml_is_only_ever_loaded_with_the_safe_loader`, `test_python_tags_in_scanned_yaml_do_nothing` |
| 2 | **Code execution through a rules folder** | Only `*.yaml` rule documents are read from a rules folder, validated against a schema. Python is imported only from the installed package. A rule file is read with the same care as the settings file (row 15): at most 64 levels of nesting, no warnings of the YAML library, and whatever the library fails on is a usage error with exit code 2. | `test_a_rules_folder_never_runs_python`, `test_a_rules_file_the_yaml_library_fails_on_is_a_usage_error`, `test_a_rules_file_may_reuse_an_anchor_or_be_yaml_1_1_without_a_library_warning` |
| 3 | **Reading outside the scan path**: symlinks, junctions, `..` in module sources, absolute paths, `file()` | Symlinked directories and Windows junctions are not entered; a symlinked file that points outside is not read. A local module source that resolves outside the scan path, or is absolute, is reported as "not scanned". `file()` and `filebase64()` read only inside the scan path (1 MiB at most) and are otherwise unknown; `templatefile()` is not evaluated (unknown). Paths in a repository's config file must be relative and inside the scan path. The settings file, the rules folder, the rule files and the baseline are not read through a link that leads outside the scan path, and a baseline is not written through one. Remote modules are never fetched. | `test_symlink_loops_and_links_out_of_the_root_are_not_followed`, `test_directory_junction_out_of_the_root_is_not_followed`, `test_module_sources_and_file_functions_cannot_leave_the_scan_root`, `test_a_config_file_in_the_repository_cannot_point_outside_it`, `test_a_setting_cannot_leave_the_root_through_a_link`, `test_a_rule_file_that_is_a_link_out_of_the_root_is_not_read`, `test_a_new_baseline_is_not_written_through_a_link`, `test_a_settings_file_that_is_a_link_out_of_the_root_is_not_read`; also `tests/test_discovery.py` |
| 4 | **YAML bombs** (alias expansion) | Aliases are the same node object after composing, so a bomb is cheap to read; converting it is stopped by a node budget (`max_yaml_nodes`, default 100,000) and a depth limit (`max_depth`, default 100). The file gets one parse error; the scan goes on. | `test_yaml_alias_bomb_ends_fast_with_an_error`, `test_node_limit_is_configurable_and_reported` |
| 5 | **Huge files** | Files over `max_file_size` (default 5 MiB) are skipped with a notice before they are read. A baseline file may be 50 MiB at most. Report excerpts are 12 lines of 240 characters at most. | `test_file_over_the_size_limit_is_skipped_without_being_parsed` |
| 6 | **Deep nesting** (recursion) | The YAML library is given the nesting limit (`max_depth`, 100 levels, honoured up to 200) and stops by count while it reads; the converter and the Terraform evaluator have depth limits of their own; a `RecursionError` from a third-party parser is still caught per file and reported as a parse error. Because the YAML limit is a count, what a file gives does not depend on how deep the call stack of the caller is. The settings file may be nested 32 levels, a rule file 64. | `test_deeply_nested_input_never_crashes_the_scan` (seven shapes, 3,000 levels), `test_a_deeply_nested_config_file_is_a_config_error_not_a_crash`; `tests/test_parsers_kubernetes.py::test_nesting_past_the_limit_is_rejected_the_same_way_from_any_stack_depth` (four shapes, eight depths, three call stacks), `tests/test_parsers_kubernetes.py::test_a_limit_set_higher_than_python_can_recurse_is_capped` |
| 7 | **Expensive Terraform expressions**: `range(1000000000)`, nested `for` loops, huge `count`, generated blocks, regular expressions, reference cycles | `range()` checks its size before it allocates; a `for` expression takes 5,000 items at most; one top-level expression may evaluate 200,000 nodes and all loops of one scan 3,000,000, after which the value is "unknown"; `count` and `for_each` give one representative instance; a `dynamic` block expands to 200 items at most; module instances are capped at 500 and module depth at 8; `regex()` and regular-expression `replace()` are not evaluated; cycles are detected. | `test_expensive_terraform_expressions_are_cut_off` (eleven inputs). Two of them ran for more than 25 seconds before the work budget was added in Phase 8. |
| 8 | **Slow rules on long values** | Secret detection looks at the first 200,000 characters of a value; a longer value is cut there, not skipped. A 600,000-character password value and a megabyte of base64 in a Secret are handled within the time limit of the tests. Security-group rules are compared with each other (do they admit the internet together?) for at most 1,000 address ranges per group, which takes 0.4 s in the worst shape tried. | `test_expensive_terraform_expressions_are_cut_off[long_value]`, `test_odd_base64_in_a_secret_manifest_is_harmless`; `tests/test_graph.py::test_a_group_with_more_rules_than_aws_allows_is_not_added_up` |
| 9 | **Malformed input**: binary data in a `.tf` file, wrong encodings, byte order marks, CRLF, empty and comment-only files, truncated files | Files with NUL bytes are skipped as binary; UTF-8, UTF-8 with BOM and UTF-16 with BOM are decoded, anything else is read as UTF-8 with replacement and a warning; line endings are normalised so that line numbers stay right; a file that cannot be parsed gets a parse error and the other files are scanned. A failure of the YAML library that is not one of its own errors is handled the same way: a tagged value it cannot construct (`!!bool maybe`, an empty `!!int`) stays text, and a `%YAML` version it refuses is a parse error of that file. | `test_malformed_files_never_break_the_scan` (31 files), `test_encodings_and_line_endings_are_read_correctly`, `test_binary_file_with_a_terraform_name_is_reported_not_parsed`; `tests/test_parsers_kubernetes.py::test_a_tagged_value_the_library_cannot_construct_stays_text`, `tests/test_parsers_kubernetes.py::test_a_yaml_version_the_library_refuses_is_a_parse_error_not_a_crash` |
| 10 | **Network access** | The package imports no network module. Nothing is downloaded: remote modules are listed as "not scanned". | `test_full_fixture_scan_and_every_report_work_without_a_network` (every `socket` entry point raises during a scan of all fixtures and the rendering of all five formats) |
| 11 | **Terminal injection**: ANSI escape sequences, title-setting sequences, bidirectional overrides in names, values, file names and error messages | One report model cleans every string once: control characters, escape, DEL, C1 controls, zero-width and bidirectional characters, noncharacters and invisible tag characters are removed. All formats are ASCII. The table prints values as literal text (no Rich markup). Error messages go through the same cleaning. The YAML library's own warnings (an anchor defined twice, a number without a dot in a `%YAML 1.1` file) would quote a file on stderr as it is, so Python warnings are switched off wherever YAML is read. | `test_hostile_names_are_neutralised_in_every_format`, `test_error_messages_on_the_terminal_are_cleaned`, `test_a_reused_anchor_in_the_config_file_prints_no_library_warning`, `test_a_yaml_1_1_number_in_the_config_file_prints_no_library_warning`; `tests/test_parsers_kubernetes.py::test_a_number_written_the_yaml_1_1_way_makes_no_python_warning`, `tests/test_output_hostile.py`, `tests/test_sanitize.py` |
| 12 | **HTML and script injection in the report** | Jinja2 autoescaping for every value. The page's Content-Security-Policy is `default-src 'none'` and allows only the shipped stylesheet and script by hash; there are no inline handlers or `style` attributes. The script sets text with `textContent` and never builds markup; what it places on the page (the tooltip, the marker of the tabs, the centre of the theme sweep) goes through the style object, which the policy allows. A reference becomes a link only if it is a plain `https://` URL. | `test_hostile_names_are_neutralised_in_every_format[html]`; `tests/test_output_html.py`: `test_content_security_policy_only_allows_the_reports_own_style_and_script`, `test_hostile_names_and_values_are_escaped`, `test_references_become_links_only_when_they_are_https_urls`. Checked once by hand in a browser: an injected script and an inline style were refused (PROGRESS.md, Phase 6). |
| 13 | **Injection into machine formats** (broken JSON, XML entity tricks, characters XML forbids) | JSON and SARIF are produced by the JSON encoder, never by string building; JUnit escapes text and attributes and drops characters outside the XML character set; no DTD or entity is ever written. | `test_hostile_names_are_neutralised_in_every_format[json, sarif, junit]`; `tests/test_output_junit.py`, `tests/test_output_sarif.py` |
| 14 | **Secrets copied into reports and logs** | A detected secret is shown as its first four characters and `********`. The real values are kept only in memory to mask them wherever source lines are shown, also in their escaped and base64 spellings, and also when the rule that would report them is disabled or suppressed. | `test_secrets_are_masked_in_every_format`; `tests/test_report.py::test_secrets_are_masked_even_when_the_secret_rules_are_disabled`, `tests/test_output_hostile.py` |
| 15 | **A hostile baseline or config file** | Both are parsed as data (JSON, safe YAML) with schema validation and size limits; an invalid file ends the run with exit code 2 and a cleaned message. That includes a settings file nested more than 32 levels and one on which the YAML library fails with an error that is not its own (`!!bool maybe`, `%YAML 1.3`); both used to end in a traceback. | `tests/test_config.py`, `tests/test_suppress.py::test_invalid_baseline_file_is_a_config_error`, `test_python_tags_in_scanned_yaml_do_nothing`, `test_a_deeply_nested_config_file_is_a_config_error_not_a_crash`, `test_a_config_file_the_yaml_library_fails_on_is_a_config_error` |
| 16 | **Worker processes** (large scans parse their files in parallel): a second way to run code, to exhaust the machine, or to get a different answer | Processes are started in one module, `parallel.py`, through the standard library's process pool, and only for a scan of more than 512 KiB or when the person running the scan asks with `--jobs` or `jobs=`. A file in the scanned repository cannot switch them on or change their number: `jobs` is not a setting of `.configsentry.yaml`. A worker runs one function, `parse_chunk`, on files the main process discovered; it is the read-and-parse code of the single-process scan with the same limits per file. What a worker sends back is built by ConfigSentry's own code and carried by the standard library with `pickle`; a scanned file decides values in it, never which classes are created. A pool that cannot start, a worker that dies and a result nested too deeply to be sent all end the same way: the main process parses those files itself with the same function, so the result does not depend on the workers. What a file gives does not depend on the call stack it is parsed from either (row 6), and a worker prints nothing of its own (row 11). | `test_worker_processes_are_started_in_one_module_only`, `test_worker_processes_cannot_be_switched_on_by_the_scanned_repository`, `test_worker_processes_need_no_network_either`; `tests/test_parallel.py`: `test_scan_with_worker_processes_gives_the_same_result`, `test_a_file_nested_too_deeply_to_send_back_is_parsed_in_this_process`, `test_scan_recovers_when_the_worker_pool_breaks`, `test_scan_still_works_when_no_process_can_be_started`, `test_deeply_nested_yaml_gives_the_same_json_report_with_and_without_workers`, `test_everything_the_command_line_prints_is_the_same_with_workers` |
| 17 | **Terraform plans** (`--plan`, or a plan as the target): secret values in plain text, a file made to break the scan or to hide a finding | A plan is read only when the person running the scan names it; one that lies in a scanned folder is listed, not read, and `.configsentry.yaml` cannot name one. It is data: nothing is run, and every value may have any type. Limits: 50 MB, 100 levels, 200,000 references between instances. A plan that cannot be read ends the scan with exit code 2, so that a gate does not pass because of it. Texts that were passed in from outside or that Terraform marks as sensitive are masked in all formats (texts of four characters or more; a number, a truth value or a shorter text that Terraform marks as sensitive can appear in a finding, and a sensitive value that is also the name of a resource does not hide that name), and the plan file is never quoted as source code (a real plan is one line, which starts with the values of the variables). A plan that does not fit the files is named in a warning, and a resource it does not know keeps the version of the files. | `tests/test_plan.py`: `test_a_password_that_was_passed_in_is_masked_and_not_called_hard_coded`, `test_what_terraform_marks_as_sensitive_is_masked`, `test_the_report_never_quotes_the_plan_file`, `test_a_plan_that_cannot_be_read_stops_the_scan` (nine kinds), `test_odd_shapes_anywhere_in_a_plan_never_break_the_scan`, `test_hostile_names_in_a_plan_are_inert_in_every_format`, `test_absurd_sizes_inside_a_plan_do_not_stop_the_scan`, `test_a_resource_the_plan_does_not_know_keeps_its_source_version` |

## 3. Limits that bound work and memory

| Limit | Default | Where |
|-------|---------|-------|
| File size | 5 MiB (`max_file_size`) | `discovery.py` |
| YAML nodes per file | 100,000 (`max_yaml_nodes`) | `parsers/kubernetes.py` |
| Nesting depth | 100 (`max_depth`; in YAML honoured up to 200), expression depth 100; settings file 32, rule file 64 | parsers, `config.py`, `engine.py` |
| Items of one `for` expression, size of `range()` | 5,000 | `parsers/tf_eval.py` |
| Work per top-level expression / per scan inside loops | 200,000 / 3,000,000 evaluated nodes | `parsers/tf_eval.py` |
| Items of one `dynamic` block | 200 | `parsers/terraform.py` |
| Module depth / module instances per scan | 8 (`max_module_depth`) / 500 | `parsers/terraform.py` |
| Bytes read by `file()` | 1 MiB | `parsers/terraform.py` |
| Characters of one value looked at for secrets | 200,000 | `rules/secret_search.py` |
| Fixed text that a pattern is followed through in a partly known value; states of such a pattern | 1,000 characters; 400 | `rules/partial.py` |
| Pairs of resource names compared in one scan | 1,000,000 | `names.py` |
| Comparisons to pair the blocks of one planned resource with those of the files | 200,000 | `parsers/plan_blocks.py` |
| Limits a settings file in the scanned repository may raise | `max_file_size` to 50 MiB, `max_yaml_nodes` to 1,000,000 | `config.py` |
| Baseline file | 50 MiB | `suppress.py` |
| Worker processes | 6 chosen automatically, 32 on request | `parallel.py` |

With worker processes every limit is still enforced in exactly one place. The limits per file
(size, YAML nodes, nesting depth) are enforced by whichever process parses the file. Everything
that is counted per scan (evaluated nodes, module instances, module depth, bytes read by `file()`)
belongs to the Terraform evaluator, which runs only in the main process: one scan has one budget,
whatever the number of workers.

Measured on 1,000 files (VALIDATION.md sections 9.2 and 9.3): after Phase 14, in one process 6.7 s on
a fast processor core and 13.9 to 15.1 s on a slow one, 207 MB; with the six workers of automatic
mode 4.1 s and 7.9 s, and 470 MB for all processes together. Before Phase 14 these were 5.4 to
5.8 s, 10.9 to 11.9 s, 2.6 s and 5.0 to 5.4 s.

## 4. What is not defended, and what to do about it

- **The repository's own `.configsentry.yaml` can weaken the scan.** It can disable rules, lower
  severities, add ignore entries and set `fail_on: none`. That is its purpose for a team's own
  repository, and a risk when the code comes from someone else. For untrusted code run
  `configsentry scan <path> --no-config` (and pass your own file with `--config` if you need one).
- **There is no limit on the number of files.** Time and memory grow with the size of the
  repository (about 5 ms and 0.2 MB per file in one process in the measurement above). Use the time
  limit of the CI system for hostile input.
- **Worker processes multiply memory, and have no time limit.** Each of up to six workers loads
  both parsers (about 40 MB each on the measured scan). A repository cannot start them by a setting,
  but its size can: automatic mode uses them from 512 KiB of files. `--jobs 1` keeps a scan in one
  process. A parser that hangs in a worker blocks the scan exactly as it would in one process.
- **Rules from a rules folder are trusted to be reasonable.** A regular expression with catastrophic
  backtracking in a custom rule will be slow. Only load rule folders you would also let change the
  verdict.
- **Reports contain code.** The HTML report shows up to twelve source lines around each finding, and
  every format shows resource names and attribute values. Masking covers detected secrets only; a
  secret that no detector recognises is shown as it is written. Treat a report like the repository.
- **Third-party parsers process the input first.** A crash in them is caught per file; a bug that
  hangs inside the HCL or YAML parser itself would not be. None was found with the inputs in
  `tests/test_security.py`. For the YAML parser "caught per file" is true only since the review
  after Phase 10: until then an error outside the library's own error classes ended the scan
  (decision D-087).
- **Python warnings are switched off while YAML is read**, for the whole process and not only for
  the parser. A program that runs `scan()` in one thread does not see Python warnings of its other
  threads during that time. Two scans in two threads are kept from spoiling each other's warning
  filters by a lock (`tests/test_sanitize.py::test_two_threads_do_not_restore_each_others_warning_filters`);
  another library that changes the filters at the same moment is not.
- **Files that change during the scan** (a local attacker replacing a file with a link between
  discovery and reading) are out of scope.
- **The Content-Security-Policy of the HTML report is delivered in the page.** A viewer that ignores
  such policies still gets fully escaped content.

## 5. Dependencies

Runtime dependencies are pinned in `requirements.txt`, development tools in `requirements-dev.txt`.

`pip-audit` 2.10.1, run on 2026-12-02 against the project's virtual environment
(`python -m pip_audit --local`):

1. First run: `Found 12 known vulnerabilities in 1 package`. All twelve entries (six advisories,
   each listed twice) were for `pip 25.0.1`, the installer inside the virtual environment, with fix
   versions up to 26.2. No ConfigSentry dependency, runtime or development, had a finding.
2. `pip` was upgraded to 26.3 inside the virtual environment.
3. Second run: `No known vulnerabilities found` (exit code 0). `configsentry` itself is skipped
   because it is not on PyPI.

`pip` is not a dependency of ConfigSentry; whoever installs it should use a current `pip`.

## 6. How to re-check

```
.venv\Scripts\python.exe -m pytest tests/test_security.py tests/test_output_hostile.py tests/test_parallel.py -q
.venv\Scripts\python.exe -m pip_audit --local
```
