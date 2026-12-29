# Output formats, the gate and exit codes

```
configsentry scan <path> [--format table|json|sarif|html|junit] [--output FILE]
                         [--fail-on critical|high|medium|low|info|none] [--baseline FILE]
                         [--config FILE] [--no-config] [--rules-dir DIR] [--unknown-fails]
                         [--plan FILE] [--jobs N]
configsentry baseline create <path> [--output FILE] [--plan FILE] [--jobs N]
configsentry rules [--format table|json] [--rules-dir DIR]
```

`--jobs N` allows worker processes for parsing (0, the default, decides from the size of the scan;
1 uses none). It changes how long a scan takes and how much memory it uses, never what any report
contains (`docs/VALIDATION.md` section 9.2).

The report goes to stdout, or to `--output`. Messages and the one-line verdict go to stderr, so a
machine format on stdout is exactly the document:

```
configsentry scan infra/ --format json > report.json
```

All five formats are written from one report model (`src/configsentry/output/report.py`). That model is
the single place where text from the scanned files is cleaned: control characters, escape sequences,
bidirectional overrides and invisible characters are removed, known secret values are replaced by
their masked form (first four characters and `********`), and the gate decision is taken. Every format
is written as ASCII: characters outside ASCII become escapes of the format (`\uXXXX` in JSON and SARIF,
`&#NNN;` in XML and HTML, `\xNN` in the terminal table), so a report survives any console or file
encoding.

## 1. The gate and the exit codes

| Exit code | Meaning |
|-----------|---------|
| 0 | no failing finding at or above `--fail-on` |
| 1 | at least one failing finding at or above `--fail-on` |
| 2 | usage or configuration error (unknown option, path not found, invalid `.configsentry.yaml`, baseline or rule file) |
| 3 | scan error (internal failure, or the report cannot be written) |

A finding fails the scan when it is open and its severity is at or above the threshold
(default `high`). Suppressed findings and findings in the baseline never fail the scan. A finding that
needs review (`status: unknown`) fails it only with `--unknown-fails` / `unknown_fails: true`.
`--fail-on none` switches the gate off. A command-line flag overrides the config file.

Every format shows the same decision: `gate` in JSON, `properties.gate` in SARIF, `failure` elements in
JUnit, the `Result:` line of the table and the banner of the HTML report.

## 2. Table (default)

Open findings grouped by severity, each with rule, resource, `file:line`, message and how to fix it;
then the findings that need review, the five riskiest resources with their exposure path, the notices,
and a summary and result line. Colours are used on a terminal and never in a file or pipe. Real
output (`configsentry scan tests/fixtures/risk/aws_databases`, shortened to one group):

```
ConfigSentry 0.1.0 - D:/DOWNLOAD/New folder/configsentry/tests/fixtures/risk/aws_databases
1 file, 5 resources, 97 rules, 0.131 s

CRITICAL (1)
+--------------------------------------------------------------------------------------------------------------------+
| Rule        | Resource                  | Location   | Finding                                                     |
|-------------+---------------------------+------------+-------------------------------------------------------------|
| CS-RISK-004 | aws_db_instance.public_db | main.tf:25 | aws_db_instance.public_db is reachable from the internet    |
|             |                           |            | and its storage is not encrypted                            |
|             |                           |            | Fix: Set publicly_accessible to false, restrict the         |
|             |                           |            | security group to the application tier, and recreate the    |
|             |                           |            | database with storage_encrypted = true.                     |
+--------------------------------------------------------------------------------------------------------------------+
...
Summary: 7 open (1 critical, 3 high, 3 medium, 0 low, 0 info) | needs review: 0 | suppressed: 0 | in baseline: 0
Result: FAIL - 4 findings at or above HIGH
```

## 3. JSON

Schema: `src/configsentry/output/schemas/report.schema.json` (JSON Schema 2020-12, shipped in the
package; `configsentry.output.report.load_schema()` returns it). The version is in `schema_version`,
currently `"1.0"`. A field is only ever added within `1.x`; removing or renaming one changes the
major number.

| Section | Content |
|---------|---------|
| `schema_version` | `"1.0"` |
| `tool` | `name`, `version` |
| `scan` | `root`, `started_at` (UTC, ISO 8601), `duration_s`, `files`, `terraform_files`, `kubernetes_files`, `resources`, `rules` (number of rules run), `baseline` (true when a baseline was applied), `plan` (the Terraform plan that was read; present only when there was one) |
| `gate` | `fail_on` (`CRITICAL`..`INFO` or `none`), `unknown_fails`, `failed`, `failing_findings` |
| `summary` | `open`, `by_severity` (all five levels), `by_category`, `needs_review`, `suppressed`, `baselined`, `total`, `highest_risk`, `internet_exposed` |
| `findings[]` | see below; every finding of every state, in a fixed order: severity, file, line, rule, resource |
| `resources[]` | `resource`, `resource_id`, `resource_type`, `file`, `line`, `score` (0-100), `exposure` (`internet`, `internal`, `unknown`), `exposure_path`, `sensitive`, `sensitivity_reason`, `factors[]`, `findings` (counted findings); sorted by score, highest first |
| `rules[]` | metadata of every rule that reported something: `id`, `title`, `severity`, `category`, `source`, `description`, `why`, `remediation`, `fix_snippet`, `references[]`, `findings` |
| `notices[]` | `kind` (`parse_error`, `not_scanned`, `skipped`, `warning`), `file`, `line`, `message` |

A finding:

| Field | Meaning |
|-------|---------|
| `rule_id`, `title`, `severity`, `category` | the rule |
| `status` | `fail`, or `unknown` when the answer depends on a value that is not in the files |
| `state` | `open`, `needs_review`, `suppressed` or `baselined` |
| `fails_gate` | true when this finding makes the scan fail |
| `resource`, `resource_id`, `resource_type`, `source` | what it is about (`source` is `terraform` or `kubernetes`) |
| `file`, `line`, `end_line` | where; `file` is relative to the scan root with `/` separators |
| `path` | the attribute path inside the resource, when there is one |
| `message`, `evidence` | what was found, and the value that shows it (secrets masked) |
| `why`, `remediation`, `fix_snippet`, `references[]` | why it matters and how to fix it |
| `fingerprint` | 32 hex characters; identifies the finding without line numbers (see SUPPRESSIONS.md) |
| `suppression_reason`, `suppressed_by` | the reason, and `comment`, `annotation` or `config` |
| `notes[]` | for example why a suppression was not applied |
| `parts[]` | for a combined-risk finding: the exposure path and the findings it is built from |

## 4. SARIF 2.1.0

For code-scanning dashboards. The output is validated in the test suite against the official OASIS
schema (`tests/schemas/sarif-schema-2.1.0.json`).

| ConfigSentry | SARIF |
|--------------|-------|
| rule that reported something | `runs[0].tool.driver.rules[]`: `id`, `name`, `shortDescription` (title), `fullDescription`, `help` (why, fix, snippet, references; text and Markdown), `defaultConfiguration.level`, `properties` (`category`, `severity`, `security-severity`, `tags`) |
| finding | `results[]` with `ruleId`, `ruleIndex`, `message.text` (message and evidence), `properties` |
| severity | `level`: CRITICAL and HIGH -> `error`, MEDIUM -> `warning`, LOW and INFO -> `note`; `security-severity` 9.5 / 8.0 / 5.5 / 3.0 / 1.0 |
| file and line | `locations[0].physicalLocation`: `artifactLocation.uri` (relative, percent-encoded, `uriBaseId: %SRCROOT%`) and `region.startLine` |
| resource | `locations[0].logicalLocations[0]`: `name`, `fullyQualifiedName`, `kind: resource` |
| fingerprint | `partialFingerprints["configsentry/v1"]` |
| needs review | `kind: review`, `level: none` |
| suppressed | `suppressions[]` with `kind` (`inSource` for a comment or annotation, `external` for the config file), `status: accepted`, `justification` |
| baseline | `baselineState`: `unchanged` for findings in the baseline, `new` for the others (only when a baseline was applied) |
| notices | `invocations[0].toolExecutionNotifications[]` |
| gate and summary | `runs[0].properties.gate`, `runs[0].properties.summary` |

## 5. JUnit XML

One test case per finding plus one for the scan itself (so a clean scan is not an empty report). The
verdicts follow the gate, so the report and the exit code agree:

| Finding | Test case |
|---------|-----------|
| fails the scan | `<failure type="SEVERITY" message="...">` with rule, resource, location, evidence, why, fix, snippet and references in the text |
| open, below the threshold | passes; the finding is in `<system-out>` |
| needs review | `<skipped message="needs review: ...">` (a failure with `--unknown-fails`) |
| suppressed | `<skipped message="suppressed: <reason>">` |
| in the baseline | `<skipped message="in the baseline: ...">` |

`classname` is the file, `name` is `RULE resource: title (line N)`, and `file` / `line` attributes are
set for dashboards that use them.

## 6. HTML

`configsentry scan <path> --format html --output report.html` writes one file. It needs no network,
no web server and no other file.

The report is drawn as a blueprint that has been marked in red pencil: blue lines and ruled boxes are
the infrastructure, red is what the scan has to say about it (D-095).

- A bar that stays at the top: the name, the theme switch, and a small copy of the verdict that
  appears when the large one has scrolled out of sight and leads back to it.
- The verdict is the largest thing on the page: FAIL with a pencil circle, or PASS with a green
  double underline, and one sentence that says why. Below it a ruled title block: path, scan
  time, scope, tool version, whether a baseline was applied, and the plan if one was read.
- Six numbers in one ruled box: open findings, needs review, suppressed, in baseline,
  internet-exposed resources, highest risk score. The first three small ones lead to their tab.
- **Exposure and risk**: one dot for every resource with a finding, in three bands (can the internet
  reach it: yes, unknown, no) against the risk score. The dots at the upper right come first.
  Pointing at a stack names its resources; a click, or Enter, shows them in the resource table.
- A bar and five counts by severity (click one to filter), and a chart of open findings by category
  (click a bar to filter; "View as table" shows the same numbers). Pointing at a severity shows
  its share inside every category bar, as a colour and as "5 of 15".
- Tabs: **Findings** (search, and filters for severity, category, status and file), **Needs review**,
  **Suppressed**, **Resources** (sorted by risk score, with the exposure path, how the score is built
  and the findings on the resource), **Rules** (every rule that reported something: what it checks,
  why it matters, how to fix it, a snippet to copy, references), **Notices**. The tabs stay in reach
  below the bar, and on a wide screen the headings of a long table stay visible while it scrolls.
- A finding opens a detail panel: evidence, the source lines around it with the reported line
  marked, and the rule's explanation and fix.
- Keys: `/` goes to the search field of the open tab, Escape empties it and a second Escape leaves
  it, the left and right arrow keys move between tabs.
- "Reset" carries a dot while anything narrows the list. A list that a filter has emptied says so
  and offers "Clear filters". A round button at the lower right leads back to the top; its ring
  shows how far down the page is.
- The page is as wide as the screen, whatever its size (see "Width" below). On a screen of 860
  pixels or less every table row becomes a card, so the page never scrolls sideways (a code
  excerpt and the row of tabs scroll inside their own box).
- Dark and light theme (follows the system, with a switch), and a print stylesheet that prints all
  sections without the controls.
- Without JavaScript the whole report is shown on one page with every detail open; tabs, filters,
  search, the theme switch and the other controls that need the script are not shown.

### Width

The report has no width of its own. It fills the window, and its side margins grow with it, from
14 pixels on a phone to 40 on a wide screen. What it does with the room:

| Window | Layout |
|--------|--------|
| 1,700 pixels and more | The verdict beside the six numbers, the three charts in one row below. A detail panel shows its four parts side by side: evidence, code, the rule's explanation, the fix. The filters fit in one row |
| 1,101 to 1,699 pixels | The verdict beside the six numbers, the map of exposure and risk across the page, the other two charts below it |
| 861 to 1,100 pixels | One below the other: the verdict, the numbers three in a row, the charts. The five severity counts are tiles |
| 860 pixels and less | Tables become cards, a detail panel and a rule card show their parts one below the other, the name of a band stands above it |
| 560 pixels and less | The numbers two in a row, the severity tiles three and two |

At every width the rule cards stand in as many columns as fit (a card is at least 760 pixels wide,
or as wide as the window), and the bars of the category chart are as long as their card allows.
Two things do not grow: a line of prose stays at 75 characters at most, and the search field at
640 pixels. Measured in Chrome 159 at 390, 860, 1,280, 1,500, 2,000, 2,560 and 3,440 pixels, in both
themes and on four tabs: nothing reaches past the edge of the window, not even while a panel slides
in (`reports/phase13/widths.txt`). At 17 widths no number or label of the summary is cut off, with
the real numbers and with six digits (`reports/phase13/no-number-cut-off.txt`).

### Motion

Every animation says something about what it moves: where it comes from, where it went, or what
belongs together. Each one ends; nothing loops.

- **When the report is opened** it is plotted like a drawing, in about two seconds: the grid and the
  ruled boxes from the left, the verdict (its letters widen into place), the numbers from behind
  their base line, the bars out of their axis. A scan line crosses the map once and leaves the
  dots behind it. At the end the pencil marks the verdict and the dots the internet can reach
  send out two rings. **Nobody has to wait for it:** a click, a key, the wheel or a touch ends the
  build-up at once.
- **When the list changes**, the rows that stay glide from their old place to the new one, and new
  rows come in one after another, so a filter shows what it did. The line "Showing 48 of 82" slides.
- **When the tab changes**, the panel comes from the side its tab is on, its first rows follow, and
  the risk meters grow. The line under the tabs springs to its new place.
- **When a finding opens**, it unfolds, its parts follow one another, and the reported line is
  underlined in red pencil. On a report of more than 400 rows it has its full height at once and only
  its parts move: unfolding a height there would lay out every row below again for every frame. An exposure path is drawn the way an attack would take it, from the
  internet up to the resource.
- **When something is pointed at**: the grid lights up around the pointer, dots grow, the edge of a
  row grows in the colour of its severity, a severity shows its share in every category.
- **When the page is scrolled**, rule cards arrive with the scroll position (where the browser has
  scroll-driven animations; elsewhere they are simply there).
- The theme changes as a circle that opens from the switch (where the browser has view
  transitions; elsewhere at once). The theme itself never waits for its circle: if the browser has
  not made the change after a quarter of a second, a timer does. While the theme changes nothing
  eases its colours, so that no tile is grey half way between the dark value and the light one.
- Springs are real ones (a damped oscillation written as a `linear()` curve) where the browser knows
  them, and a plain curve elsewhere.
- **Numbers never count up.** Every number is the real one from the first byte; a security report
  does not show a wrong number for half a second.
- **The build-up plays only for a person who is looking.** The script starts it when the page is
  visible, its window has the focus and a size, and the browser does not say that a program drives
  it (`navigator.webdriver`, or "Headless" in its name). A tab opened in the background, a capture
  tool and a test driver get the finished page at once. The class that carries the build-up is
  removed when the person does something, and after 3.1 seconds at the latest.
- **One door.** Everything the script animates goes through one function. It refuses for a person who
  asked for less motion, in a page nobody sees, and in a browser that cannot do it.
- **It can be switched off.** With `prefers-reduced-motion: reduce` every animation and transition
  lasts 0.01 ms, so the end state is there at once, the theme changes without the sweep, and
  nothing is tied to the scroll position. On paper nothing is animated. Checked in Chrome 159 with
  the setting emulated: no animation longer than 1 ms after loading, after a change of tab, and
  after a filter, a detail and the theme (`reports/phase13/states.txt`).
- **Counted in a real window** (Chrome 159 with an RX 6650 XT at 165 Hz, `reports/phase13/real-window-terragoat.txt`):
  with 82 findings every animation keeps the pace of the screen; 2 of 2,127 frames took longer than
  20 ms, the longest 25. With 2,091 findings single steps are seen: going back to the findings takes
  0.2 s before anything moves, the theme 0.1 s (`real-window-all-rules.txt`). The very first time
  a browser shows an effect it compiles it, which costs up to 0.2 s once.
- **The resting style is the visible one.** An entrance only describes where a thing comes from
  (keyframes with a start, applied backwards), so an animation that never runs hides nothing. The
  one animation that ends in "hidden" is the folding of a detail panel, and there the script takes
  the row away itself, when the fold has ended or after 320 ms.
- **A long report is not held up by it.** With more than 400 rows nothing is measured and the panel
  does not slide (it would be one layer more than 100,000 pixels tall); only the first 14 rows
  move, and the circle of the theme is skipped. Measured on the report with 2,091 findings, by turns
  with the design before Phase 13, pinned to the fast cores, medians of four in milliseconds until the
  next frame: typing in the search 38 (before: 39), clearing it 165 (166), a severity off 33 (33) and on
  99 (106), a detail 40 (39), the tabs 30 to 191 (22 to 161), the theme 100 (86), opening the file 580
  (544) (`reports/phase13/speed-2091-findings.txt`).
- **Columns stay where they are.** The tables have fixed column widths, so a filter that changes
  which rows are shown does not move the columns (before, it moved them by up to 111 pixels). A
  long name wraps inside its column.

### How hostile content is kept inert

Names and values come from repositories that may be hostile. Three layers, each tested:

1. Every value reaches the page through Jinja2 autoescaping.
2. The page carries its own Content-Security-Policy: `default-src 'none'`, and style and script are
   allowed only by the SHA-256 hash of the one stylesheet and the one script that ship with
   ConfigSentry. There are no inline event handlers and no `style` attributes in the page. Checked in
   a real browser while building this: a script element injected into the opened report was refused
   ("Executing inline script violates the following Content Security Policy directive ..."), and so
   was an inline style.
3. The script builds no markup from data. It toggles visibility and classes, sets text with
   `textContent`, copies nodes that are already in the page, and sets a few numbers through the
   style object (the place of the tooltip, of the marker of the tabs, of the lamp and of the theme
   sweep; the share of a severity; how far the page is scrolled). The policy allows that and
   refuses `style` attributes. The names in the tooltip of the map are set as text.

A reference is turned into a link only when the whole text is a plain `https://` URL.

### Chart design

The charts follow one method (form first, colour by job, validated palette):

- Severity is an ordered scale, so it uses **one hue in five lightness steps**; the icon next to
  every severity repeats the level as one to four filled bars, so it never depends on colour.
  Checked with the palette validator of the dataviz skill used for this project
  (`validate_palette.js --ordinal`): light `#8b000a #ac2724 #cb473f #eb6459 #fe8b7f` on `#ffffff` and
  dark `#ffb0a6 #fb7d71 #e05d53 #c24038 #a3231f` on `#101d2f` both report "ALL CHECKS PASS"
  (lightness monotone, visible steps, one hue, weakest step 2.28:1 on the light surface and 2.27:1
  on the dark one; `reports/phase13/palette.txt`).
- Categories are names without an order, so the category chart is ranked bars in **one** colour
  (`#257de0` light, `#338ced` dark; the validator reports all checks passed for both), with the value
  at the end of each bar, a larger hover and focus target than the bar, and a table twin.
- The category chart is not one drawing with a size. Each bar is a small SVG of its own whose
  width is the bar's share of its track in per cent (the longest is `100%`); the names and the
  numbers are text of the page. So the bars are as long as the card allows, on a phone and on a
  screen 3,440 pixels wide, and the text is 13 pixels on both. A drawing in fixed units could only
  be scaled as a whole, text included.
- The map of exposure and risk is three dot plots with one axis. Position carries both values: the
  band says how far the internet gets, the place in it the risk score, in steps of five. The colour
  of a dot only repeats its band, which has its name next to it. A stack shows six dots at most
  and then a number ("+80"), so a large scan keeps the size of the chart, and the tooltip and the
  label for screen readers give the exact count. All three bands are always drawn, because an
  empty first band is good news.
- The risk score of a resource is a meter in the same blue with the number next to it.
- Red, green and amber are used only for states, never for a series, and always with a word next
  to them: the pencil on FAIL and PASS and their small copy in the bar, the dot before "Internet"
  or "Unknown" in the map and in the exposure column, the reported line of an excerpt, and the edge
  of a "Copy" button while it says "Copied".
- Text and marks are tested for contrast against the surfaces they stand on, in both themes: ink at
  least 4.5:1, dots, bars and signs at least 3:1 (`test_text_is_readable_in_both_themes...` in
  `tests/test_output_html.py`).
- On a wide screen the five severity counts are a list under the bar, each with its mark and its
  number; on a narrower one they are five tiles.
- With forced colours (Windows high contrast) bars, dots and severity marks are drawn in the colour
  of the text, and the bars of a severity mark that are "off" are faint, so the level can still be
  counted. Looked at in Chrome 159 with the setting emulated (`reports/phase13/forced-colours-dark.png`).
- For a screen reader the page has a main part, the tables have names, and every "Details" button says
  what it opens ("Details: CS-SEC-002, aws_instance.web_host, line 16"). The dots of the map and
  the bars say their numbers and what Enter does. Read in the accessibility tree of Chrome
  (`reports/phase13/spoken.txt`), not heard.
- Browsers: the same twelve checks pass in Firefox 162, Edge 159, Brave 159 and Chrome 159
  (`reports/phase13/browsers/`): seven widths, nothing cut off, the build-up and its end, linked
  charts, the map with mouse and keyboard, filters, details, the theme, reduced motion.
- Letters: Bahnschrift, the engineering face that comes with Windows (DIN Alternate on macOS, the
  system face elsewhere), for the verdict, headings and numbers. No font is loaded or embedded.

### Size

Measured on this project's fixture tree on 22 December 2026 (388 files, 2,091 findings, 665 resources
with a risk entry): the HTML report is 5.7 MB (5,701,743 bytes, 2,727 per finding); JSON 3.7 MB,
SARIF 3.3 MB, JUnit 1.1 MB. A test keeps the HTML under 3,000 bytes per finding. The rule explanation
is stored once per rule and copied into a finding when it is opened.

Time, measured on 6 December 2026 (377 files, 2,036 findings then) on the development machine (an Intel Core i7-14700K), each run
pinned to one kind of core: building the HTML text from a finished scan takes 0.21 s on the
performance cores and 0.36 s on the efficiency cores (medians of five). The whole run, including
the start of the interpreter, takes 2.0 s on the performance cores (1.98 to 2.09 s in five runs) and
3.4 s on the efficiency cores (3.31 to 3.48 s), with a pause before each run. The design before
Phase 11 was measured in the same session, by turns with the new one: the same 0.21 s and 0.37 s
for the report, and a file of 5.1 MB. An earlier version of this section gave 2.5 s for the whole
run; that was measured without choosing the cores, and on this machine the difference between them
is larger than anything the report costs. Raw output: `reports/phase11/render-ab.txt`. The design of
Phase 13 was measured the same way against the one before it, on the 2,091 findings and the fast cores:
0.168 s and 0.165 s (medians of nine; `reports/phase13/render-ab.txt`).

## 7. Python API

```python
from configsentry import Config, Severity, scan
from configsentry.output import render

config = Config(fail_on=Severity.MEDIUM)
result = scan("infra/", config)  # ScanResult: findings, risks, notices, stats
print(len(result.active_findings), "open findings")
html = render("html", result, config)  # or "table", "json", "sarif", "junit"
```
