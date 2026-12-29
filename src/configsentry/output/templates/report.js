/* ConfigSentry report behaviour: theme, the bar at the top, tabs, filters, detail panels, the
   charts and how they are linked, shortcuts, and the motion that answers a person. The page is complete without this script. Nothing here turns data into
   markup: text is set with textContent, positions through the style object, and the only nodes
   that are added are copies of nodes already in the page. */
(function () {
  "use strict";
  var doc = document;
  var root = doc.documentElement;
  var THEME_KEY = "configsentry-theme";
  /* The page builds up only for a person who is looking at it now: a visible page in a
     focused window. A tab that opens in the background and a browser that a program drives
     get the finished page at once, so that a capture taken right after loading is complete.
     A headless browser may say neither "webdriver" nor "hidden"; it has no focus, a window
     without an outer size, and "Headless" in its name. */
  var watched = !navigator.webdriver && !doc.hidden && doc.hasFocus() &&
    window.outerWidth > 0 && !/Headless/.test(navigator.userAgent);
  /* .enter carries the build-up and is taken away again; .live stays, for what arrives while the
     page is scrolled. */
  root.className = watched ? "js enter" : "js";
  function settle() {
    /* The build-up is over, or the person has started to work: nobody waits for it. */
    root.classList.remove("enter");
    STARTS.forEach(function (name) { window.removeEventListener(name, settle); });
  }
  var STARTS = ["pointerdown", "keydown", "wheel", "touchstart"];
  if (watched) {
    root.classList.add("live");
    STARTS.forEach(function (name) { window.addEventListener(name, settle, { passive: true }); });
  }

  function stored() {
    try { return window.localStorage.getItem(THEME_KEY); } catch (error) { return null; }
  }
  var saved = stored();
  if (saved === "dark" || saved === "light") { root.setAttribute("data-theme", saved); }

  function start() {
    function all(selector, scope) {
      return Array.prototype.slice.call((scope || doc).querySelectorAll(selector));
    }
    function byId(id) { return doc.getElementById(id); }
    function closest(node, selector) {
      while (node && node.nodeType === 1) {
        if (node.matches(selector)) { return node; }
        node = node.parentNode;
      }
      return null;
    }
    /* True when the person asked the system for less motion. The stylesheet switches its own
       animations off for them; this is for what the script would start. */
    function calm() {
      return !!(window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches);
    }
    /* The one door for everything the script animates. It refuses for a person who asked for less
       motion, in a page nobody sees, and in a browser that cannot do it. An animation only says
       where something comes from: when it ends, the stylesheet decides again. */
    var tokens = window.getComputedStyle(root);
    var SPRING = tokens.getPropertyValue("--spring").replace(/^\s+|\s+$/g, "") || "ease-out";
    var EASE = "cubic-bezier(0.2, 0.7, 0.2, 1)";
    function move(node, frames, duration, delay, easing) {
      if (!node || !node.animate || calm() || doc.hidden) { return; }
      node.animate(frames, { duration: duration, delay: delay || 0, easing: easing || EASE, fill: "backwards" });
    }
    function near(top) { return top > -160 && top < window.innerHeight + 160; }

    /* Rows after a change of the list: those that stay glide from where they were, those that are
       new come in one after another. Only rows on the screen are moved, and on a long report
       nothing is measured at all, because reading positions there costs a layout. */
    function glide(list, extras, change) {
      var before = null;
      if (settled && !many && !calm()) {
        before = list.map(function (row) { return row.hidden ? null : row.getBoundingClientRect().top; });
      }
      change();
      if (!before) { return; }
      var arriving = 0;
      list.map(function (row) { return row.hidden ? null : row.getBoundingClientRect().top; }).forEach(function (top, index) {
        if (top === null || !near(top)) { return; }
        var both = extras[index].hidden ? [list[index]] : [list[index], extras[index]];
        if (before[index] === null) {
          both.forEach(function (row) {
            move(row, [{ opacity: 0, transform: "translateY(16px)" }, { opacity: 1, transform: "none" }], 380, arriving * 28);
          });
          arriving += 1;
        } else if (Math.abs(before[index] - top) > 1) {
          var from = Math.max(-260, Math.min(260, before[index] - top));
          both.forEach(function (row) {
            move(row, [{ transform: "translateY(" + from + "px)" }, { transform: "none" }], 620, 0, SPRING);
          });
        }
      });
    }
    /* The first rows of a table that has just come into view, one after another. */
    function cascade(list) {
      var seen = 0;
      list.some(function (row) {
        if (row.hidden) { return false; }
        move(row, [{ opacity: 0, transform: "translateY(16px)" }, { opacity: 1, transform: "none" }], 420, seen * 30);
        seen += 1;
        return seen === 14;
      });
    }

    /* ---- theme ---- */
    var themeButton = byId("theme-toggle");
    var themeLabel = byId("theme-label");
    function theme() {
      var explicit = root.getAttribute("data-theme");
      if (explicit) { return explicit; }
      return window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    }
    function labelTheme() {
      var next = "Switch to " + (theme() === "dark" ? "light" : "dark") + " theme";
      themeLabel.textContent = next;
      themeButton.title = next;
    }
    var themeTimer = 0;
    function setTheme(next) {
      /* The colours change in one step; the stylesheet eases nothing while this class is set. */
      root.classList.add("theming");
      root.setAttribute("data-theme", next);
      try { window.localStorage.setItem(THEME_KEY, next); } catch (error) { /* private mode */ }
      labelTheme();
      window.clearTimeout(themeTimer);
      themeTimer = window.setTimeout(function () { root.classList.remove("theming"); }, 700);
      all("svg", themeButton).forEach(function (icon) {
        move(icon, [{ opacity: 0, transform: "rotate(-120deg) scale(0.3)" }, { opacity: 1, transform: "none" }], 620, 0, SPRING);
      });
    }
    themeButton.addEventListener("click", function () {
      var next = theme() === "dark" ? "light" : "dark";
      /* The sweep is decoration. It is left out where less motion is wanted, on a long report
         (the theme alone restyles every row there) and in a window nobody is working in. */
      if (!doc.startViewTransition || calm() || many || !doc.hasFocus()) {
        setTheme(next);
        return;
      }
      /* The change itself never waits for the sweep: a browser that is not drawing at the
         moment would make it seconds late. Whoever comes first, browser or timer, makes it. */
      var changed = false;
      function change() {
        if (changed) { return; }
        changed = true;
        setTheme(next);
      }
      /* The new theme opens as a circle from the switch. */
      var box = themeButton.getBoundingClientRect();
      var x = box.left + box.width / 2;
      var y = box.top + box.height / 2;
      var across = Math.max(x, window.innerWidth - x);
      var down = Math.max(y, window.innerHeight - y);
      root.style.setProperty("--vt-x", x + "px");
      root.style.setProperty("--vt-y", y + "px");
      root.style.setProperty("--vt-r", Math.ceil(Math.sqrt(across * across + down * down)) + "px");
      var sweep = doc.startViewTransition(change);
      if (sweep && sweep.ready && sweep.ready.catch) { sweep.ready.catch(function () { /* skipped */ }); }
      window.setTimeout(change, 250);
    });
    labelTheme();
    if (window.matchMedia) {
      var scheme = window.matchMedia("(prefers-color-scheme: dark)");
      if (scheme.addEventListener) { scheme.addEventListener("change", labelTheme); }
    }

    /* ---- the bar at the top, and the way back to it ---- */
    var bar = byId("bar");
    var toTop = byId("to-top");
    function onScroll() {
      var y = window.pageYOffset || root.scrollTop || 0;
      var length = root.scrollHeight - window.innerHeight;
      toTop.classList.toggle("show", y > 700);
      toTop.style.setProperty("--far", length > 0 ? Math.min(1, y / length).toFixed(3) : "0");
    }
    window.addEventListener("scroll", onScroll, { passive: true });
    if (window.IntersectionObserver) {
      /* The small verdict in the bar shows while the large one is out of sight. */
      new window.IntersectionObserver(function (entries) {
        bar.classList.toggle("show-verdict", !entries[entries.length - 1].isIntersecting);
      }, { rootMargin: "-56px 0px 0px 0px" }).observe(byId("gate"));
    }
    toTop.addEventListener("click", function () { window.scrollTo(0, 0); });

    /* ---- findings: filters ---- */
    var rows = all("tr.finding");
    var details = rows.map(function (row) {
      return byId(row.querySelector("button.expand").getAttribute("aria-controls"));
    });
    var resourceRows = all("tr.resource");
    var many = rows.length + resourceRows.length > 400;
    if (many) { root.setAttribute("data-rows", "many"); }
    var search = byId("q");
    var category = byId("f-category");
    var status = byId("f-status");
    var file = byId("f-file");
    var shown = byId("shown");
    var noMatch = byId("no-match");
    var viewNote = byId("view-note");
    var resetButton = byId("reset");
    var boxes = all('input[name="severity"]');
    var texts = [];
    var only = ""; /* the number of the one resource whose findings are asked for */
    var settled = false;
    var NOTES = {
      needs_review: "These findings depend on a value that is not in the scanned files (a variable without a default, a data source, a remote module). Check them by hand. They do not fail the scan unless unknown_fails is set.",
      suppressed: "Accepted with a reason in an ignore comment, an annotation or the config file. They do not count towards the result or the risk score.",
      baselined: "Already recorded in the baseline. They are hidden from the result, but they still count towards the risk score."
    };
    var STATUS_OF_TAB = { findings: "open", review: "needs_review", suppressed: "suppressed" };
    var TAB_OF_STATUS = { open: "findings", needs_review: "review", suppressed: "suppressed" };

    function textOf(index) {
      if (texts[index] === undefined) {
        texts[index] = (rows[index].textContent + " " + details[index].textContent).toLowerCase();
      }
      return texts[index];
    }

    /* A line that changes: the new text comes up from below. */
    function say(node, words) {
      if (node.textContent === words) { return; }
      node.textContent = words;
      if (settled) { move(node, [{ opacity: 0, transform: "translateY(9px)" }, { opacity: 1, transform: "none" }], 320); }
    }

    function applyFilters() {
      var query = search.value.replace(/^\s+|\s+$/g, "").toLowerCase();
      var wanted = {};
      var narrowed = false;
      boxes.forEach(function (box) {
        wanted[box.value] = box.checked;
        if (!box.checked) { narrowed = true; }
      });
      var state = status.value;
      var count = 0;
      glide(rows, details, function () { rows.forEach(function (row, index) {
        var ok = (state === "all" || row.getAttribute("data-state") === state) &&
          wanted[row.getAttribute("data-severity")] === true &&
          (!category.value || row.getAttribute("data-category") === category.value) &&
          (!file.value || row.getAttribute("data-file") === file.value) &&
          (only ? row.getAttribute("data-on") === only : (!query || textOf(index).indexOf(query) !== -1));
        row.hidden = !ok;
        details[index].hidden = !ok || !details[index].classList.contains("open");
        if (ok) { count += 1; }
      }); });
      say(shown, "Showing " + count + " of " + rows.length);
      if (noMatch) { noMatch.hidden = count !== 0; }
      if (NOTES[state]) {
        viewNote.textContent = NOTES[state];
        viewNote.hidden = false;
      } else {
        viewNote.hidden = true;
      }
      /* The reset button says when something narrows the list beyond the tab itself. */
      resetButton.classList.toggle("dirty", narrowed || !!query || !!category.value || !!file.value || !TAB_OF_STATUS[state]);
    }

    /* ---- tabs ---- */
    var tablist = doc.querySelector('[role="tablist"]');
    var tabs = all('[role="tab"]');
    var panels = all('[role="tabpanel"]');

    function moveInk() {
      var tab = tablist.querySelector('[aria-selected="true"]');
      if (!tab) { return; }
      tablist.style.setProperty("--ink-x", tab.offsetLeft + "px");
      tablist.style.setProperty("--ink-w", tab.offsetWidth + "px");
      var left = tab.offsetLeft - 4;
      var right = tab.offsetLeft + tab.offsetWidth + 4;
      if (left < tablist.scrollLeft) {
        tablist.scrollLeft = left;
      } else if (right > tablist.scrollLeft + tablist.clientWidth) {
        tablist.scrollLeft = right - tablist.clientWidth;
      }
    }

    function showTab(name, keepStatus) {
      var panelId = null;
      var from = 0;
      var to = 0;
      tabs.forEach(function (tab, index) {
        var on = tab.getAttribute("data-tab") === name;
        if (tab.getAttribute("aria-selected") === "true") { from = index; }
        if (on) { to = index; }
        tab.setAttribute("aria-selected", on ? "true" : "false");
        tab.tabIndex = on ? 0 : -1;
        if (on) { panelId = tab.getAttribute("aria-controls"); }
      });
      var changed = false;
      panels.forEach(function (panel) {
        var on = panel.id === panelId;
        if (on && !panel.classList.contains("active")) { changed = true; }
        panel.classList.toggle("active", on);
      });
      moveInk();
      if (STATUS_OF_TAB[name] && !keepStatus) {
        status.value = STATUS_OF_TAB[name];
        applyFilters();
      }
      if (settled && changed) { arrive(byId(panelId), to < from ? -1 : 1); }
      return panelId;
    }
    /* A panel comes from the side its tab is on; its first rows follow, and their meters grow. On a
       long report only the rows move: the whole panel would be one enormous layer. */
    function arrive(panel, side) {
      if (!many) { move(panel, [{ opacity: 0, transform: "translateX(" + side * 36 + "px)" }, { opacity: 1, transform: "none" }], 460); }
      if (panel.id === "panel-findings") { cascade(rows); }
      if (panel.id === "panel-resources") {
        cascade(resourceRows);
        resourceRows.filter(function (row) { return !row.hidden; }).slice(0, 30).forEach(function (row, index) {
          move(row.querySelector(".fill"), [{ transform: "scaleX(0)" }, { transform: "none" }], 900, 160 + index * 24, SPRING);
        });
      }
    }
    function showFindings() { showTab(TAB_OF_STATUS[status.value] || "findings", true); }
    /* A tab chosen from far down a long table: bring the start of its panel back into view. */
    function chooseTab(tab) {
      var panel = byId(showTab(tab.getAttribute("data-tab"), false));
      if (panel && panel.getBoundingClientRect().top < 0) { panel.scrollIntoView(); }
    }

    tabs.forEach(function (tab, index) {
      tab.addEventListener("click", function () { chooseTab(tab); });
      tab.addEventListener("keydown", function (event) {
        var step = event.key === "ArrowRight" ? 1 : (event.key === "ArrowLeft" ? -1 : 0);
        if (!step) { return; }
        var next = tabs[(index + step + tabs.length) % tabs.length];
        next.focus();
        chooseTab(next);
        event.preventDefault();
      });
    });
    window.addEventListener("resize", moveInk);

    search.addEventListener("input", function () { only = ""; });
    [search, category, file].concat(boxes).forEach(function (control) {
      control.addEventListener("input", applyFilters);
      control.addEventListener("change", applyFilters);
    });
    status.addEventListener("change", function () { applyFilters(); showFindings(); });

    function resetFilters() {
      only = "";
      search.value = "";
      category.value = "";
      file.value = "";
      boxes.forEach(function (box) { box.checked = true; });
    }
    function resetFindings() {
      resetFilters();
      status.value = "open";
      applyFilters();
      showFindings();
    }
    resetButton.addEventListener("click", resetFindings);

    function jumpToFindings() {
      applyFilters();
      showFindings();
      byId("panel-findings").scrollIntoView();
    }

    /* ---- resources: filters ---- */
    var resourceDetails = resourceRows.map(function (row) {
      return byId(row.querySelector("button.expand").getAttribute("aria-controls"));
    });
    var resourceSearch = byId("rq");
    var exposure = byId("r-exposure");
    var hideClean = byId("r-hide-clean");
    var resourceShown = byId("r-shown");
    var resourceNoMatch = byId("r-no-match");
    var resourceTexts = [];

    function applyResourceFilters() {
      var query = resourceSearch.value.replace(/^\s+|\s+$/g, "").toLowerCase();
      var count = 0;
      glide(resourceRows, resourceDetails, function () { resourceRows.forEach(function (row, index) {
        if (resourceTexts[index] === undefined) { resourceTexts[index] = row.textContent.toLowerCase(); }
        var ok = (!exposure.value || row.getAttribute("data-exposure") === exposure.value) &&
          (!hideClean.checked || row.getAttribute("data-findings") !== "0") &&
          (!query || resourceTexts[index].indexOf(query) !== -1);
        row.hidden = !ok;
        resourceDetails[index].hidden = !ok || !resourceDetails[index].classList.contains("open");
        if (ok) { count += 1; }
      }); });
      say(resourceShown, "Showing " + count + " of " + resourceRows.length);
      if (resourceNoMatch) { resourceNoMatch.hidden = count !== 0; }
    }
    [resourceSearch, exposure, hideClean].forEach(function (control) {
      control.addEventListener("input", applyResourceFilters);
      control.addEventListener("change", applyResourceFilters);
    });

    /* ---- detail panels ---- */
    function fillRule(detail) {
      var slot = detail.querySelector(".rule-slot");
      if (!slot || slot.getAttribute("data-filled")) { return; }
      var card = byId("rule-" + slot.getAttribute("data-rule"));
      var body = card ? card.querySelector(".rule-body") : null;
      if (body) {
        slot.appendChild(body.cloneNode(true));
        slot.setAttribute("data-filled", "1");
      }
    }
    /* Opening shows the row and lets the stylesheet unfold it. Closing folds it first and takes
       it away when the fold has ended (or after a moment, where nothing is animated). */
    function toggleDetail(button) {
      var detail = byId(button.getAttribute("aria-controls"));
      var row = closest(button, "tr");
      var open = !detail.classList.contains("open") || detail.classList.contains("closing");
      button.setAttribute("aria-expanded", open ? "true" : "false");
      /* The name for a screen reader starts with the word on the button and says what it opens. */
      var word = open ? "Hide" : "Details";
      button.setAttribute("aria-label", word + button.getAttribute("aria-label").slice(button.textContent.length));
      button.textContent = word;
      row.classList.toggle("is-open", open);
      if (open) {
        detail.classList.remove("closing");
        detail.classList.add("open");
        detail.hidden = false;
        fillRule(detail);
        return;
      }
      detail.classList.add("closing");
      var folded = function () {
        if (!detail.classList.contains("closing")) { return; }
        detail.classList.remove("open");
        detail.classList.remove("closing");
        detail.hidden = true;
      };
      detail.addEventListener("animationend", folded, { once: true });
      window.setTimeout(folded, 320);
    }

    function selectText(node) {
      var range = doc.createRange();
      range.selectNodeContents(node);
      var selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
    }
    function copySnippet(button) {
      var pre = button.parentNode.querySelector("pre");
      if (!pre) { return; }
      function done(copied) {
        button.textContent = copied ? "Copied" : "Selected: press Ctrl+C";
        button.classList.toggle("done", copied);
        window.setTimeout(function () {
          button.textContent = "Copy";
          button.classList.remove("done");
        }, 1800);
      }
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(pre.textContent).then(
          function () { done(true); },
          function () { selectText(pre); done(false); }
        );
      } else {
        selectText(pre);
        done(false);
      }
    }

    doc.addEventListener("click", function (event) {
      var button = closest(event.target, "button");
      if (button) {
        if (button.classList.contains("expand")) {
          toggleDetail(button);
        } else if (button.classList.contains("copy")) {
          copySnippet(button);
        } else if (button.classList.contains("sev-tile")) {
          var severity = button.getAttribute("data-severity");
          boxes.forEach(function (box) { box.checked = box.value === severity; });
          /* The number that was clicked counts the open ones, whichever tab it was clicked on. */
          status.value = "open";
          jumpToFindings();
        } else if (button.classList.contains("stat") && button.getAttribute("data-status")) {
          resetFilters();
          status.value = button.getAttribute("data-status");
          jumpToFindings();
        } else if (button.classList.contains("show-findings")) {
          resetFilters();
          /* The field shows the name. A search for it would also find what only mentions it. */
          search.value = button.getAttribute("data-resource");
          only = button.getAttribute("data-on");
          status.value = "all";
          jumpToFindings();
        } else if (button.classList.contains("clear-filters")) {
          if (button.getAttribute("data-scope") === "resources") {
            resourceSearch.value = "";
            exposure.value = "";
            hideClean.checked = false;
            applyResourceFilters();
          } else {
            resetFindings();
          }
        }
        return;
      }
      if (closest(event.target, "a, input, select, label, summary, pre")) { return; }
      if (window.getSelection && String(window.getSelection())) { return; }
      var row = closest(event.target, "tr.finding, tr.resource");
      if (row) { toggleDetail(row.querySelector("button.expand")); }
    });

    /* ---- shortcuts: "/" goes to the search field, Escape empties it ---- */
    doc.addEventListener("keydown", function (event) {
      var target = event.target;
      var typing = !!target && (target.tagName === "INPUT" || target.tagName === "SELECT" || target.tagName === "TEXTAREA");
      if (event.key === "/" && !typing && !event.ctrlKey && !event.metaKey && !event.altKey) {
        var field = byId("panel-resources").classList.contains("active") ? resourceSearch : search;
        if (field === search && !byId("panel-findings").classList.contains("active")) { showFindings(); }
        field.focus();
        field.select();
        /* Bring the filters to the middle, wherever on the page the key was pressed. */
        field.scrollIntoView({ block: "center" });
        event.preventDefault();
      } else if (event.key === "Escape" && (target === search || target === resourceSearch)) {
        if (!target.value) {
          target.blur();
          return;
        }
        target.value = "";
        if (target === search) { only = ""; applyFilters(); } else { applyResourceFilters(); }
      }
    });

    /* ---- charts: what pointing, focus and a click do ---- */
    var tip = byId("tooltip");
    var tipCount = byId("tip-count");
    var tipName = byId("tip-name");
    var tipSplit = byId("tip-split");
    function showTip(count, name, more, x, y) {
      tipCount.textContent = count;
      tipName.textContent = " " + name;
      tipSplit.textContent = more;
      tip.hidden = false;
      var left = Math.min(x + 14, window.innerWidth - tip.offsetWidth - 8);
      var top = Math.min(y + 16, window.innerHeight - tip.offsetHeight - 8);
      tip.style.left = Math.max(8, left) + "px";
      tip.style.top = Math.max(8, top) + "px";
    }
    /* Pointer and keyboard get the same tooltip and the same action. */
    function chartMark(mark, words, act) {
      function tell(x, y) { showTip(mark.getAttribute("data-count"), words(), mark.getAttribute("data-split") || mark.getAttribute("data-names"), x, y); }
      mark.addEventListener("pointermove", function (event) { tell(event.clientX, event.clientY); });
      mark.addEventListener("pointerleave", hideTip);
      mark.addEventListener("focus", function () {
        var box = mark.getBoundingClientRect();
        tell(box.left + box.width / 2, box.top + box.height / 2);
      });
      mark.addEventListener("blur", hideTip);
      mark.addEventListener("click", function () { act(mark); });
      mark.addEventListener("keydown", function (event) {
        if (event.key === "Enter" || event.key === " ") {
          act(mark);
          event.preventDefault();
        }
      });
    }
    function hideTip() { tip.hidden = true; }
    function filterByCategory(row) {
      category.value = row.getAttribute("data-category");
      status.value = "open";
      jumpToFindings();
    }
    var barRows = all(".bar-row");
    barRows.forEach(function (row) {
      chartMark(row, function () { return row.getAttribute("data-category"); }, filterByCategory);
    });

    /* Pointing at a severity shows its share inside every category bar. */
    var cards = doc.querySelector(".cards");
    var SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"];
    var segments = all("#severity-bar .seg");
    function link(severity) {
      var place = SEVERITIES.indexOf(severity);
      cards.classList.toggle("linked", place !== -1);
      if (place !== -1) { cards.setAttribute("data-focus", severity); }
      segments.forEach(function (segment) { segment.classList.toggle("lit", segment.getAttribute("data-severity") === severity); });
      barRows.forEach(function (row) {
        var part = place === -1 ? 0 : Number(row.getAttribute("data-by").split(",")[place]);
        row.style.setProperty("--part", String(part / Number(row.getAttribute("data-count"))));
        if (place !== -1) { row.querySelector(".value").setAttribute("data-part", String(part)); }
      });
    }
    all(".sev-tile").concat(segments).forEach(function (node) {
      var severity = node.getAttribute("data-severity");
      node.addEventListener("pointerenter", function () { link(severity); });
      node.addEventListener("pointerleave", function () { link(""); });
      node.addEventListener("focus", function () { link(severity); });
      node.addEventListener("blur", function () { link(""); });
    });

    /* The map of exposure and risk: a cell leads to its resources in the table. */
    var cells = all("#exposure-map .cell");
    function showCell(cell) {
      var low = Number(cell.getAttribute("data-low"));
      var high = Number(cell.getAttribute("data-high"));
      hideTip();
      resourceSearch.value = "";
      hideClean.checked = true;
      exposure.value = closest(cell, ".band").getAttribute("data-exposure");
      applyResourceFilters();
      showTab("resources", false);
      var hits = resourceRows.filter(function (row) {
        var score = Number(row.getAttribute("data-score"));
        return !row.hidden && score >= low && (score < high || high === 100);
      });
      if (!hits.length) { return; }
      hits[0].scrollIntoView({ block: "center" });
      var lit = tokens.getPropertyValue("--focus-ring");
      hits.slice(0, 40).forEach(function (row) {
        move(row, [{ backgroundColor: lit }, { backgroundColor: lit, offset: 0.55 }, { backgroundColor: "transparent" }], 2200, 300);
      });
    }
    cells.forEach(function (cell, index) {
      chartMark(cell, function () {
        return (cell.getAttribute("data-count") === "1" ? "resource" : "resources") + ", score " +
          cell.getAttribute("data-low") + " to " + cell.getAttribute("data-high");
      }, showCell);
      cell.addEventListener("keydown", function (event) {
        var step = event.key === "ArrowRight" || event.key === "ArrowDown" ? 1 : (event.key === "ArrowLeft" || event.key === "ArrowUp" ? -1 : 0);
        if (!step) { return; }
        var next = cells[(index + step + cells.length) % cells.length];
        cells.forEach(function (other) { other.setAttribute("tabindex", other === next ? "0" : "-1"); });
        next.focus();
        event.preventDefault();
      });
    });

    /* The lamp: the grid behind the summary is brighter around the pointer. */
    var sheet = doc.querySelector(".summary");
    if (sheet && window.matchMedia && window.matchMedia("(hover: hover) and (pointer: fine)").matches && !calm()) {
      var lampAsked = false;
      sheet.addEventListener("pointermove", function (event) {
        var x = event.clientX;
        var y = event.clientY;
        if (lampAsked) { return; }
        lampAsked = true;
        window.requestAnimationFrame(function () {
          lampAsked = false;
          var box = sheet.getBoundingClientRect();
          sheet.style.setProperty("--mx", x + "px");
          sheet.style.setProperty("--my", (y - box.top) + "px");
          sheet.classList.add("lit");
        });
      }, { passive: true });
      sheet.addEventListener("pointerleave", function () { sheet.classList.remove("lit"); });
    }

    applyFilters();
    applyResourceFilters();
    moveInk();
    settled = true;
    /* The build-up is over after three seconds at the latest; later changes must not start it
       again. */
    window.setTimeout(settle, 3100);
    /* The marker is placed first and only slides from then on. The scroll position is read
       here, after the first picture, so that the start costs one layout and not two. */
    window.requestAnimationFrame(function () {
      onScroll();
      window.requestAnimationFrame(function () { tablist.classList.add("ready"); });
    });
  }

  if (doc.readyState === "loading") {
    doc.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
