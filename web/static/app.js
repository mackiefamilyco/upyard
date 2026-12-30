(function () {
  "use strict";

  var THEME_KEY = "upyard-theme";

  function readSavedTheme() {
    try {
      var val = window.localStorage.getItem(THEME_KEY);
      if (val === "light" || val === "dark") {
        return val;
      }
    } catch (_) {
      // Ignore storage errors in restricted contexts.
    }
    return null;
  }

  function saveTheme(theme) {
    try {
      window.localStorage.setItem(THEME_KEY, theme);
    } catch (_) {
      // Ignore storage errors in restricted contexts.
    }
  }

  function effectiveTheme() {
    var attr = document.documentElement.getAttribute("data-theme");
    if (attr === "light" || attr === "dark") {
      return attr;
    }
    if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
      return "dark";
    }
    return "light";
  }

  function syncThemeButton(btn) {
    if (!btn) {
      return;
    }
    var isDark = effectiveTheme() === "dark";
    btn.setAttribute("aria-pressed", isDark ? "true" : "false");
  }

  function applyTheme(theme) {
    document.documentElement.setAttribute("data-theme", theme);
    if (downCount) updateTab(downCount);
  }

  var originalTitle = document.title;
  var downCount = 0;
  var previous = new Map();
  var preference = "upyard-notifications";
  var toggle = document.getElementById("notifications");

  function updateTab(count) {
    downCount = count;
    document.title = count ? "(" + count + ") Upyard" : originalTitle;
    var icon = document.querySelector('link[rel="icon"][type="image/svg+xml"]');
    if (!icon) return;
    var dark = effectiveTheme() === "dark";
    if (!count) {
      icon.href = "/favicon.svg";
      return;
    }
    var svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">' +
      '<rect width="32" height="32" rx="7" fill="' + (dark ? "#ffb4ad" : "#a41223") + '"/>' +
      '<text x="16" y="24" text-anchor="middle" font-family="sans-serif" font-weight="bold" ' +
      'font-size="22" textLength="26" lengthAdjust="spacingAndGlyphs" fill="' +
      (dark ? "#240004" : "white") + '">' + count + '</text></svg>';
    icon.href = "data:image/svg+xml," + encodeURIComponent(svg);
  }

  function notificationState(enabled, reason) {
    toggle.disabled = !!reason;
    toggle.checked = enabled && !reason;
    setTextById("notification-note", reason || "Only while this tab is open.");
  }

  function initNotifications() {
    if (!toggle) return;
    if (!window.isSecureContext) return notificationState(false, "Requires HTTPS or localhost.");
    if (typeof window.Notification !== "function" || !Notification.requestPermission)
      return notificationState(false, "Desktop notifications unavailable in this browser.");
    function sync(enabled) {
      notificationState(enabled && Notification.permission === "granted",
        Notification.permission === "denied" ? "Notifications blocked in browser settings." : "");
    }
    var saved = false;
    try { saved = localStorage.getItem(preference) === "on"; } catch (_) {}
    sync(saved);
    toggle.addEventListener("click", async function () {
      var enable = toggle.checked;
      toggle.disabled = true;
      try {
        if (enable && Notification.permission === "default") {
          await new Promise(function (resolve, reject) {
            var result = Notification.requestPermission(resolve);
            if (result && typeof result.then === "function") result.then(resolve, reject);
          });
        }
        sync(enable);
      } catch (_) {
        notificationState(false, "Unable to request notification permission.");
      }
      try { localStorage.setItem(preference, toggle.checked ? "on" : "off"); } catch (_) {}
    });
    window.addEventListener("storage", function (event) {
      try {
        if (event.key === preference) sync(event.newValue === "on");
      } catch (_) {
        notificationState(false, "Desktop notifications unavailable in this browser.");
      }
    });
  }

  function observe(signals) {
    var current = new Map();
    var changes = [];
    var count = 0;
    signals.forEach(function (m) {
      if (m.status !== "up" && m.status !== "down") return;
      if (m.status === "down") count++;
      if (!m.id) return;
      var key = JSON.stringify([m.instance, m.id]);
      current.set(key, m.status);
      if (previous.has(key) && previous.get(key) !== m.status) changes.push(m);
    });
    previous = current;
    updateTab(count);
    try {
      if (!toggle || !toggle.checked || toggle.disabled || Notification.permission !== "granted") return;
      if (changes.length >= 5) {
        var down = changes.filter(function (m) { return m.status === "down"; }).length;
        var up = changes.length - down;
        var summary = [down && down + " monitors down", up && up + " monitors up"].filter(Boolean);
        new Notification(summary.join(", "), {tag: "upyard-summary", body: "Check the Upyard dashboard."});
        return;
      }
      changes.forEach(function (m) {
        new Notification(m.instance + " · " + m.status, {
          body: (m.name || "Monitor " + m.id) + " is " + m.status,
          tag: "upyard-" + m.instance + "-" + m.id
        });
      });
    } catch (_) {
      notificationState(false, "Desktop notifications unavailable in this browser.");
    }
  }

  function initTheme() {
    var saved = readSavedTheme();
    if (saved) {
      applyTheme(saved);
    }
    var btn = document.getElementById("theme-toggle");
    if (!btn) {
      return;
    }
    syncThemeButton(btn);
    btn.addEventListener("click", function () {
      var next = effectiveTheme() === "dark" ? "light" : "dark";
      applyTheme(next);
      saveTheme(next);
      syncThemeButton(btn);
    });
  }

  function statusTone(status) {
    switch (status) {
      case "down":
        return "tone-crit";
      case "pending":
        return "tone-warn";
      case "maintenance":
        return "tone-note";
      case "up":
      case "reachable":
        return "tone-ok";
      default:
        return "tone-neutral";
    }
  }

  function makeBadge(label, status) {
    var span = document.createElement("span");
    span.className = "badge " + statusTone(status);
    span.textContent = label;
    return span;
  }

  function isSafeHttpURL(u) {
    if (typeof u !== "string") {
      return false;
    }
    return u.indexOf("https://") === 0 || u.indexOf("http://") === 0;
  }

  function appendTarget(parent, monitor) {
    if (monitor.safe_url && isSafeHttpURL(monitor.safe_url)) {
      var a = document.createElement("a");
      a.className = "url-link mono";
      a.href = monitor.safe_url;
      a.target = "_blank";
      a.rel = "noopener noreferrer";
      a.textContent = monitor.display_url || monitor.safe_url;
      parent.appendChild(a);
      return;
    }
    if (monitor.display_target) {
      var span = document.createElement("span");
      span.className = "mono";
      span.textContent = monitor.display_target;
      parent.appendChild(span);
      return;
    }
    parent.textContent = "—";
  }

  function makeTagList(tags) {
    if (!Array.isArray(tags) || tags.length === 0) {
      var empty = document.createElement("span");
      empty.textContent = "—";
      return empty;
    }
    var wrap = document.createElement("div");
    wrap.className = "tag-list";
    for (var i = 0; i < tags.length; i++) {
      var chip = document.createElement("span");
      chip.className = "tag";
      chip.textContent = tags[i];
      wrap.appendChild(chip);
    }
    return wrap;
  }

  // Uptime ratios are rendered from server-computed display strings so the
  // HTML dashboard and JS refreshes format them identically. Missing data
  // shows "unavailable" (never 0% or 100%); values from a stale or
  // unreachable instance stay visible but are marked "last known".
  function uptimeDisplay(monitor, field) {
    var display = monitor[field];
    if (typeof display !== "string" || display === "") {
      return "unavailable";
    }
    return display;
  }

  function renderUptimeInto(el, monitor, field, title) {
    var display = uptimeDisplay(monitor, field);
    el.textContent = display;
    var lastKnown = display !== "unavailable" && monitor.uptime_stale === true;
    if (el.setAttribute) {
      el.setAttribute("title", lastKnown ? title + "; last known value from before the instance became unreachable or stale" : title);
    }
    if (lastKnown) {
      el.className = el.className ? el.className + " uptime-stale" : "uptime-stale";
      el.appendChild(document.createTextNode(" "));
      var note = document.createElement("span");
      note.className = "uptime-stale-note";
      note.textContent = "(last known)";
      el.appendChild(note);
    }
  }

  function uptimeCell(monitor, field, title) {
    var span = document.createElement("span");
    span.className = "num";
    renderUptimeInto(span, monitor, field, title);
    return span;
  }

  function setTextById(id, value) {
    var el = document.getElementById(id);
    if (el) {
      el.textContent = String(value);
    }
  }

  function kumaLink(name, url) {
    if (!isSafeHttpURL(url)) return document.createTextNode(name);
    var link = document.createElement("a");
    link.className = "kuma-link";
    link.href = url;
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.setAttribute("aria-label", "Open " + name + " in Uptime Kuma");
    link.textContent = name + " ↗";
    return link;
  }

  function applyTimeEl(el, utcInstant, displayText) {
    if (!el) {
      return;
    }
    if (utcInstant) {
      el.setAttribute("datetime", utcInstant);
      el.setAttribute("title", utcInstant);
    } else {
      el.removeAttribute("datetime");
      el.removeAttribute("title");
    }
    el.textContent = displayText || "";
  }

  function makeTimeEl(utcInstant, displayText) {
    var el = document.createElement("time");
    applyTimeEl(el, utcInstant, displayText);
    return el;
  }

  function renderInstances(instances) {
    var container = document.getElementById("instances-grid");
    if (!container || !Array.isArray(instances)) {
      return;
    }
    container.textContent = "";
    for (var i = 0; i < instances.length; i++) {
      var inst = instances[i];
      var card = document.createElement("article");
      card.className = "instance-card";

      var head = document.createElement("div");
      head.className = "instance-card-head";

      var name = document.createElement("h3");
      name.className = "instance-name";
      name.appendChild(kumaLink(inst.name || "", inst.link_url));
      head.appendChild(name);
      var critical = /^(auth_|tls_error$)/.test(inst.error_class || "");
      head.appendChild(makeBadge(inst.status_label || inst.status || "unknown", critical ? "down" : inst.status));
      card.appendChild(head);
      if (inst.allow_http) {
        var warning = document.createElement("span");
        warning.className = "badge tone-warn";
        warning.textContent = "Insecure HTTP";
        card.appendChild(warning);
      }

      if (inst.tls_skip_verify) {
        card.appendChild(makeBadge("TLS not verified", "down"));
      }
      var meta = document.createElement("div");
      meta.className = "instance-meta";
      if (inst.pinned_expiry_display || inst.pinned_expiry) {
        var expiry = document.createElement("div");
        expiry.appendChild(document.createTextNode("Pinned certificate expiry: "));
        expiry.appendChild(makeTimeEl(inst.pinned_expiry || "", inst.pinned_expiry_display || inst.pinned_expiry));
        meta.appendChild(expiry);
      }

      var pollLine = document.createElement("div");
      if (inst.last_poll) {
        pollLine.appendChild(makeTimeEl(inst.last_poll, inst.checked || "Never checked"));
      } else {
        pollLine.textContent = inst.checked || "Never checked";
      }
      meta.appendChild(pollLine);

      var countLine = document.createElement("div");
      countLine.textContent = "Monitors: " + String(inst.monitor_count || 0);
      meta.appendChild(countLine);

      if (inst.error_class) {
        var errLine = document.createElement("small");
        errLine.textContent = "Status detail: " + inst.error_class;
        meta.appendChild(errLine);
      }

      card.appendChild(meta);
      container.appendChild(card);
    }
  }

  var downOnly = new URLSearchParams(window.location.search).get("status") === "down";

  function appendHistory(parent, monitor) {
    if (!monitor.history_label) return;
    var bar = document.createElement("div");
    bar.className = "beats";
    var samples = document.createElement("span");
    samples.setAttribute("aria-hidden", "true");
    monitor.history.forEach(function (status) {
      var beat = document.createElement("i");
      beat.className = "beat-" + status;
      beat.title = status;
      samples.appendChild(beat);
    });
    bar.append(samples, monitor.history_label);
    parent.appendChild(bar);
  }

  // Monitor search/tag filters. State lives in the URL (q= and tag=) so
  // filtered views are bookmarkable; history.replaceState keeps back/forward
  // usable. Values are treated as untrusted: length-clamped, never parsed as
  // HTML, and a tag applies only when it matches a rendered option.
  var monitorFilter = { query: "", tag: "" };
  var filterEmptyPanel = null;
  var filterEmptyRow = null;

  function clampFilterText(value, max) {
    var s = String(value == null ? "" : value);
    // Mirror the server: drop control (Cc) and format (Cf) characters, trim,
    // then cap by code points rather than UTF-16 units.
    s = s.replace(/[\p{Cc}\p{Cf}]/gu, "").trim();
    var points = Array.from(s);
    if (points.length > max) {
      s = points.slice(0, max).join("");
    }
    return s;
  }

  function monitorFiltersActive() {
    return monitorFilter.query !== "" || monitorFilter.tag !== "";
  }

  function matchesMonitorFilters(monitor) {
    if (!monitor) {
      return true;
    }
    if (monitorFilter.query !== "") {
      var name = typeof monitor.name === "string" ? monitor.name.toLowerCase() : "";
      if (name.indexOf(monitorFilter.query.toLowerCase()) === -1) {
        return false;
      }
    }
    if (monitorFilter.tag !== "") {
      var tags = monitor.tags;
      var found = false;
      if (Array.isArray(tags)) {
        for (var i = 0; i < tags.length; i++) {
          if (tags[i] === monitorFilter.tag) {
            found = true;
            break;
          }
        }
      }
      if (!found) {
        return false;
      }
    }
    return true;
  }

  function syncMonitorFilterURL() {
    if (!window.history || typeof window.history.replaceState !== "function") {
      return;
    }
    var params;
    try {
      params = new URLSearchParams(window.location.search);
    } catch (_) {
      return;
    }
    if (monitorFilter.query !== "") {
      params.set("q", monitorFilter.query);
    } else {
      params.delete("q");
    }
    if (monitorFilter.tag !== "") {
      params.set("tag", monitorFilter.tag);
    } else {
      params.delete("tag");
    }
    var qs = params.toString();
    try {
      window.history.replaceState(null, "", window.location.pathname + (qs ? "?" + qs : "") + window.location.hash);
    } catch (_) {
      // History may be unavailable in restricted contexts; filters still work.
    }
  }

  var FILTER_EMPTY_TEXT = "No monitors match the current filters. ";

  function makeClearFiltersButton() {
    var clear = document.createElement("button");
    clear.type = "button";
    clear.className = "btn";
    clear.textContent = "Clear search and tag filters";
    clear.addEventListener("click", clearMonitorFilters);
    return clear;
  }

  // The empty-state elements are created once and kept in place across
  // refreshes (renderMonitor* leave them alone) so the clear control keeps
  // keyboard focus; they are only removed when the filters match again.
  function setFilterEmptyState(anyMatch) {
    var show = monitorFiltersActive() && !anyMatch;
    var cardsBox = document.getElementById("monitor-cards");
    if (cardsBox) {
      if (show && !(filterEmptyPanel && filterEmptyPanel.parentNode === cardsBox)) {
        var panel = document.createElement("div");
        panel.className = "panel empty-state";
        panel.id = "filter-empty";
        panel.setAttribute("role", "status");
        panel.textContent = FILTER_EMPTY_TEXT;
        panel.appendChild(makeClearFiltersButton());
        cardsBox.appendChild(panel);
        filterEmptyPanel = panel;
      } else if (!show && filterEmptyPanel) {
        if (filterEmptyPanel.parentNode) {
          filterEmptyPanel.parentNode.removeChild(filterEmptyPanel);
        }
        filterEmptyPanel = null;
      }
    }
    var tbody = document.getElementById("monitor-table-body");
    if (tbody) {
      if (show && !(filterEmptyRow && filterEmptyRow.parentNode === tbody)) {
        var tr = document.createElement("tr");
        tr.id = "filter-empty-row";
        var td = document.createElement("td");
        td.colSpan = 9;
        td.className = "empty-state";
        td.setAttribute("role", "status");
        td.textContent = FILTER_EMPTY_TEXT;
        td.appendChild(makeClearFiltersButton());
        tr.appendChild(td);
        tbody.appendChild(tr);
        filterEmptyRow = tr;
      } else if (!show && filterEmptyRow) {
        if (filterEmptyRow.parentNode) {
          filterEmptyRow.parentNode.removeChild(filterEmptyRow);
        }
        filterEmptyRow = null;
      }
    }
  }

  // Remove everything in container except the persistent filter-empty node.
  function clearExcept(container, keep) {
    var kids = Array.prototype.slice.call(container.children || []);
    for (var i = 0; i < kids.length; i++) {
      if (kids[i] !== keep) {
        container.removeChild(kids[i]);
      }
    }
  }

  var options = document.getElementById("display-options");

  function collapsedInstanceGroups() {
    var collapsed = new Set();
    if (options) {
      options.querySelectorAll('[aria-expanded="false"]').forEach(function (button) {
        collapsed.add(button.dataset.group);
      });
    }
    return collapsed;
  }

  // A monitor row/card is hidden when its instance group is collapsed or when
  // the search/tag filters exclude it; both conditions combine with the
  // server-side instance and down-only filters.
  function applyRowVisibility() {
    var collapsed = collapsedInstanceGroups();
    var anyMatch = false;
    document.querySelectorAll("[data-instance]").forEach(function (row) {
      var filtered = !matchesMonitorFilters(row._monitor);
      if (!filtered) {
        anyMatch = true;
      }
      row.hidden = collapsed.has(row.dataset.instance) || filtered;
    });
    setFilterEmptyState(anyMatch);
  }

  function onMonitorFilterInput() {
    var searchEl = document.getElementById("monitor-search");
    var tagEl = document.getElementById("monitor-tag-filter");
    monitorFilter.query = searchEl ? clampFilterText(searchEl.value, 100) : "";
    monitorFilter.tag = tagEl ? clampFilterText(tagEl.value, 200) : "";
    syncMonitorFilterURL();
    var clearBtn = document.getElementById("clear-monitor-filters");
    if (clearBtn) {
      clearBtn.hidden = !monitorFiltersActive();
    }
    applyRowVisibility();
  }

  function clearMonitorFilters() {
    monitorFilter.query = "";
    monitorFilter.tag = "";
    var searchEl = document.getElementById("monitor-search");
    var tagEl = document.getElementById("monitor-tag-filter");
    if (searchEl) {
      searchEl.value = "";
    }
    if (tagEl) {
      tagEl.value = "";
    }
    syncMonitorFilterURL();
    var clearBtn = document.getElementById("clear-monitor-filters");
    if (clearBtn) {
      clearBtn.hidden = true;
    }
    applyRowVisibility();
  }

  // Rebuild the tag <select> from the latest tag list. The current selection
  // is preserved; when it no longer matches any monitor it stays listed (and
  // selected) so the user can see why nothing matches, as the server does.
  // Tag text is only ever assigned as text/value, never as HTML.
  function updateTagOptions(tags) {
    var selectEl = document.getElementById("monitor-tag-filter");
    if (!selectEl || typeof selectEl.appendChild !== "function") {
      return;
    }
    var list = Array.isArray(tags) ? tags.filter(function (t) { return typeof t === "string" && t !== ""; }) : [];
    if (monitorFilter.tag !== "" && list.indexOf(monitorFilter.tag) === -1) {
      list.push(monitorFilter.tag);
    }
    if (selectEl.options && selectEl.options.length === list.length + 1) {
      var unchanged = true;
      for (var j = 0; j < list.length; j++) {
        if (selectEl.options[j + 1].value !== list[j]) { unchanged = false; break; }
      }
      if (unchanged) {
        selectEl.value = monitorFilter.tag;
        setTagFieldHidden(list.length === 0);
        return;
      }
    }
    while (selectEl.firstChild) {
      selectEl.removeChild(selectEl.firstChild);
    }
    var all = document.createElement("option");
    all.value = "";
    all.textContent = "All tags";
    selectEl.appendChild(all);
    list.forEach(function (tag) {
      var opt = document.createElement("option");
      opt.value = tag;
      opt.textContent = tag;
      selectEl.appendChild(opt);
    });
    selectEl.value = monitorFilter.tag;
    setTagFieldHidden(list.length === 0);
  }

  function setTagFieldHidden(hidden) {
    var field = document.getElementById("monitor-tag-field");
    if (field) {
      field.hidden = hidden;
    }
  }

  function initMonitorFilters() {
    var bar = document.getElementById("monitor-filter-bar");
    if (!bar) {
      return;
    }
    var params = null;
    try {
      params = new URLSearchParams(window.location.search);
    } catch (_) {}
    var searchEl = document.getElementById("monitor-search");
    var tagEl = document.getElementById("monitor-tag-filter");
    // The server-rendered control values are authoritative (they were already
    // sanitised the same way); the URL is only a fallback if a control is
    // missing. Inputs are never overwritten.
    if (searchEl) {
      monitorFilter.query = clampFilterText(searchEl.value, 100);
      searchEl.addEventListener("input", onMonitorFilterInput);
    } else if (params) {
      monitorFilter.query = clampFilterText(params.get("q") || "", 100);
    }
    if (tagEl) {
      var selected = clampFilterText(tagEl.value, 200);
      if (selected === "" && params) {
        selected = clampFilterText(params.get("tag") || "", 200);
      }
      monitorFilter.tag = selected;
      tagEl.addEventListener("change", onMonitorFilterInput);
    } else if (params) {
      monitorFilter.tag = clampFilterText(params.get("tag") || "", 200);
    }
    var clearBtn = document.getElementById("clear-monitor-filters");
    if (clearBtn) {
      clearBtn.addEventListener("click", function (event) {
        if (event && event.preventDefault) {
          event.preventDefault();
        }
        clearMonitorFilters();
      });
    }
    if (bar.addEventListener) {
      bar.addEventListener("submit", function (event) {
        if (event && event.preventDefault) {
          event.preventDefault();
        }
        onMonitorFilterInput();
      });
    }
    applyRowVisibility();
  }

  if (options) {
    options.hidden = false;
    options.querySelectorAll("button").forEach(function (button) {
      var compact = button.id === "compact";
      var key = compact ? "upyard-compact" : "upyard-collapsed-" + button.dataset.group;
      var enabled = false;
      try { enabled = window.localStorage.getItem(key) === "on"; } catch (_) {}
      function sync() {
        if (compact) {
          button.setAttribute("aria-pressed", String(enabled));
          document.getElementById("dashboard-root").classList.toggle("compact", enabled);
        } else {
          button.setAttribute("aria-expanded", String(!enabled));
        }
      }
      sync();
      button.addEventListener("click", function () {
        enabled = !enabled;
        sync();
        applyRowVisibility();
        try { window.localStorage.setItem(key, enabled ? "on" : "off"); } catch (_) {}
      });
    });
    applyRowVisibility();
  }

  function renderMonitorCards(monitors) {
    var container = document.getElementById("monitor-cards");
    if (!container || !Array.isArray(monitors)) {
      return;
    }
    clearExcept(container, filterEmptyPanel);
    if (monitors.length === 0) {
      if (monitorFiltersActive()) {
        return; // applyRowVisibility shows the filtered empty state, as the server does
      }
      var empty = document.createElement("div");
      empty.className = "panel empty-state";
      empty.textContent = downOnly ? "No monitors reported down. Check instance reachability above." : "No monitors reported yet.";
      container.appendChild(empty);
      return;
    }
    for (var i = 0; i < monitors.length; i++) {
      var m = monitors[i];
      var card = document.createElement("article");
      card.className = "monitor-card";
      card.dataset.instance = m.instance;
      card._monitor = m;

      var head = document.createElement("div");
      head.className = "monitor-card-head";

      var title = document.createElement("h3");
      title.className = "monitor-name";
      title.appendChild(kumaLink(m.name || "(unnamed)", m.link_url));
      head.appendChild(title);
      head.appendChild(makeBadge(m.status_label || m.status || "unknown", m.status || "unknown"));
      card.appendChild(head);

      appendHistory(card, m);
      var dl = document.createElement("dl");
      dl.className = "monitor-dl";

      function addRow(label, valueOrNode) {
        var dt = document.createElement("dt");
        dt.textContent = label;
        var dd = document.createElement("dd");
        if (typeof valueOrNode === "string") {
          dd.textContent = valueOrNode;
        } else if (valueOrNode) {
          dd.appendChild(valueOrNode);
        }
        dl.appendChild(dt);
        dl.appendChild(dd);
      }

      addRow("Instance", kumaLink(m.instance || "—", m.instance_url));
      addRow("Type", m.type || "—");
      addRow("Response", m.response_time_display || "—");
      addRow("24h uptime", uptimeCell(m, "uptime_24h_display", "Uptime over the last 24 hours"));
      addRow("30d uptime", uptimeCell(m, "uptime_30d_display", "Uptime over the last 30 days"));
      addRow("365d uptime", uptimeCell(m, "uptime_365d_display", "Uptime over the last 365 days"));
      addRow("Cert expiry", m.cert_expiry_display || "—");

      var targetWrap = document.createElement("span");
      appendTarget(targetWrap, m);
      addRow("Target", targetWrap);

      addRow("Tags", makeTagList(m.tags));

      card.appendChild(dl);
      container.appendChild(card);
    }
  }

  function renderMonitorTable(monitors) {
    var tbody = document.getElementById("monitor-table-body");
    if (!tbody || !Array.isArray(monitors)) {
      return;
    }
    clearExcept(tbody, filterEmptyRow);
    if (monitors.length === 0) {
      if (monitorFiltersActive()) {
        return;
      }
      var trEmpty = document.createElement("tr");
      var tdEmpty = document.createElement("td");
      tdEmpty.colSpan = 9;
      tdEmpty.className = "empty-state";
      tdEmpty.textContent = downOnly ? "No monitors reported down. Check instance reachability above." : "No monitors reported yet.";
      trEmpty.appendChild(tdEmpty);
      tbody.appendChild(trEmpty);
      return;
    }
    for (var i = 0; i < monitors.length; i++) {
      var m = monitors[i];
      var tr = document.createElement("tr");
      tr._monitor = m;

      var tdStatus = document.createElement("td");
      tdStatus.appendChild(makeBadge(m.status_label || m.status || "unknown", m.status || "unknown"));
      tr.appendChild(tdStatus);

      var tdName = document.createElement("td");
      tdName.appendChild(kumaLink(m.name || "(unnamed)", m.link_url));
      tr.dataset.instance = m.instance;
      appendHistory(tdName, m);
      tr.appendChild(tdName);

      var tdInst = document.createElement("td");
      tdInst.appendChild(kumaLink(m.instance || "—", m.instance_url));
      tr.appendChild(tdInst);

      var tdType = document.createElement("td");
      tdType.textContent = m.type || "—";
      tr.appendChild(tdType);

      var tdResp = document.createElement("td");
      tdResp.className = "num";
      tdResp.textContent = m.response_time_display || "—";
      tr.appendChild(tdResp);

      var tdUptime = document.createElement("td");
      tdUptime.className = "num";
      renderUptimeInto(tdUptime, m, "uptime_24h_display", "Uptime over the last 24 hours");
      tr.appendChild(tdUptime);

      var tdCert = document.createElement("td");
      tdCert.className = "num";
      tdCert.textContent = m.cert_expiry_display || "—";
      tr.appendChild(tdCert);

      var tdTarget = document.createElement("td");
      appendTarget(tdTarget, m);
      tr.appendChild(tdTarget);

      var tdTags = document.createElement("td");
      tdTags.appendChild(makeTagList(m.tags));
      tr.appendChild(tdTags);

      tbody.appendChild(tr);
    }
  }

  function applyDashboardData(data) {
    if (!data || !data.summary) {
      return;
    }
    setTextById("count-down", data.summary.down);
    setTextById("count-pending", data.summary.pending);
    setTextById("count-unknown", data.summary.unknown);
    setTextById("count-maintenance", data.summary.maintenance);
    setTextById("count-up", data.summary.up);
    setTextById("count-instances-reachable", data.summary.instances_reachable);
    setTextById("count-instances-unreachable", data.summary.instances_unreachable);
    applyTimeEl(document.getElementById("last-updated"), data.generated_at || "", data.generated_at_display || "");

    renderInstances(data.instances);
    renderMonitorCards(data.monitors);
    renderMonitorTable(data.monitors);
    if (Array.isArray(data.all_tags)) {
      updateTagOptions(data.all_tags);
    }
    applyRowVisibility();
    var list = document.getElementById("expiry-list");
    if (list) {
      list.textContent = "";
      (data.certificates || []).forEach(function (cert) {
        var item = document.createElement("li");
        item.textContent = cert.instance + " · " + cert.name + " — " + cert.expiry;
        list.appendChild(item);
      });
      list.parentElement.hidden = !list.childElementCount;
    }
  }

  function initAutoRefresh() {
    var root = document.getElementById("dashboard-root");
    if (!root || typeof window.fetch !== "function") {
      return;
    }
    var seconds = parseInt(root.getAttribute("data-refresh-seconds") || "60", 10);
    if (!isFinite(seconds) || seconds < 10) {
      seconds = 60;
    }
    var filter = root.getAttribute("data-instance-filter") || "";
    var params = [];
    if (filter) {
      params.push("instance=" + encodeURIComponent(filter));
    }
    if (downOnly) {
      params.push("status=down");
    }
    params.push("signals=all");
    var apiURL = "/api/status?" + params.join("&");
    var inFlight = false;
    var statusEl = document.getElementById("refresh-status");

    var paused = false;
    var pause = document.getElementById("pause-refresh");
    function showSchedule() {
      if (statusEl) statusEl.textContent = paused ? "Updates paused" : "Auto-refresh every " + seconds + "s";
    }
    if (pause) {
      pause.hidden = false;
      pause.addEventListener("click", function () {
        paused = !paused;
        pause.textContent = paused ? "Resume updates" : "Pause updates";
        showSchedule();
        if (!paused) refreshNow();
      });
    }

    function refreshNow() {
      if (inFlight) {
        return;
      }
      inFlight = true;
      window
        .fetch(apiURL, {
          method: "GET",
          credentials: "same-origin",
          headers: { Accept: "application/json" }
        })
        .then(function (resp) {
          if (resp.status === 401 || resp.status === 403) {
            window.location.reload();
            return null;
          }
          if (!resp.ok) {
            throw new Error("HTTP " + resp.status);
          }
          return resp.json();
        })
        .then(function (data) {
          if (data) {
            observe(data.signals || []);
            applyDashboardData(data);
            showSchedule();
          }
        })
        .catch(function () {
          if (statusEl) {
            statusEl.textContent = paused ? "Refresh failed. Updates paused" : "Refresh failed. Retrying automatically";
          }
        })
        .finally(function () {
          inFlight = false;
        });
    }

    var refreshBtn = document.getElementById("refresh-now");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", refreshNow);
    }

    try {
      initNotifications();
    } catch (_) {
      if (toggle) notificationState(false, "Desktop notifications unavailable in this browser.");
    }
    initMonitorFilters();
    refreshNow();
    window.setInterval(function () { if (!paused) refreshNow(); }, seconds * 1000);
  }

  if (window.matchMedia) {
    var scheme = window.matchMedia("(prefers-color-scheme: dark)");
    if (scheme.addEventListener) scheme.addEventListener("change", function () {
      if (document.getElementById("dashboard-root")) updateTab(downCount);
    });
  }
  initTheme();
  initAutoRefresh();

  // Dismissible notices (e.g. the update banner) close without a server
  // round-trip; the "What's new" panel uses a CSRF-protected form POST so the
  // dismissal persists server-side.
  document.querySelectorAll("[data-dismiss]").forEach(function (button) {
    button.addEventListener("click", function () {
      var aside = button.closest("aside, section, div");
      if (aside) aside.remove();
    });
  });
})();
