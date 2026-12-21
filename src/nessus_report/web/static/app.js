(function () {
  "use strict";

  // 0. UI text in the page language. The server puts the strings in #ui-strings
  //    (a JSON block, so the strict CSP needs no inline script).
  var uiStrings = {};
  try {
    var blob = document.getElementById("ui-strings");
    if (blob) uiStrings = JSON.parse(blob.textContent || "{}");
  } catch (err) { uiStrings = {}; }
  window.uiT = function (key, values) {
    var text = Object.prototype.hasOwnProperty.call(uiStrings, key) ? uiStrings[key] : key;
    if (values) {
      text = text.replace(/\{(\w+)\}/g, function (m, name) {
        return Object.prototype.hasOwnProperty.call(values, name) ? String(values[name]) : m;
      });
    }
    return text;
  };

  //    One polite live region for the whole page: toasts (section 7) and copy
  //    buttons (section 8b) announce through it.
  var liveNode = document.createElement("div");
  liveNode.className = "sr-only";
  liveNode.setAttribute("role", "status");
  liveNode.setAttribute("aria-live", "polite");
  document.body.appendChild(liveNode);
  function announce(text) {
    liveNode.textContent = "";
    window.setTimeout(function () { liveNode.textContent = text; }, 30);
  }

  // 1. Declarative confirmation dialogs (CSP-safe: replaces inline onsubmit).
  document.addEventListener("submit", function (e) {
    var form = e.target;
    if (!form || !form.dataset) return;
    var msg = form.dataset.confirm;
    if (msg && !window.confirm(msg)) {
      e.preventDefault();
      return;
    }
    var btn = e.submitter || form.querySelector("button[data-loading-text]");
    var loadingText = (btn && btn.dataset && btn.dataset.loadingText) || form.dataset.loadingText;
    if (loadingText && btn) {
      window.setTimeout(function () {
        btn.disabled = true;
        btn.textContent = loadingText;
      }, 0);
    }
  });

  // 2. Declarative search + status chip table filtering.
  function applyTableFilter(tableId) {
    var table = document.getElementById(tableId);
    if (!table) return;
    var input = document.querySelector('[data-filter-input="' + tableId + '"]');
    var q = input ? input.value.trim().toLowerCase() : "";
    var activeChip = document.querySelector('[data-filter-target="' + tableId + '"][aria-pressed="true"]');
    var statusFilter = activeChip ? (activeChip.dataset.filterStatus || "") : "";
    var shown = 0;
    table.querySelectorAll("tbody tr[data-search]").forEach(function (tr) {
      var hay = (tr.dataset.search || "").toLowerCase();
      var rowStatus = tr.dataset.status || "";
      var matchQ = !q || hay.indexOf(q) !== -1;
      var matchS = !statusFilter || rowStatus === statusFilter;
      var visible = matchQ && matchS;
      tr.hidden = !visible;
      if (visible) shown += 1;
    });
    var counter = document.querySelector('[data-filter-count="' + tableId + '"]');
    if (counter) counter.textContent = String(shown);
  }

  document.querySelectorAll("[data-filter-input]").forEach(function (inp) {
    inp.addEventListener("input", function () {
      applyTableFilter(inp.dataset.filterInput);
    });
  });

  document.querySelectorAll("[data-filter-status]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = btn.dataset.filterTarget;
      document.querySelectorAll('[data-filter-target="' + target + '"]').forEach(function (b) {
        b.setAttribute("aria-pressed", b === btn ? "true" : "false");
      });
      applyTableFilter(target);
    });
  });

  // 3. Dropzone filename readout & drag-highlight.
  document.querySelectorAll("[data-file-drop]").forEach(function (zone) {
    var input = zone.querySelector('input[type="file"]');
    var readout = zone.querySelector(".dropzone-name");
    if (!input || !readout) return;
    function updateName() {
      var files = input.files;
      zone.classList.toggle("has-file", !!(files && files.length));
      if (!files || !files.length) {
        readout.textContent = readout.dataset.empty || window.uiT("No file chosen.");
      } else if (files.length === 1) {
        var kb = (files[0].size / 1024).toFixed(1);
        readout.textContent = files[0].name + " (" + kb + " KB)";
      } else {
        readout.textContent = files.length + " " + window.uiT("files selected");
      }
    }
    input.addEventListener("change", updateName);
    updateName();
    zone.addEventListener("dragover", function (e) {
      e.preventDefault();
      zone.classList.add("drag-over");
    });
    zone.addEventListener("dragleave", function () {
      zone.classList.remove("drag-over");
    });
    zone.addEventListener("drop", function (e) {
      e.preventDefault();
      zone.classList.remove("drag-over");
      if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
        input.files = e.dataTransfer.files;
        updateName();
      }
    });
  });

  // 4. Client-side sortable tables.
  document.querySelectorAll("table[data-sortable]").forEach(function (table) {
    var tbody = table.querySelector("tbody");
    if (!tbody) return;
    table.querySelectorAll("button.sort-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var th = btn.closest("th");
        var ths = Array.prototype.slice.call(th.parentNode.children);
        var col = ths.indexOf(th);
        var numeric = btn.dataset.sortType === "num";
        var dir = th.getAttribute("aria-sort") === "ascending" ? -1 : 1;
        ths.forEach(function (h) { h.removeAttribute("aria-sort"); });
        th.setAttribute("aria-sort", dir === 1 ? "ascending" : "descending");
        var rows = Array.prototype.slice.call(tbody.querySelectorAll("tr"));
        rows.sort(function (a, b) {
          var ca = a.children[col];
          var cb = b.children[col];
          var va = (ca && (ca.dataset.sortVal || ca.textContent) || "").trim();
          var vb = (cb && (cb.dataset.sortVal || cb.textContent) || "").trim();
          if (numeric) {
            var na = parseFloat(va);
            var nb = parseFloat(vb);
            if (isNaN(na)) na = -1;
            if (isNaN(nb)) nb = -1;
            return (na - nb) * dir;
          }
          return va.localeCompare(vb) * dir;
        });
        rows.forEach(function (r) { tbody.appendChild(r); });
      });
    });
  });

  // 5. Light/dark theme toggle. static/theme.js (loaded in <head>) already applied
  //    the stored theme before first paint; this wires the button and persistence.
  function currentTheme() {
    return document.documentElement.dataset.theme === "dark" ? "dark" : "light";
  }
  function syncToggles() {
    var dark = currentTheme() === "dark";
    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.setAttribute("aria-pressed", dark ? "true" : "false");
    });
  }
  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    try { window.localStorage.setItem("nr_theme", theme); } catch (err) { /* ignore */ }
    syncToggles();
    document.dispatchEvent(new CustomEvent("nr:theme-change", { detail: { theme: theme } }));
  }
  document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      setTheme(currentTheme() === "dark" ? "light" : "dark");
    });
  });
  syncToggles();

  // 6. Off-canvas sidebar on narrow screens: the menu button opens it, the scrim,
  //    the close button and Escape shut it, and focus returns to the menu button.
  var opener = document.querySelector("[data-nav-toggle]");
  var sidebar = document.getElementById("sidebar");
  var scrim = document.querySelector(".nav-scrim");
  var navMain = document.querySelector("main");
  var navBar = document.querySelector(".mobile-bar");
  function setInert(el, on) {
    if (!el) return;
    if (on) el.setAttribute("inert", "");
    else el.removeAttribute("inert");
  }
  function setNav(open, keepFocus) {
    if (!opener || !sidebar) return;
    document.body.classList.toggle("nav-open", open);
    opener.setAttribute("aria-expanded", open ? "true" : "false");
    if (scrim) scrim.hidden = !open;
    setInert(navMain, open);
    setInert(navBar, open);
    if (open) {
      var first = sidebar.querySelector("nav a, .nav-close");
      if (first) first.focus();
    } else if (!keepFocus && sidebar.contains(document.activeElement)) {
      opener.focus();
    }
  }
  if (opener && sidebar) {
    opener.addEventListener("click", function () {
      setNav(!document.body.classList.contains("nav-open"));
    });
    document.querySelectorAll("[data-nav-close]").forEach(function (el) {
      el.addEventListener("click", function () { setNav(false); });
    });
    document.addEventListener("keydown", function (e) {
      if (e.key === "Escape" && document.body.classList.contains("nav-open")) setNav(false);
    });
    if (window.matchMedia) {
      var wide = window.matchMedia("(min-width: 1025px)");
      var onWide = function () {
        if (wide.matches && document.body.classList.contains("nav-open")) setNav(false, true);
      };
      if (wide.addEventListener) wide.addEventListener("change", onWide);
      else if (wide.addListener) wide.addListener(onWide);
    }
  }

  // 7. Toasts: flash messages auto-dismiss after 6s (paused while hovered or focused),
  //    the close button removes one at once. Both fade out before leaving the DOM.
  //    Their text is announced once through the shared live region; if a dismissed
  //    toast held focus, focus moves to <main> so it is not lost.
  function dismissToast(toast) {
    if (toast.classList.contains("is-leaving")) return;
    toast.classList.add("is-leaving");
    if (toast.contains(document.activeElement)) {
      var mainEl = document.getElementById("main");
      if (mainEl) {
        try { mainEl.focus({ preventScroll: true }); } catch (err) { mainEl.focus(); }
      }
    }
    var gone = false;
    function remove() {
      if (gone) return;
      gone = true;
      var region = toast.parentNode;
      if (region) region.removeChild(toast);
      if (region && region.classList.contains("toast-region") && !region.querySelector("[data-toast]")) {
        if (region.parentNode) region.parentNode.removeChild(region);
      }
    }
    toast.addEventListener("transitionend", remove);
    window.setTimeout(remove, 200);
  }
  var toastTexts = [];
  document.querySelectorAll("[data-toast] .toast-text").forEach(function (el) {
    toastTexts.push((el.textContent || "").replace(/\s+/g, " ").trim());
  });
  // Wait a moment so screen readers have registered the new live region first.
  if (toastTexts.length) window.setTimeout(function () { announce(toastTexts.join(" ")); }, 250);
  document.querySelectorAll("[data-toast]").forEach(function (toast) {
    var timer = null;
    function start() {
      window.clearTimeout(timer);
      timer = window.setTimeout(function () { dismissToast(toast); }, 6000);
    }
    function stop() { window.clearTimeout(timer); }
    toast.addEventListener("mouseenter", stop);
    toast.addEventListener("mouseleave", start);
    toast.addEventListener("focusin", stop);
    toast.addEventListener("focusout", start);
    var close = toast.querySelector("[data-toast-close]");
    if (close) close.addEventListener("click", function () { stop(); dismissToast(toast); });
    start();
  });
  // 8a. Clickable table rows: a click on a row (not on a link, button or field inside
  //     it, and not while selecting text) opens the row's data-href. Ctrl/meta/middle
  //     click opens a new tab. The real <a> in the row stays as the keyboard path.
  var rowSkip = "a, button, input, select, textarea, label, summary, details";
  function rowTarget(ev) {
    var el = ev.target;
    if (!el || !el.closest) return null;
    var row = el.closest("tr[data-href]");
    if (!row || el.closest(rowSkip)) return null;
    var sel = window.getSelection ? window.getSelection().toString() : "";
    if (sel) return null;
    return row;
  }
  document.addEventListener("click", function (ev) {
    if (ev.button !== 0) return;
    var row = rowTarget(ev);
    if (!row) return;
    var href = row.getAttribute("data-href");
    if (ev.ctrlKey || ev.metaKey) window.open(href, "_blank", "noopener");
    else window.location.href = href;
  });
  document.addEventListener("auxclick", function (ev) {
    if (ev.button !== 1) return;
    var row = rowTarget(ev);
    if (row) window.open(row.getAttribute("data-href"), "_blank", "noopener");
  });

  // 8b. Copy buttons: [data-copy] copies its value. Uses the async clipboard API in a
  //     secure context, otherwise a temporary off-screen textarea (plain-http LAN use).
  function fallbackCopy(text) {
    var prev = document.activeElement;
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    ta.style.left = "-1000px";
    document.body.appendChild(ta);
    ta.select();
    var ok = false;
    try { ok = document.execCommand("copy"); } catch (err) { ok = false; }
    document.body.removeChild(ta);
    if (prev && prev.focus) {
      try { prev.focus({ preventScroll: true }); } catch (err) { prev.focus(); }
    }
    return ok;
  }
  function copyDone(btn, ok) {
    window.clearTimeout(btn._copyTimer);
    if (ok) {
      btn.classList.add("is-copied");
      btn._copyTimer = window.setTimeout(function () { btn.classList.remove("is-copied"); }, 1500);
    } else {
      btn.classList.remove("is-copied");
    }
    announce(window.uiT(ok ? "Copied" : "Copy failed"));
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest ? ev.target.closest("[data-copy]") : null;
    if (!btn) return;
    var text = btn.getAttribute("data-copy");
    if (window.isSecureContext && navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(
        function () { copyDone(btn, true); },
        function () { copyDone(btn, fallbackCopy(text)); }
      );
    } else {
      copyDone(btn, fallbackCopy(text));
    }
  });

  // 9. Keyboard shortcuts: / search, n new request, g d / g c go to, ? help. Ignored while
  //    typing or composing, with modifier keys, or while another dialog is open. While the
  //    shortcuts dialog is open only ? (close) and the native Esc work.
  var shortcutsDlg = document.getElementById("shortcuts-dialog");
  function openShortcuts() {
    if (!shortcutsDlg || shortcutsDlg.open) return;
    if (typeof shortcutsDlg.showModal === "function") shortcutsDlg.showModal();
    else shortcutsDlg.setAttribute("open", "");
  }
  function closeShortcuts() {
    if (!shortcutsDlg) return;
    if (typeof shortcutsDlg.close === "function") shortcutsDlg.close();
    else shortcutsDlg.removeAttribute("open");
  }
  document.querySelectorAll("[data-shortcuts-open]").forEach(function (b) {
    b.addEventListener("click", openShortcuts);
  });
  document.querySelectorAll("[data-shortcuts-close]").forEach(function (b) {
    b.addEventListener("click", closeShortcuts);
  });
  if (shortcutsDlg) {
    shortcutsDlg.addEventListener("click", function (e) {
      if (e.target !== shortcutsDlg) return;
      var r = shortcutsDlg.getBoundingClientRect();
      var inside = e.clientX >= r.left && e.clientX <= r.right && e.clientY >= r.top && e.clientY <= r.bottom;
      if (!inside) closeShortcuts();
    });
  }
  function visibleSearch() {
    var boxes = document.querySelectorAll("input.search-box");
    for (var i = 0; i < boxes.length; i++) {
      if (boxes[i].offsetWidth || boxes[i].offsetHeight) return boxes[i];
    }
    return null;
  }
  var gPending = 0;
  document.addEventListener("keydown", function (e) {
    if (e.isComposing || e.keyCode === 229) return;
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    var t = e.target;
    if (t && t.closest && t.closest("input, textarea, select, [contenteditable]")) return;
    var openDlgs = document.querySelectorAll("dialog[open]");
    for (var i = 0; i < openDlgs.length; i++) {
      if (openDlgs[i] !== shortcutsDlg) return;
    }
    var key = e.key;
    if (shortcutsDlg && shortcutsDlg.open) {
      if (key === "?") { e.preventDefault(); closeShortcuts(); }
      return;
    }
    if (gPending && key !== "g") {
      var fresh = Date.now() - gPending < 1000;
      gPending = 0;
      if (fresh && (key === "d" || key === "c")) {
        e.preventDefault();
        window.location.href = key === "d" ? "/" : "/clients";
        return;
      }
    }
    if (key === "g") {
      gPending = Date.now();
    } else if (key === "/") {
      var box = visibleSearch();
      if (box) { e.preventDefault(); box.focus(); box.select(); }
    } else if (key === "n") {
      var cta = document.querySelector(".sidebar-cta");
      if (cta) { e.preventDefault(); window.location.href = cta.getAttribute("href"); }
    } else if (key === "?") {
      e.preventDefault();
      openShortcuts();
    }
  });
})();
