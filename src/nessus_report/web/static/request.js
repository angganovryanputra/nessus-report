(function () {
  "use strict";

  // === Request Create / Edit Form ===========================================
  var sourceRadios = document.querySelectorAll('input[name="source"]');
  var uploadPanel = document.getElementById("upload-panel");
  var scanPanel = document.getElementById("scan-panel");
  var uploadInput = uploadPanel ? uploadPanel.querySelector('input[type="file"][name="nessus_file"]') : null;

  function syncSource() {
    var checked = document.querySelector('input[name="source"]:checked');
    var mode = checked ? checked.value : "upload";
    if (uploadPanel) uploadPanel.hidden = mode !== "upload";
    if (scanPanel) scanPanel.hidden = mode !== "scan";
    if (uploadInput) uploadInput.disabled = mode !== "upload";
  }

  if (sourceRadios.length) {
    sourceRadios.forEach(function (r) { r.addEventListener("change", syncSource); });
    syncSource();
  }

  // Cover colour override: picker and hex field stay in sync; blank means the client colour.
  var coverColor = document.getElementById("cover_color");
  var coverPicker = document.getElementById("cover_color_picker");
  var coverReset = document.getElementById("cover_color_reset");
  if (coverColor && coverPicker) {
    coverPicker.addEventListener("input", function () {
      coverColor.value = coverPicker.value.toUpperCase();
    });
    coverColor.addEventListener("input", function () {
      var v = coverColor.value.trim();
      if (/^#[0-9A-Fa-f]{6}$/.test(v)) coverPicker.value = v;
    });
    if (coverReset) {
      coverReset.addEventListener("click", function () { coverColor.value = ""; });
    }
  }

  var kindRadios = document.querySelectorAll('input[name="kind"]');
  var parentPanel = document.getElementById("parent-panel");

  function syncKind() {
    var checked = document.querySelector('input[name="kind"]:checked');
    if (parentPanel && checked) {
      parentPanel.hidden = checked.value !== "retest";
    }
  }

  if (kindRadios.length) {
    kindRadios.forEach(function (r) { r.addEventListener("change", syncKind); });
    syncKind();
  }

  // Nessus scan table filter + history loader
  var scanTable = document.getElementById("scan-table");
  var scanFolder = document.getElementById("scan-folder");
  var scanStatus = document.getElementById("scan-status");
  var scanSearch = document.getElementById("scan-search");
  var scanRunSelect = document.getElementById("scan-run");

  function filterScans() {
    if (!scanTable) return;
    var f = scanFolder ? scanFolder.value : "";
    var st = scanStatus ? scanStatus.value : "";
    var q = scanSearch ? scanSearch.value.trim().toLowerCase() : "";
    scanTable.querySelectorAll("tbody tr[data-scan-row]").forEach(function (tr) {
      var okF = !f || (tr.dataset.folder || "") === f;
      var okS = !st || (tr.dataset.status || "") === st;
      var okQ = !q || (tr.dataset.search || "").indexOf(q) !== -1;
      tr.hidden = !(okF && okS && okQ);
    });
  }

  [scanFolder, scanStatus, scanSearch].forEach(function (el) {
    if (el) el.addEventListener(el === scanSearch ? "input" : "change", filterScans);
  });

  var historyAbort = null;

  function loadScanHistory(scanId, resetSelected) {
    if (!scanRunSelect || !scanId) return;
    if (resetSelected) {
      scanRunSelect.dataset.selected = "";
    }
    var preselected = scanRunSelect.dataset.selected || "";
    scanRunSelect.innerHTML = "";
    var latest = document.createElement("option");
    latest.value = "";
    latest.textContent = window.uiT("Latest completed run");
    scanRunSelect.appendChild(latest);
    if (historyAbort) {
      historyAbort.abort();
    }
    historyAbort = typeof AbortController === "function" ? new AbortController() : null;
    fetch("/nessus/scans/" + encodeURIComponent(scanId) + "/history", {
      headers: { Accept: "application/json" },
      signal: historyAbort ? historyAbort.signal : undefined
    })
      .then(function (r) {
        if (r.status === 401 || (r.redirected && r.url && r.url.indexOf("/login") !== -1)) {
          window.location.href = "/login";
          return null;
        }
        return r.ok ? r.json() : null;
      })
      .then(function (data) {
        if (!data || !Array.isArray(data.runs)) return;
        data.runs.forEach(function (run) {
          var opt = document.createElement("option");
          opt.value = String(run.history_id);
          opt.textContent = "#" + run.history_id + (run.finished ? " — " + run.finished : "");
          if (preselected && String(run.history_id) === preselected) {
            opt.selected = true;
          }
          scanRunSelect.appendChild(opt);
        });
      })
      .catch(function (err) {
        if (err && err.name === "AbortError") return;
      });
  }

  if (scanTable) {
    function selectScanRow(tr, resetSelected) {
      var radio = tr.querySelector('input[type="radio"][name="nessus_scan_id"]');
      if (!radio) return;
      radio.checked = true;
      scanTable.querySelectorAll("tbody tr").forEach(function (r) {
        r.classList.toggle("row-selected", r === tr);
      });
      loadScanHistory(radio.value, resetSelected);
    }

    scanTable.querySelectorAll("tbody tr[data-pick-scan]").forEach(function (tr) {
      tr.addEventListener("click", function () {
        selectScanRow(tr, true);
      });
      var radio = tr.querySelector('input[type="radio"][name="nessus_scan_id"]');
      if (radio) {
        radio.addEventListener("change", function () {
          if (radio.checked) {
            selectScanRow(tr, true);
          }
        });
      }
    });
    var checkedScan = scanTable.querySelector('input[name="nessus_scan_id"]:checked');
    if (checkedScan) {
      loadScanHistory(checkedScan.value, false);
    }
  }

  // === Request Detail Workbench =============================================
  var hostsForm = document.getElementById("hosts-form");
  var selectAll = document.getElementById("select-all");
  var generateBtn = document.getElementById("generate-selected-btn");
  var isDirty = false;

  function visibleChecks() {
    return Array.prototype.slice.call(document.querySelectorAll(".host-check"));
  }

  function syncSelectionState() {
    var checks = visibleChecks();
    var visChecked = checks.filter(function (c) { return c.checked; }).length;
    if (selectAll) {
      selectAll.checked = checks.length > 0 && visChecked === checks.length;
      selectAll.indeterminate = visChecked > 0 && visChecked < checks.length;
    }
    if (generateBtn && hostsForm) {
      var hiddenSel = parseInt(hostsForm.dataset.hiddenSelected || "0", 10) || 0;
      generateBtn.textContent = window.uiT("Generate selected ({n})", { n: hiddenSel + visChecked });
    }
  }

  if (selectAll) {
    selectAll.addEventListener("change", function () {
      var on = selectAll.checked;
      visibleChecks().forEach(function (c) { c.checked = on; });
      isDirty = true;
      syncSelectionState();
    });
  }

  visibleChecks().forEach(function (c) {
    c.addEventListener("change", function () {
      isDirty = true;
      syncSelectionState();
    });
  });

  document.querySelectorAll("[data-quick-select]").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var mode = btn.dataset.quickSelect;
      visibleChecks().forEach(function (c) {
        var tr = c.closest("tr");
        if (!tr) return;
        if (mode === "none") {
          c.checked = false;
        } else if (mode === "valid") {
          c.checked = tr.dataset.valid === "1";
        } else if (mode === "crit-high") {
          var crit = parseInt(tr.dataset.crit || "0", 10) || 0;
          var high = parseInt(tr.dataset.high || "0", 10) || 0;
          c.checked = crit > 0 || high > 0;
        } else if (mode === "unnamed") {
          var inp = tr.querySelector('input[name="server_name"]');
          c.checked = inp ? inp.value.trim() === "" : false;
        }
      });
      isDirty = true;
      syncSelectionState();
    });
  });

  if (hostsForm) {
    hostsForm.querySelectorAll('input[name="server_name"]').forEach(function (inp) {
      inp.addEventListener("input", function () { isDirty = true; });
    });
    hostsForm.addEventListener("submit", function () { isDirty = false; });
    syncSelectionState();
  }

  window.addEventListener("beforeunload", function (e) {
    if (isDirty) {
      e.preventDefault();
      e.returnValue = "";
    }
  });

  // Visibility-aware polling for importing / waiting_scan / generating
  var progressEl = document.getElementById("progress");
  var progressBar = document.getElementById("progress-bar");
  var pollTimer = null;
  var pollInFlight = false;
  var pollBackoff = 5000;

  if (progressEl && progressEl.dataset.poll === "1") {
    var reqId = progressEl.dataset.requestId;
    var schedulePoll = function (delay) {
      window.clearTimeout(pollTimer);
      if (!document.hidden) {
        pollTimer = window.setTimeout(poll, delay);
      }
    };
    var poll = function () {
      if (document.hidden || pollInFlight) return;
      pollInFlight = true;
      fetch("/requests/" + encodeURIComponent(reqId) + "/status", {
        headers: { Accept: "application/json" }
      })
        .then(function (r) {
          if (r.status === 401 || (r.redirected && r.url && r.url.indexOf("/login") !== -1)) {
            window.location.href = "/login";
            return { stop: true };
          }
          if (!r.ok) {
            return { transientError: true };
          }
          var ct = (r.headers.get("content-type") || "").toLowerCase();
          if (ct.indexOf("application/json") === -1) {
            window.location.href = "/login";
            return { stop: true };
          }
          return r.json();
        })
        .then(function (d) {
          pollInFlight = false;
          if (!d || d.stop) return;
          if (d.transientError) {
            pollBackoff = Math.min(30000, pollBackoff * 2);
            schedulePoll(pollBackoff);
            return;
          }
          pollBackoff = 5000;
          if (!d.busy) {
            window.location.reload();
            return;
          }
          var total = d.total || 0;
          var done = d.done || 0;
          if (progressBar) {
            progressBar.max = total || 1;
            progressBar.value = done;
          }
          if (d.status === "generating" && total > 0) {
            var pct = Math.round((done * 100) / total);
            progressEl.textContent =
              window.uiT("{label}: {done} / {total} completed ({pct}%)",
                         { label: d.label, done: done, total: total, pct: pct }) +
              (d.failed ? " · " + window.uiT("{n} failed", { n: d.failed }) : "");
          } else {
            progressEl.textContent = d.label + "...";
          }
          var delay = d.status === "waiting_scan" ? 15000 : 2500;
          schedulePoll(delay);
        })
        .catch(function () {
          pollInFlight = false;
          pollBackoff = Math.min(30000, pollBackoff * 2);
          schedulePoll(pollBackoff);
        });
    };

    document.addEventListener("visibilitychange", function () {
      if (!document.hidden && !pollInFlight) {
        window.clearTimeout(pollTimer);
        poll();
      }
    });

    schedulePoll(progressEl.dataset.status === "waiting_scan" ? 15000 : 2500);
  }
})();
