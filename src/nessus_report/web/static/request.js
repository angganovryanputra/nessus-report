// Request pages: progress polling, retest parent filter, scan source toggle, select-all.
// Loaded as a file because the Content-Security-Policy forbids inline scripts.
(function () {
  "use strict";

  // Progress: poll the status JSON every 2 s; reload once the request is no longer busy.
  var progress = document.getElementById("progress");
  if (progress && progress.dataset.url) {
    var poll = function () {
      fetch(progress.dataset.url, { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          if (!d) { return; }
          if (!d.busy || d.status !== progress.dataset.status) { window.location.reload(); return; }
          if (d.status === "generating") {
            progress.textContent = "Generating reports: " + (d.done + d.failed) + " of " + d.total + " finished.";
          }
          window.setTimeout(poll, 2000);
        })
        .catch(function () { window.setTimeout(poll, 5000); });
    };
    window.setTimeout(poll, 2000);
  }

  // New request form: show the parent select only for retests, limited to the chosen client.
  var form = document.getElementById("request-form");
  if (form) {
    var client = document.getElementById("client-select");
    var parent = document.getElementById("parent-select");
    var parentField = document.getElementById("parent-field");
    var uploadField = document.getElementById("upload-field");
    var scanField = document.getElementById("scan-field");
    var checked = function (name) {
      var el = form.querySelector('input[name="' + name + '"]:checked');
      return el ? el.value : "";
    };
    var sync = function () {
      var retest = checked("kind") === "retest";
      parentField.hidden = !retest;
      parent.required = retest;
      Array.prototype.forEach.call(parent.options, function (opt) {
        if (!opt.value) { return; }
        var show = opt.dataset.client === client.value;
        opt.hidden = !show;
        opt.disabled = !show;
        if (!show && opt.selected) { parent.value = ""; }
      });
      var scan = checked("source") === "scan";
      if (uploadField) { uploadField.hidden = scan; }
      if (scanField) { scanField.hidden = !scan; }
    };
    form.addEventListener("change", sync);
    sync();
  }

  // Scan picker: client-side filters and the past-runs list of the chosen scan.
  var scanTable = document.getElementById("scan-table");
  if (scanTable) {
    var rows = Array.prototype.slice.call(scanTable.querySelectorAll("tbody tr"));
    var search = document.getElementById("scan-search");
    var folderSel = document.getElementById("scan-folder");
    var statusSel = document.getElementById("scan-status");
    var empty = document.getElementById("scan-empty");
    var run = document.getElementById("scan-run");
    var runNote = document.getElementById("scan-run-note");
    var applyFilters = function () {
      var q = search.value.trim().toLowerCase();
      var folder = folderSel ? folderSel.value : "";
      var status = statusSel.value;
      var shown = 0;
      rows.forEach(function (row) {
        var ok = (!q || row.dataset.search.indexOf(q) !== -1) &&
          (!folder || row.dataset.folder === folder) &&
          (!status || row.dataset.status === status);
        row.hidden = !ok;
        if (ok) { shown += 1; }
        var radio = row.querySelector('input[name="nessus_scan_id"]');
        if (!ok && radio && radio.checked) { radio.checked = false; loadRuns(""); }
      });
      if (empty) { empty.hidden = shown > 0 || rows.length === 0; }
    };
    [search, folderSel, statusSel].forEach(function (el) {
      if (el) { el.addEventListener("input", applyFilters); el.addEventListener("change", applyFilters); }
    });
    var loadRuns = function (scanId, wanted) {
      run.length = 1;
      run.value = "";
      if (runNote) { runNote.hidden = true; }
      if (!scanId) { return; }
      fetch("/nessus/scans/" + encodeURIComponent(scanId) + "/history",
            { credentials: "same-origin", headers: { Accept: "application/json" } })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) {
          if (!d || !d.runs) { if (runNote) { runNote.hidden = false; } return; }
          d.runs.forEach(function (item) {
            var opt = document.createElement("option");
            opt.value = String(item.history_id);
            opt.textContent = item.finished + " (" + item.status + ")";
            run.appendChild(opt);
          });
          if (wanted) { run.value = wanted; if (run.value !== wanted) { run.value = ""; } }
        })
        .catch(function () { if (runNote) { runNote.hidden = false; } });
    };
    scanTable.addEventListener("change", function (e) {
      if (e.target && e.target.name === "nessus_scan_id") { loadRuns(e.target.value); }
    });
    var current = scanTable.querySelector('input[name="nessus_scan_id"]:checked');
    if (current) { loadRuns(current.value, run.dataset.selected || ""); }
    applyFilters();
  }

  // Select-all checkbox for host and storage tables.
  var all = document.getElementById("select-all");
  if (all) {
    var boxes = document.querySelectorAll("input.host-check");
    all.checked = boxes.length > 0 && Array.prototype.every.call(boxes, function (b) { return b.checked; });
    all.addEventListener("change", function () {
      Array.prototype.forEach.call(boxes, function (b) { b.checked = all.checked; });
    });
  }

  // Forms that ask before submitting (bulk deletes).
  Array.prototype.forEach.call(document.querySelectorAll("form[data-confirm]"), function (f) {
    f.addEventListener("submit", function (e) {
      if (!window.confirm(f.dataset.confirm)) { e.preventDefault(); }
    });
  });
})();
