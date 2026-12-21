// Settings > Updates: after an update was started, wait for the app to restart.
(function () {
  "use strict";
  var box = document.querySelector("[data-current-commit]");
  if (!box) return;
  var original = box.getAttribute("data-current-commit");
  var hint = document.getElementById("update-timeout-hint");
  var started = Date.now();
  var INTERVAL = 3000;
  var LIMIT = 180000;

  function tick() {
    if (Date.now() - started > LIMIT) {
      if (hint) hint.hidden = false;
      return;
    }
    fetch("/healthz", { cache: "no-store" })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j && j.commit && j.commit !== original) {
          location.assign("/settings/updates");
          return;
        }
        setTimeout(tick, INTERVAL);
      })
      .catch(function () { setTimeout(tick, INTERVAL); }); // restarting: expected
  }
  setTimeout(tick, INTERVAL);
})();
