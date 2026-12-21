// Settings > Updates: after an update was started, wait for the app to restart.
(function () {
  "use strict";
  var box = document.querySelector("[data-current-commit]");
  if (!box) return;
  var original = box.getAttribute("data-current-commit");
  var hint = document.getElementById("update-timeout-hint");
  var started = Date.now();
  var FAST = 3000; // while a normal restart is expected
  var SLOW = 10000; // after the hint is shown
  var HINT_AFTER = 180000; // 3 minutes
  var GIVE_UP = 900000; // 15 minutes

  function tick() {
    var elapsed = Date.now() - started;
    if (elapsed > GIVE_UP) return;
    var slow = elapsed > HINT_AFTER;
    if (slow && hint) hint.hidden = false;
    var next = slow ? SLOW : FAST;
    fetch("/healthz", { cache: "no-store" })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j && j.commit && j.commit !== original) {
          location.assign("/settings/updates");
          return;
        }
        setTimeout(tick, next);
      })
      .catch(function () { setTimeout(tick, next); }); // restarting: expected
  }
  setTimeout(tick, FAST);
})();
