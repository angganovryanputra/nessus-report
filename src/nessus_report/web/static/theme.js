/* Theme bootstrap. Loaded synchronously from <head> (no inline script under the
   strict CSP) so data-theme is set before first paint and the page never flashes. */
(function () {
  "use strict";
  var theme = "light";
  try {
    var stored = window.localStorage.getItem("nr_theme");
    if (stored === "dark" || stored === "light") theme = stored;
  } catch (err) { /* storage blocked (private mode): stay on light */ }
  document.documentElement.dataset.theme = theme;
})();
