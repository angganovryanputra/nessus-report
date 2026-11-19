// Client form: reload the cover preview when another default cover is picked.
// Loaded as a file because the Content-Security-Policy forbids inline scripts.
(function () {
  "use strict";
  var frame = document.getElementById("cover-preview");
  if (!frame) return;
  var base = frame.getAttribute("data-base");
  document.querySelectorAll('input[name="default_cover"]').forEach(function (radio) {
    radio.addEventListener("change", function () {
      if (radio.checked) frame.src = base + "?cover=" + encodeURIComponent(radio.value);
    });
  });
})();
