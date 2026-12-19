(function () {
  "use strict";

  var colorInput = document.getElementById("brand_color");
  var colorPicker = document.getElementById("brand_color_picker");
  var langSelect = document.getElementById("report_language");
  var frame = document.getElementById("cover-preview");
  var dirtyBadge = document.getElementById("preview-dirty");

  if (colorInput && colorPicker) {
    colorPicker.addEventListener("input", function () {
      colorInput.value = colorPicker.value.toUpperCase();
      if (dirtyBadge) dirtyBadge.hidden = false;
    });
    colorInput.addEventListener("input", function () {
      var v = colorInput.value.trim();
      if (/^#[0-9A-Fa-f]{6}$/.test(v)) {
        colorPicker.value = v;
      }
      if (dirtyBadge) dirtyBadge.hidden = false;
    });
  }

  function refreshPreview() {
    if (!frame || !frame.dataset.src) return;
    var checked = document.querySelector('input[name="default_cover"]:checked');
    var cover = checked ? checked.value : "A";
    var lang = langSelect ? langSelect.value : "en";
    frame.src = frame.dataset.src + "?cover=" + encodeURIComponent(cover) + "&lang=" + encodeURIComponent(lang);
    var color = colorInput ? colorInput.value.trim() : "";
    if (/^#[0-9A-Fa-f]{6}$/.test(color)) frame.src += "&color=" + encodeURIComponent(color);
  }

  [colorInput, colorPicker].forEach(function (el) {
    if (el) el.addEventListener("change", refreshPreview);
  });
  if (colorInput) {
    colorInput.addEventListener("input", function () {
      if (/^#[0-9A-Fa-f]{6}$/.test(colorInput.value.trim())) refreshPreview();
    });
  }

  document.querySelectorAll('input[name="default_cover"]').forEach(function (radio) {
    radio.addEventListener("change", refreshPreview);
  });

  if (langSelect) {
    langSelect.addEventListener("change", refreshPreview);
  }

  document.querySelectorAll(
    'input[name="name"], input[name="report_title"], input[name="footer_text"], ' +
    'input[name="doc_number_pattern"], input[name="default_classification"], ' +
    'input[name="logo"], input[name="cover_image"], ' +
    'input[name="remove_logo"], input[name="remove_cover"], ' +
    'input[name="default_cover"], #report_language'
  ).forEach(function (inp) {
    var ev = (inp.type === "file" || inp.type === "checkbox" || inp.type === "radio" || inp.tagName === "SELECT") ? "change" : "input";
    inp.addEventListener(ev, function () {
      if (dirtyBadge) dirtyBadge.hidden = false;
    });
  });
})();
