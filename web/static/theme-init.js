(function () {
  "use strict";
  try {
    var val = window.localStorage.getItem("upyard-theme");
    if (val === "light" || val === "dark") {
      document.documentElement.setAttribute("data-theme", val);
    }
  } catch (_) {
    // Ignore storage errors in restricted contexts.
  }
})();
