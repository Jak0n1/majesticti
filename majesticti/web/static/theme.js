// Theme: black by default, light only when the user picked it (TZ F-UI-6). Loaded in <head>,
// before the first paint, so a saved light theme does not flash black.
(function () {
  "use strict";
  var KEY = "mti-theme";
  var root = document.documentElement;
  try {
    var saved = localStorage.getItem(KEY);
    if (saved === "dark" || saved === "light") root.dataset.theme = saved;
  } catch (e) { /* storage blocked: stay black */ }

  function current() {
    return root.dataset.theme === "light" ? "light" : "dark";
  }

  document.addEventListener("DOMContentLoaded", function () {
    var button = document.getElementById("theme-toggle");
    if (!button) return;
    button.addEventListener("click", function () {
      var next = current() === "dark" ? "light" : "dark";
      // Switch at once: transitions would paint half-faded frames of both themes.
      root.classList.add("theme-switching");
      root.dataset.theme = next;
      requestAnimationFrame(function () {
        requestAnimationFrame(function () { root.classList.remove("theme-switching"); });
      });
      try { localStorage.setItem(KEY, next); } catch (e) { /* not persisted */ }
    });
  });
})();
