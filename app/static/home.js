/**
 * CloudGuard AI home page: remembers the colour theme and, when someone is
 * already signed in, turns the header into a shortcut back to the dashboard.
 * Links work without this script; it only improves the state they show.
 */
(function () {
  "use strict";

  var THEME_KEY = "cg.theme";

  function $(id) { return document.getElementById(id); }

  function applyTheme(dark) {
    if (dark) {
      document.documentElement.setAttribute("data-theme", "dark");
    } else {
      document.documentElement.removeAttribute("data-theme");
    }
    $("home-theme").setAttribute("aria-pressed", dark ? "true" : "false");
  }

  applyTheme(localStorage.getItem(THEME_KEY) === "dark");

  $("home-theme").addEventListener("click", function () {
    var dark = document.documentElement.getAttribute("data-theme") !== "dark";
    applyTheme(dark);
    localStorage.setItem(THEME_KEY, dark ? "dark" : "light");
  });

  if (!window.fetch) return;
  fetch("/auth/session", { credentials: "same-origin", headers: { Accept: "application/json" } }).then(function (res) {
    return res.ok ? res.json() : null;
  }).then(function (who) {
    if (!who) return;
    $("home-who").textContent = who.name || who.key_id;
    $("home-signed-in").hidden = false;
    $("home-signin").hidden = true;
  }).catch(function () {});
})();
