// Applies the stored theme before first paint (external file: the CSP
// forbids inline scripts).
(function () {
  try {
    var t = localStorage.getItem("rhenium.theme") || "dark";
    if (t === "system") t = window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", t === "light" ? "light" : "dark");
  } catch (e) { /* storage unavailable: keep the dark default */ }
})();
