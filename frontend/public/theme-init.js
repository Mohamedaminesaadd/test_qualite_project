// Applies the saved theme before the first paint (an external file: the CSP forbids inline
// scripts). Dark is the default. The preference stays in this browser (localStorage).
(function () {
  try {
    var pref = localStorage.getItem("aisec.theme") || "dark";
    var dark = pref === "dark" || (pref === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    document.documentElement.classList.toggle("dark", dark);
  } catch (e) {
    document.documentElement.classList.add("dark");
  }
})();
