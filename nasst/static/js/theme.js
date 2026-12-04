// Runs before the page paints so the chosen theme never flashes.
(function () {
  try {
    var saved = localStorage.getItem("nasst-theme");
    if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
  } catch (e) { /* storage unavailable: keep the default */ }
})();
