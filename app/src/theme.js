// Aplica o tema salvo antes da primeira pintura (evita "piscar" claro→escuro).
(function () {
  var theme = "light";
  try {
    theme = localStorage.getItem("tkv-theme") === "dark" ? "dark" : "light";
  } catch (_) { /* armazenamento indisponível: usa o claro */ }
  document.documentElement.setAttribute("data-theme", theme);
})();
