// main.js - shared front-end behavior for PhishGuard

document.addEventListener("DOMContentLoaded", function () {
  // ---- Dark / light theme toggle (persisted for this browser) ----
  const root = document.documentElement;
  const themeToggle = document.getElementById("themeToggle");
  const savedTheme = localStorage.getItem("pg-theme") || "dark";
  root.setAttribute("data-bs-theme", savedTheme);

  if (themeToggle) {
    themeToggle.addEventListener("click", function () {
      const current = root.getAttribute("data-bs-theme");
      const next = current === "dark" ? "light" : "dark";
      root.setAttribute("data-bs-theme", next);
      localStorage.setItem("pg-theme", next);
    });
  }

  // ---- Show a loading spinner while a scan is submitted ----
  const scanForm = document.getElementById("scanForm");
  const overlay = document.getElementById("spinnerOverlay");
  if (scanForm && overlay) {
    scanForm.addEventListener("submit", function (e) {
      const input = scanForm.querySelector("input[name='url']");
      if (input && input.value.trim().length === 0) {
        e.preventDefault();
        return;
      }
      overlay.classList.add("active");
    });
  }

  // ---- Animate risk gauge fill on the result page ----
  const gaugeArc = document.getElementById("gaugeArc");
  if (gaugeArc) {
    const target = parseFloat(gaugeArc.dataset.score || "0");
    const circumference = parseFloat(gaugeArc.dataset.circumference || "0");
    const offset = circumference - (target / 100) * circumference;
    requestAnimationFrame(() => {
      gaugeArc.style.strokeDashoffset = offset;
    });
  }

  // ---- Animate horizontal progress bars ----
  document.querySelectorAll(".pg-progress-fill").forEach((el) => {
    const width = el.dataset.width || "0";
    requestAnimationFrame(() => {
      el.style.width = width + "%";
    });
  });
});
