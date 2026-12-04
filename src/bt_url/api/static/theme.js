"use strict";
try {
  const theme = localStorage.getItem("bt-url-theme");
  if (theme === "light" || theme === "dark") document.documentElement.dataset.theme = theme;
} catch (_) { /* Le thème système reste utilisable si le stockage est refusé. */ }
