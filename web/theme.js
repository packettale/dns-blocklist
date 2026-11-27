'use strict';
(() => {
  const system = matchMedia('(prefers-color-scheme: dark)');
  let preference;
  try { const saved = localStorage.getItem('starlight-theme'); if (['light', 'dark'].includes(saved)) preference = saved; } catch {}
  function apply() {
    const theme = preference || (system.matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = theme;
    const button = document.getElementById('theme-toggle');
    if (button) { const label = `Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`; button.setAttribute('aria-label', label); button.title = label; }
  }
  apply();
  system.addEventListener('change', apply);
  document.addEventListener('DOMContentLoaded', () => {
    apply();
    document.getElementById('theme-toggle').addEventListener('click', () => {
      preference = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
      try { localStorage.setItem('starlight-theme', preference); } catch {}
      apply();
    });
  });
})();
