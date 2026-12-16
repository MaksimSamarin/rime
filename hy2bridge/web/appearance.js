"use strict";

(() => {
  const root = document.documentElement;
  const key = 'rime.theme';
  // Apply the saved palette before first paint, even on the sign-in page.
  try {
    if (localStorage.getItem(key) === 'light') root.dataset.theme = 'light';
  } catch { /* Storage is optional. */ }

  document.addEventListener('DOMContentLoaded', () => {
    const buttons = document.querySelectorAll('.theme-toggle');
    const moon = 'M20.8 13.7A9 9 0 0 1 10.3 3.2a9 9 0 1 0 10.5 10.5Z';
    const sun = 'M16 12a4 4 0 1 1-8 0a4 4 0 1 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.4 1.4m11.2 11.2L19 19M5 19l1.4-1.4M17.6 6.4 19 5';
    function sync() {
      const light = root.dataset.theme === 'light';
      for (const button of buttons) {
        button.title = light ? 'Включить тёмную тему' : 'Включить светлую тему';
        button.setAttribute('aria-label', button.title);
        button.querySelector('path').setAttribute('d', light ? moon : sun);
      }
    }
    for (const button of buttons) {
      const ns = 'http://www.w3.org/2000/svg';
      const icon = document.createElementNS(ns, 'svg');
      icon.setAttribute('viewBox', '0 0 24 24');
      icon.setAttribute('aria-hidden', 'true');
      icon.append(document.createElementNS(ns, 'path'));
      button.append(icon);
      button.hidden = false;
      button.addEventListener('click', () => {
        root.dataset.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
        try { localStorage.setItem(key, root.dataset.theme); } catch { /* Session-only mode. */ }
        sync();
        document.dispatchEvent(new Event('rime:theme'));
      });
    }
    sync();

    const toggle = document.getElementById('menu-toggle');
    const nav = document.getElementById('main-nav');
    // A hash change to #main would navigate away from the current form.
    document.querySelector('.skip').addEventListener('click', event => {
      event.preventDefault();
      const target = document.getElementById(document.getElementById('app').hidden ? 'login-user' : 'main');
      target.focus({preventScroll:true});
      target.scrollIntoView({block:'start'});
    });
    const compact = matchMedia('(max-width: 900px)');
    const isOpen = () => toggle.getAttribute('aria-expanded') === 'true';
    const setOpen = open => {
      toggle.setAttribute('aria-expanded', String(open));
      nav.hidden = compact.matches && !open;
    };
    function resize() {
      toggle.hidden = !compact.matches;
      setOpen(false);
    }
    toggle.addEventListener('click', () => setOpen(!isOpen()));
    document.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || !isOpen()) return;
      setOpen(false);
      toggle.focus();
    });
    document.addEventListener('click', event => {
      if (!isOpen() || toggle.contains(event.target)) return;
      if (nav.contains(event.target) && !event.target.closest('button,a')) return;
      setOpen(false);
    });
    document.addEventListener('focusin', event => {
      if (isOpen() && !nav.contains(event.target) && !toggle.contains(event.target)) setOpen(false);
    });
    window.addEventListener('hashchange', () => setOpen(false));
    compact.addEventListener('change', resize);
    resize();
  });
})();
