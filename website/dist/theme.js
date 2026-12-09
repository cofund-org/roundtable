// The theme button, shared by the home page and the docs. Loaded as a plain script at the end of
// the page, so it runs where the inline script did. The head script has already applied a saved
// choice; this keeps the button, the page and the system setting in step.
(function () {
  const root = document.getElementById('rt-website-concept');
  const theme = root.querySelector('.rt-theme');
  // The page starts in the system's theme and follows it as it changes, until the visitor
  // presses the theme button. Their choice is saved and sticks from then on.
  const system = window.matchMedia('(prefers-color-scheme: dark)');
  let chosen = null;
  try { chosen = localStorage.getItem('roundtable-theme'); } catch (_) {}
  if (chosen !== 'dark' && chosen !== 'light') chosen = null;
  let dark = chosen ? chosen === 'dark' : system.matches;
  function choose(next) { dark = next; chosen = dark ? 'dark' : 'light'; applyTheme(); try { localStorage.setItem('roundtable-theme', chosen); } catch (_) {} }
  system.addEventListener('change', function () { if (chosen) return; dark = system.matches; applyTheme(); });
  function applyTheme() {
    root.style.colorScheme = dark ? 'dark' : 'light';
    document.documentElement.style.colorScheme = dark ? 'dark' : 'light';
    theme.dataset.appearance = dark ? 'dark' : 'light';
    const label = dark ? 'Dark mode. Switch to light mode' : 'Light mode. Switch to dark mode';
    theme.setAttribute('aria-label',label);
    theme.title = label;
    window.dispatchEvent(new Event('roundtable:theme'));
  }
  theme.addEventListener('click', function () { choose(!dark); });
  window.addEventListener('roundtable:set-theme', function (event) { choose(event.detail === 'dark'); });
  applyTheme();
}());
