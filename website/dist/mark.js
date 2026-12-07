import { createFlatMark, MARK } from './mark-flat.js';

const host = document.getElementById('rt-mark');
const toggle = document.getElementById('rt-mark-toggle');
const controls = document.getElementById('rt-mark-controls');

if (host && toggle && controls) {
  try { startMark(); }
  catch (_) {
    // Keep the static text mark when the animated layer is unavailable.
    host.removeAttribute('data-ready');
    toggle.hidden = true;
    controls.hidden = true;
  }
}

function startMark() {
  const mark = createFlatMark(host);
  const motion = matchMedia('(prefers-reduced-motion: reduce)');
  const hero = host.closest('.rt-hero') || host;
  const root = host.closest('#rt-website-concept');
  let manualPaused = null;
  let visible = true;
  let disposed = false;
  let frame = 0;
  let timer = 0;
  let suspended = false;
  let ready = false;

  function tick() {
    // Only the state phase loops; orbit and text continue across cycles.
    frame += 1;
    mark.update(frame);
  }
  function syncPlayback() {
    clearInterval(timer);
    timer = 0;
    const paused = manualPaused ?? motion.matches;
    // Translated sections can touch the viewport at ratio zero without another
    // threshold crossing on return. The deck's selected section is authoritative;
    // intersection visibility only controls the ordinary scrolling fallback.
    const activeScreen = root?.dataset.activeScreen;
    const onScreen = activeScreen ? activeScreen === hero.id : visible;
    toggle.dataset.paused = String(paused);
    toggle.setAttribute('aria-label', paused ? 'Play mark animation' : 'Pause mark animation');
    toggle.title = paused ? 'Play animation' : 'Pause animation';
    if (ready && !paused && onScreen && !document.hidden && !disposed && !suspended) {
      timer = setInterval(tick, MARK.frameMilliseconds);
    }
  }
  function pageShown() { suspended = false; syncPlayback(); }
  function togglePlayback() { manualPaused = !(manualPaused ?? motion.matches); syncPlayback(); }
  toggle.addEventListener('click', togglePlayback);
  motion.addEventListener('change', syncPlayback);
  document.addEventListener('visibilitychange', syncPlayback);
  window.addEventListener('pageshow', pageShown);
  window.addEventListener('roundtable:section', syncPlayback);
  const observer = new IntersectionObserver(entries => {
    visible = entries[0].isIntersecting && entries[0].intersectionRatio > 0;
    syncPlayback();
  }, { threshold:0 });
  // The oversized artwork can extend past its section; only the hero matters.
  observer.observe(hero);
  function dispose() {
    if (disposed) return;
    disposed = true;
    clearInterval(timer);
    timer = 0;
    observer.disconnect();
    toggle.removeEventListener('click', togglePlayback);
    motion.removeEventListener('change', syncPlayback);
    document.removeEventListener('visibilitychange', syncPlayback);
    window.removeEventListener('pageshow', pageShown);
    window.removeEventListener('roundtable:section', syncPlayback);
    window.removeEventListener('pagehide', pageHidden);
    mark.dispose();
  }
  function pageHidden(event) {
    suspended = true;
    clearInterval(timer);
    timer = 0;
    if (event.persisted) return;
    dispose();
  }
  window.addEventListener('pagehide', pageHidden);
  mark.ready.then(() => {
    if (disposed) return;
    ready = true;
    mark.update(frame);
    host.toggleAttribute('data-ready', mark.available);
    toggle.hidden = false;
    controls.hidden = false;
    syncPlayback();
  }).catch(() => {
    if (disposed) return;
    dispose();
    host.removeAttribute('data-ready');
    toggle.hidden = true;
    controls.hidden = true;
  });
}
