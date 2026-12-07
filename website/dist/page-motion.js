import {initScreenDeck} from './screen-deck.js';
initScreenDeck();

// Brief entrances, with all content visible even when JavaScript is unavailable.
const motion = matchMedia('(prefers-reduced-motion: reduce)');
const animations = new Set();
if ('IntersectionObserver' in window && typeof Element.prototype.animate === 'function') {
  const observer = new IntersectionObserver(entries => {
    for (const entry of entries) {
      if (!entry.isIntersecting) continue;
      observer.unobserve(entry.target);
      if (motion.matches || document.hidden) continue;
      const animation = entry.target.animate([
        { opacity:.75, transform:'translateY(18px)' },
        { opacity:1, transform:'translateY(0)' },
      ], { duration:650, easing:'cubic-bezier(.2,.7,.2,1)' });
      animations.add(animation);
      animation.finished.then(() => animations.delete(animation), () => animations.delete(animation));
    }
  }, { threshold:.08 });
  document.querySelectorAll('.rt-reveal').forEach(element => observer.observe(element));
  function cancelMotion() {
    if (motion.matches || document.hidden) animations.forEach(animation => animation.cancel());
  }
  motion.addEventListener('change', cancelMotion);
  document.addEventListener('visibilitychange', cancelMotion);
  window.addEventListener('pagehide', event => {
    animations.forEach(animation => animation.cancel());
    if (event.persisted) return;
    observer.disconnect();
    motion.removeEventListener('change', cancelMotion);
    document.removeEventListener('visibilitychange', cancelMotion);
  });
}
