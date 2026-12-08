// Shared page chrome for the mockup, loaded by every page as a module after its markup.
//
// 1. The header is plain paper (chrome.css). Once the page has scrolled under it, it shows a
//    hairline along its bottom edge: this sets data-scrolled. The paged home page
//    (html[data-screen-deck]) scrolls nothing under its header, so there it stays off.
// 2. The hover outline. A control marked data-cursor="outline" gets a thin outline while a
//    mouse is over it. Nothing follows the pointer anywhere else, and nothing moves on its own.
//    A page that still loads cursor.js keeps that file's drawing, so this one stays off there.
const root = document.getElementById('rt-website-concept');
const html = document.documentElement;
const header = root?.querySelector('.rt-header');

if (header) {
  const update = () => header.toggleAttribute('data-scrolled',
    !html.hasAttribute('data-screen-deck') && window.scrollY > 4);
  window.addEventListener('scroll', update, { passive: true });
  // The home page turns paged or flowing as the window changes size.
  new MutationObserver(update).observe(html, { attributes: true, attributeFilter: ['data-screen-deck'] });
  update();
}

if (root && !document.querySelector('script[src$="cursor.js"]')) outline();

function outline() {
  const fine = matchMedia('(hover: hover) and (pointer: fine)');
  const reduced = matchMedia('(prefers-reduced-motion: reduce)');
  // site.css draws .rt-cursor; data-visible and data-outline give the plain outline.
  const box = document.createElement('div');
  box.className = 'rt-cursor';
  box.setAttribute('aria-hidden', 'true');
  root.append(box);
  let target = null;

  function hide() {
    target = null;
    box.removeAttribute('data-visible');
    box.removeAttribute('data-outline');
  }
  function show(element) {
    const bounds = element.getBoundingClientRect();
    if (!bounds.width || !bounds.height) { hide(); return; }
    const style = getComputedStyle(element);
    const padX = parseFloat(style.getPropertyValue('--rt-cursor-pad-x')) || 0;
    const padY = parseFloat(style.getPropertyValue('--rt-cursor-pad-y')) || 0;
    const width = bounds.width + padX * 2;
    const height = bounds.height + padY * 2;
    const rounding = style.getPropertyValue('--rt-cursor-rounding').trim() || style.borderTopLeftRadius;
    const pixels = rounding.endsWith('%') ? Math.min(width, height) * parseFloat(rounding) / 100 : parseFloat(rounding);
    // The box is 32px square at the origin; its ::before is centred on it.
    box.style.transform = `translate3d(${bounds.left + bounds.width / 2 - 16}px,${bounds.top + bounds.height / 2 - 16}px,0)`;
    box.style.setProperty('--rt-cursor-width', `${width}px`);
    box.style.setProperty('--rt-cursor-height', `${height}px`);
    box.style.setProperty('--rt-cursor-radius', `${Math.min(pixels || 0, width / 2, height / 2)}px`);
    target = element;
    box.setAttribute('data-outline', '');
    box.setAttribute('data-visible', '');
  }
  function move(event) {
    if (event.pointerType !== 'mouse' || !fine.matches || reduced.matches || document.hidden) { hide(); return; }
    const element = event.target instanceof Element && !event.target.closest('[inert]')
      ? event.target.closest('[data-cursor]') : null;
    if (!element || element.dataset.cursor !== 'outline' || element.matches(':disabled, [aria-disabled="true"]')) { hide(); return; }
    // Geometry is read again on every move, so an outline follows a control that has moved.
    show(element);
  }

  const options = { passive: true };
  document.addEventListener('pointermove', move, options);
  document.addEventListener('pointerdown', event => { if (event.pointerType !== 'mouse') hide(); }, options);
  document.addEventListener('pointercancel', hide, options);
  html.addEventListener('pointerleave', hide, options);
  // Keys move focus, which draws its own ring; scrolling and turning a screen move the control.
  document.addEventListener('keydown', hide, options);
  document.addEventListener('scroll', hide, { passive: true, capture: true });
  window.addEventListener('roundtable:section', hide, options);
  document.addEventListener('visibilitychange', hide, options);
  window.addEventListener('blur', hide, options);
  window.addEventListener('resize', hide, options);
  fine.addEventListener('change', hide);
  reduced.addEventListener('change', hide);
  // A click can move its control or take it away (a dialog's Decline closes the dialog).
  document.addEventListener('click', () => requestAnimationFrame(() => {
    if (!target) return;
    if (target.isConnected) show(target); else hide();
  }), options);
}
