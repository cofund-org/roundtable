// The cursor reveals sharp pane contents and anchors to explicitly selected
// website controls. The native pointer and wallet interactions remain usable.
import { LENS } from './mark-flat.js';

const root = document.getElementById('rt-website-concept');
const mark = document.getElementById('rt-mark');
const finePointer = matchMedia('(hover: hover) and (pointer: fine)');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const ring = document.createElement('div');
ring.className = 'rt-cursor';
ring.setAttribute('aria-hidden', 'true');
root.append(ring);

let frame = 0;
let lastTime = 0;
let x = 0;
let y = 0;
let targetX = 0;
let targetY = 0;
let width = 32;
let height = 32;
let corner = 16;
let targetWidth = 32;
let targetHeight = 32;
let targetCorner = 16;
let outlineTarget = null;
let markBounds = null;
let overMark = false;
let lensVisible = false;

function reveal() {
  if (!overMark && !lensVisible) return;
  lensVisible = overMark;
  window.dispatchEvent(new CustomEvent('roundtable:mark-lens', {
    detail:{ visible:overMark, x, y, radius:width / 2, bounds:markBounds },
  }));
}

function hide() {
  ring.removeAttribute('data-visible');
  ring.removeAttribute('data-link');
  ring.removeAttribute('data-pressed');
  ring.removeAttribute('data-mark');
  ring.removeAttribute('data-outline');
  outlineTarget = null;
  overMark = false;
  reveal();
  width = height = targetWidth = targetHeight = 32;
  corner = targetCorner = 16;
  cancelAnimationFrame(frame);
  frame = 0;
  lastTime = 0;
}

function position() {
  ring.style.transform = `translate3d(${x - 16}px,${y - 16}px,0)`;
  ring.style.setProperty('--rt-cursor-width', `${width}px`);
  ring.style.setProperty('--rt-cursor-height', `${height}px`);
  ring.style.setProperty('--rt-cursor-radius', `${corner}px`);
  reveal();
}

function moving() {
  return Math.hypot(targetX - x, targetY - y) >= .1 ||
    Math.abs(targetWidth - width) >= .05 || Math.abs(targetHeight - height) >= .05 ||
    Math.abs(targetCorner - corner) >= .05;
}

function schedule() {
  if (!frame && moving()) frame = requestAnimationFrame(animate);
}

function circle(diameter) {
  targetWidth = targetHeight = diameter;
  targetCorner = diameter / 2;
}

function attach(element) {
  if (outlineTarget === element) return;
  outlineTarget = element;
  // Read geometry once on entry. The outline stays fixed while the pointer moves
  // within the element, including between its text and decorative child spans.
  const bounds = element.getBoundingClientRect();
  const style = getComputedStyle(element);
  const padX = parseFloat(style.getPropertyValue('--rt-cursor-pad-x')) || 0;
  const padY = parseFloat(style.getPropertyValue('--rt-cursor-pad-y')) || 0;
  targetX = bounds.left + bounds.width / 2;
  targetY = bounds.top + bounds.height / 2;
  targetWidth = bounds.width + padX * 2;
  targetHeight = bounds.height + padY * 2;
  const radius = style.getPropertyValue('--rt-cursor-rounding').trim() || style.borderTopLeftRadius;
  const pixels = radius.endsWith('%') ? Math.min(targetWidth,targetHeight) * parseFloat(radius) / 100 : parseFloat(radius);
  targetCorner = Math.min(pixels || 0, targetWidth / 2, targetHeight / 2);
}

function animate(time) {
  const elapsed = lastTime ? Math.min(time - lastTime, 50) : 16;
  lastTime = time;
  const ease = 1 - Math.exp(-elapsed / 65);
  x += (targetX - x) * ease;
  y += (targetY - y) * ease;
  const shapeEase = 1 - Math.exp(-elapsed / 85);
  width += (targetWidth - width) * shapeEase;
  height += (targetHeight - height) * shapeEase;
  corner += (targetCorner - corner) * shapeEase;
  if (!moving()) {
    x = targetX;
    y = targetY;
    width = targetWidth;
    height = targetHeight;
    corner = targetCorner;
    position();
    frame = 0;
    lastTime = 0;
    return;
  }
  position();
  frame = requestAnimationFrame(animate);
}

function move(event) {
  if (event.pointerType !== 'mouse' || !finePointer.matches || reducedMotion.matches || document.hidden) {
    hide();
    return;
  }
  // Keep text-entry and native dropdown controls completely clear.
  if (event.target instanceof Element && event.target.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"])')) {
    hide();
    return;
  }
  const link = event.target instanceof Element && event.target.closest('a[href], button:not(:disabled), [role="button"]:not([aria-disabled="true"])');
  const selected = event.target instanceof Element && !event.target.closest('[inert]')
    ? event.target.closest('[data-cursor]') : null;
  const effect = selected && !selected.matches(':disabled, [aria-disabled="true"]') ? selected.dataset.cursor : null;
  // The filled primary button supplies its own hover feedback.
  if (effect === 'fill') { hide(); return; }
  if (effect === 'outline') attach(selected);
  else {
    outlineTarget = null;
    targetX = event.clientX;
    targetY = event.clientY;
  }
  const inHero = event.target instanceof Element && event.target.closest('#rt-home');
  // The mark sits behind the headline and cannot receive pointer events itself.
  markBounds = inHero && !link && !outlineTarget && mark?.hasAttribute('data-ready') && mark.hasAttribute('data-lens-ready')
    ? mark.getBoundingClientRect() : null;
  overMark = Boolean(markBounds?.width && markBounds?.height &&
    ((targetX - markBounds.left - markBounds.width / 2) / (markBounds.width / 2)) ** 2 +
    ((targetY - markBounds.top - markBounds.height / 2) / (markBounds.height * .46)) ** 2 <= 1);
  ring.toggleAttribute('data-mark', overMark);
  ring.toggleAttribute('data-link', Boolean(link));
  ring.toggleAttribute('data-outline', Boolean(outlineTarget));
  if (!outlineTarget) circle(overMark ? LENS.diameter : ring.hasAttribute('data-pressed') ? 25.6 : link ? 49.6 : 32);
  if (!ring.hasAttribute('data-visible')) {
    x = event.clientX;
    y = event.clientY;
    position();
    ring.setAttribute('data-visible', '');
  }
  schedule();
}

function press(event) {
  if (event.pointerType !== 'mouse') return hide();
  if (!ring.hasAttribute('data-visible')) return;
  ring.setAttribute('data-pressed', '');
  if (!overMark && !outlineTarget) circle(25.6);
  schedule();
}

function release() {
  ring.removeAttribute('data-pressed');
  if (!outlineTarget) circle(overMark ? LENS.diameter : ring.hasAttribute('data-link') ? 49.6 : 32);
  if (ring.hasAttribute('data-visible')) schedule();
}

const listeners = new AbortController();
const options = { passive:true, signal:listeners.signal };
document.addEventListener('pointermove', move, options);
document.addEventListener('pointerdown', press, options);
document.addEventListener('pointerup', release, options);
document.addEventListener('pointercancel', hide, options);
document.documentElement.addEventListener('pointerleave', hide, options);
document.addEventListener('keydown', hide, options);
document.addEventListener('scroll', hide, { ...options, capture:true });
window.addEventListener('roundtable:section', hide, options);
window.addEventListener('roundtable:navigation-hidden', () => {
  if (outlineTarget?.closest('.rt-screen-nav')) hide();
}, options);
document.addEventListener('visibilitychange', hide, options);
window.addEventListener('blur', hide, options);
window.addEventListener('resize', hide, options);
finePointer.addEventListener('change', hide, options);
reducedMotion.addEventListener('change', hide, options);
window.addEventListener('pagehide', event => {
  hide();
  if (event.persisted) return;
  listeners.abort();
  ring.remove();
}, options);
