// The selected section controls its position directly. Native scroll snapping
// and programmatic smooth scrolling must not compete for the same viewport.
import {createWheelIntent} from './wheel-intent.js';
export function initScreenDeck(doc = document) {
  const win = doc.defaultView;
  const deck = doc.querySelector('.rt-screen-deck');
  const root = doc.getElementById('rt-website-concept');
  const nav = doc.querySelector('.rt-screen-nav');
  if (!deck || !root || !nav || root.dataset.deckReady) return;
  const sections = [...deck.children].filter(el => el.tagName === 'SECTION');
  const scrollers = sections.map(section => section.querySelector('[data-section-scroll]') || section);
  const buttons = [...nav.querySelectorAll('[data-screen-select]')];
  const reduced = win.matchMedia('(prefers-reduced-motion: reduce)');
  let current = 0, lockedUntil = 0, touch = null;
  let navigationTimer, navigationPointer = false;
  function hideNavigation() {
    win.clearTimeout(navigationTimer);
    nav.removeAttribute('data-revealed');
    nav.removeAttribute('data-announcing');
    win.dispatchEvent(new win.CustomEvent('roundtable:navigation-hidden'));
  }
  function revealNavigation(announce = true) {
    win.clearTimeout(navigationTimer);
    nav.setAttribute('data-revealed', '');
    nav.toggleAttribute('data-announcing', announce);
    navigationTimer = win.setTimeout(hideNavigation, 2000);
  }
  function releaseNavigationFocus() {
    if (nav.contains(doc.activeElement)) doc.activeElement.blur();
  }
  win.addEventListener('pagehide', hideNavigation);
  nav.addEventListener('pointerdown', () => {
    navigationPointer = true;
    revealNavigation();
  });
  function releaseNavigationPointer() {
    if (navigationPointer) releaseNavigationFocus();
    navigationPointer = false;
  }
  doc.addEventListener('pointerup', releaseNavigationPointer);
  doc.addEventListener('pointercancel', releaseNavigationPointer);
  nav.addEventListener('pointerover', event => {
    if (event.pointerType === 'mouse') nav.removeAttribute('data-announcing');
  });
  nav.addEventListener('focusin', () => nav.removeAttribute('data-announcing'));
  const wheelIntent = createWheelIntent();
  const interactive = target => target?.closest('input,textarea,select,button,a,summary,[contenteditable="true"],[role="tab"],[role="slider"]');
  const editable = target => target?.closest('input,textarea,select,[contenteditable="true"]');
  function canScroll(target, direction) {
    for (let el = target; el && el !== deck; el = el.parentElement) {
      if (!/(auto|scroll)/.test(win.getComputedStyle(el).overflowY)) continue;
      if (el.scrollHeight <= el.clientHeight + 2) continue;
      if (direction > 0 ? el.scrollTop + el.clientHeight < el.scrollHeight - 2 : el.scrollTop > 2) return true;
    }
    return false;
  }
  // The footer sits outside the reading pane but scrolling over it should
  // still advance the content before the deck changes sections.
  function scrollFromFooter(target, delta) {
    const scroller = scrollers[current];
    if (!sections[current].contains(target) || scroller.contains(target) || !canScroll(scroller, Math.sign(delta))) return false;
    scroller.scrollBy(0, delta);
    return true;
  }
  function sync(index) {
    current = index;
    sections.forEach((section, i) => { section.inert = i !== index; });
    buttons.forEach((button, i) => { if (i === index) button.setAttribute('aria-current', 'page'); else button.removeAttribute('aria-current'); });
    root.dataset.activeScreen = sections[index].id;
    if (win.location.hash !== '#' + sections[index].id) win.history.replaceState(null, '', '#' + sections[index].id);
    win.dispatchEvent(new win.CustomEvent('roundtable:section', {detail:sections[index].id}));
  }
  function go(index, instant = false, source = 'keyboard') {
    const target = Math.max(0, Math.min(index, sections.length - 1));
    lockedUntil = win.performance.now() + (reduced.matches || instant ? 120 : 650);
    // Keep focus out of inert sections and align a focused marker's label with
    // the destination when navigating from the indicator with the keyboard.
    const leavingFocus = target !== current && sections[current].contains(doc.activeElement);
    const markerFocus = nav.contains(doc.activeElement);
    if (source === 'pointer') {
      // Pointer navigation must not leave focus pinning the overlay open.
      if (leavingFocus || markerFocus) doc.activeElement.blur();
    } else if (target !== current && (leavingFocus || markerFocus)) buttons[target]?.focus({preventScroll:true});
    if (target !== current || instant) scrollers[target].scrollTop = 0;
    deck.toggleAttribute('data-instant', instant || reduced.matches);
    sections.forEach((section, i) => section.style.setProperty('--rt-section-y', `${(i - target) * 100}%`));
    sync(target);
    if (!instant) revealNavigation();
  }
  function openSection(index, event) {
    if (index === current) scrollers[index].scrollTop = 0;
    go(index, false, event.detail === 0 ? 'keyboard' : 'pointer');
  }
  buttons.forEach((button, i) => button.addEventListener('click', event => openSection(i, event)));
  root.addEventListener('click', event => {
    const anchor = event.target.closest('a[href^="#"]');
    const index = anchor && sections.findIndex(section => '#' + section.id === anchor.getAttribute('href'));
    if (index === false || index == null || index < 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    event.preventDefault(); openSection(index, event);
  });
  function wheel(event) {
    if (!root.contains(event.target) && event.target !== doc.body && event.target !== doc.documentElement) return;
    if (event.ctrlKey || event.metaKey || Math.abs(event.deltaX) > Math.abs(event.deltaY) || !event.deltaY) return;
    releaseNavigationFocus();
    if (editable(event.target)) return;
    if (canScroll(event.target, Math.sign(event.deltaY))) return;
    event.preventDefault();
    const delta = event.deltaY * (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? deck.clientHeight : 1);
    if (scrollFromFooter(event.target, delta)) return;
    const direction = wheelIntent(delta, win.performance.now());
    if (direction) go(current + direction, false, 'pointer');
  }
  // Fixed navigation is outside the section viewport. Handle its wheel events,
  // too, along with events retargeted to the page during a section transition.
  doc.addEventListener('wheel', wheel, {passive:false});
  deck.addEventListener('touchstart', event => {
    if (event.touches.length !== 1 || editable(event.target)) { touch = null; return; }
    releaseNavigationFocus();
    const p = event.touches[0]; touch = {x:p.clientX, y:p.clientY, lastY:p.clientY, dx:0, dy:0, target:event.target, vertical:false};
  }, {passive:true});
  deck.addEventListener('touchmove', event => {
    if (!touch || event.touches.length !== 1) { touch = null; return; }
    const p = event.touches[0], stepY = p.clientY - touch.lastY;
    touch.lastY = p.clientY; touch.dx = p.clientX - touch.x; touch.dy = p.clientY - touch.y;
    if (Math.abs(touch.dy) < 10 || Math.abs(touch.dx) > Math.abs(touch.dy)) return;
    if (Math.abs(touch.dy) > 42) revealNavigation(false);
    if (canScroll(touch.target, -Math.sign(stepY))) return;
    event.preventDefault();
    if (!scrollFromFooter(touch.target, -stepY)) touch.vertical = true;
  }, {passive:false});
  deck.addEventListener('touchend', () => {
    const flick = touch && Math.abs(touch.dy) > 42 && Math.abs(touch.dy) > Math.abs(touch.dx);
    if (flick && touch.vertical && win.performance.now() >= lockedUntil) go(current - Math.sign(touch.dy), false, 'pointer');
    else if (flick) revealNavigation();
    touch = null;
  }, {passive:true});
  deck.addEventListener('touchcancel', () => { touch = null; }, {passive:true});
  doc.addEventListener('keydown', event => {
    if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || (interactive(event.target) && !(nav.contains(event.target) && event.key !== ' '))) return;
    let target;
    if (['ArrowDown', 'PageDown', ' '].includes(event.key)) target = current + (event.shiftKey ? -1 : 1);
    else if (['ArrowUp', 'PageUp'].includes(event.key)) target = current - 1;
    else if (event.key === 'Home') target = 0;
    else if (event.key === 'End') target = sections.length - 1;
    else return;
    const direction = Math.sign(target - current);
    if (canScroll(event.target, direction)) return;
    // Direct fragment visits can leave focus on the document. Route page and
    // arrow keys to the visible scrollable section before changing screens.
    const scroller = scrollers[current];
    if (!scroller.contains(event.target) && direction && canScroll(scroller, direction)) {
      const distance = event.key.startsWith('Arrow') ? 40 : scroller.clientHeight;
      scroller.scrollBy(0, direction * distance);
      event.preventDefault();
      return;
    }
    event.preventDefault(); go(target);
  });
  win.addEventListener('hashchange', () => { const index = sections.findIndex(section => '#' + section.id === win.location.hash); if (index >= 0) go(index); });
  root.dataset.deckReady = 'true'; doc.documentElement.setAttribute('data-screen-deck', ''); nav.hidden = false;
  const initial = sections.findIndex(section => '#' + section.id === win.location.hash);
  go(initial < 0 ? 0 : initial, true);
  return {go, get current() { return current; }};
}
