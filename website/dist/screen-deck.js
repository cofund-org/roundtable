// Two ways through the page, chosen by how a person scrolls it.
//
// Paged, for a mouse or trackpad in a wide window: each section is one screen and a
// scroll gesture turns to the next. The selected section controls its position
// directly, because native scroll snapping and programmatic smooth scrolling must
// not compete for the same viewport.
//
// Flowing, for a touch screen or a narrow window: an ordinary page that scrolls
// freely. There a section is taller than the screen, and a page that turns on a
// swipe cannot tell reading from turning. This is also the page as it is before
// this script runs.
import {createWheelIntent} from './wheel-intent.js';
export function initScreenDeck(doc = document) {
  const win = doc.defaultView;
  const deck = doc.querySelector('.rt-screen-deck');
  const root = doc.getElementById('rt-website-concept');
  if (!deck || !root || root.dataset.deckReady) return;
  const sections = [...deck.children].filter(el => el.tagName === 'SECTION');
  const scrollers = sections.map(section => section.querySelector('[data-section-scroll]') || section);
  // The header's links to the sections. The one for the section on screen is marked, which
  // is how a person sees where they are: the deck has no scrollbar to show it.
  const links = [...root.querySelectorAll('.rt-header a[href^="#"]')];
  const linkTo = index => links.find(link => link.getAttribute('href') === '#' + sections[index].id);
  const reduced = win.matchMedia('(prefers-reduced-motion: reduce)');
  const pagedMedia = win.matchMedia('(pointer: fine) and (min-width: 761px)');
  let paged = false, current = 0, lockedUntil = 0, touch = null, movedContentAt = -Infinity, placing = 0;
  const topOf = index => sections[index].getBoundingClientRect().top + win.scrollY;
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
    sections.forEach((section, i) => { section.inert = paged && i !== index; });
    const here = linkTo(index);
    links.forEach(link => { if (link === here) link.setAttribute('aria-current', 'location'); else link.removeAttribute('aria-current'); });
    root.dataset.activeScreen = sections[index].id;
    if (win.location.hash !== '#' + sections[index].id) win.history.replaceState(null, '', '#' + sections[index].id);
    win.dispatchEvent(new win.CustomEvent('roundtable:section', {detail:sections[index].id}));
  }
  function go(index, instant = false, source = 'keyboard') {
    const target = Math.max(0, Math.min(index, sections.length - 1));
    if (!paged) {
      win.scrollTo({top:topOf(target), behavior:instant || reduced.matches ? 'instant' : 'smooth'});
      if (instant || reduced.matches) sync(target);
      return;
    }
    lockedUntil = win.performance.now() + (reduced.matches || instant ? 120 : 650);
    // The section being left goes inert, so focus must not stay inside it. From the keyboard
    // it moves to the destination's link in the header, where the arrow keys still work, and
    // a focused header link follows the section it names.
    const leavingFocus = sections[current].contains(doc.activeElement);
    const onLink = links.includes(doc.activeElement);
    if (target !== current && source !== 'pointer' && (leavingFocus || onLink)) {
      const link = linkTo(target);
      if (link) link.focus({preventScroll:true}); else if (leavingFocus) doc.activeElement.blur();
    } else if (target !== current && leavingFocus) doc.activeElement.blur();
    if (target !== current || instant) scrollers[target].scrollTop = 0;
    deck.toggleAttribute('data-instant', instant || reduced.matches);
    sections.forEach((section, i) => section.style.setProperty('--rt-section-y', `${(i - target) * 100}%`));
    sync(target);
  }
  function openSection(index, event) {
    if (paged && index === current) scrollers[index].scrollTop = 0;
    go(index, false, event.detail === 0 ? 'keyboard' : 'pointer');
  }
  root.addEventListener('click', event => {
    const anchor = event.target.closest('a[href^="#"]');
    const index = anchor && sections.findIndex(section => '#' + section.id === anchor.getAttribute('href'));
    if (index === false || index == null || index < 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
    // A flowing page follows its own links, which also moves the keyboard's place to the section.
    if (!paged) return;
    event.preventDefault(); openSection(index, event);
  });
  // On a flowing page the section on screen is the one a third of the way down the window.
  function place() {
    placing = 0;
    if (paged) return;
    const line = win.innerHeight * .35;
    let index = 0;
    sections.forEach((section, i) => { if (section.getBoundingClientRect().top <= line) index = i; });
    if (index !== current) sync(index);
  }
  win.addEventListener('scroll', () => { if (!paged && !placing) placing = win.requestAnimationFrame(place); }, {passive:true});
  function wheel(event) {
    if (!paged) return;
    if (!root.contains(event.target) && event.target !== doc.body && event.target !== doc.documentElement) return;
    if (event.ctrlKey || event.metaKey || Math.abs(event.deltaX) > Math.abs(event.deltaY) || !event.deltaY) return;
    if (editable(event.target)) return;
    const now = win.performance.now();
    if (canScroll(event.target, Math.sign(event.deltaY))) { movedContentAt = now; return; }
    event.preventDefault();
    const delta = event.deltaY * (event.deltaMode === 1 ? 16 : event.deltaMode === 2 ? deck.clientHeight : 1);
    if (scrollFromFooter(event.target, delta)) { movedContentAt = now; return; }
    // A gesture that moved the content ends when it stops, not when the content runs out.
    // What is left of it, a trackpad's momentum included, turns no page: reading down to the
    // end of a section must not also leave it. The next gesture, begun at the end, does.
    if (now - movedContentAt < 200) { movedContentAt = now; return; }
    const direction = wheelIntent(delta, now);
    if (direction) go(current + direction, false, 'pointer');
  }
  // The fixed header is outside the section viewport. Handle its wheel events,
  // too, along with events retargeted to the page during a section transition.
  doc.addEventListener('wheel', wheel, {passive:false});
  // Touch on a paged page: a laptop with a touch screen. A swipe turns the page only if it
  // moved no content on its way, for the same reason as above.
  deck.addEventListener('touchstart', event => {
    if (!paged || event.touches.length !== 1 || editable(event.target)) { touch = null; return; }
    const p = event.touches[0]; touch = {x:p.clientX, y:p.clientY, lastY:p.clientY, dx:0, dy:0, target:event.target, vertical:false, movedContent:false};
  }, {passive:true});
  deck.addEventListener('touchmove', event => {
    if (!touch || event.touches.length !== 1) { touch = null; return; }
    const p = event.touches[0], stepY = p.clientY - touch.lastY;
    touch.lastY = p.clientY; touch.dx = p.clientX - touch.x; touch.dy = p.clientY - touch.y;
    if (Math.abs(touch.dy) < 10 || Math.abs(touch.dx) > Math.abs(touch.dy)) return;
    if (canScroll(touch.target, -Math.sign(stepY))) { touch.movedContent = true; return; }
    event.preventDefault();
    if (scrollFromFooter(touch.target, -stepY)) touch.movedContent = true; else touch.vertical = true;
  }, {passive:false});
  deck.addEventListener('touchend', () => {
    const flick = touch && Math.abs(touch.dy) > 42 && Math.abs(touch.dy) > Math.abs(touch.dx);
    if (flick && touch.vertical && !touch.movedContent && win.performance.now() >= lockedUntil) go(current - Math.sign(touch.dy), false, 'pointer');
    touch = null;
  }, {passive:true});
  deck.addEventListener('touchcancel', () => { touch = null; }, {passive:true});
  doc.addEventListener('keydown', event => {
    if (!paged) return;
    if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || (interactive(event.target) && !links.includes(event.target))) return;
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
  win.addEventListener('hashchange', () => { const index = sections.findIndex(section => '#' + section.id === win.location.hash); if (paged && index >= 0) go(index); });
  function setMode(next) {
    paged = next;
    if (paged) {
      doc.documentElement.setAttribute('data-screen-deck', '');
      win.scrollTo(0, 0);
    } else {
      doc.documentElement.removeAttribute('data-screen-deck');
      deck.removeAttribute('data-instant');
      sections.forEach(section => { section.inert = false; section.style.removeProperty('--rt-section-y'); });
      scrollers.forEach(scroller => { scroller.scrollTop = 0; });
    }
    go(current, true);
  }
  root.dataset.deckReady = 'true';
  const initial = sections.findIndex(section => '#' + section.id === win.location.hash);
  current = initial < 0 ? 0 : initial;
  setMode(pagedMedia.matches);
  pagedMedia.addEventListener('change', () => setMode(pagedMedia.matches));
  return {go, get current() { return current; }, get paged() { return paged; }};
}
