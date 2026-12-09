// How it works: the protocol walkthrough as one scrolling page.
//
// Every explanation is in the HTML, so without this script the page is a plain sequence of
// sections and steps. This module adds three things:
//   1. A step controller for each walkthrough ([data-flow]): the same controller as
//      initMessageFlow in protocol-overview.js, without tabs. The diagram rows and the
//      playback buttons select a step, and the selected step goes into the address, so a
//      reply can point at "Formation, step 2". On the last step "Next" names the next
//      section and scrolls there.
//   2. Deep links: how-it-works.html#table-step-2 scrolls to the Table section and selects
//      step 2. A section id (#recover) lands its heading below the fixed header.
//   3. The rail: the section on screen is marked in the "On this page" list.
// The header's hairline once the page scrolls under it is shared chrome (chrome.js).
const root = document.getElementById('rt-website-concept');
const page = root?.querySelector('.hiw');
const reduced = matchMedia('(prefers-reduced-motion: reduce)');
const behavior = () => (reduced.matches ? 'instant' : 'smooth');

// Step id -> { flow, index }, filled as the walkthroughs are set up.
const stepIndex = new Map();

// The words of a step, for the live announcement: its heading and text without the "#" link.
function stepText(step) {
  const parts = [];
  for (const node of step.querySelectorAll('h3, p')) {
    const copy = node.cloneNode(true);
    copy.querySelectorAll('.hiw-step-link').forEach(link => link.remove());
    parts.push(copy.textContent.trim());
  }
  return parts.join(' ');
}

function goToSection(section) {
  if (!section) return;
  section.scrollIntoView({ behavior:behavior(), block:'start' });
  // Move focus with the reader so the keyboard continues from the new section.
  section.querySelector('h2')?.focus({ preventScroll:true });
  history.replaceState(history.state, '', '#' + section.id);
}

function initFlow(panel) {
  const steps = [...panel.querySelectorAll('.message-copy')];
  const rows = [...panel.querySelectorAll('.message-row')];
  const views = [...panel.querySelectorAll('[data-step-view]')];
  const previous = panel.querySelector('[data-previous]');
  const next = panel.querySelector('[data-next]');
  const count = panel.querySelector('[data-count]');
  const announcement = panel.querySelector('[data-announcement]');
  const nextSection = document.getElementById(panel.dataset.nextSection);
  const finalLabel = panel.dataset.nextLabel || 'Next →';
  let current = 0;

  function select(index, { announce = true, record = true } = {}) {
    current = index;
    steps.forEach((step, i) => {
      step.inert = i !== index;
      rows[i]?.setAttribute('aria-pressed', String(i === index));
      if (views[i]) views[i].inert = i !== index;
    });
    count.textContent = `${index + 1} of ${steps.length}`;
    previous.disabled = index === 0;
    next.textContent = index === steps.length - 1 && nextSection ? finalLabel : 'Next →';
    if (announce) announcement.textContent = `${count.textContent}. ${stepText(steps[index])}`;
    // The address names the step on screen. replaceState: stepping is not navigation.
    if (record) history.replaceState(history.state, '', '#' + steps[index].id);
  }

  rows.forEach((row, index) => row.addEventListener('click', () => select(index)));
  previous.addEventListener('click', () => {
    select(current - 1);
    if (previous.disabled) next.focus();
  });
  next.addEventListener('click', () => {
    if (current === steps.length - 1 && nextSection) goToSection(nextSection);
    else select((current + 1) % steps.length);
  });

  panel.querySelector('.message-descriptions').classList.add('step-stack');
  select(0, { announce:false, record:false });
  panel.querySelector('.flow-controls').hidden = false;
  panel.querySelector('.flow-board').hidden = false;

  const flow = { select, section:panel.closest('section'), align:null };
  steps.forEach((step, index) => stepIndex.set(step.id, { flow, index }));

  // The browser itself scrolls to a step's id, on load and when a "#" link is followed. Give
  // the steps a scroll margin that makes that jump land the section's heading under the
  // header, exactly where a jump to the section would. The steps share one place in the stack.
  flow.align = () => {
    const section = flow.section;
    const margin = parseFloat(getComputedStyle(section).scrollMarginTop) || 0;
    const offset = steps[0].getBoundingClientRect().top - section.getBoundingClientRect().top;
    const value = `${Math.round(margin + offset)}px`;
    steps.forEach(step => { step.style.scrollMarginTop = value; });
  };
  flow.align();
  new ResizeObserver(() => flow.align()).observe(flow.section);
  return flow;
}

function targetOf(hash) {
  let id = '';
  try { id = decodeURIComponent(hash.replace(/^#/, '')); } catch { return null; }
  if (!id) return null;
  const step = stepIndex.get(id);
  if (step) return { step, section:step.flow.section };
  // A section's own id. Any other id is left to the browser.
  const element = document.getElementById(id);
  return element?.matches('.hiw-section') ? { step:null, section:element } : null;
}

// Select the step a link names. The section is scrolled into view, heading first.
function openTarget(target, { scroll = true } = {}) {
  if (!target) return;
  if (target.step) target.step.flow.select(target.step.index, { announce:false, record:false });
  if (scroll) target.section.scrollIntoView({ behavior:'instant', block:'start' });
}

function initRail() {
  const links = [...page.querySelectorAll('.hiw-rail a[href^="#"]')];
  const sections = links.map(link => document.getElementById(link.hash.slice(1)));
  let frame = 0;
  let marked = -1;
  function update() {
    frame = 0;
    // The section whose top has passed a line 40% down the window is the one being read.
    const line = innerHeight * .4;
    let index = -1;
    sections.forEach((section, i) => { if (section && section.getBoundingClientRect().top <= line) index = i; });
    // At the walkthrough's end the last chapter is marked, even if its top never reaches the line.
    if (index >= 0 && page.getBoundingClientRect().bottom <= innerHeight + 4) index = sections.length - 1;
    if (index === marked) return;
    marked = index;
    links.forEach((link, i) => {
      if (i === index) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
  }
  const schedule = () => { if (!frame) frame = requestAnimationFrame(update); };
  addEventListener('scroll', schedule, { passive:true });
  addEventListener('resize', schedule, { passive:true });
  update();
}

if (page) {
  for (const panel of page.querySelectorAll('[data-flow]')) initFlow(panel);
  initRail();

  // A deep link selects its step now, and lands its section once fonts and images have
  // settled the layout. A reload keeps the browser's own scroll position.
  const navigation = performance.getEntriesByType?.('navigation')?.[0];
  const restoring = navigation?.type === 'reload' || navigation?.type === 'back_forward';
  const initial = targetOf(location.hash);
  if (initial) {
    openTarget(initial, { scroll:!restoring });
    if (!restoring) {
      // Fonts and images arriving after the first scroll can move the section. Land it again,
      // unless the reader has started scrolling.
      let moved = false;
      const stop = () => { moved = true; };
      for (const type of ['wheel', 'touchstart', 'keydown', 'pointerdown']) addEventListener(type, stop, { once:true, passive:true });
      const settle = () => { if (!moved) openTarget(initial); };
      document.fonts?.ready.then(settle);
      // The browser's own jump to the address can come after load, onto the step's text with
      // no margin yet; land once more just after it.
      const late = () => { requestAnimationFrame(settle); setTimeout(settle, 400); };
      if (document.readyState === 'complete') late();
      else addEventListener('load', late, { once:true });
    }
  }
  // Following a "#" link, or editing the address, selects that step. The browser scrolls.
  addEventListener('hashchange', () => {
    const target = targetOf(location.hash);
    if (target?.step) openTarget(target, { scroll:false });
  });
}
