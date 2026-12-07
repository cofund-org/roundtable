import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import vm from 'node:vm';

// Exercise the shipped controller with controlled visibility notifications and
// a renderer clock. No GPU or browser geometry is needed for playback policy.
const source = readFileSync(new URL('../dist/mark.js', import.meta.url), 'utf8')
  .replace(/^import .*;\n/, '');

function fixture({screen = 'rt-home', reduced = false} = {}) {
  class Element extends EventTarget {
    dataset = {};
    attributes = new Map();
    hidden = true;
    setAttribute(name, value) { this.attributes.set(name, String(value)); }
    removeAttribute(name) { this.attributes.delete(name); }
    toggleAttribute(name, force) { if (force) this.setAttribute(name, ''); else this.removeAttribute(name); }
  }
  const host = new Element(), toggle = new Element(), controls = new Element();
  const hero = new Element(), root = new Element(); hero.id = 'rt-home';
  if (screen) root.dataset.activeScreen = screen;
  host.closest = selector => selector === '.rt-hero' ? hero : selector === '#rt-website-concept' ? root : null;
  const document = new EventTarget(), window = new EventTarget(), motion = new EventTarget();
  document.hidden = false; motion.matches = reduced;
  document.getElementById = id => ({'rt-mark':host, 'rt-mark-toggle':toggle, 'rt-mark-controls':controls, 'rt-website-concept':root}[id]);
  let notify, disconnected = false, rendererDisposed = false, serial = 0, resolveReady;
  const timers = new Map(), frames = [];
  const mark = {available:true, ready:new Promise(resolve => { resolveReady = resolve; }), update:frame => frames.push(frame), dispose:() => { rendererDisposed = true; }};
  vm.runInNewContext(source, {
    document, window, matchMedia:() => motion, createFlatMark:() => mark,
    MARK:{frameMilliseconds:70},
    setInterval(fn, delay) { assert.equal(delay, 70); const id = ++serial; timers.set(id, fn); return id; },
    clearInterval:id => timers.delete(id),
    IntersectionObserver:class {
      constructor(callback) { notify = callback; }
      observe(target) { assert.equal(target, hero); }
      disconnect() { disconnected = true; }
    },
  });
  return {
    toggle, controls, frames,
    async ready() { resolveReady(); await new Promise(resolve => setImmediate(resolve)); },
    running:() => timers.size,
    tick() { for (const fn of [...timers.values()]) fn(); },
    navigate(screen) { root.dataset.activeScreen = screen; window.dispatchEvent(new Event('roundtable:section')); },
    observe(intersecting, ratio = intersecting ? 1 : 0) { notify([{isIntersecting:intersecting, intersectionRatio:ratio}]); },
    click() { toggle.dispatchEvent(new Event('click')); },
    visibility(hidden) { document.hidden = hidden; document.dispatchEvent(new Event('visibilitychange')); },
    preference(matches) { motion.matches = matches; motion.dispatchEvent(new Event('change')); },
    page(type, persisted = false) { const event = new Event(type); event.persisted = persisted; window.dispatchEvent(event); },
    disposed:() => rendererDisposed && disconnected,
  };
}

test('Home resumes after repeated full trips even with missing or stale intersection callbacks', async () => {
  const f = fixture(); await f.ready(); f.tick();
  for (let i = 0; i < 5; i++) {
    f.navigate('rt-protocol'); f.observe(true, 0); assert.equal(f.running(), 0);
    f.navigate('rt-wallet'); f.observe(false); f.observe(true); assert.equal(f.running(), 0, 'late visibility cannot animate another section');
    f.navigate('rt-protocol'); f.navigate('rt-home');
    assert.equal(f.running(), 1, 'returning Home resumes without an observer callback');
    f.observe(false); assert.equal(f.running(), 1, 'late hidden callback cannot stop the active Home section');
    f.tick();
  }
  assert.deepEqual(f.frames, [0,1,2,3,4,5,6], 'animation continues from its previous frame');
});

test('manual pause survives navigation and preference changes until Play is pressed', async () => {
  const f = fixture(); await f.ready(); f.click();
  assert.equal(f.toggle.dataset.paused, 'true');
  f.navigate('rt-wallet'); f.observe(false); f.navigate('rt-home'); f.observe(true);
  f.preference(true); f.preference(false);
  assert.equal(f.running(), 0); assert.equal(f.toggle.attributes.get('aria-label'), 'Play mark animation');
  f.click(); assert.equal(f.running(), 1); assert.equal(f.toggle.dataset.paused, 'false');
});

test('deep links and section changes before renderer readiness only play on Home', async () => {
  const f = fixture({screen:'rt-wallet'}); await f.ready(); assert.equal(f.running(), 0);
  f.navigate('rt-home'); assert.equal(f.running(), 1);
  const late = fixture(); late.navigate('rt-wallet'); await late.ready(); assert.equal(late.running(), 0);
  late.navigate('rt-home'); assert.equal(late.running(), 1);
  const early = fixture({screen:null}); early.observe(false); await early.ready(); assert.equal(early.running(), 0);
  early.navigate('rt-home'); assert.equal(early.running(), 1, 'deck initialization overrides earlier intersection state');
});

test('hidden documents and cached page suspension remain independent playback gates', async () => {
  const f = fixture(); await f.ready(); f.visibility(true); f.navigate('rt-wallet'); f.navigate('rt-home');
  assert.equal(f.running(), 0); f.visibility(false); assert.equal(f.running(), 1);
  f.page('pagehide', true); f.navigate('rt-home'); assert.equal(f.running(), 0);
  f.page('pageshow'); assert.equal(f.running(), 1);
  f.click(); f.page('pagehide', true); f.page('pageshow'); assert.equal(f.running(), 0);
});

test('reduced motion is respected by default and explicit Play can override it', async () => {
  const f = fixture({reduced:true}); await f.ready(); f.navigate('rt-wallet'); f.navigate('rt-home'); assert.equal(f.running(), 0);
  f.click(); assert.equal(f.running(), 1); f.navigate('rt-wallet'); f.navigate('rt-home'); assert.equal(f.running(), 1);
  const automatic = fixture(); await automatic.ready(); automatic.preference(true); assert.equal(automatic.running(), 0);
  automatic.preference(false); assert.equal(automatic.running(), 1);
});

test('non-deck pages retain intersection-based playback', async () => {
  const f = fixture({screen:null}); await f.ready(); f.observe(false); assert.equal(f.running(), 0);
  f.observe(true); assert.equal(f.running(), 1);
});

test('final disposal removes playback listeners and ignores late renderer readiness', async () => {
  const f = fixture(); await f.ready(); f.page('pagehide'); assert.equal(f.disposed(), true);
  f.navigate('rt-wallet'); f.navigate('rt-home'); f.click(); f.visibility(false); f.preference(true); f.page('pageshow'); assert.equal(f.running(), 0);
  const late = fixture(); late.page('pagehide'); await late.ready(); assert.equal(late.running(), 0); assert.equal(late.controls.hidden, true);
});
