// Co-signing policies: the company's wallet beside the custody provider's
// policy signer. A 0.12 BTC supplier payment is below the 0.20 BTC limit, so the
// signer co-signs automatically. A 0.35 BTC payment waits for a human reviewer
// first. The HTML holds the second payment waiting for review.
import { loopScene } from './scene-loop.js';

const figure = document.querySelector('[data-policy-scene]');
const scene = loopScene(figure, figure.querySelector('[data-scene-toggle]'));
const panes = figure.querySelector('.policy-panes');
const relay = figure.querySelector('[data-policy-relay]');
const slot = figure.querySelector('[data-policy-slot]');
const card = slot.querySelector('.custody-card');
const kicker = figure.querySelector('[data-policy-kicker]');
const amount = figure.querySelector('[data-policy-amount]');
const count = figure.querySelector('[data-policy-count]');
const bars = card.querySelectorAll('.custody-bars i');
const rows = figure.querySelector('[data-policy-rows]');
const balance = figure.querySelector('[data-policy-balance]');
const log = figure.querySelector('[data-policy-log]');
const rules = { auto: figure.querySelector('[data-rule="auto"]'), review: figure.querySelector('[data-rule="review"]') };
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

const START = 2.5;
const SMALL = 0.12;
const LARGE = 0.35;
let shown = START;
let entry = null;

const btc = value => value.toFixed(2);

function setBalance(value) {
  shown = value;
  balance.textContent = btc(value);
}

function ping() {
  relay.setAttribute('data-ping', '');
  setTimeout(() => relay.removeAttribute('data-ping'), 500);
}

function rule(name) {
  for (const [key, element] of Object.entries(rules)) element.toggleAttribute('data-active', key === name);
}

// The company's operations wallet signs and posts the proposal.
function propose(value) {
  card.removeAttribute('data-met');
  card.removeAttribute('data-review');
  kicker.textContent = 'Your proposal';
  amount.textContent = `${btc(value)} BTC`;
  count.textContent = '1/2 signed';
  bars[0].classList.add('on');
  bars[1].classList.remove('on');
  slot.dataset.slot = 'card';
}

// The provider's signer receives it from the table and checks the policy.
function receive(value) {
  log.querySelector('.policy-listening')?.remove();
  entry = document.createElement('div');
  entry.className = 'policy-entry';
  entry.innerHTML = `<b>${btc(value)} BTC</b><span class="policy-badge">Checking policy</span>`;
  log.prepend(entry);
  while (log.children.length > 2) log.lastElementChild.remove();
  if (!reducedMotion.matches) {
    entry.animate([{ opacity: 0, transform: 'translateY(-6px)' }, { opacity: 1, transform: 'none' }],
      { duration: 380, easing: 'cubic-bezier(.2,.8,.2,1)' });
  }
}

function badge(text, tone) {
  const element = entry.querySelector('.policy-badge');
  element.textContent = text;
  if (tone) element.dataset.tone = tone;
  else delete element.dataset.tone;
}

function hold() {
  card.setAttribute('data-review', '');
  kicker.textContent = 'Provider review';
}

function cosign() {
  card.removeAttribute('data-review');
  card.setAttribute('data-met', '');
  kicker.textContent = 'Threshold met';
  bars[1].classList.add('on');
  count.textContent = '2/2 signed';
}

function row(label, value, incoming = false) {
  const element = document.createElement('div');
  element.className = 'policy-row';
  element.innerHTML = `<span>${label}</span><strong${incoming ? ' class="in"' : ''}>${value}</strong>`;
  return element;
}

// The payment leaves the proposals and lands at the top of Activity.
function send(value) {
  slot.dataset.slot = 'empty';
  const added = row('↑ Sent · Pending', `−${btc(value)} BTC`);
  rows.prepend(added);
  while (rows.children.length > 2) rows.lastElementChild.remove();
  if (!reducedMotion.matches) {
    added.animate([{ opacity: 0, transform: 'translateY(-6px)' }, { opacity: 1, transform: 'none' }],
      { duration: 420, delay: 120, easing: 'cubic-bezier(.2,.8,.2,1)', fill: 'backwards' });
  }
  const from = shown;
  scene.tween(1000, progress => setBalance(from - value * progress));
}

function reset() {
  panes.removeAttribute('data-fading');
  setBalance(START);
  slot.dataset.slot = 'empty';
  rows.replaceChildren(row('↓ Received · Confirmed', `+${btc(START)} BTC`, true));
  rule(null);
  entry = null;
  log.innerHTML = '<p class="policy-listening">Listening for proposals</p>';
}

scene.play([
  [600, () => propose(SMALL)],
  [1200, ping],
  [1600, () => receive(SMALL)],
  [2300, () => { rule('auto'); badge('Co-signed automatically', 'good'); }],
  [2700, ping],
  [3100, cosign],
  [4100, () => send(SMALL)],
  [4700, () => rule(null)],
  [6100, () => propose(LARGE)],
  [6700, ping],
  [7100, () => receive(LARGE)],
  [7800, () => { rule('review'); badge('Waiting for review', 'review'); hold(); }],
  [9700, () => badge('Reviewer approved', 'good')],
  [10500, () => badge('Co-signed after review', 'good')],
  [10600, ping],
  [11000, cosign],
  [11300, () => rule(null)],
  [12000, () => send(LARGE)],
  [15200, () => panes.setAttribute('data-fading', '')],
  [15700, null],
], reset);
