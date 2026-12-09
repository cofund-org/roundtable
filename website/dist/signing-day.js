// FROST & MuSig2: one payment over a signing day. Each member posted nonces before
// the payment and comes online once. Alice signs first, so she is the proposer: she
// draws fresh nonces as she signs, and the nonce she posted stays unused (docs/tally.md,
// "The proposer"). Bob and Carol are co-signers: a posted nonce glides into the visit,
// and Tally records it before they sign. The card's next signature bar fills when a
// visit ends. FROST is ready after two visits, so Carol stays offline; MuSig2 waits for
// Carol at 17:00. The profiles play in turn and the switch jumps to either. The HTML
// holds FROST at 13:00.
import { loopScene } from './scene-loop.js';

const figure = document.querySelector('[data-sign-scene]');

// The figure says what kind of drawing it is, as the home page's second screen does. A page
// may carry the chip in its own markup already.
if (!figure.querySelector(':scope > .rt-label-chip')) {
  const chip = document.createElement('span');
  chip.className = 'rt-label-chip scene-chip';
  chip.textContent = 'Illustration';
  // A figcaption has to stay the figure's first or last child.
  const caption = figure.querySelector(':scope > figcaption');
  if (caption && caption === figure.firstElementChild) caption.after(chip);
  else figure.prepend(chip);
}

const scene = loopScene(figure, figure.querySelector('[data-scene-toggle]'));
const controls = figure.querySelector('[data-profile-controls]');
const stage = figure.querySelector('[data-sign-stage]');
const card = figure.querySelector('[data-sign-card]');
const type = card.querySelector('[data-sign-type]');
const count = card.querySelector('[data-sign-count]');
const bars = card.querySelector('[data-sign-bars]');
const status = card.querySelector('[data-sign-status]');
const day = figure.querySelector('[data-sign-day]');
const clock = figure.querySelector('[data-clock]');
const note = figure.querySelector('[data-sign-note]');
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');

const SIGNERS = ['alice', 'bob', 'carol'];
const PROPOSER = 'alice';
const pick = attribute => Object.fromEntries(SIGNERS.map(name => [name, figure.querySelector(`[${attribute}="${name}"]`)]));
const visits = pick('data-visit');
const nonces = pick('data-nonce');
const people = pick('data-person');
const PROFILES = {
  frost: { label: 'Taproot · FROST', required: 2, note: 'FROST needs any 2 of 3, so Carol never has to come online.' },
  musig2: { label: 'Taproot · MuSig2', required: 3, note: 'MuSig2 needs all 3 of 3, so the payment waits for Carol at 17:00.' },
};
// The day runs from 08:00 to 18:00 in eight seconds, then holds.
const DAY = 8000;
const SEGMENT = 11500;
const at = hour => DAY * (hour - 8) / 10;

let profile = 'frost';
let signed = 0;
let run = 0;
let seeking = false;

function setClock(progress) {
  const minutes = Math.round((8 + progress * 10) * 6) * 10;
  day.style.setProperty('--p', `${progress * 100}%`);
  day.style.setProperty('--pn', String(progress));
  clock.textContent = `${String(Math.floor(minutes / 60)).padStart(2, '0')}:${String(minutes % 60).padStart(2, '0')}`;
}

function idle(signer, value) {
  people[signer].toggleAttribute('data-idle', value);
  visits[signer].closest('.sign-lane').toggleAttribute('data-idle', value);
}

// A small light glides from a nonce into its visit.
function spark(from, to) {
  if (seeking || reducedMotion.matches) return;
  const origin = stage.getBoundingClientRect();
  const a = from.getBoundingClientRect();
  const b = to.getBoundingClientRect();
  const x0 = a.left + a.width / 2 - origin.left;
  const y0 = a.top + a.height / 2 - origin.top;
  const x1 = b.left + b.width / 2 - origin.left;
  const y1 = b.top + b.height / 2 - origin.top;
  const light = document.createElement('i');
  light.className = 'sign-spark';
  light.dataset.type = profile;
  stage.append(light);
  light.animate([
    { transform: `translate(${x0}px, ${y0}px) scale(.4)`, opacity: 0 },
    { transform: `translate(${x0}px, ${y0}px) scale(1)`, opacity: 1, offset: .12 },
    { transform: `translate(${x1}px, ${y1}px) scale(.5)`, opacity: 0 },
  ], { duration: 420, easing: 'cubic-bezier(.45,0,.25,1)' }).finished.finally(() => light.remove());
}

function begin(name) {
  const current = ++run;
  const { label, required } = PROFILES[name];
  if (name !== profile && !seeking && !reducedMotion.matches) {
    card.animate([{ opacity: 0, transform: 'translateY(6px) scale(.985)' }, { opacity: 1, transform: 'none' }],
      { duration: 480, easing: 'cubic-bezier(.2,.8,.2,1)' });
  }
  profile = name;
  signed = 0;
  controls.dataset.profile = name;
  controls.querySelector(`[value="${name}"]`).checked = true;
  card.dataset.type = name;
  card.removeAttribute('data-ready');
  card.removeAttribute('data-celebrate');
  type.textContent = label;
  bars.replaceChildren(...Array.from({ length: required }, () => document.createElement('i')));
  count.textContent = `0/${required} signed`;
  status.textContent = 'Waiting for signatures';
  note.textContent = PROFILES[name].note;
  for (const signer of SIGNERS) {
    visits[signer].dataset.state = 'planned';
    visits[signer].textContent = '';
    nonces[signer].removeAttribute('data-used');
    idle(signer, false);
  }
  setClock(0);
  scene.tween(DAY, progress => { if (current === run) setClock(progress); }, progress => progress);
}

function open(signer) {
  visits[signer].dataset.state = 'active';
  if (signer === PROPOSER) {
    // Fresh nonces, drawn as she signs: nothing comes from the one she posted.
    visits[signer].textContent = 'Proposing';
    return;
  }
  visits[signer].textContent = 'Review';
  spark(nonces[signer], visits[signer]);
}

function step(signer, label) {
  visits[signer].textContent = label;
  if (label === 'Tally ✓') nonces[signer].setAttribute('data-used', '');
}

function finish(signer) {
  visits[signer].dataset.state = 'signed';
  visits[signer].textContent = 'Signed';
}

function deliver() {
  const { required } = PROFILES[profile];
  bars.children[signed++].classList.add('on');
  count.textContent = `${signed}/${required} signed`;
  if (signed < required) return;
  card.setAttribute('data-ready', '');
  if (!seeking) card.setAttribute('data-celebrate', '');
  status.textContent = 'Ready to broadcast';
  for (const other of SIGNERS) {
    if (visits[other].dataset.state !== 'planned') continue;
    visits[other].dataset.state = 'skipped';
    visits[other].textContent = 'Not needed';
    idle(other, true);
  }
}

// One visit. The proposer proposes and signs. A co-signer's posted nonce comes in, the
// payment is reviewed, the Tally checkpoint confirmed, and the share sent.
function visit(offset, signer, hour) {
  const start = offset + at(hour);
  if (signer === PROPOSER) {
    return [
      [start, () => open(signer)],
      [start + 1150, () => finish(signer)],
      [start + 1350, deliver],
    ];
  }
  return [
    [start, () => open(signer)],
    [start + 420, () => step(signer, 'Tally ✓')],
    [start + 820, () => step(signer, 'Sending')],
    [start + 1150, () => finish(signer)],
    [start + 1350, deliver],
  ];
}

controls.addEventListener('change', event => {
  const start = event.target.value === 'frost' ? 0 : SEGMENT;
  // The visitor's choice shows at once: the thumb doesn't slide across.
  controls.setAttribute('data-instant', '');
  requestAnimationFrame(() => requestAnimationFrame(() => controls.removeAttribute('data-instant')));
  // Paused, show where that profile ends up; playing, run it from 08:00.
  seeking = true;
  scene.seek(scene.paused ? start + SEGMENT - 500 : start);
  seeking = false;
});
controls.hidden = false;

scene.play([
  ...visit(0, 'alice', 9),
  ...visit(0, 'bob', 13),
  [SEGMENT, () => begin('musig2')],
  ...visit(SEGMENT, 'alice', 9),
  ...visit(SEGMENT, 'bob', 13),
  ...visit(SEGMENT, 'carol', 17),
  [SEGMENT * 2, null],
], () => begin('frost'));
