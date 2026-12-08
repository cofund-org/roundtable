// Multi-institutional custody: the same 2-of-3 wallet as three institutions run
// it. The foundation's proposal reaches both custodians through the relays, the
// foundation goes offline, the custodians sign and send, and the foundation's
// wallet catches up when it returns. The HTML holds the moment after sending.
import { loopScene } from './scene-loop.js';

const figure = document.querySelector('[data-custody-scene]');
const net = figure.querySelector('.custody-net');
const relays = figure.querySelector('[data-custody-relays]');
const scene = loopScene(figure, figure.querySelector('[data-scene-toggle]'));

const START = 8_000_000;
const SPENT = 1_500_540;
const sats = value => value.toLocaleString('en-US');

const [foundation, custodianA, custodianB] = [...figure.querySelectorAll('[data-org]')].map(element => ({
  element,
  slot: element.querySelector('[data-slot]'),
  card: element.querySelector('.custody-card'),
  kicker: element.querySelector('.custody-kicker'),
  bars: element.querySelectorAll('.custody-bars i'),
  count: element.querySelector('[data-count]'),
  action: element.querySelector('[data-action]'),
  balance: element.querySelector('[data-balance]'),
  status: element.querySelector('[data-status]'),
  link: figure.querySelector(`[data-link="${element.dataset.org}"] b`),
  shown: START,
}));
const wallets = [foundation, custodianA, custodianB];

function setBalance(wallet, value) {
  wallet.shown = value;
  wallet.balance.textContent = sats(Math.round(value));
}

function connect(wallet, state) {
  wallet.element.toggleAttribute('data-offline', state === 'offline');
  wallet.element.toggleAttribute('data-catching-up', state === 'catching up');
  wallet.status.textContent = state[0].toUpperCase() + state.slice(1);
}

function ping(element) {
  element.setAttribute('data-ping', '');
  setTimeout(() => element.removeAttribute('data-ping'), 450);
}

// A dot travels the wallet's own relay connection, up when it publishes and
// down when its subscription delivers.
function pulse(wallet, up) {
  const length = wallet.link.parentElement.clientHeight;
  const ends = [`translateY(${length - 8}px)`, 'translateY(0)'];
  if (!up) ends.reverse();
  wallet.link.animate([
    { transform: ends[0], opacity: 0 },
    { opacity: 1, offset: .2 },
    { opacity: 1, offset: .8 },
    { transform: ends[1], opacity: 0 },
  ], { duration: 460, easing: 'ease-in-out' });
  setTimeout(() => ping(up ? relays : wallet.element), 380);
}

function propose(wallet, own = false) {
  wallet.card.removeAttribute('data-met');
  wallet.bars[1].classList.remove('on');
  wallet.kicker.textContent = own ? 'Your proposal' : 'Proposal';
  wallet.count.textContent = '1/2 signed';
  wallet.action.textContent = own ? 'View' : 'Review';
  wallet.slot.dataset.slot = 'card';
}

function sign(wallet) {
  wallet.card.removeAttribute('data-press');
  wallet.bars[1].classList.add('on');
  wallet.count.textContent = '2/2 signed';
}

function meet(wallet) {
  wallet.card.setAttribute('data-met', '');
  wallet.kicker.textContent = 'Threshold met';
  wallet.action.textContent = 'View';
}

function send(wallet) {
  wallet.slot.dataset.slot = 'sent';
  scene.tween(1100, progress => setBalance(wallet, START - SPENT * progress));
}

function reset() {
  net.removeAttribute('data-fading');
  for (const wallet of wallets) {
    connect(wallet, 'online');
    propose(wallet);
    wallet.slot.dataset.slot = 'empty';
    setBalance(wallet, START);
  }
}

scene.play([
  [600, () => propose(foundation, true)],
  [1200, () => pulse(foundation, true)],
  [1750, () => { pulse(custodianA, false); pulse(custodianB, false); }],
  [2150, () => { propose(custodianA); propose(custodianB); }],
  [3700, () => connect(foundation, 'offline')],
  [5000, () => custodianA.card.setAttribute('data-press', '')],
  [5150, () => sign(custodianA)],
  [5500, () => pulse(custodianA, true)],
  [6050, () => pulse(custodianB, false)],
  [6450, () => sign(custodianB)],
  [7000, () => { meet(custodianA); meet(custodianB); }],
  [8100, () => { send(custodianA); send(custodianB); }],
  [10200, () => connect(foundation, 'catching up')],
  [10500, () => pulse(foundation, false)],
  [10900, () => { sign(foundation); meet(foundation); }],
  [11800, () => { send(foundation); connect(foundation, 'online'); }],
  [14600, () => net.setAttribute('data-fading', '')],
  [15100, null],
], reset);
