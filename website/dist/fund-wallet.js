// PSBT transport: the reference wallet's home screen for the Open-source fund.
// Grant proposals arrive and stack up, two are signed and sent, and the balance
// falls. The HTML holds the final frame, which stays when motion is reduced.
import { loopScene } from './scene-loop.js';

const figure = document.querySelector('[data-fund-wallet]');
const screen = figure.querySelector('.fund-screen');
const rail = figure.querySelector('[data-fund-rail]');
const rows = figure.querySelector('[data-fund-rows]');
const dots = figure.querySelector('[data-fund-dots]');
const balance = figure.querySelector('[data-fund-balance]');
const title = figure.querySelector('[data-fund-title]');
const attention = figure.querySelector('[data-fund-attention]');
const needs = figure.querySelector('[data-fund-needs]');
const needsCount = figure.querySelector('[data-fund-needs-count]');
const scene = loopScene(figure, figure.querySelector('[data-scene-toggle]'));

const START = 2_000_000;
const PROPOSALS = [
  { sats: 250_000, to: 'tb1qw5j8…9mk3ax' },
  { sats: 120_000, to: 'tb1q7c2e…u4d0jh' },
  { sats: 400_000, to: 'tb1qrz6t…8hsl2v', fee: 390, txid: 'e93b07…a2d1' },
  { sats: 75_000, to: 'tb1qn3vf…ye7c5d', fee: 420, txid: 'a41f9c…e902' },
];
const sats = value => value.toLocaleString('en-US');

// A hidden card keeps the rail one card tall while it is empty.
const sizer = rail.querySelector('.fund-card').cloneNode(true);
sizer.classList.add('fund-sizer');
sizer.removeAttribute('style');

let cards = [];
let shown = START;

function card(proposal) {
  const element = document.createElement('article');
  element.className = 'fund-card';
  element.innerHTML = `<div class="fund-card-top"><span class="fund-kicker">Proposal</span><span class="fund-count">1/2 signed</span></div>
    <div class="fund-amount">${sats(proposal.sats)} sats</div><div class="fund-to">to ${proposal.to}</div>
    <div class="fund-bars"><i class="on"></i><i></i></div>
    <div class="fund-card-foot"><span>Waiting for you</span><b>Review</b></div>`;
  return element;
}

function row(direction, txid, detail, amount) {
  const element = document.createElement('div');
  element.className = 'fund-row';
  const incoming = direction === 'in';
  element.innerHTML = `<span class="fund-dir${incoming ? ' in' : ''}">${incoming ? '↓' : '↑'}</span>
    <span><b>${txid}</b><small>${detail}</small></span><strong${incoming ? ' class="in"' : ''}>${amount}</strong>`;
  return element;
}

function summarize() {
  const waiting = cards.filter(entry => !entry.element.hasAttribute('data-met')).length;
  title.textContent = cards.length > 1 ? `Proposals · ${cards.length}` : 'Proposal';
  attention.textContent = `${waiting} ${waiting === 1 ? 'needs' : 'need'} you`;
  attention.toggleAttribute('data-empty', waiting === 0);
  needsCount.textContent = String(waiting);
  needs.toggleAttribute('data-empty', waiting === 0);
  dots.replaceChildren(...cards.map((_, index) => {
    const dot = document.createElement('i');
    if (index === 0) dot.className = 'on';
    return dot;
  }));
}

function place() {
  cards.forEach((entry, index) => entry.element.style.setProperty('--i', String(index)));
}

function setBalance(value) {
  shown = value;
  balance.textContent = sats(Math.round(value));
}

function reset() {
  screen.removeAttribute('data-fading');
  cards = [];
  rail.replaceChildren(sizer);
  rows.replaceChildren(row('in', '7d2e41…c41b', 'Received · Confirmed', '+2,000,000 sats'));
  setBalance(START);
  summarize();
}

function arrive(proposal) {
  const element = card(proposal);
  element.setAttribute('data-enter', '');
  cards.unshift({ proposal, element });
  rail.append(element);
  place();
  summarize();
  element.getBoundingClientRect();
  element.removeAttribute('data-enter');
}

function press(proposal) {
  cards.find(entry => entry.proposal === proposal)?.element.setAttribute('data-press', '');
}

function sign(proposal) {
  const { element } = cards.find(entry => entry.proposal === proposal);
  element.removeAttribute('data-press');
  element.querySelectorAll('.fund-bars i')[1].classList.add('on');
  element.querySelector('.fund-count').textContent = '2/2 signed';
}

function meet(proposal) {
  const { element } = cards.find(entry => entry.proposal === proposal);
  element.setAttribute('data-met', '');
  element.querySelector('.fund-kicker').textContent = 'Threshold met';
  element.querySelector('.fund-card-foot span').textContent = 'Finalizing';
  element.querySelector('.fund-card-foot b').textContent = 'View';
  summarize();
}

function leave(proposal) {
  cards.find(entry => entry.proposal === proposal).element.setAttribute('data-leave', '');
}

function send(proposal) {
  const index = cards.findIndex(entry => entry.proposal === proposal);
  const { element } = cards[index];
  // The others close the gap while the signed card finishes fading.
  setTimeout(() => element.remove(), 250);
  cards.splice(index, 1);
  place();
  summarize();
  const spent = proposal.sats + proposal.fee;
  const added = row('out', proposal.txid, 'Sent · Pending · Fee included', `−${sats(spent)} sats`);
  rows.prepend(added);
  const height = added.getBoundingClientRect().height;
  for (const existing of rows.children) {
    existing.animate([{ transform: `translateY(${-height}px)` }, { transform: 'none' }],
      { duration: 600, easing: 'cubic-bezier(.2,.8,.2,1)' });
  }
  added.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 450, delay: 150, easing: 'ease-out', fill: 'backwards' });
  while (rows.children.length > 4) rows.lastElementChild.remove();
  const from = shown;
  scene.tween(1100, progress => setBalance(from - spent * progress));
}

const [maya, lee, grant, hosting] = PROPOSALS;
scene.play([
  [700, () => arrive(maya)],
  [1600, () => arrive(lee)],
  [2500, () => arrive(grant)],
  [3400, () => arrive(hosting)],
  [5000, () => press(hosting)],
  [5150, () => sign(hosting)],
  [5800, () => meet(hosting)],
  [6900, () => leave(hosting)],
  [7200, () => send(hosting)],
  [8900, () => press(grant)],
  [9050, () => sign(grant)],
  [9700, () => meet(grant)],
  [10800, () => leave(grant)],
  [11100, () => send(grant)],
  [14600, () => screen.setAttribute('data-fading', '')],
  [15100, null],
], reset);
