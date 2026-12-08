// PSBT transport: the reference wallet's home screen for the Open-source fund, a 2-of-3
// script-multisig table in which the visitor holds Bob's seat. Alice's grant proposals
// arrive on their own and stack up, and then the scene waits. The front card's Review is
// a button that opens the wallet's proposal review; as in the wallet, the Review on any
// other card in view opens that card's review. Approve and send adds the second signature
// and the payment goes out; Decline leaves it to the others. Nothing moves again until
// the visitor acts.
//
// The HTML holds a still frame for readers without JavaScript. With reduced motion the
// stack appears at once and every action applies instantly.
//
// The words are the reference wallet's (web/src/commonMain/kotlin/org/roundtable/ui/
// screens/wallet/): the card kickers and status lines from PaymentDetail.kt, the card's
// action from WalletProposals.kt, the review's facts from PaymentDetail.kt and its
// buttons from ProposalReviewLifecycle.kt. Two lines of the review are the scene's own,
// because the wallet checks them without printing them: change goes back to this wallet
// and the inputs are its own coins (docs/protocol.md, 8.5 "Checks before approving").
const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
const EASE = 'cubic-bezier(.2,.8,.2,1)';

// The fund holds four confirmed coins of 500,000 sats, and each grant spends a coin of its
// own. The proposer's wallet leaves out coins that an open proposal already spends
// (reserved_outpoints, crates/roundtable/src/table/member/spending.rs), so the four
// proposals don't compete for one input (docs/protocol.md, 8.4 "Overlapping proposals").
const COINS = ['7d2e41…c41b', '3f9a62…d817', '91c4e8…05ab', 'c6075d…b3f2'];
const COIN = 500_000;
const START = COIN * COINS.length;
// Illustrative payments, oldest first. The addresses are checksum-valid testnet
// (P2WPKH) addresses whose programs were solved to match the cards' abbreviations;
// nobody holds a key for them.
const PROPOSALS = [
  { sats: 250_000, fee: 380, to: 'tb1qw5j85ehk4g2he59w8yrea4p0kp6pj5t59mk3ax', txid: '5c81d0…7f3e' },
  { sats: 120_000, fee: 410, to: 'tb1q7c2ecj5z0zre5vuyv4r5u9gutvhu8fptu4d0jh', txid: 'b20e96…41c8' },
  { sats: 400_000, fee: 390, to: 'tb1qrz6t3nxftn7chsnktpve8vvyec4rd58q8hsl2v', txid: 'e93b07…a2d1' },
  { sats: 75_000, fee: 420, to: 'tb1qn3vf5xf6tmppsg7e383c84tvwdsqw0nkye7c5d', txid: 'a41f9c…e902' },
];
// Alice proposes and signs as she proposes. The visitor is Bob; Carol has not decided.
const PROPOSER = 'Alice';
const SIGNERS = [
  { name: 'Alice', signed: true },
  { name: 'Bob · You', signed: false },
  { name: 'Carol', signed: false },
];
const NOTE = {
  sent: 'Sent. Your signature was the second of two.',
  declined: 'You declined. If Carol declines too, every wallet closes it.',
  // The wallet's own words for an empty proposal list (WalletProposals.kt).
  none: 'No current proposals.',
};

const sats = value => value.toLocaleString('en-US');
const short = address => `${address.slice(0, 8)}…${address.slice(-6)}`;
// The review prints the whole address as the wallet does: twelve-character groups, the
// first and the last in full ink (format/Format.kt, receiveAddressAnnotated).
function addressMarkup(address) {
  const groups = address.match(/.{1,12}/g);
  return groups.map((group, index) => (index === 0 || index === groups.length - 1 ? `<b>${group}</b>` : `<span>${group}</span>`)).join(' ');
}

const figure = document.querySelector('[data-fund-wallet]');
if (figure) fundWallet(figure);

function fundWallet(figure) {
  const screen = figure.querySelector('.fund-screen');
  const top = figure.querySelector('.fund-top');
  const proposals = figure.querySelector('.fund-proposals');
  const rail = figure.querySelector('[data-fund-rail]');
  const rows = figure.querySelector('[data-fund-rows]');
  const dots = figure.querySelector('[data-fund-dots]');
  const balance = figure.querySelector('[data-fund-balance]');
  const title = figure.querySelector('[data-fund-title]');
  const attention = figure.querySelector('[data-fund-attention]');
  const needs = figure.querySelector('[data-fund-needs]');
  const needsCount = figure.querySelector('[data-fund-needs-count]');
  let note = figure.querySelector('[data-fund-note]');
  if (!note) {
    note = document.createElement('p');
    note.className = 'fund-note';
    note.dataset.fundNote = '';
    note.textContent = 'Press Review to see what your wallet shows before you approve.';
    figure.append(note);
  }
  const prompt = note.textContent.trim();

  // The figure says what kind of drawing it is, as the home page's second screen does. A
  // page may carry the chip in its own markup already.
  if (!figure.querySelector(':scope > .rt-label-chip')) {
    const chip = document.createElement('span');
    chip.className = 'rt-label-chip scene-chip';
    chip.textContent = 'Illustration';
    // A figcaption has to stay the figure's first or last child.
    const caption = figure.querySelector(':scope > figcaption');
    if (caption && caption === figure.firstElementChild) caption.after(chip);
    else figure.prepend(chip);
  }

  // The pages hide the drawn wallet from assistive technology and describe it in the
  // figcaption. The parts a visitor can use come out from under that: the proposals
  // block stops being hidden, and each card hides its own drawn parts instead.
  proposals.removeAttribute('aria-hidden');
  proposals.querySelector('.fund-rail-head')?.setAttribute('aria-hidden', 'true');
  dots.setAttribute('aria-hidden', 'true');

  // The note and a Replay button share one line under the wallet screen.
  const foot = document.createElement('div');
  foot.className = 'fund-foot';
  note.before(foot);
  foot.append(note);
  note.setAttribute('aria-live', 'polite');
  const replay = document.createElement('button');
  replay.type = 'button';
  replay.className = 'fund-replay';
  replay.dataset.cursor = 'outline';
  replay.hidden = true;
  replay.innerHTML = '<svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.2 8a4.8 4.8 0 1 0 1.4-3.4M4.6 1.9v2.8h2.8"/></svg>Replay';
  foot.append(replay);

  const sheet = buildSheet();
  screen.append(sheet);
  const part = name => sheet.querySelector(`[data-sheet-${name}]`);
  const sheetBody = sheet.querySelector('.fund-sheet-body');

  // A hidden card keeps the rail one card tall while it is empty.
  const sizer = card(PROPOSALS[0]);
  sizer.classList.add('fund-sizer');
  sizer.setAttribute('aria-hidden', 'true');

  let cards = [];        // front card first: { proposal, element, state, button }
  let shown = START;     // the balance on screen
  let phase = 'idle';    // idle, arriving, waiting, review, busy, done
  let interacted = false;
  let stale = false;     // left while waiting, before the visitor did anything
  let inView = false;
  let focusOnReady = false;
  let open = null;       // the card whose review is open
  let sheetRun = 0;
  let outcome = '';
  let timers = [];
  let tweenFrame = 0;
  let pointer = null;    // where a mouse pointer last rested, in client pixels
  let pointerFrame = 0;

  // The hover outline (cursor.js, or chrome.js on pages without it) moves only when the
  // pointer does, and this scene changes under a pointer that keeps still: the review opens
  // over the Review just pressed and closes from over the Activity rows, and cards leave.
  // After each change the pointer is reported again where it rests, so the outline follows
  // what is under it now. Only while the outline's box shows: both scripts hide it on a key
  // press or a scroll, and a report would bring it back.
  const track = event => {
    if (event.isTrusted) pointer = event.pointerType === 'mouse' ? [event.clientX, event.clientY] : null;
  };
  document.addEventListener('pointermove', track, { passive: true });
  document.addEventListener('pointerdown', track, { passive: true });
  function repoint() {
    if (pointerFrame) return;
    pointerFrame = requestAnimationFrame(() => {
      pointerFrame = 0;
      if (!pointer || !document.querySelector('.rt-cursor[data-visible]')) return;
      const [clientX, clientY] = pointer;
      document.elementFromPoint(clientX, clientY)?.dispatchEvent(new PointerEvent('pointermove',
        { bubbles: true, composed: true, pointerType: 'mouse', isPrimary: true, clientX, clientY }));
    });
  }

  // While the scene waits, a card's plain Review answers the pointer too: pressing it
  // makes that card the one waiting and opens its review.
  function setPhase(next) {
    phase = next;
    for (const { element } of cards) {
      const word = element.querySelector('.fund-card-foot b');
      if (!word) continue;
      if (next === 'waiting') word.dataset.cursor = 'outline';
      else delete word.dataset.cursor;
    }
    repoint();
  }

  // A script-multisig proposal that waits for this device reads "Review required"
  // (motionStatusLabel in PaymentDetail.kt). "Waiting for you" is the wallet's wording for
  // MuSig2 and FROST payments only (TallyProgress.kt).
  function card(proposal) {
    const element = document.createElement('div');
    element.className = 'fund-card';
    element.innerHTML = `<div class="fund-card-top" aria-hidden="true"><span class="fund-kicker">Proposal</span><span class="fund-count">1/2 signed</span></div>
      <div class="fund-amount" aria-hidden="true">${sats(proposal.sats)} sats</div><div class="fund-to" aria-hidden="true">to ${short(proposal.to)}</div>
      <div class="fund-bars" aria-hidden="true"><i class="on"></i><i></i></div>
      <div class="fund-card-foot"><span aria-hidden="true">Review required</span><b aria-hidden="true">Review</b></div>`;
    return element;
  }

  function buildSheet() {
    const element = document.createElement('div');
    element.className = 'fund-sheet';
    element.hidden = true;
    element.tabIndex = -1;
    element.setAttribute('role', 'dialog');
    const signers = SIGNERS.map(({ name, signed }) => `<li${signed ? ' data-signed' : ''}><span class="fund-signer-name">${name}</span> <span class="fund-signer-status">${signed ? 'Signed' : 'Pending'}</span><i aria-hidden="true">${signed ? '✓' : '·'}</i></li>`).join('');
    element.innerHTML = `<div class="fund-sheet-head">
        <div class="fund-sheet-top"><span class="fund-sheet-title">Proposal</span><span class="fund-count">1/2 signed</span></div>
        <div class="fund-amount" data-sheet-amount></div>
        <div class="fund-bars" aria-hidden="true"><i class="on"></i><i></i></div>
        <div class="fund-sheet-collapse"><button type="button" class="fund-collapse" data-cursor="outline">Collapse</button></div>
      </div>
      <div class="fund-sheet-body">
        <div class="fund-sheet-main">
          <p class="fund-proposer">Proposed by ${PROPOSER}</p>
          <dl class="fund-facts">
            <div class="fund-fact fund-fact-recipient"><dt>Recipient</dt><dd class="fund-address" data-sheet-address></dd></div>
            <div class="fund-fact"><dt>Network fee</dt><dd data-sheet-fee></dd></div>
            <div class="fund-fact"><dt>Total debit</dt><dd data-sheet-total></dd></div>
          </dl>
          <ul class="fund-checks">
            <li><i aria-hidden="true">✓</i>Change returns to this wallet</li>
            <li><i aria-hidden="true">✓</i>Inputs match this wallet’s records</li>
          </ul>
        </div>
        <div class="fund-signers">
          <p class="fund-signers-kicker">Signers</p>
          <ul>${signers}</ul>
        </div>
        <div class="fund-sheet-actions">
          <button type="button" class="fund-approve" data-cursor="fill">Approve and send</button>
          <button type="button" class="fund-decline" data-cursor="outline">Decline</button>
        </div>
      </div>`;
    element.querySelector('.fund-collapse').addEventListener('click', () => closeReview(true));
    element.querySelector('.fund-approve').addEventListener('click', approve);
    element.querySelector('.fund-decline').addEventListener('click', decline);
    element.addEventListener('keydown', event => {
      if (event.target === element && ['ArrowDown', 'ArrowUp', 'PageDown', 'PageUp', ' ', 'Home', 'End'].includes(event.key)) {
        // The paged home turns screens on these keys unless a control has focus.
        event.stopPropagation();
      }
    });
    // The review is part of the wallet screen, not a trap. When focus moves on out of the
    // figure, past Decline or back before the review, the review closes behind it.
    element.addEventListener('focusout', event => {
      if (open && event.relatedTarget instanceof Node && !figure.contains(event.relatedTarget)) closeReview(false);
    });
    return element;
  }

  // Timed steps. With reduced motion they run at once, in order.
  function steps(list) {
    if (reducedMotion.matches) {
      for (const [, action] of list) action();
      return;
    }
    for (const [at, action] of list) timers.push(setTimeout(action, at));
  }

  function cancel() {
    timers.forEach(clearTimeout);
    timers = [];
    cancelAnimationFrame(tweenFrame);
    tweenFrame = 0;
  }

  function say(text) {
    note.textContent = text;
  }

  function setBalance(value) {
    shown = value;
    balance.textContent = sats(Math.round(value));
  }

  function tweenBalance(to) {
    cancelAnimationFrame(tweenFrame);
    if (reducedMotion.matches) {
      setBalance(to);
      return;
    }
    const from = shown;
    const begin = performance.now();
    const frame = now => {
      const progress = Math.min((now - begin) / 1100, 1);
      setBalance(from + (to - from) * (1 - (1 - progress) ** 3));
      tweenFrame = progress < 1 ? requestAnimationFrame(frame) : 0;
    };
    tweenFrame = requestAnimationFrame(frame);
  }

  function row(direction, txid, detail, amount) {
    const element = document.createElement('div');
    element.className = 'fund-row';
    const incoming = direction === 'in';
    element.innerHTML = `<span class="fund-dir${incoming ? ' in' : ''}">${incoming ? '↓' : '↑'}</span>
      <span><b>${txid}</b><small>${detail}</small></span><strong${incoming ? ' class="in"' : ''}>${amount}</strong>`;
    return element;
  }

  function addRow(element) {
    rows.prepend(element);
    if (!reducedMotion.matches) {
      const height = element.getBoundingClientRect().height;
      for (const existing of rows.children) {
        existing.animate([{ transform: `translateY(${-height}px)` }, { transform: 'none' }], { duration: 600, easing: EASE });
      }
      element.animate([{ opacity: 0 }, { opacity: 1 }], { duration: 450, delay: 150, easing: 'ease-out', fill: 'backwards' });
    }
    while (rows.children.length > 4) rows.lastElementChild.remove();
  }

  function summarize() {
    const waiting = cards.filter(entry => entry.state === 'waiting' || entry.state === 'ready').length;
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

  function reset() {
    cancel();
    sheetRun++;
    open = null;
    sheet.getAnimations({ subtree: true }).forEach(animation => animation.cancel());
    sheet.hidden = true;
    screen.style.removeProperty('min-height');
    proposals.inert = false;
    proposals.getAnimations().forEach(animation => animation.cancel());
    proposals.removeAttribute('data-empty');
    proposals.style.removeProperty('overflow');
    cards = [];
    rail.replaceChildren(sizer);
    rows.replaceChildren(...COINS.map(txid => row('in', txid, 'Received · Confirmed', `+${sats(COIN)} sats`)));
    setBalance(START);
    outcome = '';
    stale = false;
    setPhase('idle');
    summarize();
  }

  function arrive(proposal) {
    const element = card(proposal);
    const animate = !reducedMotion.matches;
    if (animate) element.setAttribute('data-enter', '');
    cards.unshift({ proposal, element, state: 'waiting', button: null });
    rail.append(element);
    place();
    summarize();
    if (animate) {
      element.getBoundingClientRect();
      element.removeAttribute('data-enter');
    }
  }

  // Proposals arrive as they would from the relays, then the front card waits.
  function start(focus) {
    reset();
    focusOnReady = focus;
    setPhase('arriving');
    steps([
      ...PROPOSALS.map((proposal, index) => [700 + index * 900, () => arrive(proposal)]),
      [700 + (PROPOSALS.length - 1) * 900 + 800, ready],
    ]);
  }

  function ready() {
    const front = cards[0];
    if (!front) {
      done(focusOnReady);
      return;
    }
    stale = false;
    wait(front);
    setPhase('waiting');
    if (focusOnReady) front.button.focus({ preventScroll: true });
    focusOnReady = false;
    replay.hidden = true;
    replay.removeAttribute('aria-disabled');
  }

  // The card's Review becomes a real button. One card waits at a time: the front card,
  // unless the visitor pressed Review on another.
  function wait(entry) {
    if (entry.state === 'ready') return;
    for (const other of cards) if (other !== entry && other.state === 'ready') unready(other);
    entry.state = 'ready';
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'fund-review';
    button.dataset.cursor = 'outline';
    button.textContent = 'Review';
    button.setAttribute('aria-label', `Review the ${sats(entry.proposal.sats)} sat proposal from ${PROPOSER}`);
    button.setAttribute('aria-haspopup', 'dialog');
    button.addEventListener('click', () => openReview(entry));
    entry.element.querySelector('.fund-card-foot b').replaceWith(button);
    entry.button = button;
    entry.element.setAttribute('data-ready', '');
  }

  // The card that waited gives its button back for the plain word.
  function unready(entry) {
    const word = document.createElement('b');
    word.setAttribute('aria-hidden', 'true');
    word.textContent = 'Review';
    if (phase === 'waiting') word.dataset.cursor = 'outline';
    entry.button.replaceWith(word);
    entry.button = null;
    entry.state = 'waiting';
    entry.element.removeAttribute('data-ready');
  }

  // A decided card keeps its button, so focus has a place to stay, but it no longer acts.
  function settle(entry) {
    entry.element.removeAttribute('data-ready');
    entry.button.setAttribute('aria-disabled', 'true');
    entry.button.removeAttribute('aria-haspopup');
    entry.button.removeAttribute('aria-expanded');
    entry.button.removeAttribute('data-cursor');
  }

  function view(entry) {
    entry.button.textContent = 'View';
    entry.button.setAttribute('aria-label', `View the ${sats(entry.proposal.sats)} sat proposal from ${PROPOSER}`);
  }

  function fill(proposal) {
    sheet.setAttribute('aria-label', `Review the ${sats(proposal.sats)} sat proposal from ${PROPOSER}`);
    part('amount').textContent = `${sats(proposal.sats)} sats`;
    part('address').innerHTML = addressMarkup(proposal.to);
    part('fee').textContent = `${sats(proposal.fee)} sats`;
    part('total').textContent = `${sats(proposal.sats + proposal.fee)} sats`;
    sheet.scrollTop = 0;
  }

  // On a page that scrolls, the wallet screen grows to hold the whole review. The paged
  // home keeps its size, and the review scrolls inside it if it must.
  function fit() {
    screen.style.removeProperty('min-height');
    if (!open || document.documentElement.hasAttribute('data-screen-deck')) return;
    const needed = sheet.offsetTop + sheet.scrollHeight;
    if (needed > screen.clientHeight + 1) screen.style.minHeight = `${Math.ceil(needed)}px`;
  }

  // The card opens into its review, and the review closes back into the card.
  function morph(element, opening) {
    const from = element.getBoundingClientRect();
    const box = sheet.getBoundingClientRect();
    const edges = [from.top - box.top, box.right - from.right, box.bottom - from.bottom, from.left - box.left].map(value => `${Math.max(0, value)}px`);
    const small = `inset(${edges.join(' ')} round 16px)`;
    const full = 'inset(0px 0px 0px 0px round 16px)';
    // The sheet fades in over the card as it grows, and fades back out as it shrinks, so the
    // card is never covered by an empty sheet.
    sheetBody.animate(opening ? [{ opacity: 0 }, { opacity: 1 }] : [{ opacity: 1 }, { opacity: 0 }],
      { duration: opening ? 260 : 140, delay: opening ? 160 : 0, easing: 'ease-out', fill: opening ? 'backwards' : 'forwards' });
    const frames = opening
      ? [{ clipPath: small, opacity: 0 }, { opacity: 1, offset: .3 }, { clipPath: full, opacity: 1 }]
      : [{ clipPath: full, opacity: 1 }, { clipPath: small, opacity: 0 }];
    return sheet.animate(frames, { duration: opening ? 420 : 280, easing: opening ? EASE : 'cubic-bezier(.4,0,.6,1)' }).finished;
  }

  function openReview(entry) {
    if (phase !== 'waiting' || entry.state !== 'ready') return;
    interacted = true;
    open = entry;
    setPhase('review');
    sheetRun++;
    sheet.getAnimations({ subtree: true }).forEach(animation => animation.cancel());
    fill(entry.proposal);
    sheet.style.setProperty('--fund-sheet-top', `${top.offsetHeight + 12}px`);
    sheet.inert = false;
    sheet.hidden = false;
    entry.button.setAttribute('aria-expanded', 'true');
    proposals.inert = true;
    fit();
    sheet.focus({ preventScroll: true });
    if (!reducedMotion.matches) morph(entry.element, true).then(repoint, () => {});
  }

  // Collapse and Escape give focus back to the card; Approve and Decline keep the scene
  // busy, and focus that has moved on stays where it went.
  function closeReview(restore) {
    const entry = open;
    if (!entry) return;
    open = null;
    const run = ++sheetRun;
    // While it shrinks, the sheet no longer takes the pointer or focus.
    sheet.inert = true;
    proposals.inert = false;
    entry.button.setAttribute('aria-expanded', 'false');
    if (phase === 'review') setPhase('waiting');
    else repoint();
    if (restore) entry.button.focus({ preventScroll: true });
    const finish = () => {
      if (run !== sheetRun) return;
      sheet.hidden = true;
      sheet.getAnimations({ subtree: true }).forEach(animation => animation.cancel());
      screen.style.removeProperty('min-height');
      repoint();
    };
    if (reducedMotion.matches) finish();
    else morph(entry.element, false).then(finish, finish);
  }

  // Approve and send: this wallet's signature is the second of two, so it sends.
  function approve() {
    const entry = open;
    if (!entry) return;
    setPhase('busy');
    entry.state = 'approved';
    closeReview(false);
    settle(entry);
    entry.button.focus({ preventScroll: true });
    steps([
      [320, () => sign(entry)],
      [640, () => meet(entry)],
      [2080, () => entry.element.setAttribute('data-leave', '')],
      [2380, () => send(entry)],
    ]);
  }

  // Decline: this wallet will not sign. The card leaves this wallet's list; the others
  // can still finish the payment, unless Carol declines too.
  function decline() {
    const entry = open;
    if (!entry) return;
    setPhase('busy');
    entry.state = 'declined';
    closeReview(false);
    settle(entry);
    entry.button.focus({ preventScroll: true });
    steps([
      [320, () => declined(entry)],
      [2000, () => entry.element.setAttribute('data-leave', '')],
      [2300, () => drop(entry)],
    ]);
  }

  function sign(entry) {
    entry.element.querySelectorAll('.fund-bars i')[1].classList.add('on');
    entry.element.querySelector('.fund-count').textContent = '2/2 signed';
  }

  function meet(entry) {
    entry.element.setAttribute('data-met', '');
    entry.element.querySelector('.fund-kicker').textContent = 'Threshold met';
    entry.element.querySelector('.fund-card-foot span').textContent = 'Finalizing';
    view(entry);
    summarize();
  }

  function declined(entry) {
    entry.element.setAttribute('data-declined', '');
    entry.element.querySelector('.fund-kicker').textContent = 'You declined';
    entry.element.querySelector('.fund-card-foot span').textContent = 'You declined this proposal';
    view(entry);
    summarize();
    outcome = NOTE.declined;
    say(outcome);
  }

  function send(entry) {
    const { proposal } = entry;
    const spent = proposal.sats + proposal.fee;
    addRow(row('out', proposal.txid, 'Sent · Pending · Fee included', `−${sats(spent)} sats`));
    tweenBalance(shown - spent);
    outcome = NOTE.sent;
    say(outcome);
    drop(entry);
  }

  // The card leaves the rail and the next one moves up to wait.
  function drop(entry) {
    const held = entry.element.contains(document.activeElement);
    cards.splice(cards.indexOf(entry), 1);
    place();
    summarize();
    if (reducedMotion.matches) entry.element.remove();
    else setTimeout(() => entry.element.remove(), 260);
    const front = cards[0];
    if (!front) {
      done(held);
      return;
    }
    wait(front);
    setPhase('waiting');
    if (held) front.button.focus({ preventScroll: true });
    // The cards slide into their new places, perhaps under a resting pointer.
    if (!reducedMotion.matches) timers.push(setTimeout(repoint, 650));
  }

  // Nothing waits: the proposals rail closes, as the wallet's does, and Replay appears.
  function done(focus) {
    setPhase('done');
    say(outcome ? `${outcome} ${NOTE.none}` : NOTE.none);
    replay.hidden = false;
    replay.removeAttribute('aria-disabled');
    if (focus) replay.focus({ preventScroll: true });
    // The screen keeps its height, so nothing below the scene moves; Activity takes the room.
    screen.style.minHeight = `${screen.offsetHeight}px`;
    if (reducedMotion.matches) {
      proposals.setAttribute('data-empty', '');
      return;
    }
    const height = proposals.offsetHeight;
    proposals.style.overflow = 'hidden';
    proposals.animate([{ height: `${height}px`, marginTop: '20px', opacity: 1 }, { height: '0px', marginTop: '0px', opacity: 0 }],
      { duration: 480, easing: EASE }).finished.then(() => {
      if (phase === 'done') proposals.setAttribute('data-empty', '');
      repoint();
    }, () => {});
  }

  replay.addEventListener('click', () => {
    if (replay.getAttribute('aria-disabled') === 'true') return;
    const focus = document.activeElement === replay;
    interacted = false;
    say(prompt);
    replay.setAttribute('aria-disabled', 'true');
    start(focus);
  });

  // In the wallet every card's Review opens that card's review. Here the front card's is
  // the button; pressing the plain Review on another card in view makes that card the one
  // waiting and opens its review.
  rail.addEventListener('click', event => {
    const word = event.target instanceof Element ? event.target.closest('.fund-card-foot b') : null;
    const entry = word && cards.find(item => item.element.contains(word));
    if (!entry || phase !== 'waiting' || entry.state !== 'waiting') return;
    wait(entry);
    openReview(entry);
  });

  // Escape closes the review from anywhere in the figure.
  figure.addEventListener('keydown', event => {
    if (event.key !== 'Escape' || !open) return;
    event.preventDefault();
    event.stopPropagation();
    closeReview(true);
  });

  // A card picked further along the rail can slide out of view when the window narrows.
  // The front card then waits again, so the one focusable Review stays in sight.
  function keepInView() {
    const picked = cards.find(entry => entry.state === 'ready');
    if (phase !== 'waiting' || !picked || picked === cards[0]) return;
    if (picked.element.getBoundingClientRect().right <= rail.getBoundingClientRect().right + 1) return;
    const held = picked.element.contains(document.activeElement);
    wait(cards[0]);
    if (held) cards[0].button.focus({ preventScroll: true });
  }

  // The proposals arrive when the scene comes into view. Leaving before the visitor
  // has done anything lets them arrive again on the way back; after that the scene
  // keeps its state.
  function arrived() {
    if (document.hidden || reducedMotion.matches) return;
    if (phase === 'idle' || (phase === 'waiting' && stale && !interacted)) start(false);
  }

  function left() {
    if (phase === 'arriving') reset();
    else if (phase === 'waiting' && !interacted) stale = true;
  }

  window.addEventListener('resize', () => {
    if (open) fit();
    else keepInView();
  });
  document.addEventListener('visibilitychange', () => {
    if (document.hidden) {
      if (phase === 'arriving') reset();
    } else if (inView) arrived();
  });

  reset();
  if (reducedMotion.matches) start(false);
  new IntersectionObserver(([entry]) => {
    const was = inView;
    inView = entry.isIntersecting && entry.intersectionRatio >= 0.35;
    if (!entry.isIntersecting) left();
    if (inView && !was) arrived();
  }, { threshold: [0, 0.35] }).observe(figure);
}
