// Post-quantum: one co-signer's SHRINCS count, kept in five places (docs/post-quantum-multisig.md,
// section 4): the journal and the marker on Bob's device, and an encrypted checkpoint on each
// relay. A position is written to all of them before Bob signs. The switch rolls Bob's device
// back to an older copy: the relays still hold the higher count, the highest count wins, and
// Bob signs statelessly with a new key rather than use a position twice. The HTML holds the
// first case.
const figure = document.querySelector('[data-pq-scene]');
const controls = figure.querySelector('[data-pq-controls]');
const local = [...figure.querySelectorAll('[data-local]')];
const title = figure.querySelector('[data-pq-verdict-title]');
const detail = figure.querySelector('[data-pq-verdict-detail]');
const note = figure.querySelector('[data-pq-note]');

const STATES = {
  steady: {
    local: '#41',
    title: 'Next signature at #42',
    detail: 'Written to the journal, the marker and every relay before Bob signs a small, stateful signature',
    note: 'Every copy holds the same count, so Bob signs at the next position.',
  },
  rollback: {
    local: '#38',
    title: 'The relays remember #41',
    detail: 'Bob never signs #39 to #41 again. He signs statelessly, takes a new key and proposes moving the coins',
    note: 'Bob’s browser came back from an older copy. The highest count wins, so no position is used twice.',
  },
};

function show(name) {
  const state = STATES[name];
  controls.dataset.profile = name;
  for (const row of local) {
    row.querySelector('code').textContent = state.local;
    row.toggleAttribute('data-stale', name === 'rollback');
  }
  title.textContent = state.title;
  detail.textContent = state.detail;
  note.textContent = state.note;
}

controls.addEventListener('change', event => {
  controls.setAttribute('data-instant', '');
  show(event.target.value);
  requestAnimationFrame(() => requestAnimationFrame(() => controls.removeAttribute('data-instant')));
});
controls.hidden = false;
