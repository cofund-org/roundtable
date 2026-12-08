// The table's conversation: one 2-of-3 payment in the wallet's own words, and one switch,
// "Read as a relay", that shows the same table posts as a relay stores them.
//
// Both readings are in the HTML; transcript.css draws one at a time. This module only flips
// [data-view] on the figure and keeps the switch and the accessibility tree in step with it.
// Nothing moves unless the visitor presses the switch, and with reduced motion the change is
// instant (the CSS drops its transitions).
const NOTICE = {
  relay:'Read as a relay: names and words give way to posting keys, kind 9389 and sealed posts. The broadcast is not a table post.',
  member:'Read as a member: the wallets’ own words.',
};

function initTranscript(figure) {
  const toggle = figure.querySelector('[data-transcript-switch]');
  const status = figure.querySelector('[data-transcript-status]');
  if (!toggle) return;
  const layers = [...figure.querySelectorAll('[data-layer]')];
  const chainRows = [...figure.querySelectorAll('[data-post="chain"]')];

  function show(relay, announce = true) {
    const view = relay ? 'relay' : 'member';
    figure.dataset.view = view;
    toggle.setAttribute('aria-checked', String(relay));
    for (const layer of layers) {
      if (layer.dataset.layer === view) layer.removeAttribute('aria-hidden');
      else layer.setAttribute('aria-hidden', 'true');
    }
    for (const row of chainRows) {
      if (relay) row.setAttribute('aria-hidden', 'true');
      else row.removeAttribute('aria-hidden');
    }
    if (announce && status) status.textContent = NOTICE[view];
  }

  toggle.addEventListener('click', () => show(toggle.getAttribute('aria-checked') !== 'true'));
  show(figure.dataset.view === 'relay', false);
  toggle.hidden = false;
}

document.querySelectorAll('[data-transcript]').forEach(initTranscript);
