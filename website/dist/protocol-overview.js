import { initTopicTabs } from './topic-tabs.js';

// All explanations are in the HTML. Enable topic selection and step through
// the same text using either the diagram rows or the playback controls. A panel
// may also hold one drawing per step ([data-step-view]); only the current one shows.
function initMessageFlow(panel, onComplete, finalLabel) {
  const steps = [...panel.querySelectorAll('.message-copy')];
  const rows = [...panel.querySelectorAll('.message-row')];
  const views = [...panel.querySelectorAll('[data-step-view]')];
  const previous = panel.querySelector('[data-previous]');
  const next = panel.querySelector('[data-next]');
  const count = panel.querySelector('[data-count]');
  const announcement = panel.querySelector('[data-announcement]');
  let current = 0;

  function select(index, announce = true) {
    current = index;
    steps.forEach((step, i) => {
      step.inert = i !== index;
      rows[i].setAttribute('aria-pressed', String(i === index));
      if (views[i]) views[i].inert = i !== index;
    });
    count.textContent = `${index + 1} of ${steps.length}`;
    previous.disabled = index === 0;
    next.textContent = 'Next →';
    if (index === steps.length - 1) next.textContent = onComplete ? finalLabel : 'Replay ↺';
    if (announce) announcement.textContent = `${count.textContent}. ${steps[index].textContent}`;
  }
  rows.forEach((row, index) => row.addEventListener('click', () => select(index)));
  previous.addEventListener('click', () => {
    select(current - 1);
    if (previous.disabled) next.focus();
  });
  next.addEventListener('click', () => {
    if (current === steps.length - 1 && onComplete) onComplete();
    else select((current + 1) % steps.length);
  });
  panel.querySelector('.message-descriptions').classList.add('step-stack');
  select(0, false);
  panel.querySelector('.flow-controls').hidden = false;
  panel.querySelector('.flow-board').hidden = false;
}

const root = document.getElementById('rt-protocol');
const selectTab = initTopicTabs(root);
initMessageFlow(root.querySelector('#protocol-formation'), () => selectTab(document.getElementById('tab-table')), 'Explore the table →');
initMessageFlow(root.querySelector('#protocol-table'), () => selectTab(document.getElementById('tab-spending')), 'Follow a payment →');
initMessageFlow(root.querySelector('#protocol-spending'));
for (const link of root.querySelectorAll('[data-open-topic]')) {
  link.addEventListener('click', () => selectTab(document.getElementById(link.dataset.openTopic)));
  link.hidden = false;
}
