import { initTopicTabs } from './topic-tabs.js';

const root = document.getElementById('rt-use-cases');
initTopicTabs(root);

const fund = root.querySelector('.grant-diagram');
const deliveries = {
  online: ['Subscribed', 'Grant appears for review', 'The subscription delivers Maya’s signed proposal to Jules.'],
  offline: ['Offline', 'Proposal retained on the relays', 'Jules’s wallet is disconnected. Maya can leave after her proposal has been published.'],
  returned: ['Catching up', 'Grant fetched on reconnect', 'Jules’s wallet reads retained table messages, checks the proposal, and presents it for review.'],
};
function showDelivery() {
  const connection = fund.querySelector('input:checked').value;
  const [state, title, description] = deliveries[connection];
  fund.dataset.delivery = connection;
  fund.querySelector('[data-delivery-state]').textContent = state;
  fund.querySelector('[data-delivery-title]').textContent = title;
  fund.querySelector('[data-delivery-copy]').textContent = description;
}

const signing = root.querySelector('.visit-diagram');
function showVisits() {
  const frost = signing.querySelector('[name="signing-profile"]:checked').value === 'frost';
  const time = Number(signing.querySelector('[name="visit-time"]:checked').value);
  const required = frost ? 2 : 3;
  const count = Math.min(time + 1, required);
  signing.querySelectorAll('tr').forEach(row => {
    Array.from(row.cells).forEach((cell, index) => cell.classList.toggle('view-time', index === time + 1));
  });
  for (const cell of signing.querySelectorAll('[data-visit]')) {
    const visit = Number(cell.dataset.visit);
    const block = cell.querySelector('.visit-block');
    const sitsOut = visit >= required;
    const later = !sitsOut && visit > time;
    block.classList.toggle('off', sitsOut);
    block.classList.toggle('later', later);
    block.textContent = sitsOut ? 'Sits out' : later ? 'Later visit' : 'Signed';
  }
  const offDuty = frost && time === 2;
  const member = ['Maya', 'Jules', 'Lee'][time];
  signing.querySelector('[data-visit-owner]').textContent = offDuty ? 'Lee can stay offline' : 'Inside ' + member + '’s visit';
  signing.querySelector('[data-visit-actions]').hidden = offDuty;
  signing.querySelector('[data-no-visit]').hidden = !offDuty;
  signing.querySelector('[data-visit-middle]').textContent = time === 0 ? 'Fix signing session' : 'Confirm Tally checkpoint';
  signing.querySelector('[data-visit-last]').textContent = time === 0 ? 'Publish share' : 'Send share';
  const complete = count === required;
  signing.dataset.complete = String(complete);
  signing.querySelector('[data-share-count]').textContent = count + ' of ' + required + ' contributions';
  let outcome;
  if (complete) outcome = (frost ? 'FROST' : 'MuSig2') + ' can produce one Taproot signature for this input.';
  else if (time === 0) outcome = frost ? 'Jules can finish on her visit.' : 'Jules and Lee still need to contribute.';
  else outcome = 'MuSig2 needs Lee’s contribution on the evening visit.';
  signing.querySelector('[data-signature-state]').textContent = outcome;
}

const custody = root.querySelector('.custody-diagram');
function showCustody() {
  const company = custody.querySelector('[name="custody-path"]:checked').value === 'company';
  const sats = Number(custody.querySelector('[name="supplier-total"]:checked').value);
  const needsReview = !company && sats >= 20_000_000;
  custody.dataset.path = company ? 'company' : 'provider';
  custody.dataset.complete = String(!needsReview);
  custody.querySelector('[data-provider-rule]').inert = company;
  custody.querySelector('[data-branch="auto"]').classList.toggle('taken', !needsReview);
  custody.querySelector('[data-branch="review"]').classList.toggle('taken', needsReview);
  const firm = custody.querySelector('[data-key="firm"]');
  firm.classList.toggle('key-active', !company && !needsReview);
  firm.querySelector('small').textContent = company ? 'Unused' : needsReview ? 'In review' : 'Co-signs';
  const recovery = custody.querySelector('[data-key="recovery"]');
  recovery.classList.toggle('key-active', company);
  recovery.querySelector('small').textContent = company ? 'Co-signs' : 'Unused';
  custody.querySelector('[data-policy-title]').textContent = needsReview ? 'One signature collected' : 'Two signatures collected';
  let caption;
  if (company) caption = 'The company authorizes the payment with its operations and recovery keys.';
  else if (needsReview) caption = 'The firm holds its signature until a reviewer approves.';
  else caption = 'The provider posts its signature to the table. The operations wallet receives it and can finalize the payment.';
  custody.querySelector('[data-policy-caption]').textContent = caption;
}

const institutions = root.querySelector('.institutional-diagram');
function showInstitutions() {
  const phase = institutions.querySelector('[name="institution-phase"]:checked').value;
  const payment = phase === 'payment';
  for (const stage of institutions.querySelectorAll('[data-phase-view]')) {
    stage.inert = stage.dataset.phaseView !== phase;
    stage.hidden = false;
  }
  const count = institutions.querySelectorAll('[name="institution-signer"]:checked').length;
  const ready = count >= 2;
  institutions.dataset.complete = String(payment && ready);
  let title = 'All three approve the setup';
  let caption = 'Each institution keeps its own private key and verifies the same wallet configuration.';
  if (phase === 'delivery') {
    title = 'Wallet-to-wallet delivery through Nostr';
    caption = 'The proposal reaches both custodians over connections they opened. A custodian that reconnects later can fetch the post if a relay still has it.';
  } else if (payment) {
    title = count + (count === 1 ? ' institution has signed' : ' institutions have signed');
    caption = ready ? 'The spending threshold is met. A wallet holding the complete transaction can broadcast it.'
      : count === 1 ? 'One more institution must sign before this payment can be broadcast.'
      : 'Any two of the three institutions can authorize this payment.';
  }
  institutions.querySelector('[data-institution-title]').textContent = title;
  institutions.querySelector('[data-institution-caption]').textContent = caption;
}

for (const [diagram, render] of [[fund, showDelivery], [signing, showVisits], [custody, showCustody], [institutions, showInstitutions]]) {
  diagram.addEventListener('change', render);
  render();
  for (const controls of diagram.querySelectorAll('fieldset')) controls.hidden = false;
}

for (const label of signing.querySelectorAll('.time-choice')) {
  label.hidden = false;
  label.previousElementSibling.hidden = true;
}
