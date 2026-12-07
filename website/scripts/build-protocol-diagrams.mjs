// Regenerate the two message sequences inside the at-a-glance section.
import { readFileSync, writeFileSync } from 'node:fs';

const topics = [
  {
    id: 'formation',
    label: 'Formation',
    example: '2-of-3 script multisig',
    actors: ['Alice', 'Ben', 'Nostr relays'],
    steps: [
      {
        title: 'Alice gives Ben his seat.', label: 'Seat invitation', from: 'Alice', to: 'Ben', route: 'direct',
        text: 'Alice chooses a rule that lets any two of three members sign. Ben receives his seat invitation directly from Alice, as a file or QR code. Cy receives a separate invitation.',
      },
      {
        title: 'Ben joins with his own keys.', label: 'Claim & public keys', from: 'Ben', to: 'Nostr relays',
        text: 'His app checks the invitation, then publishes a signed seat claim and public keys through the setup relays.',
      },
      {
        title: 'Ben checks the group’s setup.', label: 'Setup ↔ approval', from: 'Ben', to: 'Nostr relays', route: 'exchange',
        text: 'Ben checks who can sign, how many signatures a payment needs, and which relays and publisher keys the table will use. All three members approve the same setup.',
      },
      {
        title: 'Each device derives the Bitcoin wallet.', label: 'Derive shared addresses', from: 'Ben', to: 'Ben', route: 'local',
        text: 'Once Ben’s wallet has all three approvals, it derives the same receiving addresses as Alice’s and Cy’s wallets. Each member keeps their own private key.',
      },
      {
        title: 'Formation also establishes the shared Nostr table.', label: 'Subscribe to table', from: 'Ben', to: 'Nostr relays',
        text: 'The same agreement gives Ben the table’s relay list, publisher roster, and encryption material. His wallet can now subscribe to the shared feed and publish messages there.',
      },
    ],
  },
  {
    id: 'spending',
    label: 'Spending',
    example: '2-of-3 script multisig · One input',
    actors: ['Alice', 'Nostr relays', 'Ben', 'Bitcoin'],
    steps: [
      {
        title: 'Alice signs a proposal.', label: 'Signed proposal', from: 'Alice', to: 'Nostr relays',
        text: 'Alice reviews a 40,000 sat payment to a printer. With her approval, her Bitcoin wallet signs and RoundTable posts the encrypted proposal to the shared table.',
      },
      {
        title: 'Ben receives it through his table subscription.', label: 'Proposal via subscription', from: 'Nostr relays', to: 'Ben',
        text: 'Ben’s RoundTable layer receives and verifies the table post. His Bitcoin wallet checks the inputs against its own records, identifies the recipient and change, and calculates the fee.',
      },
      {
        title: 'Ben adds his signature.', label: 'Two signatures', from: 'Ben', to: 'Nostr relays',
        text: 'After his local review, Ben approves. RoundTable posts the proposal with both signatures back to the same table, where the other wallets can pick it up.',
      },
      {
        title: 'A wallet sends the transaction.', label: 'Final transaction', from: 'Ben', to: 'Bitcoin', route: 'chain',
        text: 'Ben now has enough signatures on every input. His wallet can finalize and submit the transaction through its chain backend. Confirmation comes later, in a block.',
      },
    ],
  },
];

function actorMark(name) {
  if (name === 'Nostr relays') return '<span class="nostr-glyph" aria-hidden="true"></span>';
  if (name === 'Bitcoin') return '<span class="bitcoin-mark" aria-hidden="true">₿</span>';
  return '<span class="actor-initial" aria-hidden="true">' + name[0] + '</span>';
}

function renderTopic({ id, label, actors, steps, example }) {
  const lane = name => (actors.indexOf(name) + 0.5) * 100 / actors.length;
  const rows = steps.map(({ from, to, route, label }, index) => {
    const start = lane(from);
    const end = lane(to);
    const arrowClass = ['message-arrow', route, end < start ? 'reverse' : ''].filter(Boolean).join(' ');
    const journey = route === 'exchange' ? from + ' and ' + to + ', both directions'
      : route === 'local' ? 'on ' + from + '’s device' : from + ' to ' + to;
    return `<button type="button" class="message-row" aria-label="${label.replace('&', '&amp;')}, ${journey}" aria-controls="${id}-step-${index + 1}" style="--start:${Math.min(start, end)}%;--length:${Math.abs(end - start)}%;--mid:${(end + start) / 2}%">
          <span class="message-label">${label.replace('&', '&amp;')}</span><span class="${arrowClass}" aria-hidden="true"></span>
        </button>`;
  });
  const explanations = steps.map(({ title, text }, index) =>
    `<div class="message-copy" id="${id}-step-${index + 1}"><h3>${title}</h3><p>${text}</p></div>`);
  return `<div class="protocol-panel message-flow" id="protocol-${id}" aria-label="${label}">
      <div class="flow-reading">
        <div class="message-descriptions">
          ${explanations.join('\n          ')}
        </div>
        <div class="flow-controls" hidden>
          <button type="button" data-previous aria-label="Previous step">←</button>
          <span data-count></span>
          <button type="button" data-next class="protocol-action">Next →</button>
        </div>
        <span class="sr-only" aria-live="polite" data-announcement></span>
      </div>
      <figure class="flow-board" hidden>
        <figcaption>${example}</figcaption>
        <div class="flow-actors" style="--count:${actors.length}">
          ${actors.map(name => `<div>${actorMark(name)}<strong>${name}</strong></div>`).join('\n          ')}
        </div>
        <div class="flow-steps">
          <div class="flow-rails" aria-hidden="true">${actors.map(name => `<i style="left:${lane(name)}%"></i>`).join('')}</div>
          ${rows.join('\n          ')}
        </div>
      </figure>
    </div>`;
}

const file = new URL('../dist/index.html', import.meta.url);
let html = readFileSync(file, 'utf8');
for (const topic of topics) {
  const start = `<!-- ${topic.id} message sequence -->`;
  const end = `<!-- end ${topic.id} message sequence -->`;
  const first = html.indexOf(start);
  const last = html.indexOf(end, first + start.length);
  if (first < 0 || last < 0) throw new Error(`Missing ${topic.id} sequence markers`);
  html = html.slice(0, first + start.length) + '\n    ' + renderTopic(topic) + '\n    ' + html.slice(last);
}
writeFileSync(file, html);
