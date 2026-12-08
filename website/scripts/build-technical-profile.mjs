// Builds the technical profile: the short overview a wallet developer reads before the
// reference documentation in docs/. It assumes the reader knows Bitcoin multisig and
// explains only what RoundTable adds. Each section ends with links to the part of docs/
// it summarizes. When a fact changes, change it in docs/ first, then here, and run:
//
//   node website/scripts/build-technical-profile.mjs
import { writeFileSync } from 'node:fs';
import { pathToFileURL } from 'node:url';
import { page } from './build-docs.mjs';

const doc = (slug, anchor, label) => `<a href="./${slug}.html${anchor ? '#' + anchor : ''}">${label}</a>`;
const protocol = (section, label = `Protocol §${section}`) => doc('protocol', 'section-' + String(section).replace('.', '-'), label);
const more = (...links) => `<p class="tp-more">More: ${links.join(' · ')}</p>`;
const grid = (head, items) =>
  `<table><thead><tr>${head.map((h) => `<th scope="col">${h}</th>`).join('')}</tr></thead><tbody>` +
  items.map(([first, ...rest]) => `<tr><th scope="row">${first}</th>${rest.map((c) => `<td>${c}</td>`).join('')}</tr>`).join('') +
  '</tbody></table>';
const list = (tag, items) => `<${tag}>${items.map((i) => `<li>${i}</li>`).join('')}</${tag}>`;

// The abstract is the first thing a reviewer reads, so every sentence in it must rest on a line in
// docs/. The links after it are kept whole, and a line breaks only after a separator.
const abstractLinks = [
  doc('protocol', '', 'Protocol reference'),
  doc('tally', '', 'Tally'),
  doc('preview-limits', '', 'Research preview limits'),
  '<a href="https://github.com/cofund-org/roundtable">Source</a>',
].join('<span class="tp-sep" aria-hidden="true">&nbsp;·</span> ');

const body = `
<p class="pb-eyebrow">Technical profile · Research preview</p>
<h1>How RoundTable works</h1>
<section id="abstract" class="tp-abstract"><h2>Abstract</h2>
<p>RoundTable is an open protocol for coordinating a Bitcoin multisig without a coordinator server. The members’ wallets form a table on Nostr relays they choose and exchange proposals, signatures and nonces there as kind&nbsp;9389 events, each sealed twice with NIP-44, so relays store ciphertext and see the table’s posting keys, timing, one of three size classes and which posts are Tally checkpoints, not content. Each wallet runs the coordinator itself, checks every post and payment, and adds its Bitcoin signature only when its owner approves. Three profiles are supported: script multisig, MuSig2 and FROST. Tally lets MuSig2 and FROST co-signers sign in one visit, using nonces published in advance and checkpoints kept on every relay. Relays are trusted for availability. For MuSig2 and FROST, at least one relay is also trusted to keep and return each member’s newest Tally checkpoint, which nonce safety depends on when a wallet is restored from an older copy. The Electrum server is trusted for truthful, current chain data, without proof-of-work checks. Status: research preview on test networks, not independently audited. MIT licence.</p>
<p class="tp-abstract-links">${abstractLinks}</p></section>
<p class="tp-lead">RoundTable lets the co-signers of a multisig wallet send each other proposals and signatures without a coordinating server. Each wallet posts encrypted messages to a set of Nostr relays the group agreed on, and reads the other wallets’ posts from the same relays. It trusts nothing it receives until it has checked it against its own keys and its own view of the chain.</p>
<p class="tp-dated">This is the short version for wallet developers. It assumes you know PSBTs, descriptors and Schnorr multisignatures, and not much about Nostr. The detail is in ${doc('protocol', '', 'the protocol')}, ${doc('tally', '', 'Tally')} and ${doc('architecture', '', 'the architecture')}. RoundTable is a research preview for test funds and its formats will change. Checked against the code on 7 December 2026.</p>
<nav class="tp-contents" aria-label="On this page"><a href="#overview">What it does</a><a href="#profiles">Wallet types</a><a href="#keys">Keys</a><a href="#messages">Messages</a><a href="#formation">Setup</a><a href="#spending">Spending</a><a href="#tally">One-visit signing</a><a href="#recovery">Recovery</a><a href="#privacy">Privacy</a><a href="#status">Limits</a><a href="#code">Code</a><a href="#values">Numbers</a></nav>

<section id="overview"><h2>What it does</h2>
<p>Co-signers today move PSBTs around as files, QR codes or email attachments, or they rely on one vendor’s server. MuSig2 and FROST add a second problem: signers have to exchange nonces before they can sign, which normally means two rounds with a coordinator in the middle.</p>
<p>RoundTable gives a group three things:</p>
${list('ul', [
  'a setup ceremony that ends with every wallet holding the same descriptors and the same list of who may post',
  'an encrypted feed on ordinary Nostr relays that carries proposals, signatures and refusals',
  'for MuSig2 and FROST, a way for each co-signer to sign in a single visit, called Tally',
])}
<p>It holds no Bitcoin keys and makes no spending decisions. Your wallet still resolves the inputs, shows the payment to its owner and signs. RoundTable gets the right bytes to the right people and tells you who wrote them.</p>
${grid(['Party', 'Trusted for'], [
  ['Founder', 'Choosing the wallet type, quorum and relays, and handing each invitation to the right person. The founder cannot form a table alone.'],
  ['Member', 'Its own approvals. A member can read everything, withhold its own messages and decline a proposal. It cannot spend below the threshold.'],
  ['Relay', 'Being available. It stores and serves ciphertext.'],
  ['Chain backend', 'Telling the truth about the chain. The reference wallet uses an Electrum server. It checks Merkle proofs against the server’s headers but not proof of work.'],
])}
${more(protocol(2))}</section>

<section id="profiles"><h2>Wallet types</h2>
<p>The founder picks one of three when creating the table. It can’t be changed later.</p>
${grid(['Type', 'Quorum', 'On chain'], [
  ['Script multisig', 'k-of-n, with 2 to 20 members', '<code>wsh(sortedmulti(k, …))</code>, spent with k ECDSA signatures'],
  ['MuSig2', 'n-of-n, with 2 to 20 members', 'A <code>tr()</code> key path over the BIP-327 aggregate key, spent with one Schnorr signature'],
  ['FROST', '2-of-2, 2-of-3 or 3-of-5', 'A <code>tr()</code> key path over the group key, spent with one Schnorr signature. Regtest and Signet networks only, Mutinynet included.'],
])}
<p>Descriptors are never sent. Each wallet builds them from the keys in the configuration everyone approved, with <code>/0/*</code> for receiving and <code>/1/*</code> for change. For MuSig2 the aggregate key becomes a synthetic xpub as in BIP-328. FROST has no standard for that yet, so the chain code is a tagged hash of the group key, a rule specific to RoundTable.</p>
${more(protocol(4))}</section>

<section id="keys"><h2>Keys</h2>
<p>There are two families of keys and they never mix. Bitcoin keys sign transactions. Every other key only says who wrote or delivered a message, and none of them can move funds.</p>
${grid(['Key', 'Held by', 'What it is for'], [
  ['Bitcoin key', 'Each member', 'Signs spends. An HD account key for script multisig and MuSig2, a FROST share for FROST.'],
  ['Coordination key', 'Each member', 'The member’s identity at the table. Signs its messages, its setup approval and its refusals.'],
  ['Publisher key', 'Each member', 'Signs the Nostr events the member posts. Derived from the coordination key and listed in the roster, so wallets know whose posts to fetch.'],
  ['Table root', 'All members', '32 random bytes from the founder. Encrypts the table’s feed.'],
  ['Invitation secret', 'The founder and one invitee', 'Lets its holder claim one seat. Treat it like a password.'],
])}
<p>The reference wallet derives the coordination key and the Bitcoin account key from the same 12 recovery words, on separate paths. The table root never rotates, so there is no way yet to remove a member or to get secrecy back after the root leaks.</p>
${more(protocol(5))}</section>

<section id="messages"><h2>Messages</h2>
<p>If you haven’t used Nostr: an event is a small signed JSON object with an author key, a kind number, tags and content. Relays store events and return the ones that match a filter, such as “kind 9389 from these authors”. That is all RoundTable asks of a relay.</p>
<p>Every RoundTable message is three objects, one inside the next.</p>
<div class="tp-envelope"><strong>Outer event · kind 9389</strong><span>Signed by the publisher key of whoever posted it</span><div><strong>NIP-44 encryption</strong><div><strong>Seal · kind 20013</strong><span>Signed by the coordination key of whoever wrote it</span><div><strong>NIP-44 encryption</strong><div><strong>Rumor · kind 78, unsigned</strong><span>Names the wallet it belongs to and carries the padded payload</span></div></div></div></div></div>
<p>The outer signature says who delivered a message and the seal says who wrote it. They are separate on purpose. Bob can repost a message of Alice’s that he still holds, under his own publisher key, and everyone else can still verify that Alice wrote it. Members do this routinely for proposals that are still open, so a pending proposal survives a relay that drops events. Wallets recognize a repeated message by the seal’s id.</p>
<p>Payloads are zero-padded to one of three sizes before encryption, so a relay can’t tell a proposal from a refusal by its length. Both encryption layers use the same key, derived from the table root, so the inner layer hides nothing from anyone who holds that key. An event counts as sent only when every relay on the table’s list has accepted it, and the wallet keeps the exact bytes for resending.</p>
<p>A relay has to store kind 9389 as a regular event and answer NIP-01 filters by author, id and time. Tally also needs filtering on a <code>c</code> tag. A wallet answers NIP-42 authentication if the relay asks for it.</p>
${more(protocol(6))}</section>

<section id="formation"><h2>Setting up a table</h2>
<p>Setup has to end with every wallet agreeing on the same keys, threshold, network and relays, and it has to work when people join hours apart. It needs every seat, whatever the spending threshold will be.</p>
${list('ol', [
  'The founder chooses the wallet type, quorum, network and relays, and signs them as the <em>intent</em>. For each other seat the founder creates an invitation and hands it over out of band, as a file or a QR code.',
  'Each wallet posts a <em>claim</em>, which ties its seat to its coordination and publisher keys, and an <em>offer</em> with its account xpub, key origin, size limits and the output types it is willing to pay to.',
  'Once every offer is in, each wallet runs the same deterministic selection over them. The founder posts the result as the <em>candidate</em>, with the table root encrypted to each seat.',
  'Each wallet checks that the candidate matches what it computed itself and that it derives the same scripts. Its owner approves, and the wallet posts a signed <em>approval</em>.',
  'A wallet that holds the candidate and every seat’s approval has a complete agreement. It derives the descriptors and moves to the table’s feed.',
])}
<p>A few things that may surprise you:</p>
${list('ul', [
  'There is no cutover moment. Each wallet finishes when its own evidence is complete, so one can be ready before another.',
  'A seat decides once. It approves one configuration or rejects the setup, and the choice is written to disk before the message leaves the device.',
  'An invitation is a bearer secret. Whoever holds it can claim that seat, or reject the setup in its name. The founder created every invitation, so the founder can too.',
  'This is not BIP-129. The messages are canonical CBOR signed with BIP-340.',
])}
<p>FROST keeps the claims and replaces the rest with a ChillDKG key generation, run over the same feed. Nobody plays coordinator: each wallet does the coordinator’s public computations itself. Before a FROST wallet activates, it checks that its own stored recovery data restores its share. Nobody is asked to save a file first.</p>
${more(protocol(7), protocol(7.4, 'FROST setup'))}</section>

<section id="spending"><h2>Spending</h2>
<p>A proposal is one unsigned transaction, identified by its txid. Change an output or the fee and it is a different proposal. Proposals don’t expire.</p>
<p>For script multisig the flow will look familiar: a PSBT goes around the table collecting partial signatures until every input has enough. What differs is how little a wallet takes on trust.</p>
${list('ul', [
  'It looks up each input in its own wallet and ignores the previous-output data in a peer’s PSBT. If it can’t resolve an input yet, it waits for its next sync.',
  'It verifies every incoming signature against the script and amount it derived itself, and keeps only the signatures.',
  'It works out the recipient, change and fee locally. That review is what its owner approves.',
  'It checks the chain again right before signing. The inputs must still be unspent.',
])}
<p>Receiving something never counts as approving it. A wallet has approved a transaction only when its owner did, and it writes that decision to its journal before the signer runs. It also records a broadcast attempt before sending, so after a crash it knows the transaction may already be out.</p>
<p>Each proposal comes with an <em>origin stamp</em>: a member’s signature tying that txid to this table and its configuration. A wallet won’t start tracking a transaction it hears about from a peer without one.</p>
<p>A member can decline a proposal it hasn’t signed. A decline is signed and permanent. Once enough members have declined that the threshold can no longer be reached, which is n − k + 1 of them, the proposal is closed. That is the only way a proposal ends without being mined.</p>
<p>Two open proposals may spend the same coins. Nothing locks inputs. Each approval covers exactly one txid, and if a competing proposal shows up while a review is open, the owner has to look again before approving.</p>
<p>Any member holding a fully signed transaction can broadcast it. The wallet treats it as settled at 6 confirmations and doesn’t reopen it after that, even on a reorg.</p>
${more(protocol(8), protocol(8.5, 'Checks before approving'))}</section>

<section id="tally"><h2>One-visit signing for MuSig2 and FROST</h2>
<p>With MuSig2 or FROST, signers normally swap nonces first and partial signatures second. Either everyone is online together or each signer visits twice. RoundTable wants a co-signer to open the wallet once, review the payment, sign and leave.</p>
<p>So nonces are published ahead of time. Each member posts batches of public nonces, called windows, for each other member to use when proposing. A proposer picks nonces for its co-signers from those windows, signs its own share with fresh nonces, and posts the whole plan as a <em>manifest</em>. Each co-signer then needs one visit.</p>
<p>The risk is the one you would expect. The secret half of a published nonce is derived from the member’s key and a stored per-table secret, so the same inputs give the same nonce again. A wallet restored from last week’s backup would use a nonce a second time and leak its key. Local state can’t be the only record of what has been used.</p>
<p>Tally keeps that record on the relays. Each member maintains a signed, cumulative <em>checkpoint</em> there that lists which of its nonce positions are gone. Before a co-signer signs, it:</p>
${list('ol', [
  'fetches its newest checkpoint from every relay',
  'posts a new checkpoint marking the positions it is about to use',
  'reads that checkpoint back from every relay',
  'signs',
])}
<p>A restored wallet starts with the same fetch and learns what was already used. A nonce can be wasted this way. Under the assumptions below, it isn’t used twice.</p>
<p>What this costs:</p>
${list('ul', [
  'Every relay on the table’s list has to answer. One unreachable relay blocks MuSig2 and FROST signing until it is back.',
  'An attempt that is interrupted after it has reserved its nonces can’t be resumed. Those nonces are gone and that member is out of that signing session. A FROST manifest usually names more than one signer group, so in a 2-of-3 or 3-of-5 table other co-signers may still finish. In MuSig2, and in 2-of-2 FROST, someone has to start a new session.',
  'The whole attempt, for every input, has to fit in one 30-second exchange with the relays.',
  'It assumes one running copy of each member, and at least one relay that keeps the newest checkpoint. The wallet can check neither. Two live copies of the same member can both sign with the same nonce.',
])}
${more(doc('tally', '', 'Tally'), doc('tally', 'assumptions', 'Assumptions'), doc('tally', 'safety-argument', 'Safety argument'))}</section>

<section id="recovery"><h2>Recovery</h2>
<p>Restoring a seat takes two things: 12 recovery words and a table recovery file. The wallet never asks for a backup during setup. Both can be shown or saved at any time from the Members page, and restoring needs both. The words give back the keys. The file gives back what the group agreed on: the roster, the relays and the table root, none of which the words can reproduce.</p>
<p>For script multisig and MuSig2 the file is the signed agreement, encrypted with a key derived from the words. For FROST it is the public key generation transcript, unencrypted, and the same file restores any seat with that seat’s own words.</p>
<p>A restored wallet starts empty and catches up from the relays like any wallet that has been offline. It gets back whatever the relays or the other members still hold. Signatures it made before the restore show up as evidence that its key signed, and are not treated as approvals.</p>
${more(protocol(9), doc('preview-limits', 'backup-and-restore', 'Backup and restore limits'))}</section>

<section id="privacy"><h2>What relays and members can see</h2>
<p>A relay sees which publisher keys post, when, and how large each message is, in three sizes. It also sees the filter a wallet subscribes with. That filter lists every member’s publisher key, so a relay can tell which keys belong to one table.</p>
<p>A relay can’t read anything, can’t see coordination keys, and can’t forge a message that a wallet would accept. It can drop, delay or replay messages, and a wallet never assumes a relay’s history is complete.</p>
<p>Every member can read everything on the table’s feed.</p>
${more(protocol(2, 'What a relay sees and can do'))}</section>

<section id="status"><h2>Limits of the preview</h2>
${list('ul', [
  'The reference wallet runs in a browser and keeps recovery words and table secrets unencrypted in the site’s storage. There is no hardware wallet support.',
  'Backing up is voluntary. A seat that was never backed up is lost if the browser’s storage is cleared.',
  'Members can’t be added, removed or replaced, and keys don’t rotate.',
  'What every relay and every member has lost is gone.',
  'MuSig2 and FROST are marked experimental in the code. Every build of the coordinator includes them.',
])}
${more(doc('preview-limits', '', 'Preview limits'))}</section>

<section id="code"><h2>Where to start in the code</h2>
<p>Two Rust crates hold the protocol. <code>crates/roundtable-core</code> has the setup messages, the Tally values, limits and public signature verification. It does no I/O and never touches a secret key, which makes it the place to read if you want to check a setup message or a signature yourself. <code>crates/roundtable</code> is the coordinator: the event envelope, setup, the member state machine, relay transport and the SQLite store.</p>
<p>The coordinator never holds Bitcoin keys. It asks the embedding wallet to sign, through a callback for script multisig and through the traits in <code>crates/roundtable/src/wallet_signer.rs</code> for MuSig2 and FROST. An integrating wallet also supplies its view of its coins and the chain, storage, and for Tally a nonce-use marker kept outside the table’s own data. The browser wallet under <code>web/</code> is the worked example, built on BDK.</p>
<p>Test vectors for the setup messages, a complete FROST agreement for each quorum and the official NIP-44 vectors are in the two crates’ <code>tests/fixtures/</code> folders.</p>
${more(doc('architecture', '', 'Architecture'), protocol(11, 'Test vectors'))}</section>

<section id="values"><h2>Numbers</h2>
${grid(['Item', 'Value'], [
  ['Event kinds', '9389 outer event, 20013 seal, 78 rumor'],
  ['Padded payload sizes', '5,007, 10,383 or 21,135 bytes'],
  ['Largest event', '65,536 bytes'],
  ['Relays per list', '1 to 8'],
  ['Members', '2 to 20, and at most 5 for FROST'],
  ['Accepted timestamps', 'From 2 hours before the table was created to 30 minutes ahead of the receiver’s clock'],
  ['Chain data used for an approval', 'Read again for each approval. The reference wallet treats a read as fresh for up to 30 seconds.'],
  ['Settlement', '6 confirmations'],
  ['MuSig2 or FROST transaction', 'Up to 32 inputs and 32 outputs, with a PSBT of at most 16,384 bytes'],
  ['Nonce window', '1 to 32 nonce pairs, usable for about four days at ten-minute blocks'],
  ['Tally relay exchange', '30 seconds'],
])}
${more(protocol(10, 'All protocol values'), doc('tally', 'current-values', 'All Tally values'))}</section>`;

/** The technical profile page. */
export function renderTechnicalProfile() {
  return page({
    title: 'Technical profile',
    eyebrow: 'Technical profile',
    current: 'technical',
    body,
    note: 'Research preview · checked against the code on 7 December 2026',
    stylesheets: ['./technical.css'],
    mainClass: 'doc-reading tp-reading',
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  writeFileSync(new URL('../dist/protocol/technical.html', import.meta.url), renderTechnicalProfile());
  console.log('Built the technical profile.');
}
