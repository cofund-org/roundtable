import test from 'node:test';
import assert from 'node:assert/strict';
import { createInbox } from '../../../web/page/src/wasmJsMain/resources/wallet-bootstrap.js';
import { returningWallet } from '../../../web/page/src/wasmJsMain/resources/wallet-preview.js';

test('renderer attachment preserves effects and the View/Applied sequence across coalesced snapshots', () => {
  const inbox = createInbox(), received = [];
  for (const [kind, message] of [
    ['Tables', 'opening'], ['Tables', 'wallet'], ['navigation', 'view'], ['Tables', 'checking'],
    ['CopyText', 'copy'], ['Tables', 'review'], ['Applied', 'applied'], ['WalletState', 'ready'],
  ]) inbox.push(kind, [message]);
  inbox.attach(m => received.push(m));
  inbox.push('Tables', ['live']);
  assert.deepEqual(received, ['wallet', 'view', 'checking', 'copy', 'review', 'applied', 'ready', 'live']);
});

function published() {
  const motion = {id: 'proposal', incarnation: 3, status: {phase: 'REVIEW_REQUIRED'}, paymentDetailsAvailable: true};
  const snapshot = {type: 'RoundtableSnapshot.Wallet', identity: {walletId: 'wallet'}, confirmedBalanceSats: 6000,
    pendingBalanceSats: 300, transactions: [], motions: [motion], proposalOverview: {}};
  const state = new Map(['RestoreDraft', 'RecoveryKit', 'SettingsSeed', 'InvitationScanner', 'InvitationQr',
    'DeveloperLog'].map(key => [key, {value: null}]));
  state.set('Tables', {snapshot, workspace: {selectedTableId: 'table', tables: [{id: 'table', snapshot: structuredClone(snapshot)}]}});
  state.set('Opening', {opened: true});
  state.set('Routes', {welcome: false});
  state.set('WalletState', {value: {walletId: 'wallet'}});
  return state;
}

test('a wallet can be shown only after the host selected it and resolved overlays', () => {
  assert.equal(returningWallet(published()).balance, 6300);
  for (const change of [
    state => state.delete('RecoveryKit'),
    state => state.set('RecoveryKit', {value: {tableId: 'table'}}),
    state => state.get('Tables').workspace.tables[0].snapshot.confirmedBalanceSats++,
    state => { state.get('Tables').workspace.showTables = true; },
    state => { state.get('WalletState').value.walletId = 'other'; },
    state => { state.get('WalletState').value.page = 'SEND'; },
  ]) {
    const state = published(); change(state);
    assert.equal(returningWallet(state), null);
  }
});

test('verified review may omit the default detail incarnation and must match the clicked proposal', () => {
  const state = published(), tables = state.get('Tables'), s = tables.snapshot;
  const clicked = {table: 'table', wallet: 'wallet', id: 'proposal', incarnation: 3};
  state.set('WalletState', {value: {walletId: 'wallet', page: 'REVIEW', reviewId: 'proposal'}});
  s.selectedMotion = {summary: s.motions[0], review: {}};
  tables.workspace.tables[0].snapshot = structuredClone(s);
  assert.equal(returningWallet(state, clicked).detail.id, 'proposal');
  assert.equal(returningWallet(state, {...clicked, incarnation: 4}), null);
  assert.equal(returningWallet(state, {...clicked, table: 'other'}), null);
  state.get('WalletState').value.reviewLoading = true;
  assert.equal(returningWallet(state, clicked).detail, null);
});
