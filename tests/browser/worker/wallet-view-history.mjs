import assert from 'node:assert/strict';
import test from 'node:test';
import { walletViewHistory } from '../../../web/page/src/wasmJsMain/resources/wallet-view-history.js';

function fixture(){
  const slots = [{ roundtableProposal: 'bookmark' }]; let at = 0, seq = 0;
  const commands = [];
  const history = {
    get state() { return slots[at]; },
    replaceState(value) { slots[at] = value; },
    pushState(value) { slots.splice(++at, slots.length, value); },
    go(delta) { assert.ok(slots[at + delta]); at += delta; },
  };
  const router = walletViewHistory(history, () => 'entry' + ++seq);
  const observe = (route, owner = 'table-a') => router.observe(owner, route, (direction, step) => commands.push([direction, step]));
  return { slots, history, router, observe, commands };
}

test('Members and Wallet Back keep the proposal history entry', () => {
  const f = fixture(); f.observe(''); f.observe('members');
  assert.equal(f.slots.length, 2);
  assert.equal(f.history.state.roundtableProposal, 'bookmark');
  f.history.go(-1); assert.equal(f.router.traverse(), true);
  assert.deepEqual(f.commands, [['back','members']]); f.observe('');
  f.history.go(1); f.router.traverse(); f.observe('members');
  assert.deepEqual(f.commands.at(-1), ['open','members']);
  f.observe(''); // explicit Wallet back link
  assert.equal(f.router.traverse(), true);
  assert.deepEqual(f.commands, [['back','members'],['open','members']]);
  assert.equal(f.history.state.roundtableProposal, 'bookmark');
});

test('Back dismisses one chooser level and Forward restores navigation only', () => {
  const f = fixture(); f.observe(''); f.observe('switch'); f.observe('switch/space'); f.observe('switch/space/unload:old:3');
  assert.ok(!JSON.stringify(f.slots).includes('old'));
  f.history.go(-1); f.router.traverse(); f.observe('switch/space');
  assert.deepEqual(f.commands, [['back','unload:old:3']]);
  f.history.go(1); f.router.traverse(); f.observe('switch/space/unload:old:3');
  assert.deepEqual(f.commands.at(-1), ['open','unload:old:3']);
  f.observe('', 'table-b');
  f.router.traverse(); // host replaced the consumed unload branch
  assert.equal(f.commands.length, 2);
  assert.equal(f.history.state.roundtableProposal, 'bookmark');
});

test('starting, backing out and reopening a form do not create duplicate history entries', () => {
  const f = fixture(); f.observe(''); f.observe('add'); f.observe('add/join');
  f.history.go(-1); f.router.traverse(); f.observe('add');
  assert.equal(f.slots.length,3); assert.deepEqual(f.commands,[['back','join']]);
  f.history.go(1); f.router.traverse(); f.observe('add/join');
  assert.deepEqual(f.commands.at(-1), ['open','join']);
});


test('freeing a slot replaces the capacity branch with Add', () => {
  const f = fixture(); f.observe(''); f.observe('space'); f.observe('space/unload:old:0');
  f.observe('add'); assert.equal(f.router.traverse(), true);
  assert.equal(f.slots.length, 2);
  f.history.go(-1); f.router.traverse(); f.observe('');
  assert.deepEqual(f.commands, [['back', 'add']]);
  f.history.go(1); f.router.traverse(); f.observe('add');
  assert.deepEqual(f.commands.at(-1), ['open', 'add']);
});

test('Back reaches the wallet before the previous website; two Forward presses restore Send after a cold boot', () => {
  const storage = new Map();
  const cache = {getItem:k=>storage.get(k), setItem:(k,v)=>storage.set(k,v)};
  const slots=[{external:true},{}]; let pos=1,seq=0;
  const history={get state(){return slots[pos]},replaceState(s){slots[pos]=s},pushState(s){slots.splice(++pos,Infinity,s)},go(d){pos+=d}};
  const make=()=>walletViewHistory(history,()=>String(++seq),cache,'regtest');
  let r=make(),commands=[];
  const observe=route=>r.update('seat:4',route,false,(d,s)=>{commands.push([d,s]);return true;});
  observe('');observe('send');assert.equal(pos,2);
  history.go(-1);r.traverse();observe('');assert.equal(pos,1);
  history.go(-1);assert.deepEqual(history.state,{external:true});
  history.go(1);r=make();observe('');
  history.go(1);r.traverse();assert.deepEqual(commands.at(-1),['open','send']);observe('send');
  r=make();observe('');assert.deepEqual(commands.at(-1),['open','send']);observe('send');
  assert.equal(slots.length,3);assert.deepEqual(Object.keys(slots[2]),['roundtableWalletView']);
});

test('table choice consumes the picker, and a stale seat is refused by the resolver', () => {
  const f=fixture();f.observe('','table-a:0');f.observe('switch','table-a:0');
  f.router.selecting('table-b');f.observe('','table-b:2');f.router.traverse();
  assert.equal(f.slots.length,2);
  f.history.go(-1);f.router.traverse();assert.deepEqual(f.commands.at(-1),['select','table-a:0']);
  f.observe('','table-a:0');
  const seen=[];
  f.router.update('table-a:0','',false,(d,s)=>{seen.push([d,s]);return false});
  f.history.go(1);f.router.traverse();assert.deepEqual(seen,[['select','table-b:2']]);assert.equal(f.router.pending,false);
});

test('private draft veto returns to its accepted entry and does not discard', () => {
  const f=fixture(),r=f.router,dispatch=(d,s)=>{f.commands.push([d,s]);return true};
  const update=(p,blocked)=>r.update('seat:1',p,blocked,dispatch);
  update('',false);update('review:example',false);
  const accepted=f.history.state.roundtableWalletView;
  f.history.go(-1);r.traverse();update('review:example',true);r.traverse();
  assert.equal(f.history.state.roundtableWalletView,accepted);
  update('review:example',false);assert.deepEqual(f.commands,[['back','review:example']]);
  f.history.go(-1);r.traverse();update('review:example',true);r.traverse();
  update('',false);r.traverse();assert.notEqual(f.history.state.roundtableWalletView,accepted);
});

test('unavailable local layer or obsolete token normalizes in place without a new effect', () => {
  const f=fixture();f.observe('start');f.observe('start/layer:wallet-type');
  f.history.go(-1);f.router.traverse();f.observe('start');
  f.router.update('table-a','start',false,()=>false);
  f.history.go(1);f.router.traverse();assert.equal(f.router.pending,false);
  assert.equal(f.slots.length,3);
});

test('successful guarded departure returns to the requested Send entry', () => {
  const f = fixture(), r = f.router;
  const update = (route, blocked=false) => r.update('seat:0',route,blocked,()=>true);
  update('');update('send');update('review:example');
  f.history.go(-1);r.traverse();update('review:example',true);r.traverse();
  r.resolveLeave(true);update('');r.traverse();update('send');
  assert.equal(r.pending,false);
  assert.ok(r.entryFor('seat:0','send'));
});

test('return positions belong to an entry and malformed offsets cannot replace them', () => {
  const f=fixture(), r=f.router; f.observe('');
  const id=r.entryFor('table-a','');
  r.saveScroll(id,'3:21:0:');r.saveScroll(id,'private input');f.observe('members');
  assert.equal(r.readScroll(id),'3:21:0:');
  assert.notEqual(r.entryFor('table-a','members'),id);
});

test('a delayed accepted discard consumes the original Back exactly once', () => {
  const f=fixture(), r=f.router;
  const update=(route,blocked=false)=>r.update('seat:1',route,blocked,()=>true);
  update('');update('send');update('review:example');
  f.history.go(-1);r.traverse();update('review:example',true);r.traverse();
  r.resolveLeave(true);update('review:example');update('');r.traverse();update('send');
  assert.ok(r.entryFor('seat:1','send'));
  assert.equal(f.slots.length,3);
});

test('legacy proposal without a known parent cannot send Back to another site on app close', () => {
  const slots=[{external:true},{roundtableProposal:'a'.repeat(64)}]; let pos=1;
  const h={get state(){return slots[pos]},replaceState(s){slots[pos]=s},pushState(s){slots.splice(++pos,Infinity,s)},go(){assert.fail('unknown predecessor')}};
  const r=walletViewHistory(h,()=>String(pos));
  r.observe('seat:0','',()=>true);r.observe('seat:0','review:'+'a'.repeat(64)+':0',()=>true);
  r.observe('seat:0','',()=>true);assert.equal(slots.length,2);assert.ok(r.entryFor('seat:0',''));
});

test('cross-table payment shortcut keeps its source and coalesces the owner handoff', () => {
  const f = fixture(), r = f.router;
  f.observe('', 'a:1'); f.observe('switch', 'a:1'); f.observe('switch/attention:b','a:1');
  r.followPayment('b');
  f.observe('', 'a:1'); f.observe('', 'b:3'); f.observe('review:token:2', 'b:3');
  assert.equal(f.slots.length,4);
  f.history.go(-1);r.traverse();assert.deepEqual(f.commands.at(-1),['select','a:1']);
  f.observe('','a:1');assert.deepEqual(f.commands.at(-1),['open','switch']);
  f.observe('switch','a:1');assert.deepEqual(f.commands.at(-1),['open','attention:b']);
  f.observe('switch/attention:b','a:1');assert.equal(r.pending,false);
});
