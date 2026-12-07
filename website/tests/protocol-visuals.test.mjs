import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {renderVisual,visualMetrics} from '../dist/protocol/visuals.js';
const chapters=JSON.parse(fs.readFileSync(new URL('../dist/protocol/chapters.json',import.meta.url)));
test('per-input completion is never a sum of signatures across a transaction',()=>{
 const scene={visual:{kind:'matrix',signatures:[[1,1,1],[0,0,0]]},members:[]};
 assert.equal(visualMetrics(scene,'A').at(-1).value,'Incomplete');
 scene.visual.signatures=[[1,1,0],[0,1,1]];
 assert.equal(visualMetrics(scene,'A').at(-1).value,'Threshold complete');
});
test('selecting a wallet changes the displayed evidence without changing another wallet',()=>{
 const s=chapters.find(c=>c.id==='signatures').steps.find(s=>s.id==='bob-contributes'),before=structuredClone(s);
 assert.equal(visualMetrics(s,'A')[0].value,'1 of 2 signatures');
 assert.equal(visualMetrics(s,'B')[0].value,'2 of 2 signatures');
 assert.equal(visualMetrics(s,'C')[0].value,'0 of 2 signatures');
 assert.match(renderVisual(s,'A'),/ALICE · VERIFIED SIGNATURES/);
 assert.deepEqual(s,before);
});
test('a nonsigning complete holder has no invented own signature cells',()=>{
 const s=chapters.find(c=>c.id==='signatures').steps.find(s=>s.id==='carol-complete-holder');
 assert.ok(s.visual.signaturesByMember.C.every(row=>row[2]===0));
 assert.equal(visualMetrics(s,'C').at(-1).value,'Threshold complete');
 assert.equal(visualMetrics(s,'A').at(-1).value,'Incomplete');
});
test('local chain projections do not give Alice Carol’s observations',()=>{
 const s=chapters.find(c=>c.id==='broadcast').steps.find(s=>s.id==='six-confirmations');
 assert.equal(s.visual.phaseByMember.A,-1);assert.equal(s.visual.phaseByMember.C,4);
 assert.match(visualMetrics(s,'A')[1].value,/awaiting|contribution|pending|incomplete|not received/i);
 assert.match(visualMetrics(s,'C')[1].value,/settle|six|6/i);
});
test('every authored scene renders in both layouts with stable source and participant identities',()=>{
 const ids=new Set(),kinds=new Set(['network','matrix','transaction','chain','deadline','conflict','recovery','envelope','journal','profile']);
 assert.equal(chapters.length,12);
 for(const c of chapters){assert.ok(!ids.has(c.id));ids.add(c.id);assert.ok(c.sourceSections.every(n=>Number.isInteger(n)&&n>=1&&n<=13));
  for(const s of [...c.steps,...c.experiments]){assert.deepEqual(s.members.map(m=>m.id),['A','B','C']);assert.ok(kinds.has(s.visual.kind));
   for(const selected of ['A','B','C']){const html=renderVisual(s,selected);assert.ok(html.includes('<svg'));assert.ok(html.includes('pb-compact'));assert.doesNotMatch(html,/NaN|undefined|<script/);}
  }
 }
});
