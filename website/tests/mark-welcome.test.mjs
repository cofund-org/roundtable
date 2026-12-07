import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import vm from 'node:vm';
import { asciiLogo } from '../dist/mark-generator.js';
import { MARK } from '../dist/mark-flat.js';

// Run the supplied design independently of the website implementation.
// The handoff has one stray, invalid top-level declaration; the original
// generator already defines those same variables inside its function.
const referenceSource = fs.readFileSync(new URL('../references/mark-generator.reference.js', import.meta.url), 'utf8')
  .replace(/^const LOOP = 156, SPACING = R \* 2 \+ dOut \* 2 \+ 2;\n/m, '');
const reference = { module:{ exports:{} } };
vm.runInNewContext(referenceSource, reference);

test('welcome animation matches every design frame across two complete cycles', () => {
  assert.equal(MARK.frameMilliseconds, 70);
  for (let frame = 0; frame < 312; frame++) {
    const expected = JSON.parse(JSON.stringify(reference.module.exports.asciiLogo(frame)));
    assert.deepEqual(asciiLogo(frame), expected, `design frame ${frame}`);
  }
});

test('welcome phases retain their timing and continuous orbit/text across cycles', () => {
  const boundaries = [[0,'IDLE'],[18,'PROPOSAL'],[34,'RELAY'],[42,'SHARED'],
    [58,'SIGNING'],[94,'THRESHOLD'],[102,'COMPLETE'],[114,'BROADCAST'],
    [120,'BROADCAST'],[135,'IDLE'],[156,'IDLE'],[174,'PROPOSAL']];
  for (const [frame, state] of boundaries) assert.equal(asciiLogo(frame).status, state);
  assert.notDeepEqual(asciiLogo(156).dotRows, asciiLogo(0).dotRows);
  assert.equal(asciiLogo(119).flash, -1);
  assert.equal(asciiLogo(120).flash, 0);
  assert.equal(asciiLogo(135).flash, -1);
});
