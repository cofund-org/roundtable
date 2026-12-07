import test from 'node:test';
import assert from 'node:assert/strict';
import {createWheelIntent} from '../dist/wheel-intent.js';

test('a fresh desktop flick is accepted before the previous transition finishes', () => {
  const push = createWheelIntent();
  assert.equal(push(40, 0), 1);
  assert.equal(push(40, 200), 1);
  assert.equal(push(-40, 400), -1);
  assert.equal(push(40, 500), 1);
});

test('a continuous momentum tail never advances another section', () => {
  const push = createWheelIntent();
  assert.equal(push(95, 0), 1);
  for (let i = 1; i <= 100; i++) assert.equal(push(Math.max(.5, 80 * Math.exp(-i / 15)), i * 20), 0);
  assert.equal(push(42, 2300), 1);
});

test('upward flick rearms immediately even while downward momentum is arriving', () => {
  const push = createWheelIntent();
  assert.equal(push(40, 200), 1);
  for (let t = 220; t <= 1000; t += 20) assert.equal(push(3, t), 0);
  assert.equal(push(-80, 1020), -1);
  assert.equal(push(80, 1120), 1);
});

test('a renewed same-direction impulse is distinct from a decaying tail', () => {
  const push = createWheelIntent();
  assert.equal(push(80, 0), 1);
  for (const [delta, time] of [[50,20],[30,40],[15,60],[6,80],[2,100],[2,140],[4,160],[9,180]]) assert.equal(push(delta,time),0);
  assert.equal(push(18,200),0);
  assert.equal(push(36,220),1);
  for (let i = 1; i <= 50; i++) assert.equal(push(Math.max(.5,30*Math.exp(-i/9)),220+i*20),0);
});

test('small direction noise and uneven tail samples cannot create extra section changes', () => {
  const push = createWheelIntent();
  assert.equal(push(80,0),1);
  for (const [delta,time] of [[40,20],[18,40],[20,60],[16,80],[19,100],[12,120],[14,140],[7,160],[9,180],[3,200],[4,220]]) assert.equal(push(delta,time),0);
  assert.equal(push(-1,240),0);
  assert.equal(push(1,260),0);
  assert.equal(push(-2,280),0);
  assert.equal(push(NaN,300),0);
  for (let t = 320; t <= 1600; t += 20) assert.equal(push(2,t),0);
});

test('one late spike is not enough to turn momentum into another flick', () => {
  const push=createWheelIntent();
  assert.equal(push(80,0),1);
  for(let t=20;t<=260;t+=20)assert.equal(push(2,t),0);
  assert.equal(push(70,280),0);
  assert.equal(push(2,300),0);
  for(let t=320;t<=1200;t+=20)assert.equal(push(1,t),0);
});

test('subpixel tail events count as activity rather than creating a false quiet gap', () => {
  const push=createWheelIntent();
  assert.equal(push(80,0),1);
  for(let t=20;t<=1000;t+=20)assert.equal(push(.1,t),0);
  assert.equal(push(70,1020),0);
});
