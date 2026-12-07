import test from 'node:test';
import assert from 'node:assert/strict';
import { createTileSelection, tileAtPoint, tileKey } from '../dist/mark-tiles.js';
import { MOSAIC, createGlassTiles } from '../dist/mark-flat.js';

const tiles = createGlassTiles();
const tile = tiles.find(tile => tile.row === 0 && tile.col === 0);

test('tiles start blurred, toggle independently, and restore only saved valid selections', () => {
  const values = new Map();
  const storage = { getItem:key => values.get(key), setItem:(key,value) => values.set(key,value) };
  const selection = createTileSelection(tiles, storage, 'tiles');
  assert.equal(selection.revealed.size, 0);
  selection.toggle(tile);
  assert.deepEqual([...selection.revealed], [tileKey(tile)]);
  const restored = createTileSelection(tiles, storage, 'tiles');
  assert.equal(restored.revealed.has(tileKey(tile)), true);
  restored.toggle(tile);
  assert.equal(createTileSelection(tiles, storage, 'tiles').revealed.size, 0);
  storage.setItem('tiles', JSON.stringify(['0,0','0,0','999,999',null,{}]));
  assert.deepEqual([...createTileSelection(tiles, storage, 'tiles').revealed], ['0,0']);
});

test('unavailable or malformed storage does not break tile toggles', () => {
  const blocked = { getItem(){throw new Error('blocked');}, setItem(){throw new Error('blocked');} };
  const selection = createTileSelection(tiles, blocked, 'tiles');
  assert.equal(selection.revealed.size, 0);
  assert.equal(selection.toggle(tile), true);
  assert.equal(selection.revealed.has(tileKey(tile)), true);
  const malformed = { getItem:() => '{', setItem(){} };
  assert.equal(createTileSelection(tiles, malformed, 'tiles').revealed.size, 0);
});

test('tile hit targets follow rounded pane interiors, including padded outer tiles', () => {
  const side = MOSAIC.step - MOSAIC.gap;
  for (const pane of tiles) {
    assert.equal(tileAtPoint(tiles, MOSAIC, pane.x + side / 2, pane.y + side / 2), pane);
    assert.equal(tileAtPoint(tiles, MOSAIC, pane.x + side + MOSAIC.gap / 2, pane.y + side / 2), null);
    assert.equal(tileAtPoint(tiles, MOSAIC, pane.x + .01, pane.y + .01), null);
  }
  assert.equal(tileAtPoint(tiles, MOSAIC, NaN, 0), null);
});
