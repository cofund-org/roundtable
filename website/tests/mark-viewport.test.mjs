import test from 'node:test';
import assert from 'node:assert/strict';
import { MARK, MARK_VIEWPORT, MOSAIC, GLASS, GLYPHS, createGlassTiles } from '../dist/mark-flat.js';
import { createMarkBatch } from '../dist/mark-gpu.js';
import { asciiLogo } from '../dist/mark-generator.js';

test('all animated glyphs and complete outer glass panes fit the drawing viewport', () => {
  const tiles = createGlassTiles();
  const batch = createMarkBatch({ mark:MARK, glyphs:GLYPHS, glassTiles:tiles, glassPadding:GLASS.padding, mosaic:MOSAIC });
  const { left, top, width, height } = MARK_VIEWPORT;
  // The reported cutoff was a real pane extending left of the glyph grid.
  assert.ok(tiles.some(tile => tile.x < 0 && tile.x + MOSAIC.step - MOSAIC.gap > 0));
  assert.ok(left < 0);
  for (let frame = 0; frame < 312; frame++) {
    const length = batch.build(asciiLogo(frame), true);
    for (let offset = 0; offset < length; offset += batch.stride) {
      const x = batch.data[offset], y = batch.data[offset + 1];
      assert.ok(x >= left && x <= left + width && y >= top && y <= top + height,
        `frame ${frame}: vertex (${x}, ${y}) would be clipped`);
    }
  }
});
