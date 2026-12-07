/* Rebuild with:
 * NODE_PATH="$CODEX_PRIMARY_RUNTIME_NODE_MODULES" "$CODEX_PRIMARY_RUNTIME_NODE" build-glass-sprites.cjs
 * Glass material only: transparent 135×135 logical-pixel sprites at 2×.
 * Material source pane: [6,6,123,123], radius 18. The smaller runtime tiles
 * draw this immutable sprite at one-third size, including its transparent padding.
 */
const { createCanvas } = require('@napi-rs/canvas');
const { writeFileSync } = require('node:fs');
const { join } = require('node:path');

const SCALE = 2;
const SIDE = 135;
const PANE = { x:6, y:6, w:123, h:123, r:18 };

function roundRect(ctx, x, y, w, h, r) {
  ctx.beginPath();
  ctx.moveTo(x + r, y);
  ctx.lineTo(x + w - r, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + r);
  ctx.lineTo(x + w, y + h - r);
  ctx.quadraticCurveTo(x + w, y + h, x + w - r, y + h);
  ctx.lineTo(x + r, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - r);
  ctx.lineTo(x, y + r);
  ctx.quadraticCurveTo(x, y, x + r, y);
  ctx.closePath();
}

function pane(ctx, inset=0) {
  roundRect(ctx, PANE.x + inset, PANE.y + inset,
    PANE.w - inset * 2, PANE.h - inset * 2, PANE.r - inset);
}

function paint(theme) {
  const dark = theme === 'dark';
  const canvas = createCanvas(SIDE * SCALE, SIDE * SCALE);
  const ctx = canvas.getContext('2d');
  ctx.scale(SCALE, SCALE);

  // A single contact edge, with no stacked shadow contours or thick bevel.
  roundRect(ctx, PANE.x, PANE.y + .65, PANE.w, PANE.h, PANE.r);
  ctx.lineWidth = .65;
  ctx.strokeStyle = dark ? 'rgba(0,0,0,.18)' : 'rgba(57,48,78,.065)';
  ctx.stroke();

  ctx.save();
  pane(ctx);
  ctx.clip();

  // A broad, smooth light source instead of diagonal stripes. The center
  // stays transparent so the two underlying grain treatments remain visible.
  const reflection = ctx.createRadialGradient(31, -43, 8, 31, -43, 161);
  reflection.addColorStop(0, `rgba(255,255,255,${dark ? .19 : .30})`);
  reflection.addColorStop(.35, `rgba(255,255,255,${dark ? .095 : .14})`);
  reflection.addColorStop(.70, `rgba(255,255,255,${dark ? .027 : .038})`);
  reflection.addColorStop(1, 'rgba(255,255,255,0)');
  ctx.fillStyle = reflection;
  ctx.fillRect(PANE.x, PANE.y, PANE.w, PANE.h);

  // A neutral, faintly violet transmission tint, concentrated at the foot.
  const lowerFace = ctx.createLinearGradient(6, 42, 6, 129);
  lowerFace.addColorStop(0, 'rgba(164,151,190,0)');
  lowerFace.addColorStop(.66, `rgba(164,151,190,${dark ? .008 : .012})`);
  lowerFace.addColorStop(1, `rgba(164,151,190,${dark ? .038 : .045})`);
  ctx.fillStyle = lowerFace;
  ctx.fillRect(PANE.x, PANE.y, PANE.w, PANE.h);

  // Fine directional specular edge, measured in final logical pixels.
  // A low continuous rim keeps the full shape legible in both themes.
  const upperRim = ctx.createLinearGradient(12, 7, 112, 126);
  upperRim.addColorStop(0, `rgba(255,255,255,${dark ? .72 : .95})`);
  upperRim.addColorStop(.28, `rgba(255,255,255,${dark ? .34 : .62})`);
  upperRim.addColorStop(.56, `rgba(255,255,255,${dark ? .07 : .11})`);
  upperRim.addColorStop(1, `rgba(255,255,255,${dark ? .12 : .18})`);
  pane(ctx, .35);
  ctx.lineWidth = .70;
  ctx.strokeStyle = upperRim;
  ctx.stroke();

  // Complementary lower edge gives clear glass definition on the cream
  // background, without the previous heavy lavender outline.
  const lowerRim = ctx.createLinearGradient(12, 7, 112, 126);
  const rimRGB = dark ? '204,193,229' : '91,79,119';
  lowerRim.addColorStop(0, `rgba(${rimRGB},0)`);
  lowerRim.addColorStop(.30, `rgba(${rimRGB},${dark ? .015 : .035})`);
  lowerRim.addColorStop(.64, `rgba(${rimRGB},${dark ? .075 : .14})`);
  lowerRim.addColorStop(1, `rgba(${rimRGB},${dark ? .28 : .40})`);
  pane(ctx, .35);
  ctx.lineWidth = .70;
  ctx.strokeStyle = lowerRim;
  ctx.stroke();

  // A restrained top-edge glint gives the rim a polished surface. This is
  // baked into the sprite once; there are no live shadows, blur, or filters.
  ctx.save();
  ctx.translate(48, 6.6);
  ctx.scale(54, 2.4);
  const glint = ctx.createRadialGradient(0, 0, 0, 0, 0, 1);
  glint.addColorStop(0, `rgba(255,255,255,${dark ? .22 : .34})`);
  glint.addColorStop(.35, `rgba(255,255,255,${dark ? .10 : .16})`);
  glint.addColorStop(1, 'rgba(255,255,255,0)');
  ctx.fillStyle = glint;
  ctx.fillRect(-1, -1, 2, 2);
  ctx.restore();
  ctx.restore();

  writeFileSync(join(__dirname, '..', 'dist', `mark-glass-${theme}.png`), canvas.toBuffer('image/png'));
  return canvas;
}

paint('light');
paint('dark');
