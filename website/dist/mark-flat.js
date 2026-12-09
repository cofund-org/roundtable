import { asciiLogo } from './mark-generator.js';
import { createBatchedMark } from './mark-gpu.js';
import { bindTileInteraction, tileKey } from './mark-tiles.js';

// Preserve the original grid and clock while bounding the drawing surface.
// The expensive ink texture is baked into the glyph sheet once.
export const MARK = Object.freeze({
  columns:70, rows:52, frameMilliseconds:70,
  width:462, height:520, renderScale:2,
});
export const GLYPHS = Object.freeze({
  characters:'",./123456789:[]abcdefgiklmnopqrstuvwxyz{}',
  columns:7, bandRows:6, cellWidth:32, cellHeight:36, padding:12, scale:2,
});
const indices = new Map([...GLYPHS.characters].map((char, index) => [char, index]));
export const LENS = Object.freeze({ diameter:176, renderScale:2 });
export const MOSAIC = Object.freeze({ step:44, gap:3, radius:6 });
export const GLASS = Object.freeze({ padding:2 });

function mosaicTiles() {
  const tiles = [];
  const { step, gap } = MOSAIC;
  const cx = MARK.width / 2, cy = MARK.height / 2;
  for (let row = Math.floor(-cy / step); row < Math.ceil(cy / step); row++) {
    for (let col = Math.floor(-cx / step); col < Math.ceil(cx / step); col++) {
      tiles.push({ row, col, x:cx + col * step + gap / 2, y:cy + row * step + gap / 2,
        level:((row + col) % 2 + 2) % 2 });
    }
  }
  return tiles;
}

// Keep the glyph grid fixed, but include complete outer glass panes in the
// drawing viewport. Their padding must not be clipped at the old grid boundary.
const paneSize = MOSAIC.step - MOSAIC.gap;
const tileBounds = mosaicTiles();
const left = Math.min(0, ...tileBounds.map(tile => tile.x - GLASS.padding));
const top = Math.min(0, ...tileBounds.map(tile => tile.y - GLASS.padding));
export const MARK_VIEWPORT = Object.freeze({
  left, top,
  width:Math.max(MARK.width, ...tileBounds.map(tile => tile.x + paneSize + GLASS.padding)) - left,
  height:Math.max(MARK.height, ...tileBounds.map(tile => tile.y + paneSize + GLASS.padding)) - top,
});
const GRID_VIEWPORT = Object.freeze({ left:0, top:0, width:MARK.width, height:MARK.height });

export function createMosaicPaths(Path, revealed = new Set()) {
  const paths = { blur:[new Path(), new Path()], clear:new Path(), reveal:new Path(), hasClear:false };
  const { step, gap, radius:r } = MOSAIC;
  const size = step - gap;
  function append(path, x, y) {
    path.moveTo(x + r, y);
    path.lineTo(x + size - r, y);
    path.quadraticCurveTo(x + size, y, x + size, y + r);
    path.lineTo(x + size, y + size - r);
    path.quadraticCurveTo(x + size, y + size, x + size - r, y + size);
    path.lineTo(x + r, y + size);
    path.quadraticCurveTo(x, y + size, x, y + size - r);
    path.lineTo(x, y + r);
    path.quadraticCurveTo(x, y, x + r, y);
    path.closePath();
  }
  // Cache all masks once. Hover only rasterizes them inside its small circle.
  for (const tile of mosaicTiles()) {
    const { x, y, level } = tile;
    append(paths.blur[level], x, y);
    if (revealed.has(tileKey(tile))) { append(paths.clear, x, y); paths.hasClear = true; }
    append(paths.reveal, x, y);
  }
  return paths;
}

export function createGlassTiles() {
  const tiles = mosaicTiles().map(tile => ({ ...tile, cells:[] }));
  const lookup = new Map(tiles.map(tile => [tile.row + ',' + tile.col, tile]));
  // Cache the glyphs beneath each pane. Empty space never acquires a glass grid.
  for (let row = 0; row < MARK.rows; row++) {
    for (let col = 0; col < MARK.columns; col++) {
      const tileRow = Math.floor((row * 10 + 4 - MARK.height / 2) / MOSAIC.step);
      const tileCol = Math.floor((col * 6.6 + 3.3 - MARK.width / 2) / MOSAIC.step);
      lookup.get(tileRow + ',' + tileCol)?.cells.push([row, col]);
    }
  }
  return tiles;
}

function drawGlass(ctx, art, glass, bounds) {
  const size = MOSAIC.step - MOSAIC.gap + GLASS.padding * 2;
  for (const tile of glass.tiles) {
    const x = tile.x - GLASS.padding, y = tile.y - GLASS.padding;
    if (bounds && (x + size < bounds.left || y + size < bounds.top || x > bounds.right || y > bounds.bottom)) continue;
    let occupied = 0;
    for (const [row, col] of tile.cells) {
      if (art.dotRows[row][col] !== ' ' || art.hotRows[row][col] !== ' ') occupied++;
    }
    if (!occupied) continue;
    ctx.globalAlpha = Math.min(.95, occupied / tile.cells.length * 1.3);
    ctx.drawImage(glass.image, x, y, size, size);
  }
  ctx.globalAlpha = 1;
}

function drawGlyphs(ctx, atlases, art, bounds = { left:0, top:0, right:MARK.width, bottom:MARK.height }) {
  const { scale, cellWidth, cellHeight, padding, columns, bandRows } = GLYPHS;
  // Only visit the rows and columns intersecting the lens, including glyph padding.
  const firstRow = Math.max(0, Math.floor((bounds.top - cellHeight + padding) / 10));
  const lastRow = Math.min(MARK.rows, Math.ceil((bounds.bottom + padding) / 10));
  const firstCol = Math.max(0, Math.floor((bounds.left - cellWidth + padding) / 6.6));
  const lastCol = Math.min(MARK.columns, Math.ceil((bounds.right + padding) / 6.6));
  const layers = [
    [art.ringRows, atlases.ink, 0, .2],
    [art.dotRows, atlases.purple, 1, 1],
    [art.hotRows, atlases.ink, 2, 1],
  ];
  for (const [rows, atlas, band, alpha] of layers) {
    ctx.globalAlpha = alpha;
    for (let row = firstRow; row < lastRow; row++) {
      for (let col = firstCol; col < lastCol; col++) {
        const index = indices.get(rows[row][col]);
        if (index === undefined) continue;
        ctx.drawImage(atlas,
          (index % columns) * cellWidth * scale,
          (band * bandRows + Math.floor(index / columns)) * cellHeight * scale,
          cellWidth * scale, cellHeight * scale,
          col * 6.6 - padding, row * 10 - padding, cellWidth, cellHeight);
      }
    }
  }
  ctx.globalAlpha = 1;
}

export function drawMarkFrame(ctx, atlases, art, renderScale = MARK.renderScale, viewport = GRID_VIEWPORT) {
  const sx = renderScale * MARK.width / viewport.width;
  const sy = renderScale * MARK.height / viewport.height;
  ctx.setTransform(sx, 0, 0, sy, -viewport.left * sx, -viewport.top * sy);
  ctx.clearRect(viewport.left, viewport.top, viewport.width, viewport.height);
  drawGlyphs(ctx, atlases, art);
}

export function drawMosaicMark(ctx, atlases, art, paths, glass, renderScale = MARK.renderScale, viewport = GRID_VIEWPORT) {
  // A continuous, smooth base remains visible in the gutters and round corners.
  drawMarkFrame(ctx, atlases.soft, art, renderScale, viewport);
  for (let level = 0; level < paths.blur.length; level++) {
    ctx.save();
    ctx.clip(paths.blur[level]);
    // Clearing only inside each tile replaces the soft pixels, keeping the
    // strongest treatment identical to the previous grunge rather than darker.
    drawMarkFrame(ctx, level === 0 ? atlases.mild : atlases.strong, art, renderScale, viewport);
    ctx.restore();
  }
  if (atlases.sharp?.ink && paths.hasClear) {
    ctx.save();
    ctx.clip(paths.clear);
    drawMarkFrame(ctx, atlases.sharp, art, renderScale, viewport);
    ctx.restore();
  }
  // Bevels and reflections are immutable sprites, not live shadows or filters.
  if (glass?.image) drawGlass(ctx, art, glass);
}

export function drawMarkLens(ctx, atlases, art, lens, paths, glass) {
  const half = LENS.diameter / 2;
  const left = (lens.x - half) / lens.scaleX;
  const top = (lens.y - half) / lens.scaleY;
  const bounds = { left, top, right:left + LENS.diameter / lens.scaleX, bottom:top + LENS.diameter / lens.scaleY };
  ctx.setTransform(LENS.renderScale, 0, 0, LENS.renderScale, 0, 0);
  ctx.clearRect(0, 0, LENS.diameter, LENS.diameter);
  ctx.save();
  ctx.beginPath();
  ctx.arc(half, half, Math.max(0, lens.radius - 1), 0, Math.PI * 2);
  ctx.clip();
  // Recompose only the circle. Gutters keep the smooth base, every pane shows
  // sharp content, and the same glass is drawn back on top.
  ctx.fillStyle = lens.background;
  ctx.fillRect(0, 0, LENS.diameter, LENS.diameter);
  ctx.scale(lens.scaleX, lens.scaleY);
  ctx.translate(-left, -top);
  drawGlyphs(ctx, atlases.soft, art, bounds);
  ctx.save();
  ctx.clip(paths.reveal);
  // Opaque replacement removes blur; already-clear panes remain sharp.
  ctx.fillStyle = lens.background;
  ctx.fillRect(bounds.left, bounds.top, bounds.right - bounds.left, bounds.bottom - bounds.top);
  drawGlyphs(ctx, atlases.sharp, art, bounds);
  ctx.restore();
  if (glass?.image) drawGlass(ctx, art, glass, bounds);
  ctx.restore();
}

export function createFlatMark(host) {
  const doc = host.ownerDocument;
  const win = doc.defaultView;
  const maskProperties = {
    '--rt-mark-view-width':`${MARK_VIEWPORT.width / MARK.width * 100}%`,
    '--rt-mark-view-height':`${MARK_VIEWPORT.height / MARK.height * 100}%`,
    '--rt-mark-fade-start':`${(MARK.height * .60 - MARK_VIEWPORT.top) / MARK_VIEWPORT.height * 100}%`,
    '--rt-mark-fade-end':`${(MARK.height * .95 - MARK_VIEWPORT.top) / MARK_VIEWPORT.height * 100}%`,
  };
  for (const [name,value] of Object.entries(maskProperties)) host.style.setProperty(name,value);
  function makeArtCanvas(renderScale) {
    const element = doc.createElement('canvas');
    // More logical room for glass, with the same fixed physical pixel budget.
    element.width = MARK.width * renderScale;
    element.height = MARK.height * renderScale;
    element.className = 'rt-mark-art';
    element.setAttribute('aria-hidden', 'true');
    element.style.left = `${MARK_VIEWPORT.left / MARK.width * 100}%`;
    element.style.top = `${MARK_VIEWPORT.top / MARK.height * 100}%`;
    element.style.width = `${MARK_VIEWPORT.width / MARK.width * 100}%`;
    element.style.height = `${MARK_VIEWPORT.height / MARK.height * 100}%`;
    return element;
  }
  let canvas = makeArtCanvas(MARK.renderScale);
  host.appendChild(canvas);
  const lensCanvas = doc.createElement('canvas');
  lensCanvas.width = lensCanvas.height = LENS.diameter * LENS.renderScale;
  lensCanvas.className = 'rt-mark-lens';
  lensCanvas.setAttribute('aria-hidden', 'true');
  lensCanvas.hidden = true;
  const lensCtx = lensCanvas.getContext('2d', { alpha:true });
  host.appendChild(lensCanvas);

  const images = {};
  const atlases = {};
  const sharpAtlases = {};
  const mosaicAtlases = { strong:atlases, soft:{}, mild:{}, sharp:sharpAtlases };
  let ctx = null, gpu = null, mosaicPaths = win.Path2D ? createMosaicPaths(win.Path2D) : null, gpuLost = false;
  const glass = { tiles:createGlassTiles(), image:null };
  const pending = new Set();
  let loaded = false;
  let disposed = false;
  let frame = 0;
  let art;
  let lens = null;
  let background = '#FFFFFF';
  let dark = false;
  let mosaicLoaded = false;
  let sharpLoaded = false;
  const interaction = bindTileInteraction(host, {
    mark:MARK, mosaic:MOSAIC, tiles:glass.tiles,
    enabled:() => loaded && sharpLoaded && mosaicLoaded && !disposed && !gpuLost,
    hasContent:tile => art && tile.cells.some(([row,col]) => art.dotRows[row][col] !== ' ' || art.hotRows[row][col] !== ' '),
    changed() {
      if (win.Path2D) mosaicPaths = createMosaicPaths(win.Path2D, interaction.selection.revealed);
      update(frame);
    },
  });
  if (win.Path2D) mosaicPaths = createMosaicPaths(win.Path2D, interaction.selection.revealed);

  function useCanvasFallback() {
    gpu?.dispose(); gpu = null; gpuLost = false;
    // Bound the software fallback to a quarter of the previous pixel count.
    const next = makeArtCanvas(1);
    ctx = next.getContext('2d', { alpha:true });
    if (!ctx) throw new Error('Canvas unavailable');
    canvas.replaceWith(next); canvas.width = canvas.height = 1; canvas = next;
    host.dataset.renderer = 'canvas2d';
  }

  function drawLens() {
    if (!lens || !art || !sharpLoaded || !mosaicLoaded || !mosaicPaths || !lensCtx || disposed || gpuLost) return;
    drawMarkLens(lensCtx, mosaicAtlases, art, { ...lens, background }, mosaicPaths, glass);
  }
  function lensChanged(event) {
    const detail = event.detail;
    if (!loaded || gpuLost || !host.hasAttribute('data-lens-ready') || !detail?.visible) {
      lens = null;
      lensCanvas.hidden = true;
      return;
    }
    const { bounds, x, y, radius } = detail;
    if (!bounds?.width || !bounds?.height) return;
    lens = { x:x - bounds.left, y:y - bounds.top, radius,
      scaleX:bounds.width / MARK.width, scaleY:bounds.height / MARK.height };
    lensCanvas.style.transform = `translate3d(${lens.x - LENS.diameter / 2}px,${lens.y - LENS.diameter / 2}px,0)`;
    drawLens();
    lensCanvas.hidden = false;
  }
  win.addEventListener('roundtable:mark-lens', lensChanged);

  function update(nextFrame) {
    frame = nextFrame;
    if (!loaded || disposed || gpuLost) return;
    art = asciiLogo(frame);
    host.dataset.state = art.status.toLowerCase();
    if (gpu) gpu.draw(art, images, { dark, mosaic:mosaicLoaded, sharp:sharpLoaded, glass:host.hasAttribute('data-glass-ready') });
    else if (mosaicLoaded && mosaicPaths) drawMosaicMark(ctx, mosaicAtlases, art, mosaicPaths, glass, 1, MARK_VIEWPORT);
    else drawMarkFrame(ctx, atlases, art, 1, MARK_VIEWPORT);
    drawLens();
  }
  function themeChanged() {
    if (!loaded || disposed) return;
    const next = darkNow();
    // The ink images come per theme. Switch once the new theme's have arrived; until then the
    // mark keeps the theme it has.
    if (!inkFor(next)) { loadInk(next).then(themeChanged, () => {}); return; }
    dark = next;
    atlases.ink = dark ? images.dark : images.light;
    if (host.hasAttribute('data-glass-ready')) glass.image = images[dark ? 'glass-dark' : 'glass-light'];
    if (mosaicLoaded) {
      for (const kind of ['soft', 'mild']) mosaicAtlases[kind].ink = images[kind + (dark ? '-dark' : '-light')];
    }
    if (sharpAtlases.purple) sharpAtlases.ink = images[dark ? 'sharp-dark' : 'sharp-light'];
    host.toggleAttribute('data-lens-ready', Boolean(sharpLoaded && mosaicLoaded && mosaicPaths && lensCtx));
    background = win.getComputedStyle(doc.getElementById('rt-website-concept')).backgroundColor;
    update(frame);
  }
  win.addEventListener('roundtable:theme', themeChanged);
  function load(name, filename = './mark-glyphs-' + name + '.png') {
    return new Promise((resolve, reject) => {
      const image = new win.Image();
      images[name] = image;
      pending.add(reject);
      image.decoding = 'async';
      image.onload = () => { pending.delete(reject); resolve(); };
      image.onerror = () => { pending.delete(reject); reject(new Error('Mark texture unavailable')); };
      image.src = new URL(filename, import.meta.url).href;
    });
  }
  try {
    gpu = createBatchedMark(canvas,
      { mark:MARK, viewport:MARK_VIEWPORT, glyphs:GLYPHS, mosaic:MOSAIC, glassPadding:GLASS.padding, glassTiles:glass.tiles, selection:interaction.selection }, {
        lost() { gpuLost = true; lens = null; lensCanvas.hidden = true; host.removeAttribute('data-ready'); },
        restored() { if (disposed) return; gpuLost = false; update(frame); if (loaded) host.setAttribute('data-ready',''); },
        failed() {
          if (disposed) return;
          try { useCanvasFallback(); update(frame); if (loaded) host.setAttribute('data-ready',''); }
          catch (_) { host.removeAttribute('data-ready'); }
        },
      });
  } catch (_) { gpu = null; }
  if (gpu) host.dataset.renderer = 'webgl2';
  else {
    try { useCanvasFallback(); }
    catch (error) { dispose(); throw error; }
  }
  // Ink images for one theme: the base, its two mosaic grains, the sharp lens set and the glass.
  // Only the theme in use is fetched; the other follows when someone switches theme.
  function darkNow() {
    const scheme = win.getComputedStyle(host).colorScheme;
    return scheme === 'dark' || (scheme !== 'light' && win.matchMedia('(prefers-color-scheme: dark)').matches);
  }
  const inkLoads = {};
  const inkLoaded = {};
  const inkFor = isDark => inkLoaded[isDark ? 'dark' : 'light'];
  function loadInk(isDark) {
    const theme = isDark ? 'dark' : 'light';
    inkLoads[theme] ??= Promise.all([
      load(theme),
      ...(gpu || mosaicPaths ? ['soft-' + theme, 'mild-' + theme].map(name => load(name)) : []),
      load('sharp-' + theme),
      ...(gpu || mosaicPaths ? [load('glass-' + theme, './mark-glass-' + theme + '.png')] : []),
    ]).then(() => { inkLoaded[theme] = true; });
    return inkLoads[theme];
  }
  const firstInk = loadInk(darkNow());
  const ready = Promise.all([load('purple'), firstInk]).then(() => {
    if (disposed) return;
    atlases.purple = images.purple;
    loaded = true;
    themeChanged();
  });
  // Texture layers enhance the ready mark without blocking it or the sharp lens.
  if (gpu || mosaicPaths) Promise.all([...['soft-purple', 'mild-purple'].map(name => load(name)), firstInk]).then(() => {
    if (disposed) return;
    for (const kind of ['soft', 'mild']) mosaicAtlases[kind].purple = images[kind + '-purple'];
    mosaicLoaded = true;
    host.setAttribute('data-mosaic-ready', '');
    themeChanged();
  }).catch(() => { host.removeAttribute('data-mosaic-ready'); });
  if (gpu || mosaicPaths) firstInk.then(() => {
    if (disposed) return;
    host.setAttribute('data-glass-ready', '');
    themeChanged();
  }).catch(() => { host.removeAttribute('data-glass-ready'); });
  // Sharp textures serve both clear panes and the lens. Activate them together
  // only after the complete set has loaded, without blocking the base mark.
  Promise.all([load('sharp-purple'), firstInk]).then(() => {
    if (disposed) return;
    sharpAtlases.purple = images['sharp-purple'];
    sharpLoaded = true;
    themeChanged();
  }).catch(() => { host.removeAttribute('data-lens-ready'); });
  function dispose() {
    if (disposed) return;
    disposed = true;
    win.removeEventListener('roundtable:theme', themeChanged);
    win.removeEventListener('roundtable:mark-lens', lensChanged);
    host.removeAttribute('data-lens-ready');
    host.removeAttribute('data-mosaic-ready');
    host.removeAttribute('data-glass-ready');
    host.removeAttribute('data-renderer');
    interaction.dispose();
    for (const name of Object.keys(maskProperties)) host.style.removeProperty(name);
    gpu?.dispose();
    for (const image of Object.values(images)) image.onload = image.onerror = null;
    for (const reject of pending) reject(new Error('Mark disposed'));
    pending.clear();
    canvas.width = canvas.height = 1;
    canvas.remove();
    lensCanvas.width = lensCanvas.height = 1;
    lensCanvas.remove();
  }
  return { ready, update, dispose, get available() { return !disposed && !gpuLost; } };
}
