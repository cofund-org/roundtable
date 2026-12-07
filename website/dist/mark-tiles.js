// Selection is independent of animation frames, hover, and rendering backend.
export const tileKey = tile => `${tile.row},${tile.col}`;

export function createTileSelection(tiles, storage, storageKey) {
  const valid = new Set(tiles.map(tileKey));
  const revealed = new Set();
  try {
    const saved = JSON.parse(storage?.getItem(storageKey) || '[]');
    if (Array.isArray(saved)) for (const key of saved) if (valid.has(key)) revealed.add(key);
  } catch (_) { /* Storage is optional, including in private browsing. */ }
  return {
    revealed, revision:0,
    toggle(tile) {
      const key = tileKey(tile);
      if (!valid.has(key)) return false;
      if (revealed.has(key)) revealed.delete(key); else revealed.add(key);
      this.revision++;
      try { storage?.setItem(storageKey, JSON.stringify([...revealed].sort())); } catch (_) {}
      return true;
    },
  };
}

export function tileAtPoint(tiles, mosaic, x, y) {
  const size = mosaic.step - mosaic.gap, radius = mosaic.radius;
  for (const tile of tiles) {
    const dx = x - tile.x, dy = y - tile.y;
    if (dx < 0 || dy < 0 || dx > size || dy > size) continue;
    const qx = Math.min(dx, size - dx, radius), qy = Math.min(dy, size - dy, radius);
    if (2 * radius * (qx + qy) - (qx - qy) ** 2 - radius ** 2 >= 0) return tile;
  }
  return null;
}

export function bindTileInteraction(host, { mark, mosaic, tiles, enabled, hasContent, changed }) {
  const doc = host.ownerDocument, win = doc.defaultView;
  const hero = host.closest('.rt-hero');
  let storage;
  try { storage = win.localStorage; } catch (_) {}
  const selection = createTileSelection(tiles, storage, `roundtable:mark-tiles:v1:${mosaic.step}`);
  let gesture = null;
  const controls = 'a[href],button,input,textarea,select,summary,label,[role="button"],[contenteditable]:not([contenteditable="false"]),.rt-hero-copy h1,.rt-hero-copy .rt-kicker,.rt-hero-copy .rt-intro,.rt-hero-copy .rt-secondary';
  function excluded(event) {
    return event.defaultPrevented || event.target?.closest?.(controls) || doc.getSelection()?.isCollapsed === false;
  }
  function tileFor(event) {
    const bounds = host.getBoundingClientRect();
    if (!bounds.width || !bounds.height) return null;
    return tileAtPoint(tiles, mosaic,
      (event.clientX - bounds.left) * mark.width / bounds.width,
      (event.clientY - bounds.top) * mark.height / bounds.height);
  }
  function down(event) {
    gesture = null;
    if (!enabled() || event.isPrimary === false || event.button !== 0 || excluded(event)) return;
    const tile = tileFor(event);
    if (!tile || !hasContent(tile)) return;
    gesture = { id:event.pointerId, tile, x:event.clientX, y:event.clientY, moved:false };
  }
  function move(event) {
    if (gesture?.id === event.pointerId && Math.hypot(event.clientX - gesture.x, event.clientY - gesture.y) > 8) gesture.moved = true;
  }
  function up(event) {
    const start = gesture;
    gesture = null;
    if (!start || start.id !== event.pointerId || start.moved || !enabled() || excluded(event)) return;
    if (Math.hypot(event.clientX - start.x, event.clientY - start.y) > 8) return;
    const tile = tileFor(event);
    if (!tile || tileKey(tile) !== tileKey(start.tile)) return;
    if (selection.toggle(tile)) changed(selection);
  }
  function cancel() { gesture = null; }
  const options = { passive:true };
  hero?.addEventListener('pointerdown', down, options);
  hero?.addEventListener('pointermove', move, options);
  hero?.addEventListener('pointerup', up, options);
  hero?.addEventListener('pointercancel', cancel, options);
  hero?.addEventListener('pointerleave', cancel, options);
  doc.addEventListener('scroll', cancel, { ...options, capture:true });
  win.addEventListener('blur', cancel);
  return {
    selection,
    dispose() {
      cancel();
      hero?.removeEventListener('pointerdown', down);
      hero?.removeEventListener('pointermove', move);
      hero?.removeEventListener('pointerup', up);
      hero?.removeEventListener('pointercancel', cancel);
      hero?.removeEventListener('pointerleave', cancel);
      doc.removeEventListener('scroll', cancel, true);
      win.removeEventListener('blur', cancel);
    },
  };
}
