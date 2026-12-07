// A discarded renderer loses the canvas, both workers and its Web Lock. Keep one
// tab-local bookmark for the card that was on screen. Only a live wallet can resolve it.
(() => {
  const params = new URLSearchParams(location.search);
  const key = 'roundtable.return-proposal.v1';
  const scope = location.pathname + '?' + (params.get('network') || '');
  let bookmark = null;
  let restored = null;
  let clicked = false;
  let retriedOpening = false;
  let press = null;
  let releasePress = null;
  let pressEvents;
  const release = () => { releasePress?.(); press = null; releasePress = null; };
  const panel = document.getElementById('wallet-return');
  const button = panel.querySelector('button');
  const root = document.getElementById('root');
  if (document.wasDiscarded && !params.has('fixtures') && !params.has('fixture')) {
    try {
      const saved = JSON.parse(sessionStorage.getItem(key));
      if (saved?.scope === scope && typeof saved.card === 'string' && /^[0-9a-f]{64}$/.test(saved.card)) restored = saved.card;
    } catch { /* Storage is optional. */ }
  }
  if (restored && !document.getElementById('fatal-report')) {
    panel.hidden = false;
    root.inert = true;
    document.documentElement.classList.add('returning-wallet');
    // A handoff between pointerdown and click would discard the person's first tap.
    const hold = () => { if (!press) press = new Promise(resolve => { releasePress = resolve; }); };
    const afterClick = () => { if (press) setTimeout(release, 0); };
    pressEvents = new AbortController();
    const options = { capture: true, signal: pressEvents.signal };
    button.onpointerdown = e => { if (e.isPrimary && e.button === 0) hold(); };
    button.onkeydown = e => { if (e.key === ' ') hold(); };
    window.addEventListener('pointerup', afterClick, options);
    window.addEventListener('keyup', afterClick, options);
    window.addEventListener('pointercancel', release, options);
    window.addEventListener('blur', release, options);
    button.onclick = () => {
      clicked = true;
      button.disabled = true;
      button.textContent = 'Opening proposal…';
      // The regular host startup also works if the optional early load fails.
      import('./host-port.js').then(port => port.prepareHost()).catch(() => {});
    };
  }
  document.addEventListener('visibilitychange', () => {
    if (!document.hidden) return;
    clicked = false;
    if (!panel.hidden) {
      release();
      button.disabled = false;
      button.textContent = 'Review proposal';
      return;
    }
    try {
      const stored = sessionStorage.getItem(key);
      if (bookmark) {
        const value = JSON.stringify({scope, card: bookmark});
        if (value !== stored) sessionStorage.setItem(key, value);
      } else if (stored !== null) sessionStorage.removeItem(key);
    } catch { /* The next start can always reopen from the wallet's storage. */ }
  });
  globalThis.roundtableWalletReturn = {
    remember(card) { bookmark = card; },
    activePress() { return press; },
    takeOpeningRetry() {
      if (!restored || !clicked || retriedOpening || document.hidden) return false;
      retriedOpening = true;
      return true;
    },
    finish() {
      if (!restored) return null;
      const requested = clicked ? restored : null;
      clicked = false;
      restored = null;
      pressEvents?.abort();
      release();
      panel.hidden = true;
      root.inert = false;
      // The app has committed its first usable or error screen. Its startup timer might
      // otherwise paint the old loading text over that screen until the next half-second tick.
      document.getElementById('startup-status')?.remove();
      document.documentElement.classList.remove('returning-wallet');
      return requested;
    },
    async fingerprint(network, table, wallet, motion) {
      const bytes = new TextEncoder().encode(JSON.stringify([network, table, wallet, motion]));
      try {
        const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
        return Array.from(hash, b => b.toString(16).padStart(2, '0')).join('');
      } catch { return null; }
    },
  };
})();
