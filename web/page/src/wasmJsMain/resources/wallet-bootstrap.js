import { walletViewHistory } from './wallet-view-history.js';
import { rendererProgramsAvailable } from './wallet-programs.js';
import { recordNavigation } from './wallet-lifecycle.js';
import { startHost } from './host-port.js';
import { WalletPreview, returningWallet, walletPageHeader } from './wallet-preview.js';

const wire = 'org.roundtable.';
const values = new Set(['Capabilities', 'Opening', 'Tables', 'Routes', 'WalletState', 'Message', 'CreateForm',
  'InvitationNames', 'WalletRelaySavePending', 'InvitationSource', 'InvitationScanner',
  'InvitationQr', 'RestoreDraft', 'RecoveryKit', 'SettingsSeed', 'DeveloperLog']);

// State publications replace their own previous value. Effects, navigation and acknowledgements
// delimit batches: each is delivered exactly once, between the snapshots that preceded/followed it.
export function createInbox() {
  const batch = new Map(), pending = [];
  let receiver;
  function flush() { pending.push(...batch.values()); batch.clear(); }
  return {
    push(kind, args) {
      if (receiver) { receiver(...args); return; }
      if (values.has(kind)) {
        batch.delete(kind);
        batch.set(kind, args);
      } else { flush(); pending.push(args); }
    },
    attach(listener) {
      flush();
      receiver = listener;
      for (const args of pending.splice(0)) listener(...args);
    },
  };
}

function settings(query) {
  // With no network named, the page holds tables on two: Mutinynet for every wallet type but
  // Post-quantum, and Shrincsnet for Post-quantum tables. A named network keeps the page on it.
  const twoNetworks = !query.has('network');
  const network = query.get('network') ?? 'mutinynet';
  const local = network === 'regtest' && ['localhost', '127.0.0.1', '[::1]'].includes(location.hostname);
  const defaults = network === 'mutinynet' || network === 'shrincsnet';
  return { network, relays: local ? query.get('relays') ?? '' : defaults ? 'wss://nos.lol/,wss://relay.primal.net/' : '',
    formationRelays: local ? query.get('formationRelays') ?? '' : '',
    electrum: query.get('electrum') ?? (network === 'shrincsnet' ? 'wss://shrincsnet.com/electrum-websocket' : defaults ? 'wss://mutinynet.com/electrum-websocket' : ''),
    shrincsnetElectrum: twoNetworks ? query.get('shrincsnetElectrum') ?? 'wss://shrincsnet.com/electrum-websocket' : '',
    debug: query.has('debug') ? '1' : '', returningToProposal: !document.getElementById('wallet-return').hidden,
    // Which bundle this is, for the developer log's first line (make-folder.sh writes it into the page).
    build: document.querySelector('meta[name="roundtable-build"]')?.content ?? '' };
}

export function openPage() {
  const query = new URLSearchParams(location.search), config = settings(query);
  globalThis.roundtablePageNetwork = config.network;
  let walletHeader;
  globalThis.roundtableWalletHeader = (network, notice, busy) => {
    if (network == null) {
      walletHeader?.remove();
      walletHeader = null;
      return;
    }
    if (!walletHeader) {
      walletHeader = walletPageHeader(network);
      walletHeader.id = 'wide-wallet-header';
      document.getElementById('root').before(walletHeader);
    }
    const label = walletHeader.querySelector('.brand-network');
    if (label.textContent !== network) label.textContent = network;
    walletHeader.querySelector('.preview-notice').hidden = !notice;
    walletHeader.toggleAttribute('data-busy', busy);
  };
  let loading = false;
  function loadRenderer() {
    if (loading) return;
    loading = true;
    import('./roundtable.mjs').catch(e => globalThis.roundtableFail('PAGE_ASSET', e.name));
  }
  if (query.has('fixture') || query.has('fixtures')) { loadRenderer(); return; }
  if (config.debug) console.log('RoundTable page: network', config.network, 'relays', config.relays, 'Electrum', config.electrum);

  let storage;
  try { storage = sessionStorage; } catch {}
  const views = walletViewHistory(history, undefined, storage, location.pathname+'|'+config.network);
  globalThis.roundtableWalletViews = views;
  window.addEventListener('pagehide', () => views.suspend());
  window.addEventListener('pageshow', event => {
    if (event.persisted && !document.documentElement.hasAttribute('data-wallet-resuming')) views.resume();
  });
  for (const event of ['pointerdown', 'keydown']) window.addEventListener(event, () => globalThis.roundtableWalletViews.interaction(), {capture:true});
  // Preserve the original opening indicator while a freshly rebuilt renderer
  // resolves an internal entry. The UI still composes, so local sheets can register.
  if (views.restoringView && !config.returningToProposal) {
    const html=document.documentElement;
    html.setAttribute('data-wallet-history-opening','');
    globalThis.roundtableHistoryPaint = name => {
      const error = name==='Failed' || name==='OpenFailed' || name==='OpenElsewhere' || name==='Paused';
      if (!error && !views.readyToPaint) return;
      requestAnimationFrame(()=>{
        if (!error && !views.readyToPaint) return;
        html.removeAttribute('data-wallet-history-opening');
        document.getElementById('startup-status')?.remove();
        delete globalThis.roundtableHistoryPaint;
      });
    };
  }
  const warmRenderer = rendererProgramsAvailable().catch(() => false);
  const root = document.getElementById('root');
  // Mounting the wallet header changes the space available to Compose without resizing the window.
  // Forward that change when its drawing surface still has the previous height.
  new ResizeObserver(() => {
    const viewport = root.firstElementChild;
    if (viewport && root.clientHeight > 0 && viewport.offsetHeight !== root.clientHeight) {
      window.dispatchEvent(new Event('resize'));
    }
  }).observe(root);
  const inbox = createInbox(), state = new Map();
  let receiver, send, requested, reviewOpened = false, finished = false, drawn, frame = 0, handoff = 0;
  let bypass = document.hidden || config.returningToProposal || document.wasDiscarded || views.restoringView || !!history.state?.roundtableProposal;
  try { bypass ||= Object.keys(sessionStorage).some(key => key.startsWith('roundtable.submitted-form.v1.' + config.network + '.')); }
  catch { bypass = true; }
  let headerIntent = null;
  const preview = new WalletPreview(document.getElementById('wallet-preview'), config.network, openProposal, tryHandoff, (route, target) => {
    const current = returningWallet(state, requested);
    if (finished || bypass || !current || current.table !== target.table || current.wallet !== target.wallet) return;
    headerIntent = { route, table: target.table, wallet: target.wallet };
    loadRenderer();
    tryHandoff();
  });

  let bookmark = null;
  function navigate(table, id) {
    // The full renderer counts this action in its typed-edit round trip, even on Back.
    inbox.push('navigation', ['navigation', table, id]);
    const action = id === null ? { type: wire + 'RoundtableAction.CloseMotion' } :
      { type: wire + 'RoundtableAction.OpenMotion', motionId: id };
    send(JSON.stringify({type: wire + 'RoundtablePageToHost.Act', action: {
      type: wire + 'RoundtableAction.ForTable', tableId: table, action,
    }}));
  }
  function previewOwner(card) {
    const row = state.get('Tables')?.workspace?.tables?.find(row=>row.id===card.table);
    return row ? row.id+':'+(row.loadRevision || 0) : null;
  }
  function previewHistory(direction, step) {
    if (!bookmark || step !== 'review:'+bookmark.token || !previewOwner(bookmark.card)) return false;
    if (direction === 'back' && requested) {
      navigate(requested.table,null);
      clearRequest();
    } else if (direction === 'open' && !requested) openProposal(bookmark.card);
    return true;
  }
  function clearRequest() {
    const card=requested;
    requested=null;reviewOpened=false;
    if(!drawn && card && bookmark?.card===card) views.observe(previewOwner(card),'',previewHistory);
  }
  window.addEventListener('popstate', () => { recordNavigation(storage,'traversal'); views.traverse(); });
  function openProposal(card) {
    const current = returningWallet(state, requested);
    if (finished || requested || !current?.motion || current.table !== card.table ||
        current.wallet !== card.wallet || current.motion.id !== card.id || current.motion.incarnation !== card.incarnation) return;
    requested = card;
    navigate(card.table, card.id);
    if (!drawn) globalThis.roundtableWalletReturn.fingerprint(config.network, card.table, card.wallet, card.id).then(token => {
      if (!token || drawn || finished || requested !== card) return;
      bookmark = { token, card };
      const owner=previewOwner(card);
      if(owner){
        views.observe(owner,'',previewHistory);
        views.observe(owner,'review:'+token,previewHistory);
      }
    });
    paint();
  }
  function paint() {
    frame = 0;
    if (finished || bypass || !preview.panel.isConnected) return;
    const model = returningWallet(state, requested);
    if (!model) {
      preview.hide();
      // An authenticated catalog can first announce an Opening table, then the restored wallet.
      const catalog = state.get('Opening'), tables = state.get('Tables');
      const waiting = tables?.snapshot?.type?.split('.').pop() === 'Opening' &&
        tables.snapshot.waiting !== false && !tables.workspace?.showTables;
      if (catalog?.failed || (catalog?.opened && !waiting)) loadRenderer();
      tryHandoff();
      return;
    }
    root.inert = true;
    preview.show(model);
    document.getElementById('startup-status')?.setAttribute('hidden', '');
    requestAnimationFrame(loadRenderer);
    tryHandoff();
  }
  function finishHandoff() {
    finished = true;
    preview.dispose();
    root.inert = false;
    state.clear(); requested = null; bookmark = null; drawn = null; headerIntent = null;
    document.removeEventListener('visibilitychange', visibility);
    delete globalThis.roundtableAttachHost;
    delete globalThis.roundtableScreenDrawn;
  }
  function afterPaint() {
    handoff = 0;
    if (finished || preview.pressing) return;
    if (!bypass && !preview.panel.hidden) {
      const model = returningWallet(state, requested);
      if (model && (drawn.table !== model.table || drawn.wallet !== model.wallet ||
          drawn.review !== (requested?.id ?? null))) return;
      if (model?.detail && !root.dataset.screen?.includes('review loading=false')) return;
    }
    const intent = headerIntent;
    if (!bypass && intent && !preview.panel.hidden && intent.table === drawn.table && intent.wallet === drawn.wallet)
      drawn.navigate?.(intent.route);
    finishHandoff();
  }
  function tryHandoff() {
    if (!drawn || finished || preview.pressing || handoff) return;
    // SideEffect commits the tree before the canvas paints. A press that began on the
    // HTML button still owns its click, even across those frames.
    handoff = requestAnimationFrame(() => { handoff = requestAnimationFrame(afterPaint); });
  }
  function message(raw) {
    if (raw.startsWith('{"type":"org.roundtable.RoundtableHostToPage.Opening"')) {
      const opening = JSON.parse(raw);
      recordNavigation(storage,opening.failed ? 'catalog-error' : opening.opened ? 'catalog-open' : 'host-starting');
    }
    if (finished && receiver) { receiver(raw); return; }
    const m = JSON.parse(raw), kind = m.type.split('.').pop();
    inbox.push(kind, ['message', raw]);
    // Once the worker has its code, overlap an installed renderer with the local
    // wallet reopen. An install miss leaves bandwidth available to the engine.
    if (kind === 'Capabilities') warmRenderer.then(warm => { if (warm) loadRenderer(); });
    if (finished) return;
    if (values.has(kind)) {
      state.set(kind, m);
      if (kind === 'WalletState' && requested) {
        if (m.value.reviewId === requested.id) reviewOpened = true;
        else if (reviewOpened) clearRequest();
      }
    } else if (kind === 'Applied' && requested && state.get('WalletState')?.value?.reviewId !== requested.id) clearRequest();
    else if (kind !== 'Applied') { bypass = true; preview.hide(); loadRenderer(); }
    if (!frame) frame = requestAnimationFrame(paint);
  }
  function interrupted(kind, detail) {
    if (kind === 'elsewhere') {
      document.getElementById('elsewhere-network').textContent = config.network;
      // A missing animation leaves the static illustration and tab handoff intact.
      void import('./occupied-tab-cat.js').catch(() => {});
    }
    bypass = true;
    preview.hide();
    inbox.push(kind, [kind, detail]);
    loadRenderer();
  }
  globalThis.roundtableScreenDrawn = (table, wallet, review, navigate) => {
    drawn = { table, wallet, review, navigate };
    // On a fast reopen Compose can win. Never cover an already visible full screen.
    if (preview.panel.hidden && !preview.pressing) finishHandoff();
    else tryHandoff();
  };
  globalThis.roundtableAttachHost = (onMessage, navigation, failure, elsewhere) => {
    const callbacks = { message: onMessage, navigation, failure, elsewhere };
    queueMicrotask(() => {
      receiver = onMessage;
      inbox.attach((kind, ...args) => callbacks[kind](...args));
    });
    return send;
  };
  send = startHost(config, message, reason => interrupted('failure', reason), () => interrupted('elsewhere'));
  const visibility = () => {
    if (!receiver) send(JSON.stringify({type: wire + 'RoundtablePageToHost.Visible', visible: !document.hidden}));
    if (document.hidden && !finished) { bypass = true; preview.hide(); loadRenderer(); }
  };
  document.addEventListener('visibilitychange', visibility);
  visibility();
  if (bypass) loadRenderer();
  else {
    // A fresh origin can download the welcome UI alongside the host. This size is only a
    // scheduling hint. Wallet identity, balances, and the selected route come from the host.
    navigator.storage?.estimate?.().then(s => { if (s.usage === 0) loadRenderer(); }).catch(() => {});
    setTimeout(loadRenderer, 12000);
  }
}
