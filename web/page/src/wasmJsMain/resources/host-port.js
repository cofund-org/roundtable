import { watchWalletResume, recordNavigation, recentNavigation } from './wallet-lifecycle.js';
// The page's port to the wallet's host. The host runs in a worker beside the
// engine (app-worker.js); a second worker serves the engine's files (the
// origin's private storage) and sockets. Both bridges need shared memory, so
// the page must be cross-origin isolated.
//   startHost(settings, onMessage, onFailure, onElsewhere) -> send(text)
//
// The wallet's storage has one owner. Two tabs of this site would be two
// hosts over the same files, so one tab at a time holds the wallet: the
// browser's own lock for this site says whether another tab has it. The
// holder keeps the lock until its page goes away. A tab that finds the wallet
// held says so (onElsewhere), touches no storage, and loads again once the
// other tab has let go. The storage keeps its own lock as well (the table
// catalogue's lease); this one only lets a second tab say what is wrong.
const WALLET_LOCK = 'roundtable-wallet';
const hostWorker = () => new Worker('app-worker.js', { type: 'module', name: 'roundtable-host' });
let preparedWorker = null;
let hostRequested = false;
function discardPreparedWorker() {
  preparedWorker?.worker.terminate();
  preparedWorker?.settle(null);
  preparedWorker = null;
}

// Compile alongside the page. Only the lock holder receives settings and storage ports.
export function prepareHost() {
  if (hostRequested || preparedWorker || document.hidden || !globalThis.crossOriginIsolated) return;
  try {
    const worker = hostWorker();
    let settle;
    const ready = new Promise(resolve => { settle = resolve; });
    preparedWorker = { worker, ready, settle };
    worker.onerror = e => { e.preventDefault(); discardPreparedWorker(); };
    worker.onmessage = e => {
      if (e.data?.prepared) settle(worker);
      else if (e.data?.preparationFailed || e.data?.failure) discardPreparedWorker();
    };
    worker.postMessage({ prepareHost: true });
  } catch { discardPreparedWorker(); }
}

export async function prepareVisibleWallet() {
  const query = new URLSearchParams(location.search);
  if (document.hidden || query.has('fixture') || query.has('fixtures')) return;
  try {
    const locks = await navigator.locks?.query?.();
    if (!locks?.held.some(lock => lock.name === WALLET_LOCK)) prepareHost();
  } catch { /* The regular start will acquire ownership and load the programs. */ }
}

// Ask the browser to keep this site's storage. Unasked, a browser that runs short of space
// may delete it without a word, and the wallet's keys are in it. Each browser answers by
// its own rules (Chrome by how much the site is used, Firefox by asking the person), and a
// "no" can become a "yes" later, so it is asked when the wallet starts and again whenever
// the page comes back into view until the answer is yes. The wallet never waits for the
// answer and starts either way. What the browser said is left on the page's root element
// (`data-storage-kept`) for a tool or a person looking; with `?debug` it is also written
// to the console.
let storageKept = false;
function keepStorage(debug) {
  const storage = navigator.storage;
  if (storageKept || !storage?.persist || !storage.persisted) return;
  storage.persisted().then(kept => kept || storage.persist()).then(kept => {
    storageKept = kept === true;
    document.documentElement.dataset.storageKept = String(storageKept);
    if (debug) console.log(`RoundTable page: the browser ${storageKept ? 'keeps' : 'may remove'} this site's storage`);
  }).catch(() => { /* A browser that refuses the question leaves storage as it was. */ });
}

export function startHost(settings, onMessage, onFailure, onElsewhere) {
  hostRequested = true;
  let phase = 'startup';
  let lifecycle, traceStorage;
  let failed = false;
  const fail = (code, kind) => {
    if (failed) return;
    failed = true;
    lifecycle?.stopped();
    recordNavigation(traceStorage, "host-failed");
    discardPreparedWorker();
    onFailure(globalThis.roundtableFail(code, kind, phase));
  };
  if (!globalThis.crossOriginIsolated) { fail('PAGE_ISOLATION', 'SecurityError'); return () => {}; }
  let worker = null, helper = null;
  let owner = false, hostCanProbe = false, filesCanProbe = false;
  if (typeof window !== 'undefined') {
    let storage;
    try { storage = window.sessionStorage; } catch {}
    traceStorage = storage;
    globalThis.roundtableRecentNavigation = () => recentNavigation(storage);
    lifecycle = watchWalletResume({page:window, doc:document, storage,
      owns:() => owner && !failed && phase === 'running',
      probe: id => {
        // Older cached workers interpret an object as their initial configuration.
        // Send a probe only after this worker explicitly negotiated the protocol.
        if (hostCanProbe) worker.postMessage({resumeProbe: id});
        if (filesCanProbe) helper.postMessage({resumeProbe: id});
      },
      gate:blocked=>{
        const root = document.documentElement;
        const wasBlocked=root.hasAttribute('data-wallet-resuming');
        root.toggleAttribute('data-wallet-resuming',blocked);
        if (wasBlocked && !blocked && !failed) globalThis.roundtableWalletViews?.resume();
        let panel=document.getElementById('wallet-resuming');
        if(blocked && !panel){
          panel=document.createElement('div');panel.id='wallet-resuming';panel.setAttribute('role','status');
          panel.textContent='Opening wallet…';document.body.append(panel);
        }
        if(!blocked)panel?.remove();
      },
      reopen:()=>location.reload(), fail:()=>fail('RESUME_TIMEOUT','Error')});
  }
  const early = []; // what the page says before the host's worker exists
  const startWorkers = async () => {
    const fsShared = new SharedArrayBuffer(8 + (32 << 20));
    const netShared = new SharedArrayBuffer(8 + (1 << 20));
    const fsChannel = new MessageChannel(), netChannel = new MessageChannel();
    helper = new Worker('helper-worker.js', { type: 'module', name: 'roundtable-files' });
    helper.onerror = e => { e.preventDefault(); fail('FILES_EXCEPTION', e.error?.name); };
    helper.onmessage = e => {
      if (e.data?.filesReady) filesCanProbe = e.data.resumeProtocol === 1;
      if (Number.isSafeInteger(e.data?.resumeReply)) { lifecycle?.reply('files', e.data.resumeReply); return; }
      if (e.data?.failure === 'FILES_REJECTION' || e.data?.failure === 'FILES_START') fail(e.data.failure, e.data.kind);
    };
    // A custom endpoint goes through the host's normal validation before connecting.
    const prepareElectrum = navigator.locks && settings.returningToProposal && !document.hidden &&
      !new URLSearchParams(location.search).has('electrum') ? settings.electrum : undefined;
    helper.postMessage({ fsShared, fsPort: fsChannel.port1, netShared, netPort: netChannel.port1, prepareElectrum }, [fsChannel.port1, netChannel.port1]);
    // Retain the ports here until compilation succeeds. A failed speculative
    // fetch can retry in a fresh worker before either port changes ownership.
    const compiled = await preparedWorker?.ready;
    if (failed) return;
    worker = compiled ?? hostWorker();
    preparedWorker = null;
    worker.onerror = e => { e.preventDefault(); fail('HOST_EXCEPTION', e.error?.name); };
    worker.onmessage = e => {
      if (failed) return;
      if (Number.isSafeInteger(e.data?.resumeReply)) { lifecycle?.reply('host', e.data.resumeReply); return; }
      if (typeof e.data === 'string') onMessage(e.data);
      else if (e.data?.ready) { phase = 'running'; hostCanProbe = e.data.resumeProtocol === 1; }
      else if (e.data?.failure === 'HOST_START' || e.data?.failure === 'HOST_REJECTION') fail(e.data.failure, e.data.kind);
    };
    worker.postMessage({ fsShared, fsPort: fsChannel.port2, netShared, netPort: netChannel.port2, settings }, [fsChannel.port2, netChannel.port2]);
    for (const text of early.splice(0)) worker.postMessage(text);
  };
  const begin = () => {
    owner = true;
    keepStorage(!!settings.debug);
    document.addEventListener('visibilitychange', () => { if (!document.hidden) keepStorage(!!settings.debug); });
    return startWorkers().catch(error => fail('WORKER_START', error?.name));
  };
  const untilThePageGoes = new Promise(() => {});
  if (!navigator.locks) begin(); // no such lock in this browser: the storage's own lock still refuses a second host
  else navigator.locks.request(WALLET_LOCK, { ifAvailable: true }, (held) => {
    if (held) { begin(); return untilThePageGoes; }
    discardPreparedWorker();
    recordNavigation(traceStorage, 'other-tab');
    onElsewhere();
    // When the other tab lets go, start afresh rather than in a page that has been waiting.
    navigator.locks.request(WALLET_LOCK, () => new Promise((released) => setTimeout(released, 300))).then(() => location.reload());
    return undefined;
  }).catch((error) => fail('WALLET_LOCK', error?.name));
  return (text) => { if (failed) return; if (worker) worker.postMessage(text); else early.push(text); };
}

// The two things only a page can do with files.

// Show the browser's file chooser: onChosen(name, Int8Array) or onCanceled().
// A file too large to be anything the wallet reads is reported empty, so the
// host answers with its own "could not read" message.
const LARGEST_FILE = 2 * 1024 * 1024;
export function chooseFile(accept, onChosen, onCanceled) {
  const input = document.createElement('input');
  input.type = 'file';
  // iOS Files disables custom extensions unless the picker also accepts generic binary data.
  // The host checks the selected file for the requested operation.
  if (accept) input.accept = accept + ',application/octet-stream';
  input.style.display = 'none';
  const controller = new AbortController();
  const done = () => { controller.abort(); input.remove(); };
  const cancel = () => { done(); onCanceled(); };
  input.addEventListener('change', async () => {
    const file = input.files && input.files[0];
    if (!file) { cancel(); return; }
    done();
    let bytes = new Int8Array(0);
    if (file.size <= LARGEST_FILE) {
      try { bytes = new Int8Array(await file.arrayBuffer()); } catch { /* The host reports a read failure. */ }
    }
    onChosen(file.name, bytes);
  }, { signal: controller.signal });
  input.addEventListener('cancel', cancel, { signal: controller.signal });
  document.body.appendChild(input);
  try {
    if (input.showPicker) input.showPicker();
    else input.click();
  } catch { cancel(); }
}

// Offer bytes to the person as a file to save.
export function saveFile(name, bytes) {
  const link = document.createElement('a');
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
  try {
    link.href = url; link.download = name; link.style.display = 'none';
    document.body.appendChild(link); link.click();
  } finally {
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 10000);
  }
}

// A table row and a wallet action can occupy the same pixels across the navigation.
// Consume the second press of that gesture before Compose can act on the new screen.
export function guardTableSelection(root) {
  let press, selection, blocked;
  const windowMs = 500;
  const cancel = event => { event.preventDefault(); event.stopImmediatePropagation(); };
  root.addEventListener('pointerdown', event => {
    blocked = undefined;
    if (!event.isPrimary || event.button !== 0) { selection = press = undefined; return; }
    const now = performance.now();
    const radius = event.pointerType === 'touch' ? 12 : 5;
    if (selection && now - selection.at <= windowMs && event.pointerType === selection.type &&
        Math.hypot(event.clientX - selection.x, event.clientY - selection.y) <= radius) {
      blocked = event.pointerId;
      cancel(event);
    }
    selection = undefined;
    press = { x: event.clientX, y: event.clientY, type: event.pointerType, at: now };
  }, true);
  root.addEventListener('pointerup', event => {
    if (event.pointerId === blocked) cancel(event);
    else if (press) press.at = performance.now();
  }, true);
  // Compose also listens to compatibility mouse and touch events. A synthesized click
  // can follow pointerup even when pointerdown was canceled.
  for (const type of ['mousedown', 'mouseup', 'touchstart', 'touchend', 'click', 'dblclick']) {
    root.addEventListener(type, event => {
      if (blocked !== undefined && (type !== 'click' || event.detail !== 0)) cancel(event);
    }, { capture: true, passive: false });
  }
  const reset = () => { blocked = selection = press = undefined; };
  root.addEventListener('pointercancel', reset, true);
  window.addEventListener('keydown', reset, true);
  window.addEventListener('blur', reset);
  return () => { if (press && performance.now() - press.at <= windowMs) selection = press; };
}
