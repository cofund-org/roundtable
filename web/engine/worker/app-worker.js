// The browser app's host worker (piece 7): the engine (the app binding) and the
// app's host program (web/host, `roundtablehost.mjs`) share this
// worker. The page starts it with the engine's file and socket bridges and the
// app's settings; after that every message is text, one message of the
// page-and-host format in each direction.
//
// The engine here is the test harness's build of the binding; the app's own
// engine build is later work. The nonce marker is kept in the site's own storage,
// in a folder beside the app's data (/roundtable), so that it outlives the page:
// a stand-in, like the desktop's (see src/stored_marker.rs).
import init, * as engine from './pkg/roundtable_engine.js';
import { installEngineCalls } from './engine-calls.js';
const early = [];
let programs;
function loadPrograms() {
  // Both modules can compile without wallet settings, storage ports or ownership.
  return programs ??= Promise.all([init(), import('./roundtablehost.mjs')]);
}
addEventListener('unhandledrejection', e => postMessage({ failure: 'HOST_REJECTION', kind: e.reason?.name }));
onmessage = async (e) => {
  if (Number.isSafeInteger(e.data?.resumeProbe)) {
    const status = globalThis.roundtableHostHealth?.();
    if (status) postMessage({ resumeReply: e.data.resumeProbe, status });
    return;
  }
  if (e.data?.prepareHost) {
    loadPrograms().then(() => postMessage({ prepared: true }), () => postMessage({ preparationFailed: true }));
    return;
  }
  if (typeof e.data === 'string') {
    // The page may speak before the host program has loaded.
    if (globalThis.roundtableFromPage) globalThis.roundtableFromPage(e.data); else early.push(e.data);
    return;
  }
  try {
    await loadPrograms();
    engine.start(e.data.fsShared, e.data.fsPort, e.data.netShared, e.data.netPort);
    installEngineCalls(engine);
    engine.engine_install_stored_marker('/roundtable-nonce-markers');
    globalThis.roundtableSettings = e.data.settings;
    globalThis.roundtableToPage = (text) => postMessage(text);
    globalThis.roundtableOpenHost();
    postMessage({ ready: true, resumeProtocol: 1 });
    for (const text of early.splice(0)) globalThis.roundtableFromPage(text);
  } catch (error) {
    postMessage({ failure: 'HOST_START', kind: error?.name });
  }
};
