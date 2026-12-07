// Fixed categories only; never record file names, addresses, IDs or action payloads.
const events = new Set([
  'fresh-document', 'cached-departure', 'cached-return', 'ready', 'unresponsive', 'other-tab', 'host-failed',
  'host-starting', 'catalog-open', 'catalog-error', 'traversal'
]);
const traceKey = 'roundtable.navigation-trace.v1';
export function recordNavigation(storage, event) {
  if (!events.has(event))
    return;
  try {
    const recent = JSON.parse(storage.getItem(traceKey) || '[]');
    const safe = Array.isArray(recent) ?
        recent.filter(r => events.has(r?.event) && Number.isFinite(r.time)).slice(-11) :
        [];
    safe.push({event, time: Date.now()});
    storage.setItem(traceKey, JSON.stringify(safe));
  } catch {
  }
}
export function recentNavigation(storage) {
  try {
    const recent = JSON.parse(storage.getItem(traceKey) || '[]');
    return recent.filter(r => events.has(r?.event)).map(r => r.event).join(' → ') || null;
  } catch {
    return null;
  }
}

// Probe the two existing worker event loops on a bfcache return. Neither probe
// opens storage, acquires a second lock, or sends a wallet command.
export function watchWalletResume({page, doc, storage, probe, reopen, fail, gate, owns, delay = 10000}) {
  const retryKey = 'roundtable.resume-attempt.v1';
  let serial = 0, pending = false, timer, waiting, tries, leaving = false;
  function note(event) {
    recordNavigation(storage, event);
  }
  function clear() {
    clearTimeout(timer);
    pending = false;
    waiting = undefined;
    gate(false);
  }
  function retry() {
    clear();
    note('unresponsive');
    // sessionStorage is session- and origin-local. If unavailable, never loop.
    try {
      const entry = page.history?.state?.roundtableWalletView || 'root';
      if (storage.getItem(retryKey) !== entry) {
        storage.setItem(retryKey, entry);
        reopen();
        return;
      }
    } catch {
    }
    fail();
  }
  function check() {
    clearTimeout(timer);
    if (!pending || doc.hidden || leaving)
      return;
    if (!owns()) {
      clear();
      return;
    }  // Startup/another owner follows the regular acquire path.
    const id = ++serial;
    waiting = new Set(['host', 'files']);
    probe(id);
    timer = setTimeout(() => {
      if (!pending || doc.hidden || id !== serial)
        return;
      if (++tries < 2)
        check();
      else
        retry();
    }, delay);
  }
  page.addEventListener('pagehide', event => {
    leaving = true;
    clearTimeout(timer);
    waiting = undefined;
    serial++;
    if (event.persisted && owns()) {
      gate(true);
      note('cached-departure');
    }
  });
  page.addEventListener('pageshow', event => {
    leaving = false;
    if (!event.persisted) {
      note('fresh-document');
      return;
    }
    if (!owns()) {
      clear();
      return;
    }
    note('cached-return');
    gate(true);
    pending = true;
    tries = 0;
    check();
  });
  doc.addEventListener('visibilitychange', () => {
    if (doc.hidden) {
      clearTimeout(timer);
      waiting = undefined;
      serial++;
    } else if (pending)
      check();
  });
  return {
    reply(channel, id) {
      if (!pending || id !== serial || !waiting?.delete(channel))
        return;
      if (!waiting.size) {
        note('ready');
        clear();
        try {
          storage.removeItem(retryKey);
        } catch {
        }
      }
    },
    stopped() {
      clear();
    },
  };
}
