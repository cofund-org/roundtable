// This must also work when the page module or either worker cannot start.
(() => {
  const key = 'roundtable.last-fatal.v1';
  const codes = new Set(['PAGE_ASSET', 'PAGE_EXCEPTION', 'PAGE_REJECTION', 'PAGE_ISOLATION',
    'WALLET_LOCK', 'RESUME_TIMEOUT', 'WORKER_START', 'HOST_START', 'HOST_EXCEPTION', 'HOST_REJECTION',
    'FILES_START', 'FILES_EXCEPTION', 'FILES_REJECTION']);
  const kinds = new Set(['Error', 'TypeError', 'RangeError', 'RuntimeError', 'CompileError',
    'LinkError', 'QuotaExceededError', 'SecurityError', 'NetworkError', 'UnknownError']);
  const validBuild = v => typeof v === 'string' && /^(development|[0-9a-f]{16})$/.test(v);
  let current;
  const valid = r => r && codes.has(r.code) && kinds.has(r.kind) && validBuild(r.build) &&
    ['startup', 'running'].includes(r.phase) && typeof r.time === 'string' &&
    /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/.test(r.time);
  function previous() {
    try { const record = JSON.parse(sessionStorage.getItem(key)); return valid(record) ? record : null; }
    catch { return null; }
  }
  const describe = r => r.code + ' · ' + r.kind + ' · ' + r.phase + ' · ' + r.time + ' · build ' + r.build;
  function show() {
    if (!document.body || !current || document.getElementById('fatal-report')) return;
    document.documentElement.removeAttribute('data-wallet-resuming');
    document.getElementById('wallet-resuming')?.remove();
    const root = document.getElementById('root');
    root.hidden = true;
    document.getElementById('wallet-preview')?.remove();
    globalThis.roundtableWalletReturn?.finish();
    root.dataset.screen = 'Failed';
    document.getElementById('startup-status')?.remove();
    const report = document.createElement('main');
    report.id = 'fatal-report';
    report.setAttribute('role', 'alert');
    const title = document.createElement('h1');
    title.textContent = 'The wallet stopped';
    const detail = document.createElement('p');
    detail.textContent = describe(current);
    const reload = document.createElement('button');
    reload.type = 'button'; reload.textContent = 'Reload wallet';
    reload.addEventListener('click', () => location.reload());
    report.append(title, detail, reload);
    document.body.append(report);
  }
  function phase() {
    const screen = document.getElementById('root')?.dataset.screen;
    return screen && !screen.startsWith('Opening') ? 'running' : 'startup';
  }
  function fail(code, kind, when = phase()) {
    if (!current) {
      const build = document.querySelector('meta[name="roundtable-build"]')?.content;
      current = { code: codes.has(code) ? code : 'PAGE_EXCEPTION',
        kind: kinds.has(kind) ? kind : 'Error', phase: when === 'running' ? 'running' : 'startup',
        build: validBuild(build) ? build : 'development', time: new Date().toISOString() };
      try { sessionStorage.setItem(key, JSON.stringify(current)); } catch { /* The screen still works. */ }
      console.error('RoundTable wallet stopped', describe(current));
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', show, { once: true });
    else show();
    return describe(current);
  }
  globalThis.roundtableFail = fail;
  globalThis.roundtableLastFailure = () => { const r = current || previous(); return r ? describe(r) : null; };
  addEventListener('error', e => {
    if (e.target instanceof HTMLScriptElement) fail('PAGE_ASSET', 'NetworkError', 'startup');
    else if (e instanceof ErrorEvent) fail('PAGE_EXCEPTION', e.error?.name);
  }, true);
  addEventListener('unhandledrejection', e => fail('PAGE_REJECTION', e.reason?.name));
})();
