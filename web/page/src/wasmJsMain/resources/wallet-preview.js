// Read-only first frame of a returning V3 wallet. An unsupported scene belongs to Compose.
const livePhases = new Set(['REVIEW_REQUIRED', 'APPROVED', 'SIGNING', 'WAITING_FOR_OTHERS', 'FINALIZING']);
const integer = Number.isSafeInteger;
const sats = n => n.toLocaleString('en-US') + ' sats';
const typeOf = m => m?.type?.split('.').pop();
const overlays = ['RestoreDraft', 'RecoveryKit', 'SettingsSeed', 'InvitationScanner', 'InvitationQr', 'DeveloperLog'];
const alignedRows = new WeakMap();
function selectedRow(tables) {
  if (!alignedRows.has(tables)) {
    const row = tables.workspace.tables?.find(t => t.id === tables.workspace.selectedTableId);
    alignedRows.set(tables, row && JSON.stringify(row.snapshot) === JSON.stringify(tables.snapshot) ? row : null);
  }
  return alignedRows.get(tables);
}

export function returningWallet(state, requested) {
  const get = name => state.get(name)?.value;
  const open = state.get('Opening'), tables = state.get('Tables'), routes = state.get('Routes');
  const s = tables?.snapshot, w = tables?.workspace, u = get('WalletState');
  if (overlays.some(name => !state.has(name)) || !open?.opened || open.failed || typeOf(s) !== 'Wallet' || !routes || !u || !w?.selectedTableId ||
      w.showTables || w.menus?.length || routes.welcome || routes.create || routes.join || s.selectedTab === 'TABLE' ||
      !s.identity?.walletId || u.walletId !== s.identity.walletId || s.requiresReopen ||
      s.walletUpdatesUnavailable || s.backendHealth === 'UNAVAILABLE' || s.runtimeNotice || s.statusMessage ||
      u.browseProposals || u.leaveRequest || u.sendError || u.preparingPayment || u.preparationUncertain ||
      u.recoveredPreparationId || u.preparationRecoveryUnavailable || u.commandRecoveryUnavailable ||
      get('Message') || get('SettingsSeed') || get('RecoveryKit') || get('RestoreDraft') ||
      get('DeveloperLog')?.visible || get('InvitationQr') || get('InvitationScanner')) return null;
  // The host publishes both copies as a pair, including deliberate mismatches during transitions.
  const row = selectedRow(tables);
  if (!row) return null;
  if (!Array.isArray(s.transactions) || !s.proposalOverview) return null;
  const balance = s.confirmedBalanceSats + s.pendingBalanceSats;
  if (!integer(s.confirmedBalanceSats) || !integer(s.pendingBalanceSats) || !integer(balance) || balance < 0) return null;
  const page = u.page ?? 'NONE';
  if (requested && (requested.table !== row.id || requested.wallet !== u.walletId)) return null;
  if (page !== 'NONE' && !(page === 'REVIEW' && requested?.id === u.reviewId)) return null;

  const motions = s.motions ?? [];
  // Complex cards (closure, blocked group, private draft, hidden payments) use the full
  // renderer's lifecycle presentation. Never resurrect a payment which already entered Activity.
  if (motions.some(m => !livePhases.has(m.status?.phase) || m.status?.tally?.work === 'BLOCKED' ||
      m.isPrivateDraft || m.unresolvedCommand || m.dismissedNewActivity || s.transactions.some(t => t.transactionId === m.id))) return null;
  const motion = requested ? motions.find(m => m.id === requested.id && m.incarnation === requested.incarnation) :
    motions.find(m => m.id === u.proposalAnchorId) ?? motions[Math.min(u.proposalAnchorIndex ?? 0, motions.length - 1)];
  if (requested && !motion) return null;
  if (!balance && !motion && !s.transactions.length && s.walletFreshness?.state !== 'COMPLETE') return null;
  const selected = s.selectedMotion;
  const detail = page === 'REVIEW' && !u.reviewLoading && selected?.summary?.id === requested?.id &&
    (selected?.incarnation ?? selected?.summary?.incarnation) === requested?.incarnation && selected?.review && selected.summary.paymentDetailsAvailable ? selected.summary : null;
  return { table: row.id, wallet: u.walletId, name: s.tableName || 'Wallet', balance, motion, detail,
    requested, transactions: s.transactions, threshold: s.threshold, members: s.participantCount };
}

const amount = m => {
  if (!m?.paymentDetailsAvailable) return '';
  const n = m.amountSats === 0 ? m.selfTransferSats : m.amountSats;
  return integer(n) && n >= 0 ? sats(n) : '';
};

// Clone the duplicate-tab header so the browser uses the same fonts, sizing and spacing.
export function walletPageHeader(network) {
  const header = document.querySelector('#wallet-elsewhere > header').cloneNode(true);
  const label = header.querySelector('.brand-network');
  label.removeAttribute('id');
  label.textContent = network;
  return header;
}

export class WalletPreview {
  constructor(panel, network, onOpen, onRelease, onNavigate) {
    this.panel = panel;
    // Only static labels live in the DOM. Wallet values are drawn, just like the shared UI.
    panel.innerHTML = `<aside>Research preview. Do not store real funds.</aside><div class="preview-body">
      <header><button type="button" class="switch" aria-label="Switch table"><canvas class="name"></canvas><canvas class="quorum"></canvas></button><button type="button" class="members">Members</button></header><canvas class="balance"></canvas><div class="preview-actions" aria-hidden="true"></div>
      <section class="proposal"><h2>Proposal</h2><article><canvas class="card-title"></canvas>
      <canvas class="destination"></canvas><canvas class="fee"></canvas>
      <footer><span role="status"></span><button type="button">View</button></footer></article></section>
      <section class="activity"><h2>Activity</h2><div></div></section></div>`;
    this.el = selector => panel.querySelector(selector);
    this.network = network;
    const button = this.el('footer button');
    this.release = () => { this.pressing = false; onRelease(); };
    this.start = () => { this.pressing = true; this.pressed = this.card; };
    button.addEventListener('pointerdown', this.start);
    button.addEventListener('keydown', e => { if (!e.repeat && [' ', 'Enter'].includes(e.key)) this.start(); });
    for (const route of ['members', 'switch']) {
      const control = this.el('.' + route);
      const start = () => { this.pressing = true; this.pressed = this.current; };
      control.addEventListener('pointerdown', start);
      control.addEventListener('keydown', e => { if (!e.repeat && [' ', 'Enter'].includes(e.key)) start(); });
      control.addEventListener('click', () => {
        const target = this.pressing ? this.pressed : this.current;
        if (target) onNavigate(route, target);
        this.release();
      });
    }
    const end = () => setTimeout(this.release, 0); // Native click follows pointerup/keyup.
    this.events = new AbortController();
    for (const event of ['pointerup', 'pointercancel', 'keyup', 'blur']) {
      window.addEventListener(event, end, {signal: this.events.signal, capture: true});
    }
    button.addEventListener('click', () => {
      const target = this.pressing ? this.pressed : this.card;
      if (target) onOpen(target);
      this.release();
    });
    this.resize = new ResizeObserver(() => { if (this.current && !panel.hidden) this.draw(); });
    this.resize.observe(panel);
  }
  show(model) {
    if (!this.pageHeader) {
      this.pageHeader = walletPageHeader(this.network);
      this.panel.prepend(this.pageHeader);
    }
    this.current = model;
    this.panel.hidden = false;
    this.card = model.motion && !model.requested ? { table: model.table, wallet: model.wallet,
      id: model.motion.id, incarnation: model.motion.incarnation } : null;
    const review = !!model.requested;
    this.panel.dataset.screen = review ? (model.detail ? 'review' : 'opening-review') : 'home';
    this.el('footer button').hidden = !this.card;
    this.el('.proposal').hidden = !model.motion;
    this.el('.fee').hidden = !model.detail || !integer(model.detail.feeSats);
    this.el('.activity').hidden = review || model.transactions.length === 0;
    this.el('h2').textContent = review ? 'Payment details' : 'Proposal';
    this.el('[role=status]').textContent = review ? (model.detail ? 'Opening full review…' : 'Opening proposal…') :
      (model.motion?.status?.tally?.projectionPending ? 'Checking approvals…' : !model.motion?.paymentDetailsAvailable ? 'Checking payment details…' : '');
    this.draw();
  }
  draw() {
    const m = this.current;
    const write = (canvas, text, size, weight = 400, wrap = false) => {
      const width = canvas.clientWidth;
      if (!width) return;
      const ctx = canvas.getContext('2d'), scale = devicePixelRatio || 1;
      const font = weight + ' ' + size + 'px ui-monospace, monospace';
      ctx.font = font;
      const chars = Math.max(1, Math.floor(width / ctx.measureText('0').width));
      const lines = wrap ? (text.match(new RegExp('.{1,' + chars + '}', 'gu')) ?? ['']) : [text];
      const height = Math.ceil(size * 1.5 * lines.length);
      canvas.style.height = height + 'px';
      canvas.width = Math.ceil(width * scale); canvas.height = Math.ceil(height * scale);
      ctx.scale(scale, scale); ctx.font = font; ctx.fillStyle = getComputedStyle(canvas).color;
      lines.forEach((line, i) => ctx.fillText(line, 0, size + i * size * 1.5, width));
    };
    const inlineHeading = this.panel.clientWidth >= 900 && !m.requested;
    write(this.el('.name'), inlineHeading ? m.name + '  ·  ' + m.threshold + ' of ' + m.members : m.name + '  ⌄', 15, 600);
    write(this.el('.quorum'), m.threshold + ' of ' + m.members + ' · ' + this.network, 12);
    write(this.el('.balance'), sats(m.balance), this.panel.clientWidth >= 960 ? 54 : this.panel.clientWidth < 420 ? 36 : 40, 600);
    if (m.motion) {
      const source = m.detail ?? m.motion;
      write(this.el('.card-title'), source ? amount(source) || 'Payment proposal' : 'Payment proposal', 24, 600);
      const dest = source?.paymentDetailsAvailable ? source.recipientAddress : '';
      write(this.el('.destination'), dest ? (m.requested ? dest : 'to ' + dest.slice(0, 12) + '…' + dest.slice(-8)) : '', 13, 400, !!m.requested);
      if (!this.el('.fee').hidden) write(this.el('.fee'), 'Network fee  ' + sats(m.detail.feeSats), 14);
    }
    if (!this.el('.activity').hidden) {
      const rows = this.el('.activity div'), items = m.transactions.slice(0, 3);
      while (rows.children.length > items.length) rows.lastChild.remove();
      items.forEach((t, i) => {
        const line = rows.children[i] ?? rows.appendChild(document.createElement('canvas'));
        const change = t.balanceChangeSats;
        const label = t.selfTransfer ? 'Self-transfer · Net change' : change > 0 ? 'Received' : 'Balance change';
        write(line, label + ' · ' + (t.confirmed ? 'Confirmed' : 'Pending') +
          (integer(change) ? '   ' + (change > 0 ? '+' : '') + sats(change) : ''), 14);
      });
    }
  }
  hide() {
    this.current = this.card = null;
    this.panel.hidden = true;
    document.getElementById('startup-status')?.removeAttribute('hidden');
  }
  dispose() {
    this.resize.disconnect(); this.events.abort();
    this.current = this.card = this.pressed = null;
    this.panel.replaceChildren(); this.panel.remove();
  }
}
