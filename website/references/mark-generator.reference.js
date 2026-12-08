// RoundTable mark — reference generator, lifted verbatim from the design file.
// Pure function: (frame:int, opt) -> { dotRows, ringRows, hotRows, status, flash }
// Each *Rows is an array of strings (one per grid row) to render in a monospace font with white-space:pre.
// Layers stack: ringRows (faint ink 20%) under dotRows (accent purple) under hotRows (ink, or grey when abandoned).
// Grid: cols×rows cells; a cell is 0.66em wide × 1em tall (cw = 0.66). Default 70×52 at font-size S.
// Options: { seatN, cols, rows, S, stream, seating:[bool], signed:[bool], sigDone, calm, solo }
// Clock: advance frame every 70ms (setInterval). Welcome loop is LOOP frames long.

// The sample is a RoundTable outer event as a relay stores it (docs/protocol.md §6): kind 9389, no
// tags, sealed content. Its values are illustrative and use only the glyph sheets' characters
// (no 0, h, j or capitals); the sheets have no "_", so created_at draws with a gap.
const EV_SRC = '{"id":"4f1c9e7b6a2d8e37ad27a","pubkey":"a3e57c1f82d95c6e9b4","created_at":1796731265,"kind":9389,"tags":[],"content":"a3k9qx2mpzr7tl1vyc8wnqbf4ke6skdu5gt","sig":"9e2b51d8f9a441d7c3f"}';
const TX_HEX = '02000000000101e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b8550100000000fdffffff02a0860100000000001600143f2b6e9d5c8a1b4e7f0d2c6a9b8e5d4c3a2f1e0b';
const TX_DENSE = TX_HEX.replace(/[01]/g, '8');
const LOOP = 156, SPACING = R * 2 + dOut * 2 + 2;

function asciiLogo(frame, opt) {
    const src = EV_SRC;
    const o = opt || {};
    const cols = o.cols || 70, rows = o.rows || 52, cw = 0.66, S = o.S || 22;
    const R = S * 0.80, dOut = S * 0.23, dMid = S * 0.40;
    const f = frame || 0;
    const LOOP = 156, SPACING = R * 2 + dOut * 2 + 2;
    const scroll = f * 0.1;
    const halfW = (cols - 1) / 2 * cw;
    const halfH = (rows - 1) / 2;
    const waveMax = Math.min(halfW, halfH) - 1.4;

    const solo = true;
    const build = (n) => {
      const seatN = o.seatN || (solo ? 6 : 3 + (((n * 7) % 5) + 5) % 5);
      const t = solo ? f % LOOP : ((f + n * 47) % LOOP + LOOP) % LOOP;
      const cx = solo ? 0 : n * SPACING - scroll;
      const seg = (a, b) => Math.max(0, Math.min(1, (t - a) / (b - a)));
      // recoil: the table draws in as the transaction leaves, then eases back
      // crisp: the table snaps in over three frames, holds, snaps back — a step, not a breath
      const snap = (x) => x <= 0 ? 0 : x >= 1 ? 1 : x * x * (3 - 2 * x);
      const stepIn = (a, b, c, d) => snap((t - a) / (b - a)) - snap((t - c) / (d - c));
      const kS = o.seating ? 1
        : o.signed ? (o.sigDone ? 1 - 0.16 * (snap(((f % 60) - 2) / 3) - snap(((f % 60) - 16) / 3)) : 1)
        : 1 - 0.16 * stepIn(118, 121, 132, 135);
      const Rk = R * kS, dOutK = dOut * kS;
      // the seats hold their places while the table is snapped in — rotation resumes as it releases
      const spinF = (o.seating || o.signed) ? 0 : f;
      const pos = [[cx, 0]];
      for (let i = 0; i < seatN; i++) {
        const a = (-Math.PI / 2) + i * 2 * Math.PI / seatN + (o.seating || o.signed ? 0 : spinF * (o.calm ? 0.009 : 0.026)) + (solo ? 0 : n * 0.7);
        pos.push([cx + Math.cos(a) * Rk, Math.sin(a) * Rk]);
      }
      const signers = [1, 1 + Math.floor(seatN / 3), 1 + Math.floor(2 * seatN / 3)]
        .filter((x, i, arr) => x >= 1 && x <= seatN && arr.indexOf(x) === i);
      const packets = [], hotSeats = {}, faint = {};
      let centerHot = false, wave = -1, status = 'IDLE', waveAt = null, flash = -1;
      if (o.seating) {
        for (let i = 1; i <= seatN; i++) if (!o.seating[i - 1]) faint[i] = true;
        if (o.seating.filter(Boolean).length < 2) faint[0] = true;
        const relayLive = (o.seating || []).filter(Boolean).length > 1;
        return { cx, pos, packets, hotSeats, faint, centerHot: false, wave, status: 'SEATING', relayLive };
      }
      const trail = (from, to, u) => {
        [[u, 1.6], [u - 0.11, 1.2], [u - 0.22, 0.8]].forEach((p) => {
          if (p[0] < 0 || p[0] > 1) return;
          packets.push([from[0] + (to[0] - from[0]) * p[0], from[1] + (to[1] - from[1]) * p[0], p[1]]);
        });
      };
      if (o.signed) {
        const live = [];
        for (let i = 1; i <= seatN; i++) { if (o.signed[i - 1]) live.push(i); else faint[i] = true; }
        if (!live.length) faint[0] = true;
        let wv = -1, relayHot = false, fl = -1;
        if (o.sigDone) {
          wv = -1;
          relayHot = false;
          const ph = f % 60, snapped = ph >= 2 && ph < 18;
          fl = snapped ? 0 : -1;
          if (snapped) for (let i = 1; i <= seatN; i++) hotSeats[i] = true;
        } else if (live.length) {
          const per = 36, idx = live[Math.floor(f / per) % live.length], u = ((f % per) / per) / 0.62;
          if (u <= 1) { trail(pos[idx], pos[0], u); hotSeats[idx] = true; relayHot = u > 0.8; }
        }
        return { cx, pos, packets, hotSeats, faint, centerHot: relayHot, wave: wv, waveAt: null, status: o.sigDone ? 'BROADCAST' : 'SIGNING', relayLive: live.length > 0, flash: fl };
      }
      if (t >= 18 && t < 34) { status = 'PROPOSAL'; hotSeats[1] = true; trail(pos[1], pos[0], seg(18, 34)); }
      else if (t >= 34 && t < 42) { status = 'RELAY'; centerHot = true; hotSeats[1] = true; }
      else if (t >= 42 && t < 58) {
        status = 'SHARED'; centerHot = true; hotSeats[1] = true;
        const u = seg(42, 58);
        for (let i = 2; i <= seatN; i++) trail(pos[0], pos[i], u);
      } else if (t >= 58 && t < 94) {
        status = 'SIGNING'; hotSeats[1] = true;
        signers.forEach((sIdx, i) => {
          const a = 58 + i * 12, b = a + 12;
          if (t >= a) hotSeats[sIdx] = true;
          if (t >= a && t < b) trail(pos[sIdx], pos[0], seg(a, b));
        });
      } else if (t >= 94 && t < 102) {
        status = 'THRESHOLD'; centerHot = true; hotSeats[1] = true;
        signers.forEach((i) => { hotSeats[i] = true; });
      } else if (t >= 102 && t < 114) {
        // the relay's last act: the completed transaction back to every seat
        status = 'COMPLETE'; centerHot = true; hotSeats[1] = true;
        const u = seg(102, 114);
        for (let i = 1; i <= seatN; i++) trail(pos[0], pos[i], u);
        signers.forEach((i) => { hotSeats[i] = true; });
      } else if (t >= 114 && t < 120) {
        // the proposer's seat is the one that sends — it flares alone, relay dark
        status = 'BROADCAST'; centerHot = false; hotSeats[1] = true;
      } else if (t >= 120 && t < 135) {
        // the transaction leaves the table: from every seat, straight outward along its spoke,
        // thinning as it goes and gone before the frame — the relay stays dark
        status = 'BROADCAST'; centerHot = false; flash = 0;
        for (let i = 1; i <= seatN; i++) hotSeats[i] = true;
      }
      return { cx, pos, packets, hotSeats, faint, centerHot, wave, waveAt, status, flash, kS };
    };

    const tables = [];
    if (solo) tables.push(build(0));
    else {
      const first = Math.floor((scroll - halfW) / SPACING) - 1;
      const last = Math.floor((scroll + halfW) / SPACING) + 1;
      for (let n = first; n <= last; n++) tables.push(build(n));
    }

    const dotRows = [], ringRows = [], hotRows = [];
    const counters = {}, liveOff = Math.floor(f * (o.stream || 1.7));
    let k = o.streamDiv ? Math.floor(f / o.streamDiv) : liveOff;
    const reach = R + dOut + 3;
    for (let r = 0; r < rows; r++) {
      let dl = '', rl = '', hl = '';
      for (let c = 0; c < cols; c++) {
        const px = (c - (cols - 1) / 2) * cw, py = (r - (rows - 1) / 2);
        let seat = -1, tb = null, inPacket = false, onWave = false, onRing = false;
        for (const T of tables) {
          if (Math.abs(px - T.cx) > reach) continue;
          for (let i = 0; i < T.pos.length; i++) {
            const rr = (i === 0 ? dMid : dOut) * (T.kS || 1);
            if ((px - T.pos[i][0]) ** 2 + (py - T.pos[i][1]) ** 2 <= rr * rr) { seat = i; tb = T; break; }
          }
          if (seat >= 0) break;
          for (const p of T.packets) {
            if ((px - p[0]) ** 2 + (py - p[1]) ** 2 <= p[2] * p[2]) { inPacket = true; tb = T; break; }
          }
          if (inPacket) break;
          const d = Math.sqrt((px - T.cx) ** 2 + py * py);
          const dw = T.waveAt ? Math.sqrt((px - T.waveAt[0]) ** 2 + (py - T.waveAt[1]) ** 2) : d;
          if (T.wave > 0 && Math.abs(dw - T.wave) < 0.9) {
            // spread thins the band: near the relay it is solid, at the edge only fragments survive
            const spread = Math.max(0, Math.min(1, (T.wave - R) / (waveMax - R)));
            const keep = ((c * 7 + r * 13) % 10) / 10 < 1 - spread * spread * 0.95;
            if (keep) { onWave = true; tb = T; break; }
          }
          if (Math.abs(d - R * (T.kS || 1)) < (cols >= 60 ? 0.32 : 0.5) && (c + r) % (cols >= 60 ? 3 : 2) === 0) { onRing = true; tb = T; }
        }
        const isHot = inPacket || onWave || (tb && seat === 0 && tb.centerHot) || (tb && seat > 0 && tb.hotSeats[seat]);
        let ch;
        if ((o.seating || o.signed) && seat >= 0) {
          const ck = 's' + seat;
          counters[ck] = (counters[ck] || 0) + 1;
          const moving = seat === 0 ? !!(tb && tb.relayLive) : !(tb && tb.faint[seat]);
          ch = src[(counters[ck] + (moving ? liveOff : 0)) % src.length];
        } else {
          ch = src[k++ % src.length];
        }
        if (onWave || (inPacket && tb && tb.flash >= 0)) ch = TX_DENSE[(c * 3 + r * 17 + f) % TX_DENSE.length];
        // broadcast: the seats stop speaking Nostr and fill with the transaction itself
        if (tb && tb.flash >= 0 && seat > 0) ch = TX_DENSE[(c * 5 + r * 11 + Math.floor(f / 5)) % TX_DENSE.length];
        if (isHot) { hl += ch; dl += ' '; rl += ' '; }
        else if (seat >= 0 && tb && tb.faint[seat]) { hl += ' '; dl += ' '; rl += ch; }
        else if (seat >= 0) { hl += ' '; dl += ch; rl += ' '; }
        else { hl += ' '; dl += ' '; rl += onRing ? '.' : ' '; }
      }
      dotRows.push(dl); ringRows.push(rl); hotRows.push(hl);
    }
    const mid = tables.reduce((a, b) => (Math.abs(b.cx) < Math.abs(a.cx) ? b : a), tables[0]);
    return { dotRows, ringRows, hotRows, flash: mid.flash == null ? -1 : mid.flash, status: mid ? mid.status : '' };
  }


module.exports = { asciiLogo };
