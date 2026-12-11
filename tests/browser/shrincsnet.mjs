// A Post-quantum table (P2MR, SHRINCS signatures) on the live Shrincsnet network, driven in
// real headless Chrome profiles (one per seat) through the page's wire messages. The rule is
// SHRINCSNET_QUORUM: 2-of-2 (the default), 2-of-3 or 3-of-5; it is kept in state.json.
//   node shrincsnet.mjs <bundle> <run dir> <repo root> form
//   node shrincsnet.mjs <bundle> <run dir> <repo root> pay [recipient address]
//   node shrincsnet.mjs <bundle> <run dir> <repo root> conflicts [recipient address]
//   node shrincsnet.mjs <bundle> <run dir> <repo root> competing [recipient address]
// form: serves the bundle, opens a profile per seat (<run dir>/seat-1 … seat-n), forms the
//   table over the public relays and prints its receive address. The profiles and <run dir>/state.json
//   stay on disk for the second phase.
// Funding is manual: send test coins to that address from https://faucet.shrincsnet.com
//   (proof-of-work gated, so a person does it), then run the second phase.
// pay: reopens every profile on the same address, waits for a confirmed balance, has the
//   founder propose half of it (to the recipient given, or else back to the table), the next
//   threshold − 1 seats approve, and follows the transaction through the explorer until it
//   confirms and every seat, signer or not, lists it. The proposal's txid is kept in
//   state.json: a later run approves it if every signing seat holds it, and otherwise declines
//   it on the founder's seat and proposes again. It prints
//   the txid, weight and vsize, and the size of each signature in the witness (790 bytes for a
//   stateful SHRINCS signature, 5,778 for a stateless one).
// conflicts (three or more seats): seat 1 proposes three payments before anyone signs; seats 2
//   and 3 sign different ones; once one confirms, the others must never reach the chain, must
//   leave every wallet page and open as spent with nothing to approve. Then seats 2 and 3 propose
//   at once, seat 1 signs both, and only seat 2's confirms.
// Nothing here talks to a local chain: Electrum, relays and explorer are the public ones.
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { connect } from "./cdp.mjs";

const [site, run, repo, phase, recipientArg] = process.argv.slice(2);
if (!site || !run || !repo || !["form", "pay", "conflicts", "competing"].includes(phase)) {
  console.error("usage: node shrincsnet.mjs <bundle> <run dir> <repo root> form|pay|conflicts|competing [recipient]");
  process.exit(2);
}
const explorer = "https://mempool.shrincsnet.com/api";
const stateFile = path.join(run, "state.json");
const QUORUMS = {
  "2-of-2": { name: "TWO_OF_TWO", members: 2, threshold: 2 },
  "2-of-3": { name: "TWO_OF_THREE", members: 3, threshold: 2 },
  "3-of-5": { name: "THREE_OF_FIVE", members: 5, threshold: 3 },
};
// The rule of this run: the one state.json keeps, else SHRINCSNET_QUORUM.
const rule = fs.existsSync(stateFile)
  ? JSON.parse(fs.readFileSync(stateFile, "utf8")).quorum ?? "2-of-2"
  : process.env.SHRINCSNET_QUORUM || "2-of-2";
const quorum = QUORUMS[rule];
if (!quorum) {
  console.error("SHRINCSNET_QUORUM must be one of " + Object.keys(QUORUMS).join(", "));
  process.exit(2);
}
const NAMES = ["Avery", "Riley", "Jordan", "Casey", "Morgan"];
const minutes = (n) => n * 60000;
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
let label = "start";
const mark = (s) => {
  label = s;
  console.log(new Date().toISOString().slice(11, 19), s);
};
async function until(fn, ms = 120000) {
  const end = Date.now() + ms;
  do {
    try {
      const r = await fn();
      if (r) return r;
    } catch {}
    await delay(500);
  } while (Date.now() < end);
  throw Error("timeout at " + label);
}
const procs = [], clients = [];
const wire = "org.roundtable.";
const send = (p, msg) =>
  p.eval("host.postMessage(" + JSON.stringify(JSON.stringify(msg)) + ");true");
const act = (p, type, fields = {}) =>
  send(p, {
    type: wire + "RoundtablePageToHost.Act",
    action: { type: wire + "RoundtableAction." + type, ...fields },
  });
const marker = (p) => p.eval("document.getElementById('root')?.dataset.screen || ''");
const wait = (p, re, ms) => until(async () => re.test(await marker(p)), ms);
const watch = `const W=window.Worker; window.Worker=function(...a){const w=new W(...a);if(a[1]?.name==='roundtable-host'){window.host=w;w.addEventListener('message',e=>{if(typeof e.data!=='string')return;const m=JSON.parse(e.data);if(m.type.endsWith('.Tables'))window.tables=m;if(m.type.endsWith('.WalletState'))window.ui=m.value;if(m.type.endsWith('.SaveFile'))window.file=m;})}return w};window.Worker.prototype=W.prototype;`;
const chrome =
  process.env.CHROME || "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

async function serve(port) {
  const server = spawn(
    process.execPath,
    [path.join(repo, "tests/browser/serve-page.mjs"), "--as-hosted", "--people", "1",
      "--port", String(port), "--dir", path.resolve(site)],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  procs.push(server);
  await Promise.race([
    once(server.stdout, "data"),
    once(server, "exit").then(([code]) => {
      throw Error("local page server exited with " + code + " (port " + port + " in use?)");
    }),
  ]);
}

// One profile, kept on disk between the phases. Its console goes to <seat>/console.log, and
// warnings and errors are echoed here too.
async function seat(id, url) {
  const userDir = path.join(run, id);
  fs.mkdirSync(userDir, { recursive: true, mode: 0o700 });
  fs.rmSync(path.join(userDir, "DevToolsActivePort"), { force: true });
  const browser = spawn(
    chrome,
    [
      "--headless=new",
      "--window-size=1380,1000",
      "--force-device-scale-factor=1",
      "--no-first-run",
      "--no-default-browser-check",
      "--disable-background-networking",
      "--enable-unsafe-swiftshader",
      "--remote-debugging-port=0",
      "--user-data-dir=" + userDir,
      "about:blank",
    ],
    { stdio: "ignore" },
  );
  procs.push(browser);
  const cport = await until(() =>
    fs.readFileSync(path.join(userDir, "DevToolsActivePort"), "utf8").split("\n")[0],
  );
  const targets = await (await fetch("http://127.0.0.1:" + cport + "/json/list")).json();
  const log = fs.createWriteStream(path.join(userDir, "console.log"), { flags: "a" });
  log.write("---- " + new Date().toISOString() + " " + phase + "\n");
  const p = await connect(targets.find((t) => t.type === "page"), (event) => {
    let line;
    if (event.method === "Runtime.consoleAPICalled") {
      const { type, args } = event.params;
      line = type + " " + args.map((a) => a.value ?? a.description ?? a.type).join(" ");
      if (type === "error" || type === "warning") console.log("  [" + id + "] " + line.slice(0, 400));
    } else if (event.method === "Runtime.exceptionThrown") {
      const d = event.params.exceptionDetails;
      line = "exception " + (d.exception?.description ?? d.text);
      console.log("  [" + id + "] " + line.slice(0, 400));
    }
    if (line) log.write(new Date().toISOString() + " " + line + "\n");
  });
  p.id = id;
  p.browser = browser;
  p.userDir = userDir;
  clients.push(p);
  await p.cmd("Page.enable");
  await p.cmd("Runtime.enable");
  await p.cmd("Page.addScriptToEvaluateOnNewDocument", { source: watch });
  await p.cmd("Page.navigate", { url });
  return p;
}

// Chrome writes its storage out as it closes; ask it to, rather than killing it.
async function closeSeat(p) {
  try {
    await Promise.race([p.cmd("Browser.close"), delay(10000)]);
  } catch {}
  if (p.browser.exitCode === null) await Promise.race([once(p.browser, "exit"), delay(15000)]);
}

// The page's own developer log, saved beside the profile for a failed run.
async function saveDeveloperLog(p) {
  try {
    await p.eval("window.file=null");
    await act(p, "DeveloperLog", { command: { type: wire + "RoundtableDeveloperLogCommand.Open" } });
    await act(p, "DeveloperLog", {
      command: { type: wire + "RoundtableDeveloperLogCommand.Export", format: "TEXT" },
    });
    const bytes = await until(
      () => p.eval("window.file?.name?.startsWith('roundtable-log-') && file.bytes"),
      20000,
    );
    const file = path.join(p.userDir, "developer-log.txt");
    fs.writeFileSync(file, Buffer.from(bytes, "base64"));
    console.error("  developer log: " + file);
  } catch (e) {
    console.error("  developer log unavailable: " + e.message);
  }
}

async function open(url) {
  return Promise.all(
    Array.from({ length: quorum.members }, (_, i) => seat("seat-" + (i + 1), url)),
  );
}

async function form() {
  if (fs.existsSync(stateFile)) throw Error(stateFile + " exists: this run dir already holds a table");
  const port = Number(process.env.SHRINCSNET_PORT || 18761);
  const url = "http://localhost:" + port + "/?network=shrincsnet&debug=1";
  await serve(port);
  mark("open " + quorum.members + " browser profiles on Shrincsnet");
  const seats = await open(url);
  await Promise.all(seats.map((p) => wait(p, /^Welcome/, minutes(2))));
  const [founder, ...members] = seats;
  mark("create a " + rule + " Post-quantum table");
  await act(founder, "StartTable");
  await wait(founder, /^Create/);
  await act(founder, "EditCreateDraft", {
    draft: { name: "Shrincsnet " + rule, quorum: quorum.name, walletType: "POST_QUANTUM" },
  });
  await delay(500);
  await act(founder, "SubmitCreateTable");
  await wait(founder, /^CreatorFormation/, minutes(5));
  for (const [i, member] of members.entries()) {
    const seatNumber = i + 2;
    mark("share seat " + seatNumber + "'s invitation and join");
    await founder.eval("window.file=null");
    await act(founder, "ShareInvitation", { seatNumber });
    const invitation = await until(
      () => founder.eval('window.file?.name?.endsWith(".seat") && ({name:file.name,bytes:file.bytes})'),
      minutes(5),
    );
    await act(member, "JoinTable");
    await wait(member, /^Join/);
    await send(member, { type: wire + "RoundtablePageToHost.FilePickerOpened", request: -1, purpose: "INVITATION" });
    await send(member, { type: wire + "RoundtablePageToHost.FileChosen", request: -1, ...invitation });
    await wait(member, /InvitationReview/, minutes(2));
    await act(member, "AcceptInvitation", {
      reviewId: await member.eval("tables.snapshot.facts.reviewId"),
      initialMemberName: NAMES[i + 1],
    });
  }
  mark("generate keys, approve formation and open the wallets");
  await Promise.all(
    seats.map(async (p) => {
      await wait(p, /canApprove=true/, minutes(15));
      console.log("  " + p.id + " can approve formation");
      await act(p, "ApproveFormation", {
        candidateId: await p.eval("tables.snapshot.progress.candidateId"),
      });
      await wait(p, /^Wallet page=/, minutes(10));
      console.log("  " + p.id + " wallet open");
    }),
  );
  mark("read the receive address");
  const facts = await Promise.all(
    seats.map((p) =>
      until(() =>
        p.eval(
          "(()=>{const s=window.tables?.snapshot;return s?.receiveAddress && {address:s.receiveAddress," +
            "walletId:s.identity?.walletId,tableId:tables.workspace?.selectedTableId??tables.workspace?.tables?.[0]?.id," +
            "walletType:s.walletType,seat:s.mySeatNumber}})()",
        ),
      ),
    ),
  );
  if (facts.some((f) => f.walletId !== facts[0].walletId)) throw Error("the seats opened different wallets");
  if (facts.some((f) => f.address !== facts[0].address)) throw Error("the seats show different receive addresses");
  const state = { port, url, quorum: rule, tableId: facts[0].tableId, walletId: facts[0].walletId,
    address: facts[0].address, walletType: facts[0].walletType, formedAt: new Date().toISOString() };
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2) + "\n");
  console.log(JSON.stringify(state));
  console.log("\nFund this address from https://faucet.shrincsnet.com, then run phase pay:\n  " + state.address);
}

const seats_label = () => quorum.members + " profiles (" + rule + ")";

async function explorerJson(route) {
  const response = await fetch(explorer + route);
  if (!response.ok) return null;
  return response.json();
}

// Opens the table on a reopened profile, whatever screen the page comes back to.
async function reopen(p, tableId) {
  await until(() => p.eval("window.tables?.workspace?.tables?.length>0"), minutes(3));
  if (!/^Wallet/.test(await marker(p))) await act(p, "SelectTable", { tableId });
  await wait(p, /^Wallet page=/, minutes(5));
}

// The selected motion `txid` as a seat shows it, or null. The Wallet snapshot lists no
// motions, so a seat opens a proposal by its txid.
const detail = (p, txid) =>
  p.eval(
    "(()=>{const d=window.tables?.snapshot?.selectedMotion;if(d?.summary?.id!==" + JSON.stringify(txid) +
      ")return null;return {phase:d.summary.status?.phase,signed:!!d.summary.status?.signedByThisDevice," +
      "can:!!d.summary.canApproveAndSign,af:d.authorityFingerprint||null,amount:d.summary.amountSats," +
      "overlaps:d.overlapCount||0,ack:d.overlapFingerprint||null}})()",
  );
const approvedPhases = ["APPROVED", "SIGNING", "WAITING_FOR_OTHERS", "FINALIZING", "BROADCAST", "CONFIRMED"];
// Opens `txid` on a seat until its review is there; false if the seat does not hold it.
async function opened(p, txid, ms) {
  try {
    return await until(async () => {
      const d = await detail(p, txid);
      if (d && (d.af || d.signed || approvedPhases.includes(d.phase))) return d;
      await act(p, "OpenMotion", { motionId: txid });
      await delay(4000);
      return null;
    }, ms);
  } catch {
    return null;
  }
}
async function approve(p, txid, acknowledge = true) {
  await until(async () => {
    const d = await detail(p, txid);
    if (d && (d.signed || approvedPhases.includes(d.phase))) return true;
    if (d?.can && d.af) {
      await act(p, "ApproveAndSignMotion", { motionId: txid, authorityFingerprint: d.af,
        ...(acknowledge && d.ack ? { acknowledgement: d.ack } : {}) });
      await delay(3000);
      return false;
    }
    await act(p, "OpenMotion", { motionId: txid });
    await delay(4000);
    return false;
  }, minutes(10));
  console.log("  " + p.id + " approved");
}

// Waits until every seat shows a confirmed balance and the founder's last read completed.
async function confirmedBalance(seats, state) {
  mark("wait for a confirmed balance at " + state.address);
  const balanceOf = (p) =>
    p.eval("(()=>{const s=tables.snapshot;return {confirmed:Number(s.confirmedBalanceSats),pending:Number(s.pendingBalanceSats),fresh:s.walletFreshness?.state}})()");
  let balance = 0, nextSync = 0;
  const deadline = Date.now() + minutes(30);
  for (;;) {
    const balances = await Promise.all(seats.map(balanceOf));
    const chain = await explorerJson("/address/" + state.address).catch(() => null);
    const tip = await explorerJson("/blocks/tip/height").catch(() => null);
    console.log("  tip " + tip + " " + balances.map((b, i) => "seat-" + (i + 1) + " " + JSON.stringify(b)).join(" ") +
      (chain ? " explorer funded=" + chain.chain_stats.funded_txo_sum + " mempool=" + chain.mempool_stats.funded_txo_sum : ""));
    if (balances.every((b) => b.confirmed > 0) && balances[0].fresh === "COMPLETE") {
      balance = balances[0].confirmed;
      break;
    }
    if (Date.now() > deadline) throw Error("no confirmed balance after 30 minutes");
    if (Date.now() > nextSync) {
      nextSync = Date.now() + 60000;
      for (const p of seats) await act(p, "SyncWallet");
    }
    await delay(15000);
  }
  return balance;
}

// Opens the send page on `p` and proposes `amount` sats to `recipient`; returns the txid.
async function propose(p, wallet, recipient, amount) {
  await act(p, "OpenWalletPage", { walletId: wallet, page: "SEND" });
  await wait(p, /page=SEND/);
  await act(p, "EditSendDraft", { walletId: wallet, draft: { recipient, amount: String(amount), feeRate: "1" } });
  await until(() => p.eval("window.ui?.sendDraft?.amount===" + JSON.stringify(String(amount))));
  const before = await p.eval("window.tables?.snapshot?.selectedMotion?.summary?.id ?? null");
  await act(p, "PreparePayment", { walletId: wallet, recipient, amountSats: amount, feeRateSatsPerVbyte: 1 });
  const prepared = await until(() =>
    p.eval("(()=>{const e=window.ui?.sendError,id=window.tables?.snapshot?.selectedMotion?.summary?.id;" +
      "return e ? {error:String(e)} : id && id!==" + JSON.stringify(before) + " && {id}})()"),
    minutes(5));
  if (prepared.error) throw Error(p.id + ": payment refused: " + prepared.error);
  console.log("  " + p.id + " proposed " + prepared.id + " (" + amount + " sats)");
  return prepared.id;
}

async function pay() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  await serve(state.port);
  mark("reopen " + seats_label());
  const seats = await open(state.url);
  await Promise.all(seats.map((p) => reopen(p, state.tableId)));
  const [founder] = seats;
  // The founder and the next threshold − 1 seats sign; the rest only watch.
  const cosigners = seats.slice(1, quorum.threshold);
  const wallet = state.walletId;
  const balance = await confirmedBalance(seats, state);
  const recipient = recipientArg || state.address;

  // A proposal left open by an earlier run spends the same coin: approve it if both seats
  // hold it, else decline it on the founder's seat before proposing again.
  let txid = null, amount = null;
  if (state.proposal) {
    mark("resume proposal " + state.proposal);
    const mine = await opened(founder, state.proposal, minutes(2));
    console.log("  founder " + JSON.stringify(mine));
    let theirs = !!mine;
    for (const p of cosigners) {
      const held = theirs && (await opened(p, state.proposal, minutes(3)));
      console.log("  " + p.id + " " + JSON.stringify(held));
      theirs = !!held;
    }
    if (mine && theirs) {
      txid = state.proposal;
      amount = mine.amount;
    } else if (mine?.af && !approvedPhases.includes(mine.phase)) {
      mark("decline " + state.proposal + " on the founder's seat (a signing seat does not hold it)");
      await act(founder, "DeclineMotion", { motionId: state.proposal, authorityFingerprint: mine.af });
      await until(async () => {
        if ((await detail(founder, state.proposal))?.phase === "DECLINED_HERE") return true;
        await delay(3000);
        await act(founder, "OpenMotion", { motionId: state.proposal });
        return false;
      }, minutes(2));
      delete state.proposal;
      fs.writeFileSync(stateFile, JSON.stringify(state, null, 2) + "\n");
    } else {
      throw Error("the earlier proposal " + state.proposal + " cannot be resumed or declined");
    }
  }
  if (!txid) {
    amount = Math.floor(balance / 2);
    mark("propose " + amount + " sats to " + recipient);
    await act(founder, "OpenWalletPage", { walletId: wallet, page: "SEND" });
    await wait(founder, /page=SEND/);
    await act(founder, "EditSendDraft", {
      walletId: wallet,
      draft: { recipient, amount: String(amount), feeRate: "1" },
    });
    await until(() => founder.eval("window.ui?.sendDraft?.amount===" + JSON.stringify(String(amount))));
    // A motion still selected (one declined above) is not the new proposal.
    const before = await founder.eval("window.tables?.snapshot?.selectedMotion?.summary?.id ?? null");
    await act(founder, "PreparePayment", { walletId: wallet, recipient, amountSats: amount, feeRateSatsPerVbyte: 1 });
    // A Post-quantum table has no separate payment review: the motion opens by its txid.
    const prepared = await until(() =>
      founder.eval("(()=>{const e=window.ui?.sendError,id=window.tables?.snapshot?.selectedMotion?.summary?.id;" +
        "return e ? {error:String(e)} : id && id!==" + JSON.stringify(before) + " && {id}})()"),
      minutes(5));
    if (prepared.error) {
      throw Error("payment refused: " + prepared.error + (recipientArg ? "" : " (pass a recipient address)"));
    }
    txid = prepared.id;
    state.proposal = txid;
    fs.writeFileSync(stateFile, JSON.stringify(state, null, 2) + "\n");
    console.log("  proposal " + txid);
  }
  mark("approve on the founder's seat");
  await approve(founder, txid);
  // Closed again, the proposal stays a card on the founder's wallet page, and every other seat
  // lists it on its own wallet page without opening it.
  mark("the proposal is listed on every seat's wallet page");
  for (const p of seats) await act(p, "CloseMotion");
  await Promise.all(seats.map(async (p) => {
    // Listed on the wallet page; the page draws on a canvas, so listed.png shows the card.
    const listed = await until(async () => {
      const shown = await marker(p);
      return /^Wallet page=NONE/.test(shown) && /proposals=[A-Z_]+:/.test(shown) && shown;
    }, minutes(3));
    console.log("  " + p.id + " lists " + listed.match(/proposals=\S*/)[0]);
    await delay(1500);
    const { data } = await p.cmd("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(p.userDir, "listed.png"), Buffer.from(data, "base64"));
  }));
  for (const p of cosigners) {
    mark("approve on " + p.id);
    await approve(p, txid);
  }
  mark("wait for the transaction in the explorer");
  const seen = await until(() => explorerJson("/tx/" + txid), minutes(20));
  report(seen);
  mark("wait for confirmation");
  const confirmed = await until(async () => {
    const tx = await explorerJson("/tx/" + txid);
    return tx?.status?.confirmed && tx;
  }, minutes(30));
  await Promise.all(seats.map((p) => until(() =>
    p.eval("!!window.tables?.snapshot?.transactions?.some(t=>t.transactionId===" + JSON.stringify(txid) + " && t.confirmed)"),
    minutes(10))));
  // Confirmed: nothing is left to resume, and the next run proposes afresh.
  delete state.proposal;
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2) + "\n");
  console.log(JSON.stringify({ quorum: rule, txid, block: confirmed.status.block_height, amount, recipient,
    fee: confirmed.fee, weight: confirmed.weight, vsize: Math.ceil(confirmed.weight / 4) }));
}

// The proposals a seat's wallet page lists: id -> phase.
const listing = (p) =>
  p.eval("Object.fromEntries((window.tables?.snapshot?.motions||[]).map(m=>[m.id,m.status?.phase]))");

// Waits for `txid` to confirm in the explorer, then for every seat to list it confirmed.
async function confirmedEverywhere(seats, txid) {
  const tx = await until(async () => {
    const t = await explorerJson("/tx/" + txid);
    return t?.status?.confirmed && t;
  }, minutes(30));
  await Promise.all(seats.map((p) => until(() =>
    p.eval("!!window.tables?.snapshot?.transactions?.some(t=>t.transactionId===" + JSON.stringify(txid) + " && t.confirmed)"),
    minutes(10))));
  return tx;
}

// After `winner` confirmed: every other proposal in `losers` is never on chain, is no longer a
// current card on any seat, and opens on every seat with no approval on offer (CANNOT_COMPLETE
// when it shared a coin). Returns each loser's phase as seat 1 sees it.
async function settledAgainst(seats, winner, losers) {
  const phases = {};
  for (const txid of losers) {
    if (await explorerJson("/tx/" + txid)) throw Error("conflicting proposal " + txid + " reached the chain");
    for (const p of seats) {
      await act(p, "CloseMotion");
      // A spent proposal offers no review, so wait for its detail itself.
      await act(p, "OpenMotion", { motionId: txid });
      const d = await until(() => detail(p, txid), minutes(1)).catch(() => null);
      const phase = d?.phase ?? "NOT_HELD";
      if (p === seats[0]) phases[txid] = phase;
      // The page shows a conflicted proposal as CANNOT_COMPLETE (its failure: input already spent).
      if (d?.can) throw Error(p.id + " still offers to approve " + txid + ", whose coin was spent");
      console.log("  " + p.id + " " + txid.slice(0, 12) + " " + phase + (d?.can ? " (can approve)" : ""));
      await act(p, "CloseMotion");
    }
  }
  // The wallet page shows no card for a spent proposal.
  for (const p of seats) {
    const listed = await until(async () => {
      const shown = await listing(p);
      // A spent proposal is no current card; one on other coins stays open, as it should.
      return losers.every((txid) => shown[txid] !== "CANNOT_COMPLETE") && shown;
    }, minutes(3));
    console.log("  " + p.id + " lists " + JSON.stringify(listed));
  }
  return phases;
}

// Several proposals over the same coins before any signing, and two proposers at once.
async function conflicts() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  if (quorum.members < 3) throw Error("the conflict scenarios need a table of three or more seats");
  await serve(state.port);
  mark("reopen " + seats_label());
  const seats = await open(state.url);
  await Promise.all(seats.map((p) => reopen(p, state.tableId)));
  const [s1, s2, s3] = seats;
  const wallet = state.walletId;
  const recipient = recipientArg || state.address;
  const results = {};

  await confirmedBalance(seats, state);
  mark("scenario 1: seat-1 proposes three payments before anyone signs");
  const first = [];
  for (const amount of [100000, 120000, 140000]) {
    first.push(await propose(s1, wallet, recipient, amount));
    await act(s1, "CloseMotion");
  }
  mark("every seat lists all three");
  for (const p of seats) {
    const shown = await until(async () => {
      const l = await listing(p);
      return first.every((txid) => l[txid]) && l;
    }, minutes(4));
    console.log("  " + p.id + " lists " + JSON.stringify(shown));
  }
  mark("seat-2 signs the third, seat-3 and seat-1 sign the second");
  await approve(s2, first[2]);
  await approve(s3, first[1]);
  await approve(s1, first[1]);
  const won = await confirmedEverywhere(seats, first[1]);
  report(won);
  results.scenario1 = { confirmed: first[1], block: won.status.block_height,
    others: await settledAgainst(seats, first[1], [first[0], first[2]]) };

  await confirmedBalance(seats, state);
  mark("scenario 2: seat-2 and seat-3 propose at once, seat-1 signs both");
  const [q2, q3] = await Promise.all([propose(s2, wallet, recipient, 150000), propose(s3, wallet, recipient, 160000)]);
  for (const p of seats) await act(p, "CloseMotion");
  await approve(s1, q3);
  await approve(s1, q2);
  await approve(s2, q2);
  const won2 = await confirmedEverywhere(seats, q2);
  report(won2);
  results.scenario2 = { confirmed: q2, block: won2.status.block_height,
    others: await settledAgainst(seats, q2, [q3]) };
  console.log(JSON.stringify(results));
}

// Coin reservation and the competing-payments warning: two small proposals take different
// coins; one that needs every coin competes with both, cannot be approved without the
// acknowledgement, and once it confirms the other two close as spent.
async function competing() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  if (quorum.members < 3) throw Error("this scenario needs a table of three or more seats");
  await serve(state.port);
  mark("reopen " + seats_label());
  const seats = await open(state.url);
  await Promise.all(seats.map((p) => reopen(p, state.tableId)));
  const [s1, s2] = seats;
  const wallet = state.walletId;
  const recipient = recipientArg || state.address;
  const balance = await confirmedBalance(seats, state);
  const facts = async (p, txid) => {
    await act(p, "CloseMotion");
    await act(p, "OpenMotion", { motionId: txid });
    return until(() => detail(p, txid), minutes(2));
  };
  mark("two small proposals in a row");
  const a = await propose(s1, wallet, recipient, 50000);
  await act(s1, "CloseMotion");
  const b = await propose(s1, wallet, recipient, 50000);
  await act(s1, "CloseMotion");
  const fa = await facts(s1, a), fb = await facts(s1, b);
  console.log("  a " + JSON.stringify(fa) + "\n  b " + JSON.stringify(fb));
  if (fa.overlaps || fb.overlaps) throw Error("two small proposals competed although another coin could pay");
  mark("a proposal that needs every coin competes with both");
  const c = await propose(s1, wallet, recipient, balance - 200000);
  for (const p of seats) {
    const fc = await until(async () => {
      const d = await facts(p, c);
      return d.overlaps === 2 && d.ack && d;
    }, minutes(4));
    console.log("  " + p.id + " c " + JSON.stringify(fc));
  }
  mark("seat-2 approves without the acknowledgement: refused");
  const d2 = await facts(s2, c);
  await act(s2, "ApproveAndSignMotion", { motionId: c, authorityFingerprint: d2.af });
  await delay(25000);
  const after = await facts(s2, c);
  if (after.signed) throw Error("seat-2 signed without acknowledging the competing payments");
  console.log("  refused: " + JSON.stringify(after));
  mark("seat-2 and seat-1 approve with it");
  await approve(s2, c);
  await approve(s1, c);
  const won = await confirmedEverywhere(seats, c);
  report(won);
  if (won.vin.length < 2) throw Error("the large payment did not spend every coin");
  const others = await settledAgainst(seats, c, [a, b]);
  if (Object.values(others).some((phase) => phase !== "CANNOT_COMPLETE"))
    throw Error("a competing proposal did not close as spent: " + JSON.stringify(others));
  console.log(JSON.stringify({ a, b, c, block: won.status.block_height, inputs: won.vin.length, others }));
}

function report(tx) {
  console.log("  txid " + tx.txid + " weight " + tx.weight + " vsize " + Math.ceil(tx.weight / 4) + " fee " + tx.fee);
  for (const [i, input] of tx.vin.entries()) {
    const sizes = (input.witness ?? []).map((item) => item.length / 2);
    // A signature may carry a one-byte sighash type after it.
    const kind = (n) => (n === 790 || n === 791 ? "stateful" : n === 5778 || n === 5779 ? "stateless" : null);
    const signatures = sizes.filter(kind).map((n) => n + " (" + kind(n) + ")");
    console.log("  input " + i + " witness items " + JSON.stringify(sizes) + " signatures " + (signatures.join(", ") || "none recognized"));
  }
}

// Interrupted (Ctrl-C), still close the browsers properly so their storage is kept.
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, async () => {
    console.error("interrupted at " + label);
    for (const p of clients) await closeSeat(p);
    for (const child of procs) if (child.exitCode === null) child.kill("SIGTERM");
    process.exit(130);
  });
}

try {
  if (phase === "form") await form();
  else if (phase === "conflicts") await conflicts();
  else if (phase === "competing") await competing();
  else await pay();
} catch (e) {
  console.error("FAILED: " + e.message);
  for (const p of clients) {
    try {
      console.error("[" + p.id + "] " + (await marker(p)).slice(0, 300));
      const snapshot = await p.eval(
        "JSON.stringify({ui:window.ui&&{page:ui.page,sendError:ui.sendError},snapshot:window.tables?.snapshot})",
      );
      fs.writeFileSync(path.join(p.userDir, "snapshot.json"), snapshot);
      console.error("  snapshot: " + path.join(p.userDir, "snapshot.json") + " " + snapshot.slice(0, 600));
      await saveDeveloperLog(p);
    } catch {}
  }
  process.exitCode = 1;
} finally {
  for (const p of clients) await closeSeat(p);
  for (const p of clients) p.close();
  for (const child of procs.reverse()) if (child.exitCode === null) child.kill("SIGTERM");
}
