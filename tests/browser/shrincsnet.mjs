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
if (!site || !run || !repo || !["form", "pay", "conflicts", "competing", "twoform", "twopay", "tworestore", "twonotice", "twoscreens", "twokeys"].includes(phase)) {
  console.error("usage: node shrincsnet.mjs <bundle> <run dir> <repo root> form|pay|conflicts|competing|twoform|twopay|tworestore|twonotice|twoscreens|twokeys [recipient|theme]");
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
const watch = `const W=window.Worker; window.Worker=function(...a){const w=new W(...a);if(a[1]?.name==='roundtable-host'){window.host=w;w.addEventListener('message',e=>{if(typeof e.data!=='string')return;const m=JSON.parse(e.data);if(m.type.endsWith('.Tables'))window.tables=m;if(m.type.endsWith('.WalletState'))window.ui=m.value;if(m.type.endsWith('.SaveFile'))window.file=m;if(m.type.endsWith('.SettingsSeed'))window.seed=m.value;})}return w};window.Worker.prototype=W.prototype;`;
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
      // A local Electrum relay for an outage test serves a self-signed certificate.
      ...(process.env.SHRINCSNET_IGNORE_CERTS ? ["--ignore-certificate-errors"] : []),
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

// Each network's explorer, for the two-network phases.
const EXPLORERS = { shrincsnet: explorer, mutinynet: "https://mutinynet.com/api" };

async function explorerJson(route, base = explorer) {
  const response = await fetch(base + route);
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
async function confirmedEverywhere(seats, txid, base = explorer) {
  const tx = await until(async () => {
    const t = await explorerJson("/tx/" + txid, base);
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

// ---- One page, two networks ----
// The plain URL holds Script, MuSig2 and FROST tables on Mutinynet and Post-quantum tables on
// Shrincsnet. SHRINCSNET_ELECTRUM points Shrincsnet's tables at another endpoint (an outage relay).
const twoNetworkUrl = (port) => "http://localhost:" + port + "/?debug=1" +
  (process.env.SHRINCSNET_ELECTRUM ? "&shrincsnetElectrum=" + encodeURIComponent(process.env.SHRINCSNET_ELECTRUM) : "");
const workspaceTables = (p) =>
  p.eval("(window.tables?.workspace?.tables||[]).map(t=>({id:t.id,network:t.network??null}))");

// Forms a 2-of-2 table of `walletType` on the seats' page; returns its id, network and address.
async function formOn(seats, name, walletType) {
  const [founder, member] = seats;
  const before = new Set((await workspaceTables(founder)).map((t) => t.id));
  mark("create " + name + " (" + walletType + ")");
  await act(founder, "StartTable");
  await wait(founder, /^Create/);
  await act(founder, "EditCreateDraft", { draft: { name, quorum: "TWO_OF_TWO", walletType } });
  await delay(500);
  await act(founder, "SubmitCreateTable");
  await wait(founder, /^CreatorFormation/, minutes(5));
  await founder.eval("window.file=null");
  await act(founder, "ShareInvitation", { seatNumber: 2 });
  const invitation = await until(
    () => founder.eval('window.file?.name?.endsWith(".seat") && ({name:file.name,bytes:file.bytes})'), minutes(5));
  await act(member, "JoinTable");
  await wait(member, /^Join/);
  await send(member, { type: wire + "RoundtablePageToHost.FilePickerOpened", request: -1, purpose: "INVITATION" });
  await send(member, { type: wire + "RoundtablePageToHost.FileChosen", request: -1, ...invitation });
  await wait(member, /InvitationReview/, minutes(2));
  await act(member, "AcceptInvitation", { reviewId: await member.eval("tables.snapshot.facts.reviewId"), initialMemberName: NAMES[1] });
  await Promise.all(seats.map(async (p) => {
    await wait(p, /canApprove=true/, minutes(15));
    await act(p, "ApproveFormation", { candidateId: await p.eval("tables.snapshot.progress.candidateId") });
    await wait(p, /^Wallet page=/, minutes(10));
  }));
  const facts = await until(async () => {
    const tables = await workspaceTables(founder);
    const added = tables.find((t) => !before.has(t.id));
    const address = await founder.eval("window.tables?.snapshot?.receiveAddress ?? null");
    return added && address && { tableId: added.id, network: added.network, address };
  }, minutes(3));
  console.log("  formed " + JSON.stringify(facts));
  return facts;
}

async function twoform() {
  if (fs.existsSync(stateFile)) throw Error(stateFile + " exists: this run dir already holds tables");
  const port = Number(process.env.SHRINCSNET_PORT || 18831);
  const url = twoNetworkUrl(port);
  await serve(port);
  mark("open two profiles on the two-network page");
  const seats = await open(url);
  await Promise.all(seats.map((p) => wait(p, /^Welcome/, minutes(2))));
  const mutinynet = await formOn(seats, "Mutinynet table", "SCRIPT_MULTISIG");
  const shrincsnet = await formOn(seats, "Shrincsnet table", "POST_QUANTUM");
  if (mutinynet.network !== "mutinynet" || shrincsnet.network !== "shrincsnet")
    throw Error("a table formed on the wrong network: " + JSON.stringify({ mutinynet, shrincsnet }));
  if (!shrincsnet.address.startsWith("tb1z") || mutinynet.address.startsWith("tb1z"))
    throw Error("the addresses do not match the networks");
  mark("every seat lists both tables, each on its network");
  for (const p of seats) {
    const listed = await until(async () => {
      const tables = await workspaceTables(p);
      return tables.length === 2 && tables.some((t) => t.network === "mutinynet") && tables.some((t) => t.network === "shrincsnet") && tables;
    }, minutes(3));
    console.log("  " + p.id + " " + JSON.stringify(listed));
  }
  const state = { port, url, quorum: "2-of-2", tables: { mutinynet, shrincsnet }, formedAt: new Date().toISOString() };
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2) + "\n");
  console.log(JSON.stringify(state));
  console.log("\nThe Mutinynet table is funded by the app's airdrop; fund the Shrincsnet table at:\n  " + shrincsnet.address);
}

// Pays from both tables on the two-network page. With RELAY_CONTROL (an outage relay's control
// address), Shrincsnet's Electrum is stalled while the Mutinynet table pays: it must not notice.
async function twopay() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  await serve(state.port);
  mark("reopen both profiles");
  const seats = await open(twoNetworkUrl(state.port));
  await Promise.all(seats.map((p) => until(() => p.eval("window.tables?.workspace?.tables?.length>=2"), minutes(3))));
  const control = process.env.RELAY_CONTROL;
  const relay = (mode) => control ? fetch(control + "/" + mode).then((r) => r.text()) : null;
  const results = {};
  for (const network of ["mutinynet", "shrincsnet"]) {
    const table = state.tables[network];
    mark("pay from the " + network + " table");
    // Table ids are each device's own: every seat selects its table on this network.
    for (const p of seats) {
      const own = (await workspaceTables(p)).find((t) => t.network === network);
      if (!own) throw Error(p.id + " holds no " + network + " table");
      await act(p, "SelectTable", { tableId: own.id });
      await until(async () => (await p.eval("window.tables?.workspace?.selectedTableId")) === own.id, minutes(2));
      await wait(p, /^Wallet page=/, minutes(5));
    }
    if (network === "mutinynet" && control) { await relay("stall"); console.log("  Shrincsnet's Electrum stalled"); }
    const balance = await confirmedBalance(seats, table);
    const wallet = await seats[0].eval("tables.snapshot.identity?.walletId");
    const txid = await propose(seats[0], wallet, table.address, Math.floor(balance / 4));
    await approve(seats[0], txid);
    await approve(seats[1], txid);
    const tx = await confirmedEverywhere(seats, txid, EXPLORERS[network]);
    report(tx);
    results[network] = { txid, block: tx.status.block_height, vsize: Math.ceil(tx.weight / 4) };
    if (network === "mutinynet" && control) {
      // Still stalled: the Shrincsnet table on these pages is still listed and not stopped.
      for (const p of seats) {
        const stopped = await p.eval("!!window.tables?.workspace?.tables?.some(t=>t.network==='shrincsnet' && t.snapshot?.requiresReopen)");
        if (stopped) throw Error(p.id + ": the Shrincsnet table stopped during its Electrum outage");
      }
      await relay("pass");
      console.log("  Shrincsnet's Electrum back");
    }
  }
  console.log(JSON.stringify(results));
}

// Selects this seat's table on `network`.
async function selectNetwork(p, network) {
  const own = (await workspaceTables(p)).find((t) => t.network === network);
  if (!own) throw Error(p.id + " holds no " + network + " table");
  await act(p, "SelectTable", { tableId: own.id });
  await until(async () => (await p.eval("window.tables?.workspace?.selectedTableId")) === own.id, minutes(2));
  await wait(p, /^Wallet page=/, minutes(5));
  return own.id;
}

// The selected table's recovery words and table file, from its Members page.
async function recoveryOf(p) {
  await act(p, "SelectTab", { tab: "TABLE" });
  await wait(p, / tab=TABLE/, minutes(1));
  await p.eval("window.seed=null");
  await act(p, "RevealSettingsSeed");
  const words = await until(() => p.eval("window.seed?.words?.length===12 && window.seed.words.join(' ')"), minutes(1));
  await act(p, "CloseSettingsSeed");
  await p.eval("window.file=null");
  await act(p, "ReexportRecoveryKit");
  const file = await until(() => p.eval("window.file?.recoveryRequest != null && ({name:file.name,bytes:file.bytes})"), minutes(2));
  // The page asks to verify the downloaded file; close that as a person going back would.
  await until(async () => {
    if (!/layer=verify-download/.test(await marker(p))) return true;
    await p.eval("history.back(),true");
    await delay(1000);
    return false;
  }, minutes(1));
  await act(p, "SelectTab", { tab: "WALLET" });
  return { words, file };
}

// Both tables restored from their recovery files into one fresh profile on the two-network page.
async function tworestore() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  await serve(state.port);
  const url = twoNetworkUrl(state.port);
  const [founder] = await Promise.all([seat("seat-1", url)]);
  await until(() => founder.eval("window.tables?.workspace?.tables?.length>=2"), minutes(3));
  const kits = {};
  for (const network of ["shrincsnet", "mutinynet"]) {
    mark("save the founder's words and table file for the " + network + " table");
    await selectNetwork(founder, network);
    kits[network] = { ...(await recoveryOf(founder)),
      walletId: await founder.eval("tables.snapshot.identity?.walletId"),
      address: await founder.eval("tables.snapshot.receiveAddress") };
  }
  await closeSeat(founder);
  const restored = await seat("restored", url);
  await wait(restored, /^Welcome/, minutes(2));
  for (const network of ["shrincsnet", "mutinynet"]) {
    mark("restore the " + network + " table in the fresh profile");
    const kit = kits[network];
    await act(restored, "OpenRestore");
    await until(() => restored.eval("document.getElementById('root')?.dataset.screen?.includes('words=0')"), minutes(1));
    await send(restored, { type: wire + "RoundtablePageToHost.FilePickerOpened", request: -2, purpose: "RESTORE" });
    await send(restored, { type: wire + "RoundtablePageToHost.FileChosen", request: -2, ...kit.file });
    await wait(restored, /file=true/, minutes(1));
    await act(restored, "EditRestoreWords", { words: kit.words });
    await wait(restored, /words=12/, minutes(1));
    const capture = async (name) => {
      const { data } = await restored.cmd("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(path.join(restored.userDir, name + ".png"), Buffer.from(data, "base64"));
      console.log("  " + name + " | " + (await marker(restored)).slice(0, 160));
    };
    await capture("before-submit-" + network);
    await act(restored, "SubmitRestore");
    await delay(3000);
    await capture("after-submit-" + network);
    const back = await until(async () => {
      const tables = await workspaceTables(restored);
      const mine = tables.find((t) => t.network === network);
      if (!mine) return null;
      const walletId = await restored.eval("tables.snapshot.identity?.walletId ?? null");
      const address = await restored.eval("tables.snapshot.receiveAddress ?? null");
      return walletId === kit.walletId && address === kit.address && { tables, walletId, address };
    }, minutes(10));
    console.log("  restored " + network + " " + JSON.stringify(back.tables));
  }
  const tables = await workspaceTables(restored);
  if (tables.length !== 2 || new Set(tables.map((t) => t.network)).size !== 2)
    throw Error("the fresh profile does not hold one table on each network: " + JSON.stringify(tables));
  console.log(JSON.stringify({ restored: tables }));
}

// An invitation for a Post-quantum table, opened on a page that holds only Mutinynet tables,
// is refused with its own notice.
async function twonotice() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  await serve(state.port);
  const founder = await seat("seat-1", twoNetworkUrl(state.port));
  await until(() => founder.eval("window.tables?.workspace?.tables?.length>=2"), minutes(3));
  mark("seat-1 starts a Post-quantum table and shares its invitation");
  await act(founder, "StartTable");
  await wait(founder, /^Create/);
  await act(founder, "EditCreateDraft", { draft: { name: "Notice check", quorum: "TWO_OF_TWO", walletType: "POST_QUANTUM" } });
  await delay(500);
  await act(founder, "SubmitCreateTable");
  await wait(founder, /^CreatorFormation/, minutes(5));
  await founder.eval("window.file=null");
  await act(founder, "ShareInvitation", { seatNumber: 2 });
  const invitation = await until(
    () => founder.eval('window.file?.name?.endsWith(".seat") && ({name:file.name,bytes:file.bytes})'), minutes(5));
  mark("a Mutinynet-only page opens it");
  const single = await seat("mutinynet-only", "http://localhost:" + state.port + "/?network=mutinynet&debug=1");
  await wait(single, /^Welcome/, minutes(2));
  await act(single, "JoinTable");
  await wait(single, /^Join/);
  await send(single, { type: wire + "RoundtablePageToHost.FilePickerOpened", request: -1, purpose: "INVITATION" });
  await send(single, { type: wire + "RoundtablePageToHost.FileChosen", request: -1, ...invitation });
  const notice = await until(async () => {
    const text = await single.eval("window.tables?.message ?? window.ui?.message ?? null");
    const log = fs.readFileSync(path.join(single.userDir, "console.log"), "utf8");
    return /another Bitcoin network/.test(log) && "This invitation is for a table on another Bitcoin network.";
  }, minutes(2));
  if (/InvitationReview/.test(await marker(single))) throw Error("the Mutinynet-only page admitted a Shrincsnet invitation");
  console.log(JSON.stringify({ notice }));
}

// Screenshots of the two-network page in the light and dark themes: each table selected, the
// create form for Script and Post-quantum, then a Post-quantum table's key generation. Saved as
// <run dir>/screens/NN-name.png. Leaves a Post-quantum table forming on seat 1.
async function twoscreens() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  await serve(state.port);
  const p = await seat("seat-1", twoNetworkUrl(state.port));
  await until(() => p.eval("window.tables?.workspace?.tables?.length>=2"), minutes(3));
  const dir = path.join(run, "screens");
  fs.mkdirSync(dir, { recursive: true });
  let n = 0;
  const shot = async (name, settle = 2500) => {
    await delay(settle);
    const { data } = await p.cmd("Page.captureScreenshot", { format: "png" });
    const file = path.join(dir, String(++n).padStart(2, "0") + "-" + name + ".png");
    fs.writeFileSync(file, Buffer.from(data, "base64"));
    console.log("  " + file + " | " + (await marker(p)).slice(0, 80));
  };
  const scheme = (value) => p.cmd("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }] });
  for (const theme of ["light", "dark"]) {
    await scheme(theme);
    for (const network of ["mutinynet", "shrincsnet"]) {
      await selectNetwork(p, network);
      await shot(theme + "-" + network + "-table");
    }
  }
  for (const theme of ["light", "dark"]) {
    await scheme(theme);
    await act(p, "StartTable");
    await wait(p, /^Create/);
    await act(p, "EditCreateDraft", { draft: { name: "", quorum: "TWO_OF_TWO", walletType: "SCRIPT_MULTISIG" } });
    await shot(theme + "-create-script");
    await act(p, "EditCreateDraft", { draft: { name: "Padlocks", quorum: "TWO_OF_TWO", walletType: "POST_QUANTUM" } });
    await shot(theme + "-create-post-quantum");
    if (theme === "light") {
      // Back out of the form, as a person would, to open it again in the dark theme.
      await until(async () => {
        if (!/^Create/.test(await marker(p))) return true;
        await p.eval("history.back(),true");
        await delay(1000);
        return false;
      }, minutes(1));
    }
  }
  await keyShots(p, shot, "dark");
}

// Creates a Post-quantum table from the open create form and screenshots the page every 400 ms
// from the tap.
async function keyShots(p, shot, theme) {
  mark("create a Post-quantum table");
  await act(p, "SubmitCreateTable");
  for (let i = 0; i < 6; i++) await shot(theme + "-creating-" + String(i).padStart(2, "0"), 400);
}

// The padlocks of Post-quantum key generation: seat 1 starts a Post-quantum table, seat 2 joins,
// and both pages are screenshot every 400 ms while each makes its keys for the agreed members.
// twokeys [light|dark]. Needs no tables: a run dir whose state.json names only a port will do.
// Leaves the table forming, unapproved.
async function twokeys() {
  const state = JSON.parse(fs.readFileSync(stateFile, "utf8"));
  await serve(state.port);
  const seats = await open(twoNetworkUrl(state.port));
  const [founder, member] = seats;
  await Promise.all(seats.map((p) => until(() => p.eval("window.tables?.snapshot != null"), minutes(3))));
  const theme = process.argv[6] === "dark" ? "dark" : "light";
  for (const p of seats) await p.cmd("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: theme }] });
  const dir = path.join(run, "screens");
  fs.mkdirSync(dir, { recursive: true });
  const shot = async (p, name) => {
    const { data } = await p.cmd("Page.captureScreenshot", { format: "png" });
    fs.writeFileSync(path.join(dir, name + ".png"), Buffer.from(data, "base64"));
    console.log("  " + name + " | " + (await marker(p)).slice(0, 70));
  };
  mark("seat-1 starts a Post-quantum table");
  await act(founder, "StartTable");
  await wait(founder, /^Create/);
  await act(founder, "EditCreateDraft", { draft: { name: "Padlocks " + theme, quorum: "TWO_OF_TWO", walletType: "POST_QUANTUM" } });
  await delay(500);
  await act(founder, "SubmitCreateTable");
  await wait(founder, /^CreatorFormation/, minutes(5));
  await founder.eval("window.file=null");
  await act(founder, "ShareInvitation", { seatNumber: 2 });
  const invitation = await until(
    () => founder.eval('window.file?.name?.endsWith(".seat") && ({name:file.name,bytes:file.bytes})'), minutes(5));
  await act(founder, "SelectTab", { tab: "WALLET" }).catch(() => {});
  mark("seat-2 joins, and both make their keys");
  await act(member, "JoinTable");
  await wait(member, /^Join/);
  await send(member, { type: wire + "RoundtablePageToHost.FilePickerOpened", request: -1, purpose: "INVITATION" });
  await send(member, { type: wire + "RoundtablePageToHost.FileChosen", request: -1, ...invitation });
  await wait(member, /InvitationReview/, minutes(2));
  await act(member, "AcceptInvitation", { reviewId: await member.eval("tables.snapshot.facts.reviewId"), initialMemberName: NAMES[1] });
  for (let i = 0; i < 60; i++) {
    await delay(400);
    const stamp = String(i).padStart(2, "0");
    await Promise.all([shot(founder, theme + "-keys-seat1-" + stamp), shot(member, theme + "-keys-seat2-" + stamp)]);
  }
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
  else if (phase === "twoform") await twoform();
  else if (phase === "twopay") await twopay();
  else if (phase === "tworestore") await tworestore();
  else if (phase === "twonotice") await twonotice();
  else if (phase === "twoscreens") await twoscreens();
  else if (phase === "twokeys") await twokeys();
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
