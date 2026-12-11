// Screenshots of a Post-quantum table (2-of-2, P2MR, SHRINCS) on the live Shrincsnet network, at a
// phone viewport (430×932 CSS pixels, device scale 2, light theme), for a person to look at.
//   node shrincsnet-screens.mjs <bundle> <repo root> <out dir> form <new run dir>
//   node shrincsnet-screens.mjs <bundle> <repo root> <out dir> pay <new run dir> <funded run dir> [sats]
//   node shrincsnet-screens.mjs <bundle> <repo root> <out dir> sheet
// form: forms a new table in two new profiles (<new run dir>/seat-1, seat-2; port from
//   SHRINCSNET_PORT, default 18781), capturing each screen of the flow, and keeps the table's
//   receive address in <new run dir>/state.json.
// pay: reopens the funded table of shrincsnet.mjs (its run dir and state.json), shows its wallet,
//   receive and members pages, pays [sats] (default 100,000) to the new table, approves on both
//   seats, waits for the confirmation and shows the coins arriving at the new table.
// sheet: writes <out dir>/index.md from the captions and renders <out dir>/contact-sheet.png.
// The screens are drawn on a canvas, so controls are found with tesseract (OCR) and clicked, with
// fixed phone-layout positions as a fallback. Actions with no control on screen (choosing the
// invitation file) go through the page's wire messages as shrincsnet.mjs does.
// Each capture is numbered in order; <out dir>/captions.json keeps a caption for each file.
import fs from "node:fs";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { once } from "node:events";
import { connect } from "./cdp.mjs";

const [site, repo, out, phase, ...rest] = process.argv.slice(2);
if (!site || !repo || !out || !["form", "pay", "sheet"].includes(phase)) {
  console.error("usage: node shrincsnet-screens.mjs <bundle> <repo root> <out dir> form|pay|sheet ...");
  process.exit(2);
}
fs.mkdirSync(out, { recursive: true });
const explorer = "https://mempool.shrincsnet.com/api";
const W = 430, H = 932, SCALE = 2;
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

// ---- captures ----
const captionsFile = path.join(out, "captions.json");
const captions = fs.existsSync(captionsFile) ? JSON.parse(fs.readFileSync(captionsFile, "utf8")) : [];
let counter = captions.length;
async function capture(p, slug, caption, settle = 1500) {
  await delay(settle);
  const name = String(++counter).padStart(2, "0") + "-" + slug + ".png";
  const { data } = await p.cmd("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(path.join(out, name), Buffer.from(data, "base64"));
  captions.push({ file: name, caption, screen: (await marker(p)).slice(0, 200) });
  fs.writeFileSync(captionsFile, JSON.stringify(captions, null, 2) + "\n");
  console.log("  " + name + "  " + caption);
  return name;
}

// ---- input ----
async function click(p, x, y) {
  const at = { x, y, button: "left", clickCount: 1 };
  await p.cmd("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
  await p.cmd("Input.dispatchMouseEvent", { type: "mousePressed", ...at });
  await p.cmd("Input.dispatchMouseEvent", { type: "mouseReleased", ...at });
}
const typeText = (p, text) => p.cmd("Input.insertText", { text });
const scroll = (p, dy) =>
  p.cmd("Input.dispatchMouseEvent", { type: "mouseWheel", x: W / 2, y: H * 0.6, deltaX: 0, deltaY: dy });
// The words on screen, in CSS pixels.
async function words(p) {
  const file = path.join(p.userDir, "ocr.png");
  const { data } = await p.cmd("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(file, Buffer.from(data, "base64"));
  const tsv = execFileSync("tesseract", [file, "stdout", "--psm", "11", "tsv"], {
    stdio: ["ignore", "pipe", "ignore"],
  }).toString();
  return tsv.trim().split("\n").slice(1).map((l) => l.split("\t"))
    .filter((r) => r[0] === "5" && r[11]?.trim())
    .map((r) => ({ word: r[11], x: +r[6] / SCALE, y: +r[7] / SCALE, w: +r[8] / SCALE, h: +r[9] / SCALE }));
}
const norm = (s) => s.toLowerCase().replace(/[^a-z0-9-]/g, "");
async function locate(p, text) {
  const tokens = text.split(" ").map(norm);
  const shown = await words(p);
  const i = shown.findIndex((_, i) => tokens.every((t, j) => shown[i + j] && norm(shown[i + j].word) === t &&
    Math.abs(shown[i + j].y - shown[i].y) < 12));
  if (i < 0) return null;
  const a = shown[i], b = shown[i + tokens.length - 1];
  return { x: (a.x + b.x + b.w) / 2, y: a.y + a.h / 2 };
}
// Clicks a visible label, or the phone layout's known position for it if OCR cannot read it.
async function press(p, text, fallback, ms = 8000) {
  let at = null;
  const end = Date.now() + ms;
  while (!at && Date.now() < end) {
    at = await locate(p, text).catch(() => null);
    if (!at) await delay(400);
  }
  if (!at && !fallback) throw Error("no '" + text + "' on screen at " + label);
  at ??= { x: fallback[0], y: fallback[1] };
  console.log("  click '" + text + "' at " + Math.round(at.x) + "," + Math.round(at.y));
  await click(p, at.x, at.y);
}

// ---- browsers ----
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
async function seat(run, id, url) {
  const userDir = path.join(run, id);
  fs.mkdirSync(userDir, { recursive: true, mode: 0o700 });
  fs.rmSync(path.join(userDir, "DevToolsActivePort"), { force: true });
  const browser = spawn(
    chrome,
    ["--headless=new", "--window-size=" + W + "," + H, "--no-first-run", "--no-default-browser-check",
      "--disable-background-networking", "--enable-unsafe-swiftshader", "--remote-debugging-port=0",
      "--user-data-dir=" + userDir, "about:blank"],
    { stdio: "ignore" },
  );
  procs.push(browser);
  const cport = await until(() =>
    fs.readFileSync(path.join(userDir, "DevToolsActivePort"), "utf8").split("\n")[0],
  );
  const targets = await (await fetch("http://127.0.0.1:" + cport + "/json/list")).json();
  const log = fs.createWriteStream(path.join(userDir, "console.log"), { flags: "a" });
  log.write("---- " + new Date().toISOString() + " screens " + phase + "\n");
  const p = await connect(targets.find((t) => t.type === "page"), (event) => {
    let line;
    if (event.method === "Runtime.consoleAPICalled") {
      const { type, args } = event.params;
      line = type + " " + args.map((a) => a.value ?? a.description ?? a.type).join(" ");
      if (type === "error" || type === "warning") console.log("  [" + p.name + "] " + line.slice(0, 300));
    } else if (event.method === "Runtime.exceptionThrown") {
      const d = event.params.exceptionDetails;
      line = "exception " + (d.exception?.description ?? d.text);
      console.log("  [" + p.name + "] " + line.slice(0, 300));
    }
    if (line) log.write(new Date().toISOString() + " " + line + "\n");
  });
  p.id = id;
  p.name = path.basename(run) + "/" + id;
  p.browser = browser;
  p.userDir = userDir;
  clients.push(p);
  await p.cmd("Page.enable");
  await p.cmd("Runtime.enable");
  await p.cmd("Emulation.setDeviceMetricsOverride", { width: W, height: H, deviceScaleFactor: SCALE, mobile: true });
  await p.cmd("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "light" }] });
  await p.cmd("Page.addScriptToEvaluateOnNewDocument", { source: watch });
  await p.cmd("Page.navigate", { url });
  return p;
}
async function closeSeat(p) {
  try {
    await Promise.race([p.cmd("Browser.close"), delay(10000)]);
  } catch {}
  if (p.browser.exitCode === null) await Promise.race([once(p.browser, "exit"), delay(15000)]);
}
const urlFor = (port) => "http://localhost:" + port + "/?network=shrincsnet&debug=1";
async function explorerJson(route) {
  const response = await fetch(explorer + route);
  if (!response.ok) return null;
  return response.json();
}
async function reopen(p, tableId) {
  await until(() => p.eval("window.tables?.workspace?.tables?.length>0"), minutes(3));
  if (!/^Wallet/.test(await marker(p))) await act(p, "SelectTable", { tableId });
  await wait(p, /^Wallet page=/, minutes(5));
}
const synced = (p) => until(() => p.eval("tables.snapshot.walletFreshness?.state==='COMPLETE'"), minutes(5));

// ---- phase form ----
async function form(run) {
  const stateFile = path.join(run, "state.json");
  if (fs.existsSync(stateFile)) throw Error(stateFile + " exists: this run dir already holds a table");
  const port = Number(process.env.SHRINCSNET_PORT || 18781);
  await serve(port);
  mark("open two new profiles on Shrincsnet");
  const [founder, member] = await Promise.all(["seat-1", "seat-2"].map((id) => seat(run, id, urlFor(port))));
  await Promise.all([founder, member].map((p) => wait(p, /^Welcome/, minutes(2))));
  await capture(founder, "welcome", "Welcome screen on Shrincsnet (network label top right)", 2500);

  mark("new table");
  await press(founder, "Start a table", [215, 769]);
  await wait(founder, /^Create/);
  await delay(800);
  await click(founder, 200, 165); // the table name field
  await typeText(founder, "Shrincsnet screens");
  await capture(founder, "new-table", "New table screen, named, default wallet type (Script multisig)");
  await press(founder, "Wallet type", [300, 228]);
  await wait(founder, /layer=wallet-type/);
  await capture(founder, "wallet-type-picker", "Wallet-type picker with the Post-quantum card (P2MR · SHRINCS · Shrincsnet, Experimental)");
  await press(founder, "P2MR SHRINCS Shrincsnet", [215, 862]);
  await until(async () => !/layer=/.test(await marker(founder)));
  await press(founder, "Your name", [365, 798]);
  await typeText(founder, "Avery");
  await capture(founder, "post-quantum-selected", "New table with Post-quantum selected, 2 of 2, founder named Avery");

  mark("create invitations");
  await press(founder, "Create invitations", [215, 909]);
  await wait(founder, /^CreatorFormation/, minutes(2));
  await capture(founder, "founder-generating-keys", "Founder's setup screen while keys generate (\"Generating your post-quantum keys\")", 2500);
  // The notice leaves once the founder's keys are stored, and the rows move up with it.
  await until(async () => !(await locate(founder, "Generating your post-quantum keys")), minutes(2));
  await capture(founder, "founder-keys-ready", "Founder's setup screen once its keys are stored: the notice is gone");
  await press(founder, "Share", [369, 411]);
  await wait(founder, /qr=READY/);
  await capture(founder, "share-invitation-qr", "Share-invitation sheet with the seat 2 QR code");
  await founder.eval("window.file=null");
  await press(founder, "Download invitation", [215, 621]);
  const invitation = await until(
    () => founder.eval('window.file?.name?.endsWith(".seat") && ({name:file.name,bytes:file.bytes})'),
    minutes(2),
  );
  await press(founder, "Done", [215, 692]);
  await until(async () => !/qr=/.test(await marker(founder)));

  mark("seat 2 opens the invitation");
  await press(member, "Join a table", [215, 830]);
  await wait(member, /^Join/);
  await capture(member, "seat2-join", "Seat 2: Join a table (scan a QR code or choose the invitation file)");
  await send(member, { type: wire + "RoundtablePageToHost.FilePickerOpened", request: -1, purpose: "INVITATION" });
  await send(member, { type: wire + "RoundtablePageToHost.FileChosen", request: -1, ...invitation });
  await wait(member, /InvitationReview/, minutes(2));
  await press(member, "Name for this device", [215, 414]);
  await typeText(member, "Riley");
  await capture(member, "seat2-invitation-review", "Seat 2: invitation review before accepting (Post-quantum, 2 of 2, Shrincsnet)");
  await press(member, "Join table", [215, 486]);
  await wait(member, /^(SetupPending|Joining)/, minutes(2));
  if (/^SetupPending/.test(await marker(member)))
    await capture(member, "seat2-setting-up", "Seat 2 right after accepting: setting up its seat", 600);
  await wait(member, /^Joining/, minutes(5));
  await capture(member, "seat2-generating-keys", "Seat 2 after joining: generating its post-quantum keys", 1000);

  mark("formation review");
  await Promise.all([founder, member].map((p) => wait(p, /canApprove=true/, minutes(15))));
  await capture(founder, "founder-formation-review", "Founder: formation review (wallet type, policy, network, approvals 0 of 2)");
  // Expanding seat 1 pushes seat 2 below the fold, so only seat 1 is opened.
  await click(founder, 398, 553);
  await capture(founder, "founder-formation-members", "Founder: formation review, seat 1 expanded (device id, static and identity key fingerprints)");
  await capture(member, "seat2-formation-review", "Seat 2: formation review", 200);
  await act(founder, "ApproveFormation", { candidateId: await founder.eval("tables.snapshot.progress.candidateId") });
  await wait(founder, /ownApproval=true/, minutes(5));
  await capture(founder, "founder-approval-saved", "Founder after approving: \"Your approval is saved\", 1 of 2");
  await act(member, "ApproveFormation", { candidateId: await member.eval("tables.snapshot.progress.candidateId") });
  await Promise.all([founder, member].map((p) => wait(p, /^Wallet page=/, minutes(10))));
  await Promise.all([founder, member].map(synced));
  await capture(founder, "new-table-wallet-founder", "The new table's wallet home once formed (founder), zero balance", 2500);
  await capture(member, "new-table-wallet-seat2", "The new table's wallet home (seat 2), zero balance", 200);
  const facts = await founder.eval(
    "(()=>{const s=tables.snapshot;return {address:s.receiveAddress,walletId:s.identity?.walletId," +
      "tableId:tables.workspace?.selectedTableId??tables.workspace?.tables?.[0]?.id}})()",
  );
  const state = { port, url: urlFor(port), ...facts, formedAt: new Date().toISOString() };
  fs.writeFileSync(stateFile, JSON.stringify(state, null, 2) + "\n");
  console.log(JSON.stringify(state));
}

// ---- phase pay ----
async function pay(newRun, fundedRun, satsArg) {
  const target = JSON.parse(fs.readFileSync(path.join(newRun, "state.json"), "utf8"));
  const funded = JSON.parse(fs.readFileSync(path.join(fundedRun, "state.json"), "utf8"));
  const amount = Number(satsArg || 100000);
  await serve(funded.port);
  await serve(target.port);
  mark("reopen the funded table and the new table");
  const [founder, member, recipient] = await Promise.all([
    seat(fundedRun, "seat-1", funded.url),
    seat(fundedRun, "seat-2", funded.url),
    seat(newRun, "seat-1", target.url),
  ]);
  await Promise.all([reopen(founder, funded.tableId), reopen(member, funded.tableId), reopen(recipient, target.tableId)]);
  await Promise.all([founder, member, recipient].map(synced));
  const wallet = funded.walletId;

  mark("wallet, receive and members");
  await capture(founder, "wallet-home", "Funded table wallet home: balance and history with the first confirmed payment", 2500);
  await press(founder, "Receive", [312, 307]);
  await wait(founder, /page=RECEIVE/);
  await capture(founder, "receive", "Receive: the table's one receive address, QR, Copy address and \"Get test coins\" faucet link (not claimed)");
  await act(founder, "BackToWallet", { walletId: wallet });
  await wait(founder, /page=NONE/);
  await press(founder, "Members", [363, 67]);
  await wait(founder, /tab=TABLE/);
  await capture(founder, "members", "Members tab: the table (P2MR · SHRINCS, 2-of-2), member device ids and key fingerprints");
  await scroll(founder, 800);
  await capture(founder, "members-backup", "Members tab, scrolled: wallet id, receive address position, backup and watch-only export");
  await press(founder, "Export", [386, 464]);
  await delay(600);
  await scroll(founder, 600); // the warning opens below the row
  await capture(founder, "watch-only-warning", "Watch-only export: the warning shown before the file is saved (cancelled)");
  await press(founder, "Cancel", [347, 602]);
  await delay(500);
  await act(founder, "ForTable", { tableId: funded.tableId, action: { type: wire + "RoundtableAction.SelectTab", tab: "WALLET" } });
  await wait(founder, /tab=WALLET/);

  mark("send " + amount + " sats to the new table");
  await press(founder, "Send", [117, 307]);
  await wait(founder, /page=SEND/);
  await delay(800);
  await click(founder, 70, 172); // the amount
  await typeText(founder, String(amount));
  await until(() => founder.eval("window.ui?.sendDraft?.amount===" + JSON.stringify(String(amount))));
  await press(founder, "Bitcoin address", [180, 313]);
  await typeText(founder, target.address);
  await until(() => founder.eval("window.ui?.sendDraft?.recipient===" + JSON.stringify(target.address)));
  await press(founder, "Economy", [85, 422]);
  await delay(500);
  const fee = await founder.eval("window.ui?.sendDraft?.feeRate");
  console.log("  fee rate " + fee);
  await capture(founder, "send-filled", "Send filled in: " + amount.toLocaleString("en-US") + " sats to the new table's receive address, Economy fee");
  const before = await founder.eval("window.tables?.snapshot?.selectedMotion?.summary?.id ?? null");
  await press(founder, "Review payment", [215, 597]);
  const prepared = await until(() =>
    founder.eval("(()=>{const e=window.ui?.sendError,id=window.tables?.snapshot?.selectedMotion?.summary?.id;" +
      "return e ? {error:String(e)} : id && id!==" + JSON.stringify(before) + " && {id}})()"),
    minutes(5));
  if (prepared.error) throw Error("payment refused: " + prepared.error);
  const txid = prepared.id;
  console.log("  proposal " + txid);
  fs.writeFileSync(path.join(newRun, "payment.json"), JSON.stringify({ txid, amount, from: funded.address, to: target.address }, null, 2) + "\n");

  const detail = (p) =>
    p.eval(
      "(()=>{const d=window.tables?.snapshot?.selectedMotion;if(d?.summary?.id!==" + JSON.stringify(txid) +
        ")return null;return {phase:d.summary.status?.phase,signed:!!d.summary.status?.signedByThisDevice," +
        "can:!!d.summary.canApproveAndSign,af:d.authorityFingerprint||null}})()",
    );
  const approvedPhases = ["APPROVED", "SIGNING", "WAITING_FOR_OTHERS", "FINALIZING", "BROADCAST", "CONFIRMED"];
  async function reviewOpen(p, ms) {
    return until(async () => {
      const d = await detail(p);
      if (d?.af && /review loading=false/.test(await marker(p))) return d;
      if (!d) await act(p, "OpenMotion", { motionId: txid });
      await delay(3000);
      return null;
    }, ms);
  }
  async function approve(p) {
    await until(async () => {
      const d = await detail(p);
      if (d && (d.signed || approvedPhases.includes(d.phase))) return true;
      if (d?.can && d.af) {
        await act(p, "ApproveAndSignMotion", { motionId: txid, authorityFingerprint: d.af });
        await delay(3000);
        return false;
      }
      await act(p, "OpenMotion", { motionId: txid });
      await delay(4000);
      return false;
    }, minutes(10));
  }

  mark("proposer's review");
  await reviewOpen(founder, minutes(5));
  await capture(founder, "proposal-review-proposer", "The proposal opened on the proposer's seat: amount, recipient, fee and size");
  await scroll(founder, 700);
  await capture(founder, "proposal-review-proposer-more", "Proposer's review, scrolled to the approve controls");
  mark("proposer approves");
  const pressed = await press(founder, "Approve", null, 3000).then(() => true, () => false);
  if (!pressed) await approve(founder);
  await capture(founder, "proposer-approving", "The proposer approving (signing with its SHRINCS key)", 600);
  await approve(founder);
  await capture(founder, "proposer-approved", "Proposer after approving: waiting for seat 2");

  mark("seat 2 sees the proposal");
  await until(async () => /proposals=\S+/.test(await marker(member)), minutes(5)).catch(() => null);
  await capture(member, "seat2-incoming-proposal", "Seat 2: the incoming proposal on its wallet home");
  await reviewOpen(member, minutes(5));
  await capture(member, "seat2-proposal-review", "Seat 2: reviewing the incoming proposal");
  await scroll(member, 700);
  await capture(member, "seat2-proposal-review-more", "Seat 2's review, scrolled to the approve controls");
  mark("seat 2 approves");
  const pressed2 = await press(member, "Approve", null, 3000).then(() => true, () => false);
  if (!pressed2) await approve(member);
  await capture(member, "seat2-approving", "Seat 2 approving", 600);
  await approve(member);

  mark("signing and broadcast");
  const seen = await until(async () => {
    const tx = await explorerJson("/tx/" + txid).catch(() => null);
    if (tx) return tx;
    return null;
  }, minutes(20));
  await capture(member, "seat2-broadcast", "Seat 2 once the transaction is broadcast", 1000);
  await capture(founder, "proposer-broadcast", "Proposer once the transaction is broadcast", 200);
  await act(founder, "CloseMotion");
  await act(member, "CloseMotion");
  await act(founder, "BackToWallet", { walletId: wallet });
  await act(member, "BackToWallet", { walletId: wallet });
  await capture(founder, "wallet-pending", "Proposer's wallet home with the payment unconfirmed", 3000);
  await act(recipient, "SyncWallet");
  await until(() => recipient.eval("Number(tables.snapshot.pendingBalanceSats)>0 || Number(tables.snapshot.confirmedBalanceSats)>0"), minutes(3)).catch(() => null);
  await capture(recipient, "new-table-incoming", "The new table: the incoming payment, unconfirmed", 1500);

  mark("wait for confirmation");
  const confirmed = await until(async () => {
    const tx = await explorerJson("/tx/" + txid).catch(() => null);
    return tx?.status?.confirmed && tx;
  }, minutes(45));
  console.log("  confirmed in block " + confirmed.status.block_height + " fee " + confirmed.fee + " weight " + confirmed.weight);
  for (const p of [founder, member, recipient]) await act(p, "SyncWallet");
  await Promise.all([founder, member].map((p) => until(() =>
    p.eval("!!window.tables?.snapshot?.transactions?.some(t=>t.transactionId===" + JSON.stringify(txid) + " && t.confirmed)"),
    minutes(10))));
  await until(() => recipient.eval("!!window.tables?.snapshot?.transactions?.some(t=>t.transactionId===" + JSON.stringify(txid) + " && t.confirmed)"), minutes(10));
  await capture(founder, "confirmed-history-proposer", "Confirmed payment in the history (proposer, seat 1)", 2000);
  await capture(member, "confirmed-history-seat2", "Confirmed payment in the history (seat 2)", 200);
  await act(founder, "OpenActivity", { walletId: wallet, transactionId: txid });
  await wait(founder, /page=ACTIVITY/).catch(() => null);
  await capture(founder, "payment-detail", "The confirmed payment's detail");
  await capture(recipient, "new-table-received", "The new table's wallet home with the received coins, confirmed", 1000);
  const result = { txid, block: confirmed.status.block_height, fee: confirmed.fee, weight: confirmed.weight, vsize: Math.ceil(confirmed.weight / 4), amount, to: target.address };
  fs.writeFileSync(path.join(newRun, "payment.json"), JSON.stringify(result, null, 2) + "\n");
  console.log(JSON.stringify(result));
}

// ---- phase sheet ----
async function sheet() {
  const lines = ["# RoundTable Post-quantum wallet on live Shrincsnet: screenshots", "",
    "Phone viewport 430×932 CSS px at device scale 2, light theme. Live Shrincsnet (Electrum " +
    "wss://shrincsnet.com/electrum-websocket, relays nos.lol and relay.primal.net).", ""];
  for (const c of captions) lines.push("- `" + c.file + "`: " + c.caption);
  lines.push("", "Contact sheet: `contact-sheet.png`.", "");
  fs.writeFileSync(path.join(out, "index.md"), lines.join("\n"));
  const cols = 6, cell = 200;
  const html = "<!doctype html><meta charset=utf-8><style>body{margin:0;padding:16px;background:#eee;font:13px -apple-system,Helvetica,sans-serif}" +
    "h1{font-size:18px;margin:0 0 12px}.g{display:grid;grid-template-columns:repeat(" + cols + "," + cell + "px);gap:14px}" +
    "figure{margin:0;background:#fff;padding:6px;border-radius:6px}img{width:100%;display:block;border:1px solid #ddd}" +
    "figcaption{margin-top:5px;line-height:1.25;color:#222}b{font-size:15px;margin-right:4px}</style>" +
    "<h1>RoundTable · Post-quantum (P2MR · SHRINCS) on live Shrincsnet</h1><div class=g>" +
    captions.map((c) => "<figure><img src=\"" + c.file + "\"><figcaption><b>" + c.file.slice(0, 2) + "</b>" +
      c.caption.replace(/&/g, "&amp;").replace(/</g, "&lt;") + "</figcaption></figure>").join("") + "</div>";
  const page = path.join(out, "contact-sheet.html");
  fs.writeFileSync(page, html);
  const userDir = fs.mkdtempSync(path.join(path.dirname(path.resolve(out)), "sheet-chrome-"));
  const browser = spawn(chrome, ["--headless=new", "--no-first-run", "--remote-debugging-port=0",
    "--allow-file-access-from-files", "--user-data-dir=" + userDir, "about:blank"], { stdio: "ignore" });
  procs.push(browser);
  const cport = await until(() => fs.readFileSync(path.join(userDir, "DevToolsActivePort"), "utf8").split("\n")[0]);
  const targets = await (await fetch("http://127.0.0.1:" + cport + "/json/list")).json();
  const p = await connect(targets.find((t) => t.type === "page"));
  clients.push(Object.assign(p, { browser }));
  const width = 32 + cols * cell + (cols - 1) * 14;
  await p.cmd("Page.enable");
  await p.cmd("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: false });
  await p.cmd("Page.navigate", { url: "file://" + path.resolve(page) });
  await until(() => p.eval("document.readyState==='complete' && [...document.images].every(i=>i.complete)"));
  const height = await p.eval("document.documentElement.scrollHeight");
  await p.cmd("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: 1, mobile: false });
  await delay(500);
  const { data } = await p.cmd("Page.captureScreenshot", { format: "png", captureBeyondViewport: true });
  fs.writeFileSync(path.join(out, "contact-sheet.png"), Buffer.from(data, "base64"));
  fs.rmSync(page);
  console.log("wrote " + path.join(out, "index.md") + " and contact-sheet.png (" + width + "x" + height + ")");
}

for (const signal of ["SIGINT", "SIGTERM"]) {
  process.once(signal, async () => {
    console.error("interrupted at " + label);
    for (const p of clients) await closeSeat(p);
    for (const child of procs) if (child.exitCode === null) child.kill("SIGTERM");
    process.exit(130);
  });
}

try {
  if (phase === "form") await form(rest[0]);
  else if (phase === "pay") await pay(rest[0], rest[1], rest[2]);
  else await sheet();
} catch (e) {
  console.error("FAILED: " + e.message);
  for (const p of clients) {
    try {
      console.error("[" + p.name + "] " + (await marker(p)).slice(0, 300));
      const file = path.join(out, "failed-" + p.name.replace(/\W+/g, "-") + ".png");
      const { data } = await p.cmd("Page.captureScreenshot", { format: "png" });
      fs.writeFileSync(file, Buffer.from(data, "base64"));
      console.error("  " + file);
    } catch {}
  }
  process.exitCode = 1;
} finally {
  for (const p of clients) if (p.browser) await closeSeat(p);
  for (const p of clients) p.close();
  for (const child of procs.reverse()) if (child.exitCode === null) child.kill("SIGTERM");
}
