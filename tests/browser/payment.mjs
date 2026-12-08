import { prepareReplacement, approveReplacement } from "./replacement.mjs";
import { verifyPreview } from "./bundle.mjs";
import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import { createInterface } from "node:readline";
import { X509Certificate, createHash } from "node:crypto";
import { once } from "node:events";
import { connect } from "./cdp.mjs";
import {
  preparePayment,
  approvePayment,
  openPeerReview,
  verifySavedFile,
} from "./physical-payment.mjs";
const physical = process.env.ROUNDTABLE_UI_PAYMENT === "1";
const [site, run, engineRoot, helper, kind = "MUSIG2", requestedQuorum] =
  process.argv.slice(2);
const quorum = requestedQuorum || (kind === "FROST" ? "TWO_OF_THREE" : "TWO_OF_TWO");
const scenario = process.env.ROUNDTABLE_PROPOSAL_SCENARIO;
const declineScenario = scenario === "decline";
const partialDecline = scenario === "partial-decline";
const relayOutage = scenario === "relay-outage";
const splitRelays = scenario === "split-relays";
const manyInputs = scenario === "many-inputs";
const fundingOutputs = manyInputs ? Number(process.env.ROUNDTABLE_TEST_INPUT_COUNT ?? 32) : 1;
if (manyInputs && (!Number.isInteger(fundingOutputs) || fundingOutputs < 2 || fundingOutputs > 32)) {
  throw Error("The funded-input fixture requires 2 to 32 inputs");
}
const satsPerOutput = manyInputs ? 25000 : 500000;
const fundedSats = fundingOutputs * satsPerOutput;
// Require the final output even before fees. The confirmed transaction below
// independently proves that coin selection actually used all funded inputs.
const paymentSats = manyInputs ? (fundingOutputs - 1) * satsPerOutput + 1 : 20000;
const multisigQuorums = ["TWO_OF_TWO", "TWO_OF_THREE", "THREE_OF_FIVE"];
const supportedQuorums = {
  SCRIPT_MULTISIG: multisigQuorums,
  FROST: multisigQuorums,
  MUSIG2: ["TWO_OF_TWO", "THREE_OF_THREE", "FIVE_OF_FIVE"],
};
if (!supportedQuorums[kind]?.includes(quorum)) {
  throw Error("Unsupported test wallet or quorum: " + kind + " " + quorum);
}
const sizes = { TWO: 2, THREE: 3, FIVE: 5 };
const [required, members] = quorum.split("_OF_").map((word) => sizes[word]);
const memberProposal = scenario === "member-proposal";
const proposerSeat = memberProposal ? Number(process.env.ROUNDTABLE_PROPOSER_SEAT ?? 2) : 1;
if (!Number.isInteger(proposerSeat) || proposerSeat < (memberProposal ? 2 : 1) || proposerSeat > members) {
  throw Error("Proposer seat is outside the selected table");
}
if (declineScenario && required !== members) {
  throw Error("The terminal decline scenario needs a unanimous spending quorum");
}
if (partialDecline && required === members) {
  throw Error("A payment can survive one decline only if another quorum remains");
}
if (scenario === "replacement" && kind !== "MUSIG2") {
  throw Error("Blocked proposal replacement is available on MuSig2 wallets");
}
fs.mkdirSync(run, { recursive: true, mode: 0o700 });
const procs = [],
  clients = [];
let chain;
const delay = (ms) => new Promise((r) => setTimeout(r, ms));
let label = "start";
const mark = (s) => {
  label = s;
  console.log(s);
};
async function until(fn, ms = 120000) {
  const until = Date.now() + ms;
  do {
    try {
      const r = await fn();
      if (r) return r;
    } catch {}
    await delay(200);
  } while (Date.now() < until);
  throw Error("timeout at " + label);
}
const start = (cmd, args, options = {}) => {
  const p = spawn(cmd, args, options);
  procs.push(p);
  return p;
};
const wire = "org.roundtable.";
const send = (p, msg) =>
  p.eval("host.postMessage(" + JSON.stringify(JSON.stringify(msg)) + ");true");
const act = (p, type, fields = {}) =>
  send(p, {
    type: wire + "RoundtablePageToHost.Act",
    action: { type: wire + "RoundtableAction." + type, ...fields },
  });
const marker = (p) =>
  p.eval("document.getElementById('root')?.dataset.screen || ''");
const wait = (p, re) => until(async () => re.test(await marker(p)));
const watch = `const W=window.Worker; window.Worker=function(...a){const w=new W(...a);if(a[1]?.name==='roundtable-host'){window.host=w;w.addEventListener('message',e=>{if(typeof e.data!=='string')return;const m=JSON.parse(e.data);if(m.type.endsWith('.Tables'))window.tables=m;if(m.type.endsWith('.WalletState'))window.ui=m.value;if(m.type.endsWith('.SaveFile'))window.file=m;if(m.type.endsWith('.RecoveryKit'))window.kit=m.value;if(m.type.endsWith('.SettingsSeed'))window.seed=m.value;})}return w};window.Worker.prototype=W.prototype;`;
const chrome =
  process.env.CHROME ||
  "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";
const cert = fs.readFileSync(
  path.join(engineRoot, "tests/fixtures/tls/server.der"),
);
const spki = createHash("sha256")
  .update(
    new X509Certificate(cert).publicKey.export({ type: "spki", format: "der" }),
  )
  .digest("base64");
async function runScenario() {
  chain = start(helper, [], {
    stdio: ["pipe", "pipe", "inherit"],
    env: splitRelays ? { ...process.env, ROUNDTABLE_TEST_SPLIT_RELAYS: "1" } : process.env,
  });
  const lines = createInterface({ input: chain.stdout })[
    Symbol.asyncIterator
  ]();
  const endpoints = JSON.parse((await lines.next()).value);
  async function rpc(r) {
    chain.stdin.write(JSON.stringify(r) + "\n");
    const a = JSON.parse((await lines.next()).value);
    if (a.error) throw Error("regtest " + Object.keys(r)[0] + " failed: " + a.error);
    return a;
  }
  const port = Number(process.env.QA_PORT || 18741);
  const server = start(
    process.execPath,
    [
      path.join(engineRoot, "tests/browser/serve-page.mjs"),
      "--as-hosted",
      "--people",
      "1",
      "--port",
      String(port),
      "--dir",
      site,
    ],
    { stdio: ["ignore", "pipe", "ignore"] },
  );
  await Promise.race([
    once(server.stdout, "data"),
    once(server, "exit").then(([code]) => {
      throw Error("local preview server exited with " + code);
    }),
  ]);
  const url =
    "http://localhost:" +
    port +
    "/?" +
    new URLSearchParams({
      network: "regtest",
      relays: endpoints.relay,
      formationRelays: endpoints.formationRelay ?? endpoints.relay,
      electrum: endpoints.electrum,
    });
  async function seat(id) {
    const userDir = path.join(run, id);
    fs.mkdirSync(userDir, { mode: 0o700 });
    start(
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
        "--ignore-certificate-errors-spki-list=" + spki,
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1",
        "--user-data-dir=" + userDir,
        "about:blank",
      ],
      { stdio: "ignore" },
    );
    const cport = await until(
      () =>
        fs
          .readFileSync(path.join(userDir, "DevToolsActivePort"), "utf8")
          .split("\n")[0],
    );
    const targets = await (
      await fetch("http://127.0.0.1:" + cport + "/json/list")
    ).json();
    const p = await connect(targets.find((t) => t.type === "page"));
    clients.push(p);
    await p.cmd("Page.enable");
    p.downloads = path.join(userDir, "downloads");
    fs.mkdirSync(p.downloads, { mode: 0o700 });
    await p.cmd("Browser.setDownloadBehavior", {
      behavior: "allow",
      downloadPath: p.downloads,
    });
    await p.cmd("Page.addScriptToEvaluateOnNewDocument", { source: watch });
    // The click-driven payment reads labels off a screenshot, and the reader only finds a
    // primary pill's label in the dark theme, where it is dark text on a light pill. Use that
    // theme whatever the computer is set to.
    await p.cmd("Emulation.setEmulatedMedia", {
      features: [{ name: "prefers-color-scheme", value: "dark" }],
    });
    await p.cmd("Page.navigate", { url });
    await wait(p, /^Welcome/);
    return p;
  }
  mark("open independent browser profiles");
  const seats = await Promise.all(
    Array.from({ length: members }, (_, index) => seat("seat-" + (index + 1))),
  );
  const founder = seats[0];
  await verifyPreview(founder);
  if (splitRelays) {
    if (!endpoints.formationRelay || endpoints.formationRelay === endpoints.relay) {
      throw Error("independent formation relay unavailable");
    }
    mark("form the table while its wallet relay is stopped");
    await setRelay("stop");
  }
  mark("create table");
  await act(founder, "StartTable");
  await wait(founder, /^Create/);
  await act(founder, "EditCreateDraft", {
    draft: {
      name: "Browser regtest",
      quorum,
      walletType: kind,
    },
  });
  await delay(300);
  await act(founder, "SubmitCreateTable");
  await wait(founder, /^CreatorFormation/);
  mark("share each invitation and join");
  for (const [i, peer] of seats.slice(1).entries()) {
    await founder.eval("window.file=null");
    await act(founder, "ShareInvitation", { seatNumber: i + 2 });
    const inv = await until(() =>
      founder.eval(
        'window.file?.name?.endsWith(".seat") && ({name:file.name,bytes:file.bytes})',
      ),
    );
    await act(peer, "JoinTable");
    await wait(peer, /^Join/);
    await send(peer, {
      type: wire + "RoundtablePageToHost.FilePickerOpened",
      request: -1,
      purpose: "INVITATION",
    });
    await send(peer, {
      type: wire + "RoundtablePageToHost.FileChosen",
      request: -1,
      ...inv,
    });
    await wait(peer, /InvitationReview/);
    await act(peer, "AcceptInvitation", {
      reviewId: await peer.eval("tables.snapshot.facts.reviewId"),
      initialMemberName: ["Riley", "Morgan", "Alex", "Robin"][i],
    });
  }
  async function setRelay(action, lane = "relay") {
    if ((await rpc({ [lane]: action })).listening !== (action === "restart")) {
      throw Error("relay listener did not complete " + action);
    }
  }
  if (relayOutage) {
    const b = seats[1];
    await Promise.all(seats.map(p => wait(p, /canApprove=true/)));
    const candidate = await b.eval("tables.snapshot.progress.candidateId");
    mark("reopen an unapproved formation candidate with the relay stopped");
    await setRelay("stop");
    await b.cmd("Page.reload");
    await until(() => b.eval("window.tables?.workspace?.tables?.length>0"));
    if (!(await marker(b)).includes("canApprove=true")) {
      const tableId = await b.eval("tables.workspace.tables[0].id");
      await act(b, "SelectTable", { tableId });
    }
    await until(() => b.eval(
      "window.tables?.snapshot?.progress?.candidateId===" + JSON.stringify(candidate) +
      " && !tables.snapshot.progress.ownApprovalSaved",
    ));
    await setRelay("restart");
  }
  mark("approve formation and open the wallets");
  await Promise.all(
    seats.map(async (p, index) => {
      p.seatNumber = index + 1;
      p.formationStep = "formation approval";
      await wait(p, /canApprove=true/);
      await act(p, "ApproveFormation", {
        candidateId: await p.eval("tables.snapshot.progress.candidateId"),
      });
      // Nothing asks for a backup. The wallet opens by itself once every seat has approved;
      // a FROST seat first checks its own recovery information.
      p.formationStep = "wallet opening";
      if (!splitRelays) await wait(p, /^Wallet page=/);
      p.formationStep = undefined;
    }),
  );
  if (splitRelays) {
    mark("switch to the wallet relay for spending and offline archive restore");
    await setRelay("restart");
    await setRelay("stop", "formationRelay");
    await Promise.all(seats.map((p) => wait(p, /^Wallet page=/)));
  }
  // Backup is voluntary and lives on the Members page. Take the founder's phrase and table
  // file from there, the way a person would, so the restore below has both.
  mark("save the founder's recovery phrase and table file from Members");
  let recovery;
  {
    const p = founder;
    p.formationStep = "Members page";
    await act(p, "SelectTab", { tab: "TABLE" });
    await wait(p, / tab=TABLE/);
    await p.eval("window.seed=null");
    p.formationStep = "recovery phrase from Members";
    await act(p, "RevealSettingsSeed");
    const words = await until(() =>
      p.eval("window.seed?.words?.length===12 && window.seed.words.join(' ')"),
    );
    await act(p, "CloseSettingsSeed");
    await until(() => p.eval("window.seed==null"));
    await p.eval("window.file=null");
    p.formationStep = "table file export from Members";
    await act(p, "ReexportRecoveryKit");
    await until(() => p.eval("window.file?.recoveryRequest != null"));
    const exported = await p.eval("({name:file.name,bytes:file.bytes})");
    const filename = path.join(p.downloads, path.basename(exported.name));
    p.formationStep = "matching downloaded file";
    const bytes = await until(() => {
      const data = fs.readFileSync(filename);
      return data.toString("base64") === exported.bytes && data;
    });
    p.formationStep = "file verification dialog";
    await wait(p, /layer=verify-download/);
    p.formationStep = "file chooser";
    await verifySavedFile(p, p.downloads, filename);
    p.formationStep = "host file verification";
    await until(async () => !/layer=verify-download/.test(await marker(p)));
    await act(p, "SelectTab", { tab: "WALLET" });
    await wait(p, /^Wallet page=.* tab=WALLET/);
    p.formationStep = undefined;
    recovery = {
      words,
      file: { name: exported.name, bytes: bytes.toString("base64") },
    };
  }
  const orderedSeats = [...seats.slice(proposerSeat - 1), ...seats.slice(0, proposerSeat - 1)];
  const a = orderedSeats[0];
  let b = orderedSeats[1];
  let signers = orderedSeats.slice(0, required);
  let decliner = partialDecline ? orderedSeats[required] : null;
  const offlineSeats = partialDecline ? [] : orderedSeats.slice(required);
  const founderOffline = offlineSeats.includes(founder);
  if (memberProposal) {
    await until(() => a.eval("window.tables?.snapshot?.mySeatNumber===" + proposerSeat));
    mark("originate the payment from enrolled seat " + proposerSeat);
  }
  for (const offline of offlineSeats) {
    mark("take a member outside the spending quorum offline");
    await offline.cmd("Page.navigate", { url: "about:blank" });
  }
  if (founderOffline) await until(() => founder.eval("location.href === 'about:blank'"));
  mark("fund table and observe signer balances");
  const fundingAddress = await a.eval("tables.snapshot.receiveAddress");
  for (let i = 0; i < fundingOutputs; i++) {
    await rpc({ fund: fundingAddress, sats: satsPerOutput });
  }
  if (manyInputs) {
    await Promise.all(signers.map((peer) => until(() => peer.eval(
      "Number(window.tables?.snapshot?.confirmedBalanceSats)===" + fundedSats +
      " && window.tables?.snapshot?.walletFreshness?.state==='COMPLETE'",
    ))));
  }
  await Promise.all(signers.map((p) => wait(p, /funded=true/)));
  const wallet = await a.eval("tables.snapshot.identity.walletId");
  let recipient = (await rpc({ recipient: true })).address;
  let replaced;
  async function prepare(recipient) {
    if (physical) {
      await preparePayment(a, run, recipient, paymentSats, until);
    } else {
      await act(a, "OpenWalletPage", { walletId: wallet, page: "SEND" });
      await wait(a, /page=SEND/);
      await act(a, "EditSendDraft", {
        walletId: wallet,
        draft: { recipient, amount: String(paymentSats), feeRate: "2" },
      });
      await until(() => a.eval("window.ui?.sendDraft?.amount===" + JSON.stringify(String(paymentSats)) + " && window.ui.sendDraft.recipient===" + JSON.stringify(recipient)));
      await act(a, "PreparePayment", {
        walletId: wallet,
        recipient,
        amountSats: paymentSats,
        feeRateSatsPerVbyte: 2,
      });
    }
    return review(a);
  }
  async function review(p) {
    return until(() =>
      p.eval(
        "(()=>{const d=window.tables?.snapshot?.selectedMotion,u=window.ui;return d?.review && u?.page==='REVIEW' && u.reviewId===d.summary.id && !u.reviewLoading && !u.commandRecoveryPending && !u.commandRecoveryUnavailable && d.summary.canApproveAndSign && d.authorityFingerprint && {id:d.summary.id,af:d.authorityFingerprint}})()",
      ),
    );
  }
  let discardedDraft;
  if (scenario === "discard") {
    mark("discard a private draft before any signer approves");
    const draft = await prepare((await rpc({ recipient: true })).address);
    const id = JSON.stringify(draft.id);
    mark("verify the draft is private and discardable");
    const incarnation = await until(() => a.eval(
      "(()=>{const d=window.tables?.snapshot?.selectedMotion;return d?.summary?.id===" + id +
      " && d.summary.isPrivateDraft && d.canDiscard && {value:d.incarnation ?? d.summary.incarnation ?? 0}})()",
    ));
    if (!Number.isSafeInteger(incarnation.value) || incarnation.value <= 0) {
      throw Error("discardable review lacks its proposal incarnation");
    }
    mark("remove the private preparation");
    await act(a, "DiscardPreparation", { motionId: draft.id, incarnation: incarnation.value });
    const absent = (p) => p.eval(
      "tables?.snapshot?.identity?.walletId===" + JSON.stringify(wallet) +
      " && !(tables.snapshot.motions ?? []).some(m=>m.id===" + id +
      ") && tables.snapshot.selectedMotion?.summary?.id!==" + id,
    );
    await until(() => absent(a));
    mark("reopen the wallet that discarded its draft");
    await a.cmd("Page.reload");
    await until(() => a.eval("window.tables?.workspace?.tables?.length>0"));
    if (!(await marker(a)).startsWith("Wallet")) {
      const tableId = await a.eval("tables.workspace.tables[0].id");
      await act(a, "SelectTable", { tableId });
    }
    await wait(a, /^Wallet page=/);
    await until(() => absent(a));
    mark("verify the discarded draft stayed local");
    if (!(await absent(b)) || (await rpc({ mempool: draft.id })).present) {
      throw Error("discarded private draft escaped its originating wallet");
    }
    discardedDraft = draft.id;
  }
  mark("prepare and review payment");
  let r = await prepare(recipient);
  if (r.id === discardedDraft) throw Error("new recipient reused the discarded transaction");

  if (physical) await approvePayment(a, run);
  else
    await act(a, "ApproveAndSignMotion", {
      motionId: r.id,
      authorityFingerprint: r.af,
    });
  const pending = (peer) =>
    peer.eval(
      "!!window.tables?.snapshot?.motions?.some(m=>m.id===" +
        JSON.stringify(r.id) +
        ")",
    );
  if (partialDecline && kind === "FROST") {
    // Each FROST group binds its own participant set. Choose a quorum the
    // founder actually published before asking a different seat to decline.
    const mask = await until(() => a.eval(
      "(()=>{const d=window.tables?.snapshot?.selectedMotion,t=d?.summary?.status?.tally;" +
      "if(d?.summary?.id!==" + JSON.stringify(r.id) + ")return false;" +
      "return t?.sessions?.flatMap(s=>s.groups).find(g=>(g.members & 1) && (g.verified & 1)" +
      " && !g.blocked && !g.unknown)?.members})()",
    ));
    signers = seats.filter((_, index) => (mask & (1 << index)) !== 0);
    decliner = seats.find((_, index) => (mask & (1 << index)) === 0);
    if (signers.length !== required || !decliner) throw Error("unexpected FROST signer roster");
    b = signers[1];
  }
  mark("receive pending proposal before reload");
  await until(() => pending(b));
  if (memberProposal) {
    await until(() => b.eval(
      "window.tables?.snapshot?.motions?.find(m=>m.id===" + JSON.stringify(r.id) +
      ")?.proposerSeat===" + proposerSeat,
    ));
    if (founderOffline && !(await founder.eval("location.href === 'about:blank'"))) {
      throw Error("the founder returned during the member's proposal");
    }
  }
  if (relayOutage) {
    mark("stop the relay before the peer reopens its pending payment");
    await setRelay("stop");
  }
  mark("reload peer and reopen same pending proposal");
  await b.cmd("Page.reload");
  await until(() => b.eval("window.tables?.workspace?.tables?.length>0"));
  if (!(await pending(b))) {
    const tableId = await until(() =>
      b.eval("window.tables?.workspace?.tables?.[0]?.id"),
    );
    await act(b, "SelectTable", { tableId });
  }
  if (relayOutage) {
    await until(() => pending(b));
    await act(b, "OpenMotion", { motionId: r.id });
    await until(() => b.eval(
      "(()=>{const m=window.tables?.snapshot?.selectedMotion?.summary;return m?.id===" +
      JSON.stringify(r.id) + " && m.amountSats===" + paymentSats + " && m.recipientAddress===" +
      JSON.stringify(recipient) + " && !m.status.signedByThisDevice})()",
    ));
    if ((await rpc({ mempool: r.id })).present) throw Error("payment was broadcast before the second approval");
    await setRelay("restart");
  }
  async function decline(peer) {
    await until(() => pending(peer));
    await act(peer, "OpenMotion", { motionId: r.id });
    const decision = await until(() => peer.eval(
      "(()=>{const d=window.tables?.snapshot?.selectedMotion;return d?.summary?.id===" +
      JSON.stringify(r.id) + " && d.canDecline && d.authorityFingerprint})()",
    ));
    await act(peer, "DeclineMotion", { motionId: r.id, authorityFingerprint: decision });
  }
  if (decliner) {
    const declinedSeat = seats.indexOf(decliner) + 1;
    mark("one seat declines while a spending quorum remains");
    await decline(decliner);
    async function observeRefusal(peer) {
      let nextOpen = 0;
      await until(async () => {
        const seen = await peer.eval(
          "(()=>{const d=window.tables?.snapshot?.selectedMotion;return d?.summary?.id===" +
          JSON.stringify(r.id) + " && d.members?.some(m=>m.seatNumber===" + declinedSeat +
          " && m.declined)})()",
        );
        if (seen) return true;
        if (Date.now() >= nextOpen) {
          nextOpen = Date.now() + 3000;
          await act(peer, "OpenMotion", { motionId: r.id });
        }
        return false;
      });
    }
    await observeRefusal(decliner);
    mark("reopen the wallet that declined");
    await decliner.cmd("Page.reload");
    await until(() => decliner.eval("window.tables?.workspace?.tables?.length>0"));
    const tableId = await decliner.eval("tables.workspace.tables[0].id");
    await act(decliner, "SelectTable", { tableId });
    await observeRefusal(decliner);
    if (await decliner.eval("tables.snapshot.selectedMotion.summary.status.signedByThisDevice")) {
      throw Error("the declining member signed");
    }
    mark("a remaining signer observes the refusal before approving");
    await until(() => pending(b));
    await observeRefusal(b);
    if ((await rpc({ mempool: r.id })).present) throw Error("unapproved quorum broadcast");
  }
  if (declineScenario) {
    mark("decline a received payment");
    await decline(b);
    const closed = (p) => p.eval(
      "(()=>{const d=window.tables?.snapshot?.selectedMotion;return d?.summary?.id===" +
      JSON.stringify(r.id) + " && d.closureReason==='DECLINED' && !d.summary.canApproveAndSign})()",
    );
    async function observeClosed(p) {
      let nextOpen = 0;
      await until(async () => {
        if (await closed(p)) return true;
        if (Date.now() >= nextOpen) {
          nextOpen = Date.now() + 3000;
          await act(p, "OpenMotion", { motionId: r.id });
        }
        return false;
      });
    }
    mark("wait for both wallets to verify the decline");
    await Promise.all([a, b].map(observeClosed));
    mark("reopen the declining wallet");
    await b.cmd("Page.reload");
    await until(() => b.eval("window.tables?.workspace?.tables?.length>0"));
    const tableId = await b.eval("tables.workspace.tables[0].id");
    await act(b, "SelectTable", { tableId });
    await observeClosed(b);
    if (await b.eval("tables.snapshot.selectedMotion.summary.status.signedByThisDevice")) {
      throw Error("decline created a local signature");
    }
    if ((await rpc({ mempool: r.id })).present) throw Error("declined payment was broadcast");
    console.log(JSON.stringify({walletType: kind, quorum, declined: true, reopened: true, txid: r.id}));
    return;
  }
  if (scenario === "replacement") {
    await until(() => pending(b));
    replaced = r.id;
    recipient = (await rpc({ recipient: true })).address;
    r = await prepareReplacement({
      founder: a, peers: signers, wallet, parent: replaced, recipient, rpc, act, until, mark, review,
    });
    mark("approve the edited payment and its overlap with the original");
    await approveReplacement(a, r.id, replaced, { until, act });
  }
  for (const peer of signers.slice(1)) {
    await until(() => pending(peer));
    if (peer !== b || (!decliner && !relayOutage)) {
      if (physical) await openPeerReview(peer, run);
      else await act(peer, "OpenMotion", { motionId: r.id });
    }
    const peerReview = await review(peer);
    if (peerReview.id !== r.id) throw Error("changed proposal");
    if (relayOutage) mark("approve the reopened peer review after relay restart");
    if (replaced) await approveReplacement(peer, r.id, replaced, { until, act });
    else if (physical) await approvePayment(peer, run, peer === signers.at(-1));
    else
      await act(peer, "ApproveAndSignMotion", {
        motionId: r.id,
        authorityFingerprint: peerReview.af,
      });
  }
  mark("verify Bitcoin Core mempool and confirmation");
  await until(async () => (await rpc({ mempool: r.id })).present, manyInputs ? 360000 : 120000);
  await rpc({ mine: 1 });
  await Promise.all(
    signers.map((p) =>
      until(() =>
        p.eval(
          "!!window.tables?.snapshot?.transactions?.some(t=>t.transactionId===" +
            JSON.stringify(r.id) +
            " && t.confirmed)",
        ),
      ),
    ),
  );
  const mined = await rpc({ mempool: r.id });
  if (mined.confirmations < 1)
    throw Error("Bitcoin Core did not confirm the payment");
  if (replaced) {
    const parent = await rpc({ mempool: replaced });
    if (parent.present || parent.confirmations > 0) throw Error("original transaction was broadcast");
  }
  const amounts = await rpc({ payment: r.id, destination: recipient });
  if (amounts.paid !== paymentSats || amounts.fee <= 0)
    throw Error("Bitcoin Core reported unexpected payment outputs");
  if (manyInputs && amounts.inputs !== fundingOutputs)
    throw Error("Bitcoin Core reported an unexpected input count: " + amounts.inputs);
  const expectedBalance = fundedSats - amounts.paid - amounts.fee;
  async function reconciled(client) {
    return until(() =>
      client.eval(
        "Number(window.tables?.snapshot?.confirmedBalanceSats)===" +
          expectedBalance +
          " && Number(window.tables?.snapshot?.pendingBalanceSats)===0",
      ),
    );
  }
  await Promise.all(signers.map(reconciled));
  if (kind === "SCRIPT_MULTISIG") {
    mark("interrupt a real Electrum scan and verify spend refusal");
    await rpc({ scanCut: "arm" });
    try {
      await act(a, "SyncWallet");
      await until(async () => (await rpc({ scanCut: "status" })).offline);
      await until(() =>
        a.eval(
          "['INCOMPLETE','NEEDS_RECONCILE'].includes(window.tables?.snapshot?.walletFreshness?.state)",
        ),
      );
      await reconciled(a);
      mark("refuse preparation from the last synced balance");
      const previous = await a.eval(
        "(window.tables.snapshot.motions ?? []).map(m=>m.id).sort().join(',')",
      );
      if ((await a.eval("window.ui?.page")) !== "NONE") {
        await act(a, "BackToWallet", { walletId: wallet });
        await wait(a, /page=NONE/);
      }
      await act(a, "OpenWalletPage", { walletId: wallet, page: "SEND" });
      await wait(a, /page=SEND/);
      await act(a, "EditSendDraft", {
        walletId: wallet,
        draft: { recipient, amount: "10001", feeRate: "2" },
      });
      await until(() => a.eval("window.ui?.sendDraft?.amount==='10001'"));
      await act(a, "PreparePayment", {
        walletId: wallet,
        recipient,
        amountSats: 10001,
        feeRateSatsPerVbyte: 2,
      });
      await until(() =>
        a.eval("!!window.ui?.sendError && !window.ui?.preparing"),
      );
      if (
        (await a.eval("window.ui?.page")) !== "SEND" ||
        (await a.eval(
          "(window.tables.snapshot.motions ?? []).map(m=>m.id).sort().join(',')",
        )) !== previous
      ) {
        throw Error("incomplete scan produced a spendable proposal");
      }
    } finally {
      await rpc({ scanCut: "resume" });
    }
    mark("resume the interrupted scan");
    let retryAt = 0;
    await until(async () => {
      if (
        await a.eval(
          "window.tables?.snapshot?.walletFreshness?.state==='COMPLETE'",
        )
      )
        return true;
      if (Date.now() >= retryAt) {
        retryAt = Date.now() + 8000;
        await act(a, "RetryWalletUpdates");
      }
      return false;
    });
    await reconciled(a);
  }
  mark("restore the founder in a fresh profile");
  const originalAddress = await a.eval("tables.snapshot.receiveAddress");
  await a.cmd("Page.navigate", { url: "about:blank" });
  if (memberProposal && !founderOffline) await founder.cmd("Page.navigate", {url: "about:blank"});
  const restored = await seat("restored");
  await act(restored, "OpenRestore");
  await until(() =>
    restored.eval(
      "document.getElementById('root')?.dataset.screen?.includes('words=0')",
    ),
  );
  await send(restored, {
    type: wire + "RoundtablePageToHost.FilePickerOpened",
    request: -2,
    purpose: "RESTORE",
  });
  await send(restored, {
    type: wire + "RoundtablePageToHost.FileChosen",
    request: -2,
    ...recovery.file,
  });
  await wait(restored, /file=true/);
  await act(restored, "EditRestoreWords", { words: recovery.words });
  await wait(restored, /words=12/);
  await act(restored, "SubmitRestore");
  await wait(restored, /^Wallet page=/);
  await until(() =>
    restored.eval(
      "window.tables?.snapshot?.transactions?.some(t=>t.transactionId===" +
        JSON.stringify(r.id) +
        " && t.confirmed)",
    ),
  );
  if (
    (await restored.eval("tables.snapshot.identity.walletId")) !== wallet ||
    (await restored.eval("tables.snapshot.receiveAddress")) !== originalAddress
  )
    throw Error("restored wallet identity differs");
  if (memberProposal) {
    await until(() => restored.eval("window.tables?.snapshot?.mySeatNumber===1"));
  }
  await reconciled(restored);
  recovery = null;
  console.log(
    JSON.stringify({
      walletType: kind,
      quorum,
      ...(discardedDraft ? {discardedDraft} : {}),
      ...(replaced ? {replaced} : {}),
      ...(relayOutage ? {relayRestarts: 2} : {}),
      ...(splitRelays ? {splitRelays: true} : {}),
      ...(manyInputs ? {inputs: amounts.inputs} : {}),
      ...(memberProposal ? {proposerSeat, founderOffline, restoredSeat: 1} : {}),
      activeSigners: signers.length,
      offlineMembers: offlineSeats.length,
      ...(decliner ? {declinedSeat: seats.indexOf(decliner) + 1} : {}),
      physical,
      restored: true,
      feeSats: amounts.fee,
      balanceSats: expectedBalance,
      txid: r.id,
      confirmations: mined.confirmations,
    }),
  );
}
try {
  await runScenario();
} catch (e) {
  console.error(e.message);
  for (const p of clients) {
    try {
      if (p.formationStep) console.error("seat", p.seatNumber, "waiting for", p.formationStep);
      console.error((await marker(p)).slice(0, 250));
      const kit = await p.eval("window.kit ? JSON.stringify({...window.kit, words: undefined}) : null");
      if (kit) console.error("kit", kit.slice(0, 400));
      const sendError = await p.eval("window.ui?.sendError || null");
      if (sendError) console.error(String(sendError).slice(0, 250));
      if (manyInputs) {
        const state = await p.eval(`(() => {
          const status = window.tables?.snapshot?.selectedMotion?.summary?.status;
          const tally = status?.tally;
          if (!tally) return null;
          return { phase: status.phase, signatures: status.signaturesCollected,
            inputs: tally.inputs, work: tally.work, approved: tally.approved,
            saved: tally.signatureSaved, queued: tally.signatureQueued,
            accepted: tally.signatureAccepted, complete: tally.completionKnown,
            sessions: tally.sessions.slice(0, 20).map(s => ({proposer: s.proposerSeat, state: s.state, groups: s.groups, authors: s.authors})) };
        })()`);
        if (state) console.error(JSON.stringify(state));
      }
    } catch {}
  }
  process.exitCode = 1;
} finally {
  for (const client of clients) client.close();
  for (const child of procs.reverse()) {
    if (child === chain) child.stdin.end();
    else child.kill("SIGTERM");
  }
}
