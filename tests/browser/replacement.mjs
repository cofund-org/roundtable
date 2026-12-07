// Browser actions for recovery of a blocked MuSig2 proposal.
export async function prepareReplacement({
  founder, peers, wallet, parent, recipient, rpc, act, until, mark, review,
}) {
  mark("expire the original nonce windows on regtest");
  await act(founder, "OpenMotion", { motionId: parent });
  // A regtest table uses 600-second intervals and a 576-block window lifetime.
  // Wait for each confirmed RPC response before requesting the next batch.
  // A slow disk can outlive a single mining call's bounded response window.
  let previousHeight;
  for (let batch = 0; batch < 29; batch++) {
    const { height } = await rpc({ mine: 20 });
    if (!Number.isSafeInteger(height) || (previousHeight !== undefined && height !== previousHeight + 20)) {
      throw Error("unexpected regtest height while aging the original proposal");
    }
    previousHeight = height;
  }
  await Promise.all(peers.map(peer => act(peer, "SyncWallet")));

  mark("inspect the blocked proposal on the founder");
  let nextRefresh = Date.now() + 15000;
  let nextOpen = 0;
  const offer = await until(async () => {
    const row = await founder.eval(
      "(()=>{const d=window.tables?.snapshot?.selectedMotion,t=d?.summary?.status?.tally;" +
      "return {id:d?.summary?.id,work:t?.work,allowed:t?.canReviewReplacement," +
      "revision:t?.revision,fingerprint:d?.authorityFingerprint,repair:t?.repair?.state,sessions:t?.sessions?.map(s=>s.state)}})()",
    );
    if (row.id === parent && row.allowed && row.fingerprint && row.work === "BLOCKED" &&
        row.sessions?.length && row.sessions.every(state => state === "BLOCKED")) return row;
    if (row.id !== parent && Date.now() >= nextOpen) {
      nextOpen = Date.now() + 10000;
      await act(founder, "OpenMotion", { motionId: parent });
    } else if (row.id === parent && row.work === "BLOCKED" && Date.now() >= nextRefresh) {
      // Retirement can arrive after the first chain sync. The wallet must
      // observe the parent's inputs again before offering a replacement.
      nextRefresh = Date.now() + 20000;
      await act(founder, "SyncWallet");
    }
    return false;
  }, 180000);
  if (offer.repair === "QUEUED" || offer.repair === "READING") {
    throw Error("replacement was offered while signature recovery was active: " + offer.repair);
  }
  mark("open the offered replacement draft");
  await act(founder, "ReviewReplacement", {
    walletId: wallet, original: parent, fingerprint: offer.fingerprint, revision: offer.revision,
  });
  await until(() => founder.eval("window.ui?.replacementDraft?.recoveryParent===" + JSON.stringify(parent)));
  mark("edit the replacement draft");
  await act(founder, "EditSendDraft", {
    walletId: wallet, draft: { recoveryParent: parent, recipient, amount: "20000", feeRate: "3" },
  });
  await until(() => founder.eval("window.ui?.replacementDraft?.recipient===" + JSON.stringify(recipient)));
  mark("prepare the replacement and wait for its approval review");
  await act(founder, "PreparePayment", {
    walletId: wallet, recoveryParent: parent, recipient, amountSats: 20000, feeRateSatsPerVbyte: 3,
  });
  const child = await review(founder);
  if (child.id === parent) throw Error("replacement kept the original transaction ID");
  if ((await rpc({ mempool: child.id })).present || (await rpc({ mempool: parent })).present) {
    throw Error("a payment was broadcast before the replacement approvals");
  }
  return child;
}

export async function approveReplacement(peer, child, parent, { until, act }) {
  const approval = await until(() => peer.eval(
    "(()=>{const d=window.tables?.snapshot?.selectedMotion,u=window.ui;return d?.summary?.id===" +
    JSON.stringify(child) + " && u?.page==='REVIEW' && u.reviewId===d.summary.id && !u.reviewLoading" +
    " && d.summary.canApproveAndSign && d.authorityFingerprint && d.overlapCount===1" +
    " && d.overlaps?.some(m=>m.id===" + JSON.stringify(parent) + ") && d.overlapFingerprint" +
    " && {authorityFingerprint:d.authorityFingerprint,acknowledgement:d.overlapFingerprint}})()",
  ));
  await act(peer, "ApproveAndSignMotion", { motionId: child, ...approval });
}
