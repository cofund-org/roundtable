# Research preview limits

RoundTable is a research preview intended for test funds. This page lists what the preview does not protect against and what it does not support. The [protocol](protocol.md), [Tally](tally.md) and [architecture](architecture.md) documents describe how it works.

## Environment

- The reference application runs in a browser with WebAssembly, workers, persistent origin storage and cross-origin isolation. The static origin supplies the code that executes in the browser.
- Use a separate browser profile for each participant when testing on one computer.
- One tab holds the wallet at a time. A second tab on the same profile waits until the first one closes.
- The reference application accepts regtest, Signet and Mutinynet. Test on regtest or a supported test Signet.

## Secrets

- The browser stores software signing material. Each table's recovery words are kept as an unencrypted file in the origin's private storage. Nothing protects that file beyond the browser's separation of sites.
- The table root, which keys a table's relay traffic, is also stored unencrypted in the table's local database. So are the formation secret and, on the founder's device, every seat's invitation secret.
- The web preview provides no hardware-backed protection for those secrets and no hardware wallet support.
- Browser storage deletion can remove keys and local progress.

## Relays and chain data

- Relay history is shared storage subject to the retention and availability of the chosen relays.
- Electrum supplies the wallet's chain observations.
- On Mutinynet, when a new wallet first opens with no history, the founder's device asks the Mutinynet faucet for 10,000 sats. The request is one encrypted Nostr direct message, signed with a key made for that message and then discarded, sent through `relay.primal.net` and `relay.damus.io`. It gives the faucet operator the table's first receive address. The faucet does not reply, so if it is unavailable or declines, nothing arrives and nothing reports why. No other network sends this request.
- A MuSig2 or FROST member can sign only after every relay configured for the table has accepted that member's Tally checkpoint and returned it on a read. There is no quorum of relays. One unreachable relay blocks MuSig2 and FROST signing until it returns.

## Developer log

- The wallet keeps a developer log in the origin's private storage, shown under Dev logs. It records what happened as event names and numbers: stages, amounts in sats, transaction IDs, table IDs and timings. It never records message contents, addresses you pay, keys, recovery words or free text.
- The log names the relays and the Electrum server by host name, for example `relay.primal.net`. A server's full address is kept only as a hash, so a path, port or credential in it is not readable.
- Verbose lines are kept without being switched on. Per-turn worker marks and raw socket traffic are kept only while you record them, for ten minutes at a time.
- Each of the log's two files rotates at 2 MB, so the oldest lines drop off as it fills.
- Each message the table sends or receives is logged by its kind and its public facts: which seat wrote it, and sizes and counts. Its contents are not logged.
- Opening such a line can show what the message said, decrypted: a proposal's PSBT and memo, signatures and nonces. The wallet holds those contents for the most recent messages in memory only. They are never written to the log or to an export, and they are gone when the page reloads.
- An exported log contains the same lines, including the server host names. Read it before sharing it.

## MuSig2 and FROST signing

- A signing attempt that is interrupted after it has reserved its nonces cannot be resumed. The reserved nonces are given up, and that member cannot contribute to the same signing session again. The payment then needs a different signer group or a new session.
- A signing attempt, including every input of the payment, must finish within one 30-second relay exchange.
- The nonce-use marker persists across ordinary reloads and is stored outside each table's own folder, so a table restored or copied on its own does not carry it.
- Restoring an entire browser profile to an older snapshot rolls back the marker along with the wallet. In that case protection against nonce reuse rests on the checkpoints held by the relays. Recovery and nonce-safety results must be interpreted for the particular interruption or restore tested.
- Running two copies of the same member at once, for example the same profile cloned to two computers, is outside what Tally protects against.

## Profiles and quorums

- Create, join and restore support three profiles: P2WSH HD script multisig, MuSig2 Tally and FROST Tally. A table invitation or recovery archive that requests any other profile is rejected.
- MuSig2 tables are n-of-n.
- FROST tables are 2-of-2, 2-of-3 or 3-of-5. They can be created on regtest and on Signet networks, Mutinynet included, and on no other network.

## Backup and restore

- The wallet opens as soon as setup is approved and never asks you to back up. To be able to restore a seat, show the recovery words and save the table recovery file from the wallet's Members page. Both are needed.
- A seat that was never backed up is lost if the browser's storage is cleared. In a table where every member must sign, that locks the funds for everyone.
- Before a FROST wallet activates, it checks its own stored copy of the recovery data. That check does not show that you have saved the file.
- Restore starts from an empty local history for that table. It does not import an earlier approval or nonce history.
