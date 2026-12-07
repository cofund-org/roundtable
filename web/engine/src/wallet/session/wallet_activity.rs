//! Bounded display facts from BDK's canonical wallet history, independent of proposals.

// Bind the existing FFI names directly to shared Rust observation values.
pub use roundtable::app::observations::WalletTransaction as BrowserTableWalletTransaction;

use bdk_wallet::chain::ChainPosition;
use bdk_wallet::Wallet;

use crate::wallet::BrowserError;

const RECENT_TRANSACTION_LIMIT: usize = 50;

pub(super) fn recent_with_seen(
    wallet: &Wallet,
    seen: impl Fn(bdk_wallet::bitcoin::Txid, Option<u64>) -> Result<Option<u64>, BrowserError>,
) -> Result<Vec<BrowserTableWalletTransaction>, BrowserError> {
    let tip_height = wallet.latest_checkpoint().height();
    let mut transactions = wallet
        .transactions()
        .map(|entry| {
            let first_wall = seen(entry.tx_node.txid, entry.tx_node.first_seen)?;
            let tx = entry.tx_node.tx;
            let (sent, received) = wallet.sent_and_received(&tx);
            let change = i128::from(received.to_sat()) - i128::from(sent.to_sat());
            let fee = wallet.calculate_fee(&tx).ok().map(|amount| amount.to_sat());
            let self_transfer = sent.to_sat() > 0
                && fee.is_some_and(|fee| sent.to_sat().checked_sub(received.to_sat()) == Some(fee))
                && tx
                    .output
                    .iter()
                    .all(|output| wallet.is_mine(output.script_pubkey.clone()));
            let destination = if self_transfer {
                let mut external = tx.output.iter().filter(|out| {
                    matches!(
                        wallet.derivation_of_spk(out.script_pubkey.clone()),
                        Some((bdk_wallet::KeychainKind::External, _))
                    )
                });
                match (external.next(), external.next(), tx.output.as_slice()) {
                    (Some(output), None, _) | (_, _, [output]) => Some(output),
                    _ => None,
                }
            } else if change < 0 {
                let mut external = tx
                    .output
                    .iter()
                    .filter(|out| !wallet.is_mine(out.script_pubkey.clone()));
                match (external.next(), external.next(), fee) {
                    (Some(out), None, Some(fee))
                        if -change == i128::from(out.value.to_sat()) + i128::from(fee) =>
                    {
                        Some(out)
                    }
                    _ => None,
                }
            } else {
                None
            };
            let self_transfer_sat = destination
                .filter(|_| self_transfer)
                .map(|out| out.value.to_sat());
            let recipient_address = destination
                .and_then(|out| {
                    bdk_wallet::bitcoin::Address::from_script(&out.script_pubkey, wallet.network())
                        .ok()
                })
                .map(|address| address.to_string());
            let (timestamp, confirmations) = match entry.chain_position {
                ChainPosition::Confirmed {
                    anchor,
                    transitively: None,
                } => (
                    Some(anchor.confirmation_time),
                    Some(
                        tip_height
                            .saturating_sub(anchor.block_id.height)
                            .saturating_add(1),
                    ),
                ),
                ChainPosition::Confirmed {
                    transitively: Some(_),
                    ..
                } => (None, None),
                ChainPosition::Unconfirmed {
                    first_seen,
                    last_seen,
                } => (first_wall, Some(0)),
            };
            Ok(BrowserTableWalletTransaction {
                txid: entry.tx_node.txid.to_string(),
                balance_change_sat: i64::try_from(change).map_err(|_| {
                    BrowserError::protocol("wallet transaction amount is out of range")
                })?,
                fee_sat: fee,
                self_transfer,
                self_transfer_sat,
                recipient_address,
                first_seen: first_wall,
                confirmed: entry.chain_position.is_confirmed(),
                timestamp,
                confirmations,
            })
        })
        .collect::<Result<Vec<_>, BrowserError>>()?;
    // Pending entries precede confirmed history. Stable first-seen times and exact txids
    // prevent polling from reshuffling equal-time rows or duplicating a confirmation.
    transactions.sort_by(|a, b| {
        a.confirmed
            .cmp(&b.confirmed)
            .then_with(|| b.timestamp.cmp(&a.timestamp))
            .then_with(|| a.txid.cmp(&b.txid))
    });
    transactions.truncate(RECENT_TRANSACTION_LIMIT);
    Ok(transactions)
}
