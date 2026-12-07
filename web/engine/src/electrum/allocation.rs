//! Allocation preflight for the pinned bitcoin consensus decoder, not an
//! alternative consensus validator. VarInt parsing and final validation remain
//! in bitcoin. Counts/lengths must fit supplied bytes before eager allocation.
use crate::electrum::Error;
use bitcoin::{
    consensus::{encode::VarInt, Decodable},
    TxIn, TxOut,
};
fn take(input: &mut &[u8], n: usize) -> Result<(), Error> {
    *input = input.get(n..).ok_or(Error::Validation)?;
    Ok(())
}
fn count(input: &mut &[u8]) -> Result<usize, Error> {
    VarInt::consensus_decode(input)
        .map_err(|_| Error::Validation)?
        .0
        .try_into()
        .map_err(|_| Error::Limit)
}
fn add(total: &mut usize, n: usize) -> Result<(), Error> {
    *total = total.checked_add(n).ok_or(Error::Limit)?;
    Ok(())
}
fn scaled(n: usize, scale: usize) -> Result<usize, Error> {
    n.checked_mul(scale).ok_or(Error::Limit)
}
fn script(input: &mut &[u8], total: &mut usize) -> Result<(), Error> {
    let n = count(input)?;
    take(input, n)?;
    // Byte-vector capacity and old/new allocation overlap while growing.
    add(total, scaled(n, 3)?.checked_add(32).ok_or(Error::Limit)?)
}
pub(crate) fn transaction_bound(bytes: &[u8]) -> Result<usize, Error> {
    let mut input = bytes;
    take(&mut input, 4)?;
    let mut inputs = count(&mut input)?;
    let witness = inputs == 0;
    if witness {
        if input.first() != Some(&1) {
            return Err(Error::Validation);
        }
        take(&mut input, 1)?;
        inputs = count(&mut input)?;
    }
    if inputs > input.len() / 41 {
        return Err(Error::Validation);
    }
    let mut total = 4096;
    add(&mut total, scaled(inputs, 3 * std::mem::size_of::<TxIn>())?)?;
    for _ in 0..inputs {
        take(&mut input, 36)?;
        script(&mut input, &mut total)?;
        take(&mut input, 4)?;
    }
    let outputs = count(&mut input)?;
    if outputs > input.len() / 9 {
        return Err(Error::Validation);
    }
    add(
        &mut total,
        scaled(outputs, 3 * std::mem::size_of::<TxOut>())?,
    )?;
    for _ in 0..outputs {
        take(&mut input, 8)?;
        script(&mut input, &mut total)?;
    }
    if witness {
        for _ in 0..inputs {
            let elements = count(&mut input)?;
            if elements > input.len() {
                return Err(Error::Validation);
            }
            if elements == 0 {
                continue;
            }
            let initial = scaled(elements, 4)?.checked_add(128).ok_or(Error::Limit)?;
            let before = input.len();
            for _ in 0..elements {
                let len = count(&mut input)?;
                take(&mut input, len)?;
            }
            let required = scaled(elements, 4)?
                .checked_add(before - input.len())
                .ok_or(Error::Limit)?;
            // Witness starts with its index space+128 and doubles while length
            // is <= required; reserve the prior and new allocation together.
            let mut capacity = initial;
            let mut peak = initial;
            while capacity <= required {
                let next = capacity.checked_mul(2).ok_or(Error::Limit)?;
                peak = capacity.checked_add(next).ok_or(Error::Limit)?;
                capacity = next;
            }
            add(&mut total, peak)?;
        }
    }
    take(&mut input, 4)?;
    if !input.is_empty() {
        return Err(Error::Validation);
    }
    Ok(total)
}
