//! Native FROST custody, protected formation decisions and share recovery.
use super::{
    codec::{a, b, decode, encode, hash, u},
    types::Cbor,
    *,
};
use bitcoin::secp256k1::{PublicKey, SecretKey};
pub(crate) use roundtable_core::negotiation::frost::{
    assemble_archive, check_intent, configuration_for, profile_id, project, recovery_id,
    transcript_id, validated_recovery, Evidence,
};
pub use roundtable_core::negotiation::frost::{
    capability_manifest, FrostAction, FrostCore, FrostFormationReview, FrostFormationStage,
};
use roundtable_core::spend_verification::frost::dkg;
use roundtable_core::spend_verification::script::frost::RangedFrost;
#[cfg(test)]
use std::collections::BTreeMap;
use std::collections::BTreeSet;

#[cfg(test)]
use roundtable_core::negotiation::frost::setup_digest;

pub(crate) fn sign(
    intent: &Wire,
    claim: &Wire,
    action: FrostAction,
    key: &SecretKey,
) -> Result<Wire, Error> {
    let Wire::Claim { core: c, .. } = claim else {
        return Err(Error::Malformed);
    };
    let core = FrostCore {
        setup: intent.intent()?.id(),
        seat: c.seat,
        claim: c.id(),
        action,
    };
    let signature =
        super::messages::signature("FrostFormation/v1", "coordination", &core.value(), key);
    let wire = Wire::Frost { core, signature };
    wire.verify(intent, &[claim.clone()])?;
    Ok(wire)
}
use crate::crypto::nip44;
use crate::socket::seams::Entropy;
use crate::table::member::OsEntropy;
use crate::wallet_signer::formation::{FrostParticipant, StorageScope};
use zeroize::Zeroizing;
fn fresh() -> Result<Id, Error> {
    let mut b = [0; 32];
    OsEntropy.fill(&mut b).ok_or(Error::Unsupported)?;
    if b == [0; 32] {
        return Err(Error::Unsupported);
    }
    Ok(b)
}
fn held(p: &Participant, phase: u8) -> Result<Option<(Wire, Vec<u8>)>, Error> {
    let setup = p.session.intent()?.intent()?.id();
    let Some(raw) = p
        .ledger
        .frost_formation_load(setup, p.session.seat(), phase)
        .map_err(|_| Error::Storage)?
    else {
        return Ok(None);
    };
    let v = decode(&raw, 65536)?;
    let f = v.array(2)?;
    Ok(Some((
        Wire::decode(f[0].bytes(1, 8192)?)?,
        f[1].bytes(0, 32768)?.to_vec(),
    )))
}
fn retain(p: &mut Participant, phase: u8, wire: &Wire, state: &[u8]) -> Result<(), Error> {
    let raw = encode(&a([b(wire.encode()), b(state)]));
    p.ledger
        .frost_formation_save(
            p.session.intent()?.intent()?.id(),
            p.session.seat(),
            phase,
            &raw,
        )
        .map_err(|_| Error::Storage)
}
fn release(p: &mut Participant, wire: Wire, now: u64) -> Result<(), Error> {
    p.session.frost_publish(&mut p.ledger, wire, now)
}
fn storage_scope(p: &Participant, setup: Id) -> Result<StorageScope, Error> {
    let intent = p.session.intent()?;
    let ic = intent.intent()?;
    Ok(StorageScope {
        setup,
        history: p.ledger.history_identity(),
        context: encode(&a([
            u(1u8),
            b(p.ledger.history_identity()),
            b(ic.wallet),
            b(ic.id()),
            u(p.session.seat()),
            b(profile_id()),
        ])),
    })
}
fn own_claim(e: &Evidence, seat: u8) -> Result<&Wire, Error> {
    e.claims
        .iter()
        .find(|w| w.seat() == Some(seat))
        .ok_or(Error::Dependency)
}
fn publish_stage(
    p: &mut Participant,
    e: &Evidence,
    phase: u8,
    action: FrostAction,
    state: &[u8],
    now: u64,
) -> Result<(), Error> {
    let wire = sign(
        &p.session.intent()?,
        own_claim(e, p.session.seat())?,
        action,
        &p.coordination,
    )?;
    retain(p, phase, &wire, state)?;
    release(p, wire, now)
}
pub(crate) fn advance(p: &mut Participant, now: u64) -> Result<(), Error> {
    let Some(host) = p.frost_host.clone() else {
        return Ok(());
    };
    let intent = p.session.intent()?;
    let ic = intent.intent()?;
    check_intent(ic)?;
    if p.session.is_restored() {
        // Formal restore has a verified final archive and deliberately carries
        // no old ephemeral DKG continuation. It never resumes the ceremony.
        let raw = p.session.public_agreement()?.ok_or(Error::Storage)?;
        let archive = Wire::decode(&raw)?;
        let expected = archive
            .archive_configuration()?
            .members
            .get(p.session.seat() as usize)
            .ok_or(Error::Storage)?;
        let KeyBinding::Frost {
            host: expected_host,
            ..
        } = &expected.1
        else {
            return Err(Error::Storage);
        };
        if expected_host.serialize() != host.host_public() {
            return Err(Error::Unauthorized);
        }
        return Ok(());
    }
    if p.account.as_ref().is_none() {
        return Err(Error::Unsupported);
    }
    let stopped = matches!(p.session.outcome()?, Outcome::Conflict | Outcome::Rejected);
    if p.session.outcome()? == Outcome::Conflict {
        return retain_after_conflict(p, host.as_ref(), now);
    }

    let seat = p.session.seat();
    let n = ic.members as usize;
    p.session
        .frost_claim(&mut p.ledger, &p.coordination, &p.publisher, now)?;
    for _ in 0..12 {
        let e = p.retained_evidence()?;
        if stopped && e.recovery.is_none() && e.get(3, seat).is_none() && held(p, 3)?.is_none() {
            return Ok(());
        }
        // Rebuild each public outbox stage only from its original immutable object.
        let mut replayed = false;
        for phase in [0, 1, 2, 3, 4, 5, 8] {
            let action = if phase == 8 { 6 } else { phase };
            if e.get(action, seat).is_none() {
                if let Some((wire, _)) = held(p, phase)? {
                    release(p, wire, now)?;
                    replayed = true;
                    break;
                }
            }
        }
        if replayed {
            continue;
        }
        if e.get(0, seat).is_none() {
            publish_stage(
                p,
                &e,
                0,
                FrostAction::HostOffer {
                    host: host.host_public(),
                    manifest: capability_manifest(),
                },
                &[],
                now,
            )?;
            continue;
        }
        let Some(params) = e.params.as_ref() else {
            return Ok(());
        };
        if params.host_public_keys()[seat as usize] != host.host_public() {
            return Err(Error::Unauthorized);
        }
        let setup = e.setup.ok_or(Error::Dependency)?;
        if e.get(1, seat).is_none() {
            publish_stage(
                p,
                &e,
                1,
                FrostAction::SetupAccept {
                    setup_digest: setup,
                },
                &[],
                now,
            )?;
            continue;
        }
        if e.count(1) != n {
            return Ok(());
        }
        if let Some(recovery) = &e.recovery {
            // The protected ACK is written only after this host recovered its
            // own share against these exact canonical recovery bytes. Rechecking
            // the matching public bindings avoids deriving the same secret on
            // every courier/UI turn; import and activation still recover it.
            let acknowledged=held(p,5)?.is_some_and(|(wire,_)|matches!(wire,
                Wire::Frost{core:FrostCore{seat:own,action:FrostAction::RecoveryAck{setup_digest,recovery:rid,..},..},..}
                if own==seat && setup_digest==setup && rid==recovery_id(recovery.as_bytes())));
            if !acknowledged {
                validate_locked_recovery(p, host.as_ref(), setup, recovery)?;
            }
            if e.get(4, seat).is_none() {
                publish_stage(
                    p,
                    &e,
                    4,
                    FrostAction::Recovery {
                        setup_digest: setup,
                        data: recovery.as_bytes().to_vec(),
                    },
                    &[],
                    now,
                )?;
                continue;
            }
            if e.get(5, seat).is_none() {
                let signature = host
                    .acknowledge(recovery, fresh()?)
                    .map_err(|_| Error::Unauthorized)?;
                publish_stage(
                    p,
                    &e,
                    5,
                    FrostAction::RecoveryAck {
                        setup_digest: setup,
                        recovery: recovery_id(recovery.as_bytes()),
                        signature,
                    },
                    &[],
                    now,
                )?;
                continue;
            }
            if stopped {
                return Ok(());
            }
            if e.all_acks()? && e.candidate.is_none() && seat == 0 {
                let configuration =
                    configuration_for(ic, &e.claims, params, recovery.threshold_info())?;
                let boxes = carrier::root_boxes(
                    &intent,
                    &e.claims,
                    &p.session.root().ok_or(Error::Storage)?,
                    &p.coordination,
                    &mut OsEntropy,
                )?;
                publish_stage(
                    p,
                    &e,
                    8,
                    FrostAction::Candidate {
                        setup_digest: setup,
                        recovery: recovery_id(recovery.as_bytes()),
                        configuration,
                        root_boxes: boxes,
                    },
                    &[],
                    now,
                )?;
                continue;
            }
            if e.all_acks()? {
                if let (Some(candidate), Some(configuration)) = (&e.candidate, &e.configuration) {
                    project(ic, configuration)?;
                    let root = open_root(&intent, candidate, seat, &p.coordination)?;
                    p.session
                        .frost_admit(&mut p.ledger, configuration.id(), root, now)?;
                    p.admitted = Some(configuration.id());
                }
            }
            return Ok(());
        }
        if e.get(2, seat).is_none() {
            let (state, message) = host
                .begin(params, fresh()?)
                .map_err(|_| Error::Unauthorized)?;
            publish_stage(
                p,
                &e,
                2,
                FrostAction::Round1 {
                    setup_digest: setup,
                    message,
                },
                &state.to_bytes(),
                now,
            )?;
            continue;
        }
        if e.count(2) != n {
            return Ok(());
        }
        let pmsgs = (0..n)
            .map(|i| match e.get(2, i as u8) {
                Some(Wire::Frost {
                    core:
                        FrostCore {
                            action: FrostAction::Round1 { message, .. },
                            ..
                        },
                    ..
                }) => Ok(message.clone()),
                _ => Err(Error::Dependency),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (cs, cmsg) = dkg::coordinator_step1(params, &pmsgs).map_err(|_| Error::Unauthorized)?;
        let transcript = transcript_id(&cmsg);
        if e.get(3, seat).is_none() {
            let (_, state) = held(p, 2)?.ok_or(Error::Storage)?;
            let state = dkg::ParticipantState1::from_bytes(&state).map_err(|_| Error::Storage)?;
            let (cipher, message) = host
                .respond(&storage_scope(p, setup)?, state, &cmsg, fresh()?, fresh()?)
                .map_err(|_| Error::Unauthorized)?;
            publish_stage(
                p,
                &e,
                3,
                FrostAction::Round2 {
                    setup_digest: setup,
                    transcript,
                    message,
                },
                &cipher,
                now,
            )?;
            continue;
        }
        if e.count(3) != n {
            return Ok(());
        }
        let pmsgs = (0..n)
            .map(|i| match e.get(3, i as u8) {
                Some(Wire::Frost {
                    core:
                        FrostCore {
                            action:
                                FrostAction::Round2 {
                                    message,
                                    transcript: t,
                                    ..
                                },
                            ..
                        },
                    ..
                }) if *t == transcript => Ok(*message),
                _ => Err(Error::Unauthorized),
            })
            .collect::<Result<Vec<_>, _>>()?;
        let (cert, recovery) =
            dkg::coordinator_finalize(cs, &pmsgs).map_err(|_| Error::Unauthorized)?;
        // Validate the retained secret continuation before publishing a success claim.
        let (_, cipher) = held(p, 3)?.ok_or(Error::Storage)?;
        let own = host
            .finalize(&storage_scope(p, setup)?, &cipher, &cert)
            .map_err(|_| Error::Unauthorized)?;
        if own.recovery != recovery {
            return Err(Error::Unauthorized);
        }
        publish_stage(
            p,
            &e,
            4,
            FrostAction::Recovery {
                setup_digest: setup,
                data: recovery.as_bytes().to_vec(),
            },
            &[],
            now,
        )?;
    }
    Err(Error::Bounds)
}

fn validate_locked_recovery(
    p: &Participant,
    host: &dyn FrostParticipant,
    setup: Id,
    recovery: &dkg::RecoveryData,
) -> Result<(), Error> {
    let (wire, cipher) = held(p, 3)?.ok_or(Error::Unauthorized)?;
    let Wire::Frost {
        core:
            FrostCore {
                seat,
                action:
                    FrostAction::Round2 {
                        setup_digest,
                        message,
                        ..
                    },
                ..
            },
        ..
    } = wire
    else {
        return Err(Error::Storage);
    };
    if seat != p.session.seat()
        || setup_digest != setup
        || recovery
            .certificate()
            .get(seat as usize * 64..(seat as usize + 1) * 64)
            != Some(message.as_slice())
    {
        return Err(Error::Unauthorized);
    }
    let own = host
        .finalize(&storage_scope(p, setup)?, &cipher, recovery.certificate())
        .map_err(|_| Error::Unauthorized)?;
    if own.participant_id != seat as u32 || own.recovery != *recovery {
        return Err(Error::Unauthorized);
    }
    Ok(())
}

// A conflict stops formation, but cannot revoke an escaped CertEQ signature.
// This path has no policy-selection or approval operation. The immutable own
// phase-two continuation supplies the sole native transcript authority.
fn retain_after_conflict(
    p: &mut Participant,
    host: &dyn FrostParticipant,
    now: u64,
) -> Result<(), Error> {
    let Some((round2, cipher)) = held(p, 3)? else {
        return Ok(());
    };
    let Wire::Frost { core, .. } = &round2 else {
        return Err(Error::Storage);
    };
    let FrostAction::Round2 {
        setup_digest: setup,
        message: own_certificate,
        transcript,
    } = &core.action
    else {
        return Err(Error::Storage);
    };
    let (setup, own_certificate, own_claim_id, transcript) =
        (*setup, *own_certificate, core.claim, *transcript);
    let intent = p.session.intent()?;
    let seat = p.session.seat();
    let originals = p.session.originals()?;
    let claims = originals
        .iter()
        .filter(|w| w.kind() == 1)
        .cloned()
        .collect::<Vec<_>>();
    let claim = claims
        .iter()
        .find(|w| w.subject().is_some_and(|s| s.id == own_claim_id))
        .ok_or(Error::Storage)?;
    round2.verify(&intent, std::slice::from_ref(claim))?;
    if round2.seat() != Some(seat) {
        return Err(Error::Storage);
    }
    // Reconstruct the public handoff evidence after a rolled-back SQL snapshot.
    for phase in [0, 1, 2, 3, 4, 5] {
        if let Some((wire, _)) = held(p, phase)? {
            if !originals.iter().any(|w| w.subject() == wire.subject()) {
                release(p, wire, now)?;
            }
        }
    }
    if held(p, 4)?.is_some() && held(p, 5)?.is_some() {
        return Ok(());
    }
    let (_, state1) = held(p, 2)?.ok_or(Error::Storage)?;
    let state1 = dkg::ParticipantState1::from_bytes(&state1).map_err(|_| Error::Storage)?;

    if state1.participant_id() != seat as u32
        || state1.parameters().host_public_keys().get(seat as usize) != Some(&host.host_public())
    {
        return Err(Error::Unauthorized);
    }
    let mut candidates = originals;
    if let Some((wire, _)) = held(p, 4)? {
        candidates.insert(0, wire);
    }
    for wire in &candidates {
        let Wire::Frost {
            core:
                FrostCore {
                    action: FrostAction::Recovery { setup_digest, data },
                    ..
                },
            ..
        } = wire
        else {
            continue;
        };
        if *setup_digest != setup || wire.verify(&intent, &claims).is_err() {
            continue;
        }
        let Ok(recovery) = validated_recovery(data) else {
            continue;
        };
        if recovery.parameters() != state1.parameters()
            || recovery
                .certificate()
                .get(seat as usize * 64..(seat as usize + 1) * 64)
                != Some(own_certificate.as_slice())
        {
            continue;
        }
        match validate_locked_recovery(p, host, setup, &recovery) {
            Ok(()) => {}
            Err(Error::Unauthorized) => continue,
            Err(error) => return Err(error),
        }
        return retain_certified_result(p, host, setup, claim, &recovery, now);
    }
    // If no peer published Recovery before the conflict, finish the public
    // certificate against our locked native transcript. At most two originals
    // fit each authenticated Round2 slot; never search another setup/transcript.
    let n = state1.parameters().participant_count();
    if n != intent.intent()?.members as usize || n > 5 {
        return Err(Error::Storage);
    }
    let mut rows = vec![BTreeSet::new(); n];
    rows[seat as usize].insert(own_certificate);
    for wire in &candidates {
        let Wire::Frost {
            core:
                FrostCore {
                    seat: peer,
                    action:
                        FrostAction::Round2 {
                            setup_digest: d,
                            transcript: t,
                            message,
                        },
                    ..
                },
            ..
        } = wire
        else {
            continue;
        };
        if *peer == seat
            || *peer as usize >= n
            || *d != setup
            || *t != transcript
            || wire.verify(&intent, &claims).is_err()
        {
            continue;
        }
        rows[*peer as usize].insert(*message);
        if rows[*peer as usize].len() > 2 {
            return Err(Error::Bounds);
        }
    }
    if rows.iter().any(BTreeSet::is_empty) {
        return Ok(());
    }
    let rows = rows
        .into_iter()
        .map(|r| r.into_iter().collect::<Vec<_>>())
        .collect::<Vec<_>>();
    let combinations = rows
        .iter()
        .try_fold(1usize, |count, row| count.checked_mul(row.len()))
        .filter(|count| *count <= 32)
        .ok_or(Error::Bounds)?;
    for mut choice in 0..combinations {
        let mut certificate = Vec::with_capacity(64 * n);
        for row in &rows {
            certificate.extend(row[choice % row.len()]);
            choice /= row.len();
        }
        let Ok(own) = host.finalize(&storage_scope(p, setup)?, &cipher, &certificate) else {
            continue;
        };
        if own.participant_id != seat as u32 || own.recovery.parameters() != state1.parameters() {
            return Err(Error::Unauthorized);
        }
        return retain_certified_result(p, host, setup, claim, &own.recovery, now);
    }
    Ok(())
}

fn retain_certified_result(
    p: &mut Participant,
    host: &dyn FrostParticipant,
    setup: Id,
    claim: &Wire,
    recovery: &dkg::RecoveryData,
    now: u64,
) -> Result<(), Error> {
    let intent = p.session.intent()?;
    if let Some((wire, _)) = held(p, 4)? {
        if !matches!(wire, Wire::Frost { core: FrostCore { action: FrostAction::Recovery {
            setup_digest, data,
        }, .. }, .. } if setup_digest == setup && data == recovery.as_bytes())
        {
            return Err(Error::Storage);
        }
    } else {
        let retained = sign(
            &intent,
            claim,
            FrostAction::Recovery {
                setup_digest: setup,
                data: recovery.as_bytes().to_vec(),
            },
            &p.coordination,
        )?;
        retain(p, 4, &retained, &[])?;
        release(p, retained, now)?;
    }
    if held(p, 5)?.is_none() {
        let signature = host
            .acknowledge(recovery, fresh()?)
            .map_err(|_| Error::Unauthorized)?;
        let ack = sign(
            &intent,
            claim,
            FrostAction::RecoveryAck {
                setup_digest: setup,
                recovery: recovery_id(recovery.as_bytes()),
                signature,
            },
            &p.coordination,
        )?;
        retain(p, 5, &ack, &[])?;
        release(p, ack, now)?;
    }
    Ok(())
}

// A retired owner has only public originals. The exact own Round2, Recovery and
// native ACK attest what its prior protected owner validated before transfer.
// This function returns native data only, never a wallet activation certificate.
fn retained_public_recovery(p: &Participant) -> Result<Option<dkg::RecoveryData>, Error> {
    let intent = p.session.intent()?;
    let seat = p.session.seat();
    let mut originals = p.session.originals()?;
    for phase in [3, 4, 5] {
        if let Some((wire, _)) = held(p, phase)? {
            if !originals.iter().any(|w| w.subject() == wire.subject()) {
                originals.push(wire);
            }
        }
    }
    let claims = originals
        .iter()
        .filter(|w| w.kind() == 1)
        .cloned()
        .collect::<Vec<_>>();
    for wire in &originals {
        let Wire::Frost {
            core:
                FrostCore {
                    seat: own,
                    claim,
                    action: FrostAction::Recovery { setup_digest, data },
                    ..
                },
            ..
        } = wire
        else {
            continue;
        };
        if *own != seat || wire.verify(&intent, &claims).is_err() {
            continue;
        }
        let Ok(recovery) = validated_recovery(data) else {
            continue;
        };
        let matches_round2 = originals.iter().any(|w| {
            matches!(w, Wire::Frost { core: FrostCore { seat: s, claim: c, action: FrostAction::Round2 { setup_digest: d, message, .. }, .. }, .. }
                if *s == seat && c == claim && d == setup_digest
                    && recovery.certificate().get(seat as usize*64..(seat as usize+1)*64) == Some(message.as_slice()))
                && w.verify(&intent, &claims).is_ok()
        });
        if !matches_round2 {
            continue;
        }
        let matches_ack = originals.iter().any(|w| match w {
            Wire::Frost {
                core:
                    FrostCore {
                        seat: s,
                        claim: c,
                        action:
                            FrostAction::RecoveryAck {
                                setup_digest: d,
                                recovery: id,
                                signature,
                            },
                        ..
                    },
                ..
            } if *s == seat && c == claim && d == setup_digest && *id == recovery_id(data) => {
                w.verify(&intent, &claims).is_ok()
                    && dkg::recovery_ack_verify(&recovery, seat as u32, *signature).is_ok()
            }
            _ => false,
        });
        if matches_ack {
            return Ok(Some(recovery));
        }
    }
    Ok(None)
}
pub(crate) fn open_root(
    intent: &Wire,
    candidate: &Wire,
    seat: u8,
    key: &SecretKey,
) -> Result<Id, Error> {
    let Wire::Frost {
        core:
            FrostCore {
                action:
                    FrostAction::Candidate {
                        configuration,
                        root_boxes,
                        ..
                    },
                ..
            },
        ..
    } = candidate
    else {
        return Err(Error::Malformed);
    };
    configuration.check(intent.intent()?, intent.intent()?.id())?;
    if configuration
        .members
        .get(seat as usize)
        .map(|(c, _)| c.coordination)
        != Some(public_key(key))
    {
        return Err(Error::Unauthorized);
    }
    let peer = bitcoin::secp256k1::XOnlyPublicKey::from_slice(&intent.intent()?.founder)
        .map_err(|_| Error::Unauthorized)?;
    let conversation =
        nip44::ConversationKey::with_x_only(key, &peer).map_err(|_| Error::Unauthorized)?;
    let root: Id = nip44::decrypt(
        &conversation,
        root_boxes.get(seat as usize).ok_or(Error::Malformed)?,
    )
    .map_err(|_| Error::Unauthorized)?
    .try_into()
    .map_err(|_| Error::Malformed)?;
    if root_commitment(&root) != intent.intent()?.root_commitment {
        return Err(Error::Unauthorized);
    }
    Ok(root)
}
pub(crate) fn round2_retained(p: &Participant) -> Result<bool, Error> {
    p.ledger
        .frost_formation_load(p.session.intent()?.intent()?.id(), p.session.seat(), 3)
        .map(|s| s.is_some())
        .map_err(|_| Error::Storage)
}
pub(crate) fn retirement_blocked(p: &Participant) -> Result<bool, Error> {
    let setup = p.session.intent()?.intent()?.id();
    let seat = p.session.seat();
    let held = |phase| {
        p.ledger
            .frost_formation_load(setup, seat, phase)
            .map_err(|_| Error::Storage)
    };
    Ok(held(3)?.is_some() && (held(4)?.is_none() || held(5)?.is_none()))
}
pub(crate) fn review(p: &Participant, now: u64, operating: bool) -> Result<Review, Error> {
    let intent = p.session.intent()?;
    let ic = intent.intent()?;
    let originals = p.session.observe_originals()?;
    let e = p.retained_evidence_from(&originals);
    let outcome = originals.outcome()?;
    let n = ic.members;
    let (stage, e) = match e {
        Ok(e) => {
            let stage = if outcome == Outcome::Conflict {
                FrostFormationStage::Conflict
            } else if outcome == Outcome::Rejected {
                FrostFormationStage::Rejected
            } else if p.session.frost_backup_verified() {
                FrostFormationStage::Ready
            } else if matches!(outcome, Outcome::Formed(_)) {
                FrostFormationStage::SavingRecovery
            } else if e.configuration.is_some() {
                FrostFormationStage::ReviewingPolicy
            } else if e.recovery.is_some() {
                FrostFormationStage::RetainingRecovery
            } else if e.count(3) > 0 || e.count(2) == n as usize {
                FrostFormationStage::CertifyingShares
            } else if e.count(1) == n as usize {
                FrostFormationStage::GeneratingShares
            } else if e.params.is_some() {
                FrostFormationStage::AgreeingSetup
            } else {
                FrostFormationStage::CollectingMembers
            };
            (stage, Some(e))
        }
        Err(Error::Conflict) => (FrostFormationStage::Conflict, None),
        Err(e) => return Err(e),
    };
    let count = |k| e.as_ref().map_or(0, |e| e.count(k)) as u8;
    let action = match stage {
        FrostFormationStage::CollectingMembers => 0,
        FrostFormationStage::AgreeingSetup => 1,
        FrostFormationStage::GeneratingShares => 2,
        FrostFormationStage::CertifyingShares => 3,
        FrostFormationStage::RetainingRecovery => 5,
        FrostFormationStage::ReviewingPolicy => 7,
        _ => 255,
    };
    let pending_seats = (0..n)
        .filter(|s| action != 255 && e.as_ref().is_none_or(|e| e.get(action, *s).is_none()))
        .collect();
    let recovery_verified = p.session.frost_backup_verified()
        || p.ledger
            .frost_formation_load(ic.id(), p.session.seat(), 5)
            .map_err(|_| Error::Storage)?
            .is_some();
    let candidate = e.as_ref().and_then(|e| e.configuration.clone());
    let admitted = candidate
        .as_ref()
        .is_some_and(|c| p.admitted == Some(c.id()));
    let (agreement_received, local_agreement_receipt) = originals.agreement_receipts()?;
    Ok(Review {
        agreement_received,
        local_agreement_receipt,
        setup: ic.id(),
        seat: p.session.seat(),
        outcome,
        candidate,
        decided: p.session.decided(),
        approved: p.session.approved(),
        admitted,
        incompatibility: None,
        service_active: p.session.service_active(now),
        service_deadline: p.session.service_deadline(),
        next_wake: p.transport_wake(now),
        frost: Some(FrostFormationReview {
            stage,
            members: n,
            offers: count(0),
            setup_approvals: count(1),
            round1: count(2),
            round2: count(3),
            recovery_acks: count(5),
            final_approvals: count(7),
            backup_verified: p.session.frost_backup_verified(),
            recovery_verified,
            retirement_blocked: if operating
                && p.session.sealed().is_some()
                && p.session.frost_backup_verified()
            {
                false
            } else {
                retirement_blocked(p)?
            },
            pending_seats,
            setup_digest: e.as_ref().and_then(|e| e.setup),
            params_hash: e
                .as_ref()
                .and_then(|e| e.params.as_ref().map(|p| p.native_hash())),
        }),
        first_addresses: Vec::new(),
    })
}

pub(crate) fn approve(p: &mut Participant, configuration: Id, now: u64) -> Result<(), Error> {
    let intent = p.session.intent()?;
    let e = p.retained_evidence()?;
    if !e.all_acks()? || e.configuration.as_ref().map(Configuration::id) != Some(configuration) {
        return Err(Error::Decision);
    }
    let action = FrostAction::FinalApproval {
        setup_digest: e.setup.ok_or(Error::Dependency)?,
        recovery: recovery_id(e.recovery.as_ref().ok_or(Error::Dependency)?.as_bytes()),
        configuration,
        candidate: e
            .candidate
            .as_ref()
            .and_then(Wire::subject)
            .ok_or(Error::Dependency)?
            .id,
    };
    let wire = sign(
        &intent,
        own_claim(&e, p.session.seat())?,
        action,
        &p.coordination,
    )?;
    p.session.frost_approve(&mut p.ledger, wire, now)
}

impl Participant {
    /// Export validated native recovery data even when funding formation stopped.
    /// This is a ChillDKG result, not a formed-wallet archive or funding consent.
    pub fn frost_certified_recovery(&self) -> Result<Option<Vec<u8>>, Error> {
        if self.session.outcome()? == Outcome::Conflict {
            return Ok(retained_public_recovery(self)?.map(|r| r.as_bytes().to_vec()));
        }
        let e = self.retained_evidence()?;
        Ok(e.recovery.as_ref().map(|r| r.as_bytes().to_vec()))
    }
    /// The evidence this seat's retained originals make. It is collected, and
    /// every message verified, again only when the originals change.
    pub(crate) fn retained_evidence(&self) -> Result<std::sync::Arc<Evidence>, Error> {
        self.retained_evidence_from(&self.session.observe_originals()?)
    }
    fn retained_evidence_from(
        &self,
        originals: &super::session::OriginalsRead<'_>,
    ) -> Result<std::sync::Arc<Evidence>, Error> {
        let key = originals.digest();
        if let Some((held, evidence)) = &*self.frost_evidence.borrow() {
            if *held == key {
                return Ok(evidence.clone());
            }
        }
        let evidence = std::sync::Arc::new(Evidence::collect(
            &self.session.intent()?,
            originals.wires(),
        )?);
        *self.frost_evidence.borrow_mut() = Some((key, evidence.clone()));
        Ok(evidence)
    }
    /// Attach the phrase-derived native DKG host key and resume durable formation.
    pub fn enable_frost(
        &mut self,
        host: impl FrostParticipant + 'static,
        now: u64,
    ) -> Result<(), Error> {
        if !self.session.intent()?.intent()?.choice.frost()
        {
            return Err(Error::Unsupported);
        }
        if self
            .frost_host
            .as_ref()
            .is_some_and(|old| old.host_public() != host.host_public())
        {
            return Err(Error::Unauthorized);
        }
        self.frost_host = Some(std::sync::Arc::new(host));
        advance(self, now)
    }
    /// Copy the complete common public archive without advancing or activating
    /// this installation. The retained certificate carries unanimous approval.
    pub fn export_frost_recovery(&self, _now: u64) -> Result<Vec<u8>, Error> {
        self.session.retained_frost_recovery()
    }
    /// Independently recover this seat and verify an exact readback before activation.
    pub fn verify_frost_recovery(&mut self, raw: &[u8], now: u64) -> Result<(), Error> {
        let archive = Wire::decode(raw)?;
        archive.verify(&archive, &[])?;
        let Wire::FrostAgreement {
            intent,
            configuration,
            claims,
            artifacts,
        } = &archive
        else {
            return Err(Error::Unsupported);
        };
        if intent.intent()?.id() != self.session.intent()?.intent()?.id()
            || configuration.members[self.session.seat() as usize]
                .0
                .coordination
                != public_key(&self.coordination)
        {
            return Err(Error::Unauthorized);
        }
        let mut originals = claims.clone();
        originals.extend_from_slice(artifacts);
        let e = Evidence::collect(intent, &originals)?;
        let host = self.frost_host.as_deref().ok_or(Error::Dependency)?;
        let output = host
            .recover(e.recovery.as_ref().ok_or(Error::Dependency)?)
            .map_err(|_| Error::Unauthorized)?;
        if output.participant_id != self.session.seat() as u32 {
            return Err(Error::Unauthorized);
        }
        let root = open_root(
            intent,
            e.candidate.as_ref().ok_or(Error::Dependency)?,
            self.session.seat(),
            &self.coordination,
        )?;
        if self.session.root() != Some(root) {
            return Err(Error::Unauthorized);
        }
        self.session.frost_mark_backup(&mut self.ledger, raw, now)
    }

    /// None means neither original key belongs to a seat in the verified archive.
    pub fn frost_restore_seat(
        raw: &[u8],
        coordination: &SecretKey,
        chain: &Chain,
        host: &dyn FrostParticipant,
    ) -> Result<Option<u8>, Error> {
        Self::validate_frost_archive(&Wire::decode(raw)?, coordination, chain, host)
    }

    fn validate_frost_archive(
        archive: &Wire,
        coordination: &SecretKey,
        chain: &Chain,
        host: &dyn FrostParticipant,
    ) -> Result<Option<u8>, Error> {
        archive.verify(archive, &[])?;
        let Wire::FrostAgreement {
            intent,
            configuration,
            claims,
            artifacts,
        } = archive
        else {
            return Err(Error::Unsupported);
        };
        if configuration.choice != Choice::FrostTally {
            return Err(Error::Unsupported);
        }
        if &intent.intent()?.chain != chain {
            return Err(Error::Unauthorized);
        }
        let mut originals = claims.clone();
        originals.extend_from_slice(artifacts);
        let e = Evidence::collect(intent, &originals)?;
        let coordination_seat = configuration
            .members
            .iter()
            .position(|(claim, _)| claim.coordination == public_key(coordination));
        let host_seat = e
            .params
            .as_ref()
            .ok_or(Error::Dependency)?
            .host_public_keys()
            .iter()
            .position(|key| *key == host.host_public());
        match (coordination_seat, host_seat) {
            (None, None) => return Ok(None),
            (Some(a), Some(b)) if a == b => {}
            _ => return Err(Error::Unauthorized),
        }
        let output = host
            .recover(e.recovery.as_ref().ok_or(Error::Dependency)?)
            .map_err(|_| Error::Unauthorized)?;
        let seat = output.participant_id as u8;
        if configuration
            .members
            .get(seat as usize)
            .map(|(c, _)| c.coordination)
            != Some(public_key(coordination))
        {
            return Err(Error::Unauthorized);
        }
        open_root(
            intent,
            e.candidate.as_ref().ok_or(Error::Dependency)?,
            seat,
            coordination,
        )?;
        Ok(Some(seat))
    }

    /// Recover any seat offline from its common public archive and original keys.
    pub fn restore_frost(
        layout: &crate::table::seams::StoreLayout,
        raw: &[u8],
        coordination: SecretKey,
        account: crate::table::member::AccountKey,
        chain: Chain,
        host: impl FrostParticipant + 'static,
        now: u64,
    ) -> Result<Self, Error> {
        let archive = Wire::decode(raw)?;
        let seat = Self::validate_frost_archive(&archive, &coordination, &chain, &host)?
            .ok_or(Error::Unauthorized)?;
        let setup = archive.archive_intent()?.id();
        let mut ledger = crate::store::orderings::Ledger::open(layout, &mut OsEntropy)
            .map_err(|_| Error::Storage)?;
        let session = if let Some(s) = super::session::Session::reopen(&mut ledger)? {
            if s.seat() != seat || s.intent()?.intent()?.id() != setup {
                return Err(Error::Unauthorized);
            }
            s
        } else {
            super::session::Session::restore_frost(&mut ledger, archive, seat, &coordination, now)?
        };
        let mut p =
            Participant::assemble(ledger, session, coordination, Some(account), chain, now)?;
        p.frost_host = Some(std::sync::Arc::new(host));
        p.verify_frost_recovery(raw, now)?;
        p.admitted = p.session.admission();
        Ok(p)
    }
    /// Validated initial signing scope; chain identity includes the Signet challenge.
    pub fn frost_scope(&self) -> Result<Option<crate::motion::frost_scope::Scope>, Error> {
        let Some(c) = self.session.activated_configuration()? else {
            return Ok(None);
        };
        if !c.choice.frost() {
            return Ok(None);
        }
        let intent = self.session.intent()?;
        let ic = intent.intent()?;
        Ok(Some(crate::motion::frost_scope::Scope {
            profile: profile_id(),
            chain: hash("FrostChain/v1", &ic.chain.value()),
            wallet: ic.wallet,
            policy: c.id(),
            epoch: 0,
        }))
    }
    /// Recover this seat's share after every local activation gate has passed.
    pub fn frost_share(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn crate::wallet_signer::FrostWallet>>, Error> {
        let Some(c) = self.session.activated_configuration()? else {
            return Ok(None);
        };
        if !c.choice.frost() {
            return Ok(None);
        }
        let e = self.retained_evidence()?;
        let host = self.frost_host.as_deref().ok_or(Error::Dependency)?;
        let output = host
            .recover(e.recovery.as_ref().ok_or(Error::Dependency)?)
            .map_err(|_| Error::Unauthorized)?;
        if output.participant_id != self.session.seat() as u32 {
            return Err(Error::Unauthorized);
        }
        Ok(Some(output.share))
    }
    /// Return the validated ranged policy only after recovery-file readback.
    pub fn recovered_frost_policy(&self) -> Result<Option<RangedFrost>, Error> {
        let Some(c) = self.session.activated_configuration()? else {
            return Ok(None);
        };
        if !c.choice.frost() || self.admitted != Some(c.id()) {
            return Ok(None);
        }
        project(self.session.intent()?.intent()?, &c).map(Some)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::table::negotiation::test_support::{account, chain, key, layout, setup};
    #[test]
    fn first_release_profile_binds_the_upstream_archive() {
        let archive = roundtable_core::spend_verification::frost::CHILLDKG_ARCHIVE;
        assert!(capability_manifest()
            .windows(32)
            .any(|bytes| bytes == archive));
    }

    /// Regenerate the public agreement fixtures after an intentional protocol change.
    #[test]
    #[ignore]
    fn write_public_agreement_vectors() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../roundtable-core/tests/fixtures/negotiation");
        for (threshold, members) in [(2, 2), (2, 3), (3, 5)] {
            let (mut participants, _stores) =
                ceremony(&format!("release-vector-{members}"), threshold, members);
            let bytes = finish(&mut participants);
            let hex = crate::socket::event::lower_hex(&bytes);
            std::fs::write(
                dir.join(format!("frost-{threshold}of{members}.hex")),
                format!("{hex}\n"),
            )
            .unwrap();
        }
    }
    pub(crate) fn ceremony(
        label: &str,
        t: u8,
        n: u8,
    ) -> (Vec<Participant>, Vec<crate::table::seams::StoreLayout>) {
        let stores = (0..n)
            .map(|s| layout(&format!("frost-{label}-{s}")))
            .collect::<Vec<_>>();
        let mut spec = setup();
        spec.threshold = t;
        spec.members = n;
        spec.choice = Choice::FrostTally;
        let founder = Participant::found(&stores[0], spec, key(20), account(40), 100).unwrap();
        let mut ps = vec![];
        for seat in 1..n {
            ps.push(
                Participant::join(
                    &stores[seat as usize],
                    founder.invitation(seat).unwrap(),
                    key(20 + seat),
                    Some(account(40 + seat)),
                    chain(),
                    100,
                )
                .unwrap(),
            );
        }
        ps.insert(0, founder);
        for (seat, p) in ps.iter_mut().enumerate() {
            p.enable_frost(key(70 + seat as u8), 100).unwrap();
        }
        (ps, stores)
    }
    fn deliver(ps: &mut [Participant], now: u64) {
        let all = ps
            .iter()
            .flat_map(|p| p.session.originals().unwrap())
            .filter(|w| !w.archive_only())
            .map(|w| (w.subject().unwrap(), w))
            .collect::<BTreeMap<_, _>>()
            .into_values()
            .rev()
            .collect::<Vec<_>>();
        for p in ps {
            let known = p
                .session
                .originals()
                .unwrap()
                .iter()
                .filter_map(Wire::subject)
                .collect::<BTreeSet<_>>();
            for wire in &all {
                if known.contains(&wire.subject().unwrap()) {
                    continue;
                }
                let decoded = Wire::decode(&wire.encode()).unwrap();
                p.session
                    .receive(&mut p.ledger, decoded, now)
                    .unwrap_or_else(|e| {
                        panic!(
                            "seat={} clock={now} receive={e:?} stage={:?}",
                            p.session.seat(),
                            wire.semantic_slot()
                        )
                    });
            }
            // Every round also replays one already admitted original.
            if let Some(wire) = all.first() {
                p.session.receive(&mut p.ledger, wire.clone(), now).unwrap();
            }
            advance(p, now)
                .unwrap_or_else(|e| panic!("seat={} clock={now} advance={e:?}", p.session.seat()));
        }
    }
    fn until_review(ps: &mut [Participant]) {
        for tick in 101..120 {
            deliver(ps, tick);
            if ps.iter().all(|p| p.review(tick).unwrap().admitted) {
                return;
            }
        }
        panic!(
            "did not reach final review: {:?}",
            ps.iter()
                .map(|p| p.review(120).unwrap())
                .collect::<Vec<_>>()
        );
    }
    #[test]
    fn idle_admission_persists_only_the_lease_crossing() {
        let (mut ps, _) = ceremony("idle-admission", 2, 2);
        until_review(&mut ps);
        let p = &mut ps[0];
        let barriers = p.ledger.barriers().count();
        for now in 121..131 {
            advance(p, now).unwrap();
        }
        assert_eq!(p.ledger.barriers().count(), barriers);
        let deadline = p.session.service_deadline();
        advance(p, deadline).unwrap();
        assert_eq!(p.ledger.barriers().count(), barriers + 1);
        advance(p, deadline + 1).unwrap();
        assert_eq!(p.ledger.barriers().count(), barriers + 1);
        assert!(!p.review(deadline + 1).unwrap().decided);
    }

    fn finish(ps: &mut [Participant]) -> Vec<u8> {
        let raw = finish_before_readback(ps);
        for p in ps {
            assert!(p.recovered_frost_policy().unwrap().is_none());
            let mut bad = raw.clone();
            let last = bad.len() - 1;
            bad[last] ^= 1;
            assert!(p.verify_frost_recovery(&bad, 140).is_err());
            p.verify_frost_recovery(&raw, 140).unwrap();
            assert!(p.frost_share().unwrap().is_some());
            assert_eq!(
                p.review(140).unwrap().frost.unwrap().stage,
                FrostFormationStage::Ready
            );
        }
        raw
    }
    pub(crate) fn finish_before_readback(ps: &mut [Participant]) -> Vec<u8> {
        until_review(ps);
        let id = ps[0].review(120).unwrap().candidate.unwrap().id();
        for p in ps.iter_mut() {
            let review = p.review(120).unwrap();
            assert_eq!(
                review.frost.as_ref().unwrap().stage,
                FrostFormationStage::ReviewingPolicy
            );
            assert!(!review.decided);
            assert!(p.export_frost_recovery(120).is_err());
            assert!(p.frost_share().unwrap().is_none());
            p.approve(id, 120)
                .unwrap_or_else(|e| panic!("final approval seat={} error={e:?}", p.session.seat()));
        }
        for tick in 121..140 {
            deliver(ps, tick);
            if ps
                .iter()
                .all(|p| p.review(tick).unwrap().outcome == Outcome::Formed(id))
            {
                break;
            }
        }
        let raw = ps[0]
            .export_frost_recovery(140)
            .expect("founder archive export");
        assert!(raw.len() <= 65526);
        for p in ps {
            assert_eq!(p.export_frost_recovery(140).unwrap(), raw);
            assert!(p.recovered_frost_policy().unwrap().is_none());
            assert_eq!(
                p.review(140).unwrap().frost.unwrap().stage,
                FrostFormationStage::SavingRecovery
            );
        }
        raw
    }
    // A second fully signed Roundtable roster can contain the very same native
    // ChillDKG result. Script identity alone must not alias these two policies.
    pub(crate) fn with_different_publishers(raw: &[u8], founder: &Participant) -> Wire {
        let mut archive = Wire::decode(raw).unwrap();
        let Wire::FrostAgreement {
            intent,
            configuration,
            claims,
            artifacts,
        } = &mut archive
        else {
            panic!("expected FROST recovery archive")
        };
        for (seat, claim) in claims.iter_mut().enumerate() {
            let invitation = (seat != 0).then(|| founder.invitation(seat as u8).unwrap());
            *claim = sign_claim(
                intent,
                seat as u8,
                &key(20 + seat as u8),
                &key(110 + seat as u8),
                invitation.as_ref().map(|i| &i.invitation_secret),
            )
            .unwrap();
            let Wire::Claim { core, .. } = claim else {
                unreachable!()
            };
            configuration.members[seat].0 = core.clone();
        }
        let offers = artifacts
            .iter()
            .filter_map(|wire| {
                let Wire::Frost { core, .. } = wire else {
                    return None;
                };
                (core.action.kind() == 0).then(|| {
                    sign(
                        intent,
                        &claims[core.seat as usize],
                        core.action.clone(),
                        &key(20 + core.seat),
                    )
                    .unwrap()
                })
            })
            .collect::<Vec<_>>();
        let setup = setup_digest(intent, claims, &offers).unwrap();
        let mut candidate_id = None;
        for wire in artifacts {
            let Wire::Frost { core, .. } = wire else {
                panic!("expected FROST stage")
            };
            let mut action = core.action.clone();
            match &mut action {
                FrostAction::HostOffer { .. } => {}
                FrostAction::SetupAccept { setup_digest }
                | FrostAction::Round1 { setup_digest, .. }
                | FrostAction::Round2 { setup_digest, .. }
                | FrostAction::Recovery { setup_digest, .. }
                | FrostAction::RecoveryAck { setup_digest, .. } => *setup_digest = setup,
                FrostAction::Candidate {
                    setup_digest,
                    configuration: c,
                    ..
                } => {
                    *setup_digest = setup;
                    *c = configuration.clone();
                }
                FrostAction::FinalApproval {
                    setup_digest,
                    configuration: id,
                    candidate,
                    ..
                } => {
                    *setup_digest = setup;
                    *id = configuration.id();
                    *candidate = candidate_id.unwrap();
                }
            }
            *wire = sign(
                intent,
                &claims[core.seat as usize],
                action,
                &key(20 + core.seat),
            )
            .unwrap();
            if let Wire::Frost { core, .. } = wire {
                if core.action.kind() == 6 {
                    candidate_id = wire.subject().map(|s| s.id);
                }
            }
        }
        archive.verify(&archive, &[]).unwrap();
        archive
    }
    #[test]
    fn frost_formation_all_supported_quorums_restore_every_seat_and_preserve_authorities() {
        for (t, n) in [(2, 2), (2, 3), (3, 5)] {
            let (mut ps, stores) = ceremony(&format!("restore-{n}"), t, n);
            let raw = finish(&mut ps);
            if n == 2 {
                let seat = |bytes: &[u8], coordination, host| {
                    Participant::frost_restore_seat(bytes, &key(coordination), &chain(), &key(host))
                };
                assert_eq!(seat(&raw, 20, 70).unwrap(), Some(0));
                assert_eq!(seat(&raw, 21, 71).unwrap(), Some(1));
                assert_eq!(seat(&raw, 99, 100).unwrap(), None);
                assert!(matches!(seat(&raw, 20, 71), Err(Error::Unauthorized)));
                assert!(matches!(seat(&raw, 99, 70), Err(Error::Unauthorized)));
                for (coordination, host) in [(20, 70), (99, 100)] {
                    assert!(seat(&raw[..raw.len() - 1], coordination, host).is_err());
                }
            }
            let scope = ps[0].frost_scope().unwrap().unwrap();
            let policy = ps[0].recovered_frost_policy().unwrap().unwrap();
            let roots = ps
                .iter()
                .map(|p| p.session.root().unwrap())
                .collect::<Vec<_>>();
            let pubs = ps.iter().map(|p| p.publisher).collect::<Vec<_>>();
            let shares = ps
                .iter()
                .map(|p| p.frost_share().unwrap().unwrap().public_share())
                .collect::<Vec<_>>();
            drop(ps);
            for seat in 0..n {
                let mut reopened = Participant::reopen(
                    &stores[seat as usize],
                    key(20 + seat),
                    Some(account(40 + seat)),
                    chain(),
                    141,
                )
                .unwrap();
                reopened.enable_frost(key(70 + seat), 141).unwrap();
                assert_eq!(reopened.frost_scope().unwrap(), Some(scope.clone()));
                assert_eq!(
                    reopened.frost_share().unwrap().unwrap().public_share(),
                    shares[seat as usize]
                );
                drop(reopened);
                let mut restored = Participant::restore_frost(
                    &layout(&format!("frost-restored-{n}-{seat}")),
                    &raw,
                    key(20 + seat),
                    account(40 + seat),
                    chain(),
                    key(70 + seat),
                    141,
                )
                .unwrap();
                restored.enable_frost(key(70 + seat), 141).unwrap();
                assert_eq!(restored.session.root(), Some(roots[seat as usize]));
                assert_eq!(restored.publisher, pubs[seat as usize]);
                assert_eq!(
                    restored.frost_share().unwrap().unwrap().public_share(),
                    shares[seat as usize]
                );
                assert_eq!(restored.frost_scope().unwrap(), Some(scope.clone()));
                assert_eq!(restored.recovered_frost_policy().unwrap().unwrap(), policy);
            }
        }
    }
    /// The member reads its operating envelope as `review(0).candidate`. A
    /// formed and a reopened seat must both still answer with it, or the
    /// recipient check would be skipped for exactly the tables it protects.
    #[test]
    fn formed_frost_table_keeps_the_envelope_that_refuses_unagreed_recipients() {
        use crate::table::seams::{ResolvedInput, WalletView};
        use bitcoin::{
            absolute, hashes::Hash as _, script::PushBytesBuf, transaction, Amount, OutPoint, Psbt,
            ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, WPubkeyHash, Witness,
        };
        use roundtable_core::spend_verification::script::Keychain;
        struct Wallet(ResolvedInput);
        impl WalletView for Wallet {
            fn resolve(&self, p: &OutPoint) -> Option<ResolvedInput> {
                (*p == self.0.outpoint).then(|| self.0.clone())
            }
        }
        let (mut ps, stores) = ceremony("operating-envelope", 2, 3);
        finish(&mut ps);
        let policy = ps[0].recovered_frost_policy().unwrap().unwrap();
        let wallet = Wallet(ResolvedInput {
            outpoint: OutPoint {
                txid: Txid::from_byte_array([7; 32]),
                vout: 0,
            },
            txout: TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: policy.script_pubkey(Keychain::External, 0).unwrap(),
            },
            keychain: Keychain::External,
            derivation_index: 0,
        });
        let hold = |recipient: ScriptBuf| {
            let psbt = Psbt::from_unsigned_tx(Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![TxIn {
                    previous_output: wallet.0.outpoint,
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::MAX,
                    witness: Witness::new(),
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(98_000),
                    script_pubkey: recipient,
                }],
            })
            .unwrap();
            crate::motion::frost::hold(
                &policy,
                &wallet,
                &psbt.serialize(),
                &psbt.unsigned_tx.compute_txid(),
            )
            .unwrap()
        };
        let agreed = hold(ScriptBuf::new_p2wpkh(&WPubkeyHash::from_byte_array(
            [8; 20],
        )));
        let nulldata = hold(ScriptBuf::new_op_return(
            PushBytesBuf::try_from(b"roundtable".to_vec()).unwrap(),
        ));
        let formed = ps[0].review(0).unwrap().candidate.unwrap();
        assert_eq!(formed.recipients, vec![0, 1, 2, 3, 4]);
        drop(ps);
        let mut reopened =
            Participant::reopen(&stores[1], key(21), Some(account(41)), chain(), 141).unwrap();
        reopened.enable_frost(key(71), 141).unwrap();
        let reopened = reopened.review(0).unwrap().candidate.unwrap();
        assert_eq!(reopened, formed);
        for configuration in [formed, reopened] {
            assert_eq!(check_operating_key_path(&configuration, &agreed), Ok(()));
            assert_eq!(
                check_operating_key_path(&configuration, &nulldata),
                Err(Error::Unsupported)
            );
        }
    }
    /// Two messages that each switched a formed FROST wallet off before setup
    /// had an end: a second setup acceptance signed by a member, and a refusal
    /// signed with a kept invitation key.
    fn late_frost_messages(label: &str, ps: &[Participant], at: u64) -> (Wire, RefusalEvidence) {
        let intent = ps[0].session.intent().unwrap();
        let claim = ps[0]
            .session
            .originals()
            .unwrap()
            .into_iter()
            .find(|w| w.kind() == 1 && w.seat() == Some(1))
            .unwrap();
        let accept = sign(
            &intent,
            &claim,
            FrostAction::SetupAccept {
                setup_digest: [0x55; 32],
            },
            &key(21),
        )
        .unwrap();
        let mut holder = Participant::join(
            &layout(&format!("frost-late-holder-{label}")),
            ps[0].invitation(1).unwrap(),
            key(99),
            Some(account(98)),
            chain(),
            at,
        )
        .unwrap();
        holder.reject(at).unwrap();
        (accept, holder.refusals().unwrap().remove(0))
    }
    fn frost_readers(
        p: &Participant,
    ) -> (
        Option<crate::motion::frost_scope::Scope>,
        Vec<u8>,
        Option<RangedFrost>,
    ) {
        (
            p.frost_scope().unwrap(),
            p.frost_share()
                .unwrap()
                .map_or_else(Vec::new, |s| s.public_share().to_vec()),
            p.recovered_frost_policy().unwrap(),
        )
    }
    #[test]
    fn a_formed_frost_seat_reads_no_further_setup_message() {
        let (mut ps, stores) = ceremony("sealed-late", 2, 3);
        finish(&mut ps);
        let (accept, refusal) = late_frost_messages("formed", &ps, 141);
        let p = &mut ps[0];
        let formed = p.session.sealed().expect("a formed FROST seat is sealed");
        let readers = frost_readers(p);
        assert!(readers.0.is_some() && !readers.1.is_empty() && readers.2.is_some());
        let frozen = p.session.originals().unwrap();
        p.session.receive(&mut p.ledger, accept, 141).unwrap();
        p.retain_refusal(&refusal, 141).unwrap();
        advance(p, 141).unwrap();
        assert_eq!(p.review(141).unwrap().outcome, Outcome::Formed(formed));
        assert_eq!(p.session.originals().unwrap(), frozen);
        assert_eq!(frost_readers(p), readers);
        assert!(p.export_frost_recovery(141).is_ok());
        drop(ps);
        let mut reopened =
            Participant::reopen(&stores[0], key(20), Some(account(40)), chain(), 142).unwrap();
        reopened.enable_frost(key(70), 142).unwrap();
        assert_eq!(reopened.session.sealed(), Some(formed));
        assert_eq!(
            reopened.review(142).unwrap().outcome,
            Outcome::Formed(formed)
        );
        assert_eq!(frost_readers(&reopened), readers);
    }
    #[test]
    fn a_frost_seat_between_certificate_and_readback_reads_no_further_setup_message() {
        // The gap the recovery file opens: the certificate is held, the file is
        // not yet read back, and nothing is activated yet. A seat that took
        // either message in here would fail its read-back and never activate.
        let (mut ps, _) = ceremony("sealed-readback-gap", 2, 3);
        let raw = finish_before_readback(&mut ps);
        let (accept, refusal) = late_frost_messages("gap", &ps, 140);
        let p = &mut ps[0];
        let formed = p.session.sealed().expect("sealed before read-back");
        p.session.receive(&mut p.ledger, accept, 140).unwrap();
        p.retain_refusal(&refusal, 140).unwrap();
        advance(p, 140).unwrap();
        p.verify_frost_recovery(&raw, 140).unwrap();
        assert_eq!(p.review(140).unwrap().outcome, Outcome::Formed(formed));
        assert_eq!(
            p.review(140).unwrap().frost.unwrap().stage,
            FrostFormationStage::Ready
        );
        assert!(p.frost_share().unwrap().is_some());
    }
    #[test]
    fn a_frost_certificate_reloaded_from_the_journal_is_sealed_in_the_same_open() {
        // The snapshot database can be older than the journal. Here it lost the
        // certificate while the journal kept the verified backup, so reopen
        // reinstalls the certificate without any intake. The seal must follow
        // in that same open, not at the next one.
        let (mut ps, stores) = ceremony("sealed-on-reload", 2, 3);
        until_review(&mut ps);
        let id = ps[0].review(120).unwrap().candidate.unwrap().id();
        for p in ps.iter_mut() {
            p.approve(id, 120).unwrap();
        }
        let (schedule, evidence): (Vec<u8>, Vec<u8>) = ps[0].ledger.connection().query_row(
            "SELECT n.snapshot,e.snapshot FROM negotiation_state n JOIN negotiation_evidence e USING(id)",
            [], |row| Ok((row.get(0)?,row.get(1)?)),
        ).unwrap();
        for tick in 121..140 {
            deliver(&mut ps, tick);
            if ps
                .iter()
                .all(|p| p.review(tick).unwrap().outcome == Outcome::Formed(id))
            {
                break;
            }
        }
        let raw = ps[0].export_frost_recovery(140).unwrap();
        for p in ps.iter_mut() {
            p.verify_frost_recovery(&raw, 140).unwrap();
        }
        let readers = frost_readers(&ps[0]);
        let (accept, refusal) = late_frost_messages("reload", &ps, 141);
        // Roll the current SQL projection back to approval while keeping its
        // newer protected certificate. Reopen must finish and persist the seal.
        let tx = ps[0].ledger.connection().unchecked_transaction().unwrap();
        assert_eq!(
            tx.execute(
                "UPDATE negotiation_state SET snapshot=?1,revision=revision+1 WHERE id=1",
                [schedule]
            )
            .unwrap(),
            1
        );
        assert_eq!(
            tx.execute(
                "UPDATE negotiation_evidence SET snapshot=?1 WHERE id=1",
                [evidence]
            )
            .unwrap(),
            1
        );
        tx.commit().unwrap();
        drop(ps);
        let mut reopened =
            Participant::reopen(&stores[0], key(20), Some(account(40)), chain(), 141).unwrap();
        reopened.enable_frost(key(70), 141).unwrap();
        assert_eq!(reopened.session.sealed(), Some(id));
        reopened
            .session
            .receive(&mut reopened.ledger, accept, 141)
            .unwrap();
        reopened.retain_refusal(&refusal, 141).unwrap();
        assert_eq!(reopened.review(141).unwrap().outcome, Outcome::Formed(id));
        assert_eq!(frost_readers(&reopened), readers);
    }

    #[test]
    fn frost_all_setup_votes_precede_dkg_and_phase2_is_encrypted_before_publication() {
        let (mut ps, _) = ceremony("setup-fence", 2, 3);
        let all = ps
            .iter()
            .flat_map(|p| p.session.originals().unwrap())
            .collect::<Vec<_>>();
        for p in &mut ps[..2] {
            for w in &all {
                p.session.receive(&mut p.ledger, w.clone(), 101).unwrap();
            }
            advance(p, 101).unwrap();
            assert!(!p.session.originals().unwrap().iter().any(|w| matches!(
                w,
                Wire::Frost {
                    core: FrostCore {
                        action: FrostAction::Round1 { .. },
                        ..
                    },
                    ..
                }
            )));
        }
        until_review(&mut ps);
        for p in &mut ps {
            let (w, cipher) = held(p, 3).unwrap().unwrap();
            assert!(matches!(
                w,
                Wire::Frost {
                    core: FrostCore {
                        action: FrostAction::Round2 { .. },
                        ..
                    },
                    ..
                }
            ));
            assert!(dkg::ParticipantState2::from_secret_bytes(&cipher).is_err());
            let e = Evidence::collect(
                &p.session.intent().unwrap(),
                &p.session.originals().unwrap(),
            )
            .unwrap();
            let scope = storage_scope(p, e.setup.unwrap()).unwrap();
            let certificate = e.recovery.as_ref().unwrap().certificate();
            assert!(p
                .frost_host
                .as_ref()
                .unwrap()
                .finalize(&scope, &cipher, certificate)
                .is_ok());
            let wrong = key(100);
            assert!(wrong.finalize(&scope, &cipher, certificate).is_err());
            assert!(p
                .ledger
                .frost_formation_save(
                    p.session.intent().unwrap().intent().unwrap().id(),
                    p.session.seat(),
                    3,
                    b"replacement"
                )
                .is_err());
        }
    }
    #[test]
    fn frost_final_approval_binds_candidate_root_boxes() {
        let (mut ps, _) = ceremony("candidate-binding", 2, 3);
        let raw = finish(&mut ps);
        let mut archive = Wire::decode(&raw).unwrap();
        if let Wire::FrostAgreement {
            artifacts,
            intent,
            claims,
            ..
        } = &mut archive
        {
            let w = artifacts
                .iter_mut()
                .find(|w| {
                    matches!(
                        w,
                        Wire::Frost {
                            core: FrostCore {
                                action: FrostAction::Candidate { .. },
                                ..
                            },
                            ..
                        }
                    )
                })
                .unwrap();
            if let Wire::Frost { core, .. } = w {
                if let FrostAction::Candidate { root_boxes, .. } = &mut core.action {
                    root_boxes[0][40] ^= 1;
                }
                *w = sign(intent, &claims[0], core.action.clone(), &key(20)).unwrap();
            }
        }
        assert_eq!(archive.verify(&archive, &[]), Err(Error::Unauthorized));
    }
    #[test]
    fn frost_conflict_retains_only_the_locked_native_result_and_transfers_public_duty() {
        let (mut ps, stores) = ceremony("conflict-certificate", 2, 3);
        for now in 101..120 {
            deliver(&mut ps, now);
            if ps.iter().all(|p| held(p, 3).unwrap().is_some()) {
                break;
            }
        }
        assert!(held(&ps[0], 4).unwrap().is_none());
        let intent = ps[0].session.intent().unwrap();
        let e = Evidence::collect(&intent, &ps[0].session.originals().unwrap()).unwrap();
        let params = e.params.unwrap();
        let setup = e.setup.unwrap();
        let claim = e.claims[1].clone();
        let pmsgs1 = ps
            .iter()
            .map(|p| {
                let (
                    Wire::Frost {
                        core:
                            FrostCore {
                                action: FrostAction::Round1 { message, .. },
                                ..
                            },
                        ..
                    },
                    _,
                ) = held(p, 2).unwrap().unwrap()
                else {
                    panic!()
                };
                message
            })
            .collect::<Vec<_>>();
        let pmsgs2 = ps
            .iter()
            .map(|p| {
                let (
                    Wire::Frost {
                        core:
                            FrostCore {
                                action: FrostAction::Round2 { message, .. },
                                ..
                            },
                        ..
                    },
                    _,
                ) = held(p, 3).unwrap().unwrap()
                else {
                    panic!()
                };
                message
            })
            .collect::<Vec<_>>();
        let (cs, _) = dkg::coordinator_step1(&params, &pmsgs1).unwrap();
        let (_, exact) = dkg::coordinator_finalize(cs, &pmsgs2).unwrap();

        let (peer_round2, _) = held(&ps[1], 3).unwrap().unwrap();
        let Wire::Frost { core, .. } = &peer_round2 else {
            panic!()
        };
        let mut action = core.action.clone();
        let FrostAction::Round2 { transcript, .. } = &mut action else {
            panic!()
        };
        transcript[0] ^= 1;
        let equivocation = sign(&intent, &claim, action, &key(21)).unwrap();
        let p = &mut ps[0];
        p.session.receive(&mut p.ledger, peer_round2, 121).unwrap();
        p.session.receive(&mut p.ledger, equivocation, 121).unwrap();
        advance(p, 121).unwrap();
        assert_eq!(p.review(121).unwrap().outcome, Outcome::Conflict);
        assert!(p.review(121).unwrap().frost.unwrap().retirement_blocked);
        assert!(p.frost_certified_recovery().unwrap().is_none());
        assert!(matches!(
            p.retire_refusal(&layout("frost-conflict-premature"), 121),
            Err(Error::Dependency)
        ));

        // Another fully valid ceremony with the same host roster is insufficient:
        // the protected native transcript and own CertEQ signature must match.
        let hosts = (0..3)
            .map(|i| dkg::HostSecret::from_bytes(key(70 + i).secret_bytes()).unwrap())
            .collect::<Vec<_>>();
        let (states, messages): (Vec<_>, Vec<_>) = hosts
            .iter()
            .enumerate()
            .map(|(i, host)| dkg::participant_step1(host, &params, [180 + i as u8; 32]).unwrap())
            .unzip();
        let (other_cs, message) = dkg::coordinator_step1(&params, &messages).unwrap();
        let signatures = hosts
            .iter()
            .zip(states)
            .enumerate()
            .map(|(i, (host, state))| {
                dkg::participant_step2(host, state, &message, [190 + i as u8; 32])
                    .unwrap()
                    .1
            })
            .collect::<Vec<_>>();
        let (_, other) = dkg::coordinator_finalize(other_cs, &signatures).unwrap();
        let wrong = sign(
            &intent,
            &claim,
            FrostAction::Recovery {
                setup_digest: setup,
                data: other.as_bytes().to_vec(),
            },
            &key(21),
        )
        .unwrap();
        p.session.receive(&mut p.ledger, wrong, 122).unwrap();
        advance(p, 122).unwrap();
        assert!(held(p, 4).unwrap().is_none());
        assert!(p.frost_certified_recovery().unwrap().is_none());

        let late = sign(
            &intent,
            &claim,
            FrostAction::Recovery {
                setup_digest: setup,
                data: exact.as_bytes().to_vec(),
            },
            &key(21),
        )
        .unwrap();
        p.session.receive(&mut p.ledger, late, 123).unwrap();
        advance(p, 123).unwrap();
        assert_eq!(p.review(123).unwrap().outcome, Outcome::Conflict);
        assert!(!p.review(123).unwrap().frost.unwrap().retirement_blocked);
        assert_eq!(
            p.frost_certified_recovery().unwrap().as_deref(),
            Some(exact.as_bytes())
        );
        assert!(p.export_frost_recovery(123).is_err());
        assert!(p.approve([1; 32], 123).is_err());
        assert!(p.recovered_frost_policy().unwrap().is_none());
        assert!(p.frost_share().unwrap().is_none());

        // No Recovery message is delivered to seat 1. Its exact protected
        // transcript can still finish from authenticated Round2 originals,
        // including two conflicting candidates in one slot (first is invalid).
        let all_round2 = ps
            .iter()
            .map(|p| held(p, 3).unwrap().unwrap().0)
            .collect::<Vec<_>>();
        let own_claim = e.claims[0].clone();
        let Wire::Frost { core, .. } = &all_round2[0] else {
            panic!()
        };
        let mut invalid_action = core.action.clone();
        let FrostAction::Round2 { message, .. } = &mut invalid_action else {
            panic!()
        };
        *message = [0; 64];
        let invalid_original = sign(&intent, &own_claim, invalid_action, &key(20)).unwrap();
        let observer = &mut ps[1];
        for original in all_round2 {
            observer
                .session
                .receive(&mut observer.ledger, original, 124)
                .unwrap();
        }
        observer
            .session
            .receive(&mut observer.ledger, invalid_original, 124)
            .unwrap();
        assert_eq!(observer.review(124).unwrap().outcome, Outcome::Conflict);
        assert!(held(observer, 4).unwrap().is_none());
        advance(observer, 124).unwrap();
        assert_eq!(observer.review(124).unwrap().outcome, Outcome::Conflict);
        assert_eq!(
            observer.frost_certified_recovery().unwrap().as_deref(),
            Some(exact.as_bytes())
        );
        assert!(
            !observer
                .review(124)
                .unwrap()
                .frost
                .unwrap()
                .retirement_blocked
        );
        assert!(observer.recovered_frost_policy().unwrap().is_none());
        drop(ps);

        let mut reopened =
            Participant::reopen(&stores[0], key(20), Some(account(40)), chain(), 124).unwrap();
        reopened.enable_frost(key(70), 124).unwrap();
        assert_eq!(reopened.review(124).unwrap().outcome, Outcome::Conflict);
        let mut member = crate::table::member::Member::negotiate(
            &layout("frost-conflict-operating"),
            reopened,
            layout("frost-conflict-registry"),
            crate::Network::Regtest,
            124,
        )
        .unwrap();
        assert!(!member.is_cancelled());
        assert!(member.frost_policy().is_none());
        assert!(!member.frost_retirement_blocked().unwrap());
        let transfer_layout = layout("frost-conflict-retained");
        let retired = member.retire_negotiated(&transfer_layout, 124).unwrap();
        assert_eq!(retired.review(124).unwrap().outcome, Outcome::Conflict);
        assert_eq!(
            retired.frost_certified_recovery().unwrap().as_deref(),
            Some(exact.as_bytes())
        );
        assert!(retired.account.is_none());
        assert!(retired.frost_host.is_none());
        drop(retired);
        let restored_owner = Participant::reopen_refusal(&transfer_layout, 125).unwrap();
        assert_eq!(
            restored_owner.review(125).unwrap().outcome,
            Outcome::Conflict
        );
        assert_eq!(
            restored_owner
                .frost_certified_recovery()
                .unwrap()
                .as_deref(),
            Some(exact.as_bytes())
        );
    }

    #[test]
    fn active_frost_recovery_duty_is_not_a_terminal_outcome() {
        let (mut ps, _) = ceremony("active-recovery-duty", 2, 2);
        let mut saw_duty = vec![false; ps.len()];
        for now in 101..120 {
            // Delivers in reverse subject order and replays an admitted message each round.
            deliver(&mut ps, now);
            for (seat, p) in ps.iter().enumerate() {
                let review = p.review(now).unwrap();
                assert_eq!(review.outcome, Outcome::Pending);
                let frost = review.frost.unwrap();
                assert!(!matches!(
                    frost.stage,
                    FrostFormationStage::Conflict | FrostFormationStage::Rejected
                ));
                if frost.retirement_blocked {
                    saw_duty[seat] = true;
                    assert!(matches!(
                        frost.stage,
                        FrostFormationStage::CertifyingShares
                            | FrostFormationStage::RetainingRecovery
                    ));
                    assert!(!review.admitted);
                }
            }
            if ps.iter().all(|p| p.review(now).unwrap().admitted) {
                break;
            }
        }
        assert!(saw_duty.iter().all(|seen| *seen));
        for p in &ps {
            let review = p.review(120).unwrap();
            assert!(review.admitted);
            assert!(!review.decided);
            let frost = review.frost.unwrap();
            assert_eq!(frost.stage, FrostFormationStage::ReviewingPolicy);
            assert!(!frost.retirement_blocked);
            assert!(frost.recovery_verified);
        }
    }

    #[test]
    fn frost_late_certificate_survives_local_cancellation() {
        let (mut ps, _) = ceremony("late-certificate", 2, 3);
        for now in 101..120 {
            deliver(&mut ps, now);
            if ps.iter().all(|p| held(p, 3).unwrap().is_some()) {
                break;
            }
        }
        assert!(ps.iter().all(|p| held(p, 3).unwrap().is_some()));
        ps[0].reject(121).unwrap();
        assert!(ps[0].review(121).unwrap().frost.unwrap().retirement_blocked);
        assert!(matches!(
            ps[0].retire_refusal(&layout("frost-premature-retirement"), 121),
            Err(Error::Dependency)
        ));
        assert!(ps[0].review(121).unwrap().service_active);
        for now in 122..126 {
            deliver(&mut ps, now);
        }
        for p in &ps {
            assert_eq!(p.review(126).unwrap().outcome, Outcome::Rejected);
            assert!(p.review(126).unwrap().frost.unwrap().recovery_verified);
            let (w, _) = held(p, 4).unwrap().unwrap();
            let Wire::Frost {
                core:
                    FrostCore {
                        action: FrostAction::Recovery { data, .. },
                        ..
                    },
                ..
            } = w
            else {
                panic!()
            };
            assert!(dkg::RecoveryData::from_bytes(&data).is_ok());
            assert!(p.recovered_frost_policy().unwrap().is_none());
            assert!(!p.review(126).unwrap().frost.unwrap().retirement_blocked);
        }
        let certified = ps[0].frost_certified_recovery().unwrap();
        assert!(certified.is_some());
        let retired = ps[0]
            .retire_refusal(&layout("frost-certified-retirement"), 126)
            .unwrap();
        assert_eq!(retired.frost_certified_recovery().unwrap(), certified);
        assert!(retired.account.is_none());
        assert!(retired.frost_host.is_none());
    }
}
