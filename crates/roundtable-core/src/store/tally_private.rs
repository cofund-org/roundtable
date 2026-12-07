//! Protected one-way private work state. None of these records is a permit.
use crate::motion::{
    sign_protocol::Plan,
    tally_codec::{Error, Id, Reader},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_COMPONENTS: usize = 96;
pub const MAX_BINDINGS: usize = 4;
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub header: Id,
    pub allocation: [u8; 16],
    pub mask: u32,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Component {
    pub group: u32,
    pub input: u8,
    pub binding: u8,
    pub index: u8,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub runtime: Id,
    pub attempt: Id,
    pub policy: Id,
    pub owner: Id,
    pub bindings: Vec<Binding>,
    pub components: Vec<Component>,
    pub confirmed: Option<Id>,
    pub entered: u8,
    pub saved: Vec<Id>,
}
impl State {
    pub fn native_claims(&self) -> Vec<([u8; 16], u32)> {
        self.bindings
            .iter()
            .map(|b| (b.allocation, b.mask))
            .collect()
    }
    pub fn complete(&self) -> bool {
        !self.components.is_empty()
            && self.saved.len() == self.components.len()
            && usize::from(self.entered) == self.saved.len()
            && self.confirmed.is_some()
    }
    pub fn valid(&self, plan: &Plan) -> bool {
        if !self.shape() || plan.claims.len() != self.bindings.len() {
            return false;
        }
        let claims = self
            .bindings
            .iter()
            .map(|b| (b.header[..16].try_into().expect("prefix"), b.mask))
            .collect::<Vec<_>>();
        if claims != plan.claims {
            return false;
        }
        let mut groups = BTreeMap::<u32, Vec<u8>>::new();
        for c in &self.components {
            groups.entry(c.group).or_default().push(c.input);
        }
        let Some(first) = groups.values().next() else {
            return false;
        };
        groups.keys().copied().collect::<Vec<_>>() == plan.groups
            && groups
                .values()
                .all(|v| v == first && v.iter().copied().eq(0..v.len() as u8))
    }
    fn shape(&self) -> bool {
        if [self.runtime, self.attempt, self.policy, self.owner].contains(&[0; 32])
            || bitcoin::secp256k1::XOnlyPublicKey::from_slice(&self.owner).is_err()
            || !(1..=MAX_BINDINGS).contains(&self.bindings.len())
            || !(1..=MAX_COMPONENTS).contains(&self.components.len())
            || self
                .bindings
                .windows(2)
                .any(|w| w[0].header[..16] >= w[1].header[..16])
            || self
                .components
                .windows(2)
                .any(|w| (w[0].group, w[0].input) >= (w[1].group, w[1].input))
            || self.saved.len() > usize::from(self.entered)
            || usize::from(self.entered) > self.saved.len() + 1
            || usize::from(self.entered) > self.components.len()
            || (self.entered > 0 && self.confirmed.is_none())
            || self.confirmed == Some([0; 32])
        {
            return false;
        }
        let mut allocations = BTreeSet::new();
        for b in &self.bindings {
            if b.header == [0; 32]
                || b.allocation == [0; 16]
                || b.mask == 0
                || !allocations.insert(b.allocation)
            {
                return false;
            }
        }
        let mut masks = vec![0u32; self.bindings.len()];
        for c in &self.components {
            if c.group == 0 || c.group >> 20 != 0 || c.input >= 32 || c.index >= 32 {
                return false;
            }
            let Some(mask) = masks.get_mut(c.binding as usize) else {
                return false;
            };
            let bit = 1u32 << c.index;
            if *mask & bit != 0 {
                return false;
            }
            *mask |= bit;
        }
        masks
            .iter()
            .zip(&self.bindings)
            .all(|(mask, b)| *mask == b.mask)
    }
    pub fn apply(&mut self, record: &Record) -> Option<()> {
        match record {
            Record::Bound { .. } => return None,
            Record::Confirmed { event, .. } => {
                if self.confirmed.is_some() || self.entered != 0 || *event == [0; 32] {
                    return None;
                }
                self.confirmed = Some(*event);
            }
            Record::Entering { ordinal, .. } => {
                if self.confirmed.is_none()
                    || usize::from(*ordinal) != self.saved.len()
                    || self.entered != *ordinal
                    || usize::from(*ordinal) >= self.components.len()
                {
                    return None;
                }
                self.entered = self.entered.checked_add(1)?;
            }
            Record::Saved {
                ordinal, partial, ..
            } => {
                if usize::from(*ordinal) != self.saved.len()
                    || ordinal.checked_add(1) != Some(self.entered)
                {
                    return None;
                }
                self.saved.push(*partial);
            }
        }
        self.shape().then_some(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Record {
    Bound { act: Id, state: Box<State> },
    Confirmed { act: Id, event: Id },
    Entering { act: Id, ordinal: u8 },
    Saved { act: Id, ordinal: u8, partial: Id },
}
impl Record {
    pub fn act(&self) -> Id {
        match self {
            Self::Bound { act, .. }
            | Self::Confirmed { act, .. }
            | Self::Entering { act, .. }
            | Self::Saved { act, .. } => *act,
        }
    }
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.act() == [0; 32] {
            return Err(Error::Binding);
        }
        let mut out = vec![
            32,
            1,
            match self {
                Self::Bound { .. } => 0,
                Self::Confirmed { .. } => 1,
                Self::Entering { .. } => 2,
                Self::Saved { .. } => 3,
            },
        ];
        out.extend(self.act());
        match self {
            Self::Bound { state, .. } => {
                if !state.shape()
                    || state.confirmed.is_some()
                    || state.entered != 0
                    || !state.saved.is_empty()
                {
                    return Err(Error::Binding);
                }
                for id in [state.runtime, state.attempt, state.policy, state.owner] {
                    out.extend(id);
                }
                out.push(state.bindings.len() as u8);
                for b in &state.bindings {
                    out.extend(b.header);
                    out.extend(b.allocation);
                    out.extend(b.mask.to_be_bytes());
                }
                out.push(state.components.len() as u8);
                for c in &state.components {
                    out.extend(c.group.to_be_bytes());
                    out.extend([c.input, c.binding, c.index]);
                }
            }
            Self::Confirmed { event, .. } => {
                if *event == [0; 32] {
                    return Err(Error::Binding);
                }
                out.extend(event);
            }
            Self::Entering { ordinal, .. } => {
                if *ordinal as usize >= MAX_COMPONENTS {
                    return Err(Error::Bounds);
                }
                out.push(*ordinal);
            }
            Self::Saved {
                ordinal, partial, ..
            } => {
                if *ordinal as usize >= MAX_COMPONENTS {
                    return Err(Error::Bounds);
                }
                out.push(*ordinal);
                out.extend(partial);
            }
        }
        if out.len() > crate::limits::MAX_JOURNAL_PAYLOAD_BYTES {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(bytes, crate::limits::MAX_JOURNAL_PAYLOAD_BYTES)?;
        if r.u8()? != 32 || r.u8()? != 1 {
            return Err(Error::Unsupported);
        }
        let kind = r.u8()?;
        let act = r.fixed()?;
        let value = match kind {
            0 => {
                let (runtime, attempt, policy, owner) =
                    (r.fixed()?, r.fixed()?, r.fixed()?, r.fixed()?);
                let count = r.u8()? as usize;
                if count > MAX_BINDINGS {
                    return Err(Error::Bounds);
                }
                let mut bindings = Vec::with_capacity(count);
                for _ in 0..count {
                    bindings.push(Binding {
                        header: r.fixed()?,
                        allocation: r.fixed()?,
                        mask: r.u32()?,
                    });
                }
                let count = r.u8()? as usize;
                if count > MAX_COMPONENTS {
                    return Err(Error::Bounds);
                }
                let mut components = Vec::with_capacity(count);
                for _ in 0..count {
                    components.push(Component {
                        group: r.u32()?,
                        input: r.u8()?,
                        binding: r.u8()?,
                        index: r.u8()?,
                    });
                }
                Self::Bound {
                    act,
                    state: Box::new(State {
                        runtime,
                        attempt,
                        policy,
                        owner,
                        bindings,
                        components,
                        confirmed: None,
                        entered: 0,
                        saved: vec![],
                    }),
                }
            }
            1 => Self::Confirmed {
                act,
                event: r.fixed()?,
            },
            2 => Self::Entering {
                act,
                ordinal: r.u8()?,
            },
            3 => Self::Saved {
                act,
                ordinal: r.u8()?,
                partial: r.fixed()?,
            },
            _ => return Err(Error::Unsupported),
        };
        r.end()?;
        if value.encode()? != bytes {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Plan, State) {
        let groups = vec![7, 11, 19];
        let bindings = (0..3)
            .map(|i| Binding {
                header: [i + 1; 32],
                allocation: [i + 10; 16],
                mask: u32::MAX,
            })
            .collect::<Vec<_>>();
        let components = groups
            .iter()
            .enumerate()
            .flat_map(|(binding, group)| {
                (0..32).map(move |input| Component {
                    group: *group,
                    input,
                    binding: binding as u8,
                    index: input,
                })
            })
            .collect();
        let plan = Plan {
            manifest: [21; 32],
            facts: [22; 32],
            author: 1,
            groups,
            claims: bindings
                .iter()
                .map(|b| (b.header[..16].try_into().unwrap(), b.mask))
                .collect(),
        };
        let owner = bitcoin::secp256k1::SecretKey::from_slice(&[3; 32])
            .unwrap()
            .x_only_public_key(&bitcoin::secp256k1::Secp256k1::new())
            .0
            .serialize();
        let state = State {
            runtime: [31; 32],
            attempt: [32; 32],
            policy: [33; 32],
            owner,
            bindings,
            components,
            confirmed: None,
            entered: 0,
            saved: vec![],
        };
        (plan, state)
    }
    #[test]
    fn tally_private_binary_maximum_fits_and_preserves_one_way_component_progress() {
        let (plan, mut state) = fixture();
        assert!(state.valid(&plan));
        let act = plan.id().unwrap();
        let record = Record::Bound {
            act,
            state: Box::new(state.clone()),
        };
        let bytes = record.encode().unwrap();
        assert!(bytes.len() < 1200);
        assert_eq!(Record::decode(&bytes).unwrap(), record);
        for n in 0..bytes.len() {
            assert!(Record::decode(&bytes[..n]).is_err());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Record::decode(&extra).is_err());
        assert!(state.apply(&Record::Entering { act, ordinal: 0 }).is_none());
        state
            .apply(&Record::Confirmed {
                act,
                event: [44; 32],
            })
            .unwrap();
        for ordinal in 0..96 {
            state.apply(&Record::Entering { act, ordinal }).unwrap();
            let prior = state.clone();
            assert!(state.apply(&Record::Entering { act, ordinal }).is_none());
            assert_eq!(state, prior);
            assert!(state
                .apply(&Record::Saved {
                    act,
                    ordinal: ordinal + 1,
                    partial: [55; 32]
                })
                .is_none());
            state
                .apply(&Record::Saved {
                    act,
                    ordinal,
                    partial: [ordinal; 32],
                })
                .unwrap();
            assert!(state.valid(&plan));
        }
        assert!(state.complete());
        assert!(state
            .apply(&Record::Entering { act, ordinal: 96 })
            .is_none());
        assert_eq!(
            serde_json::from_slice::<State>(&serde_json::to_vec(&state).unwrap()).unwrap(),
            state
        );
    }
    #[test]
    fn tally_private_binding_refuses_aliases_missing_positions_and_changed_claims() {
        let (plan, state) = fixture();
        let act = plan.id().unwrap();
        for change in 0..5 {
            let mut bad = state.clone();
            match change {
                0 => bad.bindings[1].allocation = bad.bindings[0].allocation,
                1 => {
                    bad.components.pop();
                }
                2 => bad.components[1].index = bad.components[0].index,
                3 => bad.bindings[1].header = bad.bindings[0].header,
                _ => bad.attempt = [0; 32],
            }
            assert!(!bad.valid(&plan));
            assert!(Record::Bound {
                act,
                state: Box::new(bad)
            }
            .encode()
            .is_err());
        }
        let mut changed = plan;
        changed.claims[0].1 >>= 1;
        assert!(!state.valid(&changed));
    }
}
