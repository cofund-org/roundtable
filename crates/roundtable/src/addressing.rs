//! Native Roundtable messages use one stable publishing identity per participant.
//! The fixed author roster is authenticated during formation; relays need only
//! ordinary Nostr author filters. Ciphertext reads may be public. The common
//! bootstrap author is used only until formation has committed that roster.

use std::fmt;

use bitcoin::secp256k1::XOnlyPublicKey;

/// Regular Nostr event kind for the native Roundtable encrypted envelope.
pub const ROUNDTABLE_KIND: u16 = 9389;

/// Maximum number of publishers admitted by one table.
pub const MAX_PUBLISHERS: usize = 20;

/// Seconds a relay is willing to look into the future, on both pinned relays.
///
/// A wrap timestamped further ahead than this is refused at ingest, so a
/// sender whose clock runs fast is dropped rather than delivered late.
pub const FUTURE_BOUND_SECONDS: u64 = 1_800;

/// Cursor margin for a wrap backdated by at most one hour.
///
/// NIP-01 selects on the outer timestamp, so cursor overlap must cover the
/// permitted backdate or it can step over messages it has never seen. This
/// value retains additional overlap beyond that one-hour allowance.
pub const BOUNDED_TWEAK_MARGIN_SECONDS: u64 = 7_200;

/// Cursor margin when a caller permits up to two days of backdating.
pub const FULL_BACKDATE_MARGIN_SECONDS: u64 = 259_200;

/// One NIP-01 filter.
///
/// Rendered rather than modelled: the relay grammar is small, the fields this
/// courier uses are fixed, and hand-rendering keeps the dependency footprint
/// to rust-bitcoin alone.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Filter {
    authors: Vec<XOnlyPublicKey>,
    ids: Vec<[u8; 32]>,
    kind: u16,
    since: Option<u64>,
    until: Option<u64>,
    limit: Option<u32>,
    checkpoint: Option<[u8; 32]>,
}

impl Filter {
    fn new() -> Self {
        Self {
            authors: Vec::new(),
            ids: Vec::new(),
            kind: ROUNDTABLE_KIND,
            since: None,
            until: None,
            limit: None,
            checkpoint: None,
        }
    }

    /// Select wraps signed by one key.
    #[must_use]
    pub fn by_author(author: XOnlyPublicKey) -> Self {
        Self {
            authors: vec![author],
            ..Self::new()
        }
    }

    /// Select the authenticated original participant publishing identities.
    #[must_use]
    pub fn by_authors(authors: Vec<XOnlyPublicKey>) -> Self {
        Self {
            authors,
            ..Self::new()
        }
    }

    /// Restrict a temporary application retry to these exact outer events.
    #[must_use]
    pub fn ids(mut self, ids: Vec<[u8; 32]>) -> Self {
        self.ids = ids;
        self
    }

    /// Select the fixed kind of a native transport profile.
    #[must_use]
    pub fn kind(mut self, kind: u16) -> Self {
        self.kind = kind;
        self
    }

    /// Bound the selection below, inclusive, per NIP-01.
    #[must_use]
    pub fn since(mut self, since: u64) -> Self {
        self.since = Some(since);
        self
    }

    /// Bound the selection above, inclusive, per NIP-01.
    #[must_use]
    pub fn until(mut self, until: u64) -> Self {
        self.until = Some(until);
        self
    }

    /// Cap the stored page at a size the caller chooses.
    ///
    /// Relays may return fewer events than the requested limit.
    #[must_use]
    pub fn limit(mut self, limit: u32) -> Self {
        self.limit = Some(limit);
        self
    }

    /// Every key this filter names, in the order it renders them.
    ///
    /// A caller can ask what a relay learns from a subscription without
    /// parsing the rendered JSON back.
    #[must_use]
    pub fn named_keys(&self) -> Vec<XOnlyPublicKey> {
        self.authors.clone()
    }

    pub(crate) fn checkpoint(mut self, slot: [u8; 32]) -> Self {
        self.checkpoint = Some(slot);
        self
    }
}

impl fmt::Display for Filter {
    /// Render the filter as the NIP-01 JSON object a `REQ` carries.
    ///
    /// Keys are lowercase hex. Relays compare these as strings, so a mixed
    /// spelling would silently match nothing.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{{\"kinds\":[{}]", self.kind)?;
        if !self.authors.is_empty() {
            formatter.write_str(",\"authors\":[")?;
            for (position, author) in self.authors.iter().enumerate() {
                if position > 0 {
                    formatter.write_str(",")?;
                }
                write!(formatter, "\"{author:x}\"")?;
            }
            formatter.write_str("]")?;
        }
        if !self.ids.is_empty() {
            formatter.write_str(",\"ids\":[")?;
            for (position, id) in self.ids.iter().enumerate() {
                if position > 0 {
                    formatter.write_str(",")?;
                }
                formatter.write_str("\"")?;
                for byte in id {
                    write!(formatter, "{byte:02x}")?;
                }
                formatter.write_str("\"")?;
            }
            formatter.write_str("]")?;
        }
        if let Some(slot) = self.checkpoint {
            write!(
                formatter,
                ",\"#c\":[\"{}\"]",
                crate::socket::event::lower_hex(&slot)
            )?;
        }
        if let Some(since) = self.since {
            write!(formatter, ",\"since\":{since}")?;
        }
        if let Some(until) = self.until {
            write!(formatter, ",\"until\":{until}")?;
        }
        if let Some(limit) = self.limit {
            write!(formatter, ",\"limit\":{limit}")?;
        }
        formatter.write_str("}")
    }
}

/// Requirements measured by relay qualification. Public ciphertext reads and
/// normal author deletion are compatible with this profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayRequirements {
    /// An author-list request must retrieve previously accepted events.
    pub must_serve_by_author: bool,
}

/// Metadata visible to a relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RelayVisibility {
    /// Distinct publisher pseudonyms named by the subscription.
    pub keys_seen: usize,
    /// The subscription associates the original participant pseudonyms.
    pub reveals_membership: bool,
    /// One encrypted publication carries a message to every member.
    pub wraps_per_message: usize,
}

/// Concrete addressing operations needed by the courier.
pub trait Addressing {
    /// Fixed outer kind for this profile.
    fn event_kind(&self) -> u16 {
        ROUNDTABLE_KIND
    }
    /// Bound all wire frames before event admission and decryption.
    fn max_messages_per_turn(&self) -> usize {
        usize::MAX
    }
    /// Canonical exact outer tags; ordinary messages have no tags.
    fn event_tags(&self) -> String {
        "[]".to_owned()
    }
    /// Broad Tally and Post-quantum table reads also contain indexed checkpoints. This
    /// grants transport admission only; the private witness reader remains exact-slot.
    fn accepts_tally_index(&self) -> bool {
        false
    }
    /// Profile-specific intake size bound.
    fn max_event_bytes(&self) -> usize {
        crate::socket::event::MAX_EVENT_BYTES
    }

    /// The local publisher used for NIP-42 when a relay requests authentication.
    fn read_identity(&self) -> XOnlyPublicKey;
    /// A standing author-list subscription with the cursor overlap.
    fn standing_filter(&self, cursor: u64, margin: u64) -> Filter;
    /// Metadata associated with the authenticated publisher roster.
    fn relay_visibility(&self, members: usize) -> RelayVisibility;
    /// Whether an outer publisher is authorized before verifying its signature.
    fn admits(&self, author: &XOnlyPublicKey) -> bool;
    /// Relay capabilities needed by this profile.
    fn relay_requirements(&self) -> RelayRequirements;
}

/// An empty, oversized, duplicate, or locally inconsistent publisher roster.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BadPublisherRoster;

/// The unanimously authenticated original publisher roster and local identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TableStream {
    tally_index: bool,
    local: XOnlyPublicKey,
    authors: Vec<XOnlyPublicKey>,
}

impl TableStream {
    /// The common formation rendezvous before a publisher roster is approved.
    #[must_use]
    pub fn new(author: XOnlyPublicKey) -> Self {
        Self {
            local: author,
            authors: vec![author],
            tally_index: false,
        }
    }

    /// Construct addressing only from a verified formation roster. Reject
    /// inconsistent inputs instead of adding an unauthenticated local author.
    pub fn participants(
        local: XOnlyPublicKey,
        mut authors: Vec<XOnlyPublicKey>,
    ) -> Result<Self, BadPublisherRoster> {
        if authors.is_empty() || authors.len() > MAX_PUBLISHERS || !authors.contains(&local) {
            return Err(BadPublisherRoster);
        }
        authors.sort_unstable();
        if authors.windows(2).any(|pair| pair[0] == pair[1]) {
            return Err(BadPublisherRoster);
        }
        Ok(Self {
            local,
            authors,
            tally_index: false,
        })
    }
}

impl TableStream {
    pub(crate) fn enable_tally_index(&mut self) {
        self.tally_index = true;
    }
}
impl Addressing for TableStream {
    // Leave the remaining frames in the original bounded transport queue.
    // Even one publisher's whole burst must fit the application open budget.
    fn max_messages_per_turn(&self) -> usize {
        roundtable_core::runtime::turn::MAX_MESSAGES
    }
    fn accepts_tally_index(&self) -> bool {
        self.tally_index
    }
    fn read_identity(&self) -> XOnlyPublicKey {
        self.local
    }
    fn standing_filter(&self, cursor: u64, margin: u64) -> Filter {
        Filter::by_authors(self.authors.clone()).since(cursor.saturating_sub(margin))
    }
    fn relay_visibility(&self, _members: usize) -> RelayVisibility {
        RelayVisibility {
            keys_seen: self.authors.len(),
            reveals_membership: self.authors.len() > 1,
            wraps_per_message: 1,
        }
    }
    fn admits(&self, author: &XOnlyPublicKey) -> bool {
        self.authors.binary_search(author).is_ok()
    }
    fn relay_requirements(&self) -> RelayRequirements {
        RelayRequirements {
            must_serve_by_author: true,
        }
    }
}

/// A separate original checkpoint query. Normal table intake still expects [].
#[derive(Clone, Copy, Debug)]
pub(crate) struct CheckpointSlot {
    local: XOnlyPublicKey,
    publisher: XOnlyPublicKey,
    slot: [u8; 32],
}
impl CheckpointSlot {
    pub(crate) fn new(
        policy: &crate::motion::tally_policy::Policy,
        owner: u8,
        local: XOnlyPublicKey,
    ) -> Result<Self, crate::motion::tally_codec::Error> {
        use crate::motion::tally_codec::Error;
        let (_, publisher) = policy.roster.get(owner as usize).ok_or(Error::Binding)?;
        if !policy.roster.iter().any(|(_, p)| *p == local.serialize()) {
            return Err(Error::Binding);
        }
        Ok(Self {
            local,
            publisher: XOnlyPublicKey::from_slice(publisher).map_err(|_| Error::Binding)?,
            slot: policy.slot(owner)?,
        })
    }
    /// The slot `slot` of the member whose table publisher is `publisher`, read by that
    /// member: a Post-quantum state checkpoint (`crate::table::p2mr_relays`).
    pub(crate) fn own(publisher: XOnlyPublicKey, slot: [u8; 32]) -> Self {
        Self {
            local: publisher,
            publisher,
            slot,
        }
    }
    pub(crate) fn current_filter(&self) -> Filter {
        Filter::by_author(self.publisher)
            .checkpoint(self.slot)
            .limit(1)
    }
}
impl Addressing for CheckpointSlot {
    fn event_tags(&self) -> String {
        format!(
            "[[\"c\",\"{}\"]]",
            crate::socket::event::lower_hex(&self.slot)
        )
    }
    fn read_identity(&self) -> XOnlyPublicKey {
        self.local
    }
    fn standing_filter(&self, cursor: u64, margin: u64) -> Filter {
        Filter::by_author(self.publisher)
            .checkpoint(self.slot)
            .since(cursor.saturating_sub(margin))
    }
    fn relay_visibility(&self, _members: usize) -> RelayVisibility {
        RelayVisibility {
            keys_seen: 1,
            reveals_membership: false,
            wraps_per_message: 1,
        }
    }
    fn admits(&self, author: &XOnlyPublicKey) -> bool {
        *author == self.publisher
    }
    fn relay_requirements(&self) -> RelayRequirements {
        RelayRequirements {
            must_serve_by_author: true,
        }
    }
}
