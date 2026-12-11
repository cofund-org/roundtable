//! A cache of the public nodes of a balanced stateful tree.
//!
//! Without a cache, a stateful signature under a balanced tree of depth `d` rebuilds the whole
//! tree to compute its authentication path: for `d = 16`, about 34.2 million SHA-256
//! compressions, more than a stateless signature. The tree's internal nodes are public (each
//! authentication path reveals some of them), so caching them adds no secret.
//!
//! [`TreeCache`] keeps the `2**c` nodes at depth `c` (for `d = 16` and `c = 10`, 1,024 nodes of 16
//! bytes). A signature then rebuilds one subtree of `2**(d - c)` leaves for the lower part of its
//! path, and hashes the cached layer up to the root for the upper part. Hashing up also checks the
//! cache: a cache that does not lead to the key's root is refused, and a node that is wrong in
//! another way yields a signature that fails verification, which the caller must check before
//! releasing it.

use alloc::vec::Vec;

use crate::fxmss::fxmss_node;
use crate::hash::{Adrs, Hasher, Node, N};
use crate::FXMSS_HEIGHT;

const MAGIC: &[u8; 4] = b"SHTC";
const VERSION: u8 = 1;
const HEADER_SIZE: usize = 4 + 1 + 1 + 1 + N;

/// The public nodes of a balanced stateful tree at one depth, and the tree's root.
#[derive(Clone, PartialEq, Eq)]
pub struct TreeCache {
    tree_depth: u8,
    cache_depth: u8,
    root: Node,
    layer: Vec<Node>,
}

impl core::fmt::Debug for TreeCache {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TreeCache")
            .field("tree_depth", &self.tree_depth)
            .field("cache_depth", &self.cache_depth)
            .field("nodes", &self.layer.len())
            .finish()
    }
}

/// Hashes one layer into its parent layer. `base` is the index of `layer[0]` at `height`.
fn parent_layer(h: &Hasher, layer: &[Node], base: u64, height: u8) -> Vec<Node> {
    layer
        .chunks_exact(2)
        .enumerate()
        .map(|(j, pair)| {
            let parent_index = (base >> 1) + j as u64;
            h.h2(
                &Adrs::fxmss_tree(height + 1, parent_index),
                &pair[0],
                &pair[1],
            )
        })
        .collect()
}

/// Hashes `layer` (indexes `base..` at `height`) up `levels` times, collecting the sibling of
/// `target` (an index at `height`) at each level. Returns the siblings and the top node(s).
fn climb(
    h: &Hasher,
    mut layer: Vec<Node>,
    mut base: u64,
    mut height: u8,
    mut target: u64,
    levels: u8,
) -> (Vec<Node>, Vec<Node>) {
    let mut siblings = Vec::with_capacity(levels as usize);
    for _ in 0..levels {
        siblings.push(layer[((target ^ 1) - base) as usize]);
        layer = parent_layer(h, &layer, base, height);
        base >>= 1;
        height += 1;
        target >>= 1;
    }
    (siblings, layer)
}

impl TreeCache {
    /// Computes the cache for the balanced tree of depth `tree_depth`, keeping depth
    /// `cache_depth`. Costs as much as key generation.
    pub(crate) fn build(h: &Hasher, sk_seed: &Node, tree_depth: u8, cache_depth: u8) -> Self {
        debug_assert!(cache_depth <= tree_depth);
        let height = FXMSS_HEIGHT - cache_depth;
        let layer: Vec<Node> = (0..1u64 << cache_depth)
            .map(|i| fxmss_node(h, sk_seed, i, height, true, tree_depth))
            .collect();
        let mut top = layer.clone();
        let mut level_height = height;
        while top.len() > 1 {
            top = parent_layer(h, &top, 0, level_height);
            level_height += 1;
        }
        TreeCache {
            tree_depth,
            cache_depth,
            root: top[0],
            layer,
        }
    }

    /// The root of the stateful tree, the key's `sf_root`.
    pub fn root(&self) -> Node {
        self.root
    }

    /// The depth of the tree the cache belongs to.
    pub fn tree_depth(&self) -> u8 {
        self.tree_depth
    }

    /// The depth whose nodes are cached.
    pub fn cache_depth(&self) -> u8 {
        self.cache_depth
    }

    pub(crate) fn matches(&self, tree_depth: u8, sf_root: &Node) -> bool {
        self.tree_depth == tree_depth && self.root == *sf_root
    }

    /// The authentication path of `leaf_index`, bottom first. Returns `None` if the cached layer
    /// does not hash to the cache's root.
    pub(crate) fn auth_path(
        &self,
        h: &Hasher,
        sk_seed: &Node,
        leaf_index: u64,
    ) -> Option<Vec<Node>> {
        let d = self.tree_depth;
        let c = self.cache_depth;
        let sub = d - c;
        if leaf_index >= 1u64 << d {
            return None;
        }
        // The leaf's subtree, rebuilt from its WOTS+C leaves.
        let leaf_height = FXMSS_HEIGHT - d;
        let first = (leaf_index >> sub) << sub;
        let leaves: Vec<Node> = (first..first + (1u64 << sub))
            .map(|i| fxmss_node(h, sk_seed, i, leaf_height, true, d))
            .collect();
        let (mut path, top) = climb(h, leaves, first, leaf_height, leaf_index, sub);
        if top[0] != self.layer[(leaf_index >> sub) as usize] {
            return None;
        }
        // The upper path, from the cached layer.
        let (upper, top) = climb(
            h,
            self.layer.clone(),
            0,
            FXMSS_HEIGHT - c,
            leaf_index >> sub,
            c,
        );
        if top[0] != self.root {
            return None;
        }
        path.extend(upper);
        Some(path)
    }

    /// Serializes the cache: `"SHTC" ‖ version ‖ tree depth ‖ cache depth ‖ root ‖ nodes`.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_SIZE + self.layer.len() * N);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(self.tree_depth);
        out.push(self.cache_depth);
        out.extend_from_slice(&self.root);
        for node in &self.layer {
            out.extend_from_slice(node);
        }
        out
    }

    /// Parses a serialized cache. Checks the format and that the nodes hash to the stored root;
    /// the caller must still check the root against the key.
    pub fn from_bytes(bytes: &[u8], pk_seed: &[u8; N]) -> Option<Self> {
        if bytes.len() < HEADER_SIZE || &bytes[..4] != MAGIC || bytes[4] != VERSION {
            return None;
        }
        let (tree_depth, cache_depth) = (bytes[5], bytes[6]);
        if cache_depth > tree_depth || tree_depth > 30 {
            return None;
        }
        let count = 1usize << cache_depth;
        if bytes.len() != HEADER_SIZE + count * N {
            return None;
        }
        let root: Node = bytes[7..7 + N].try_into().ok()?;
        let layer: Vec<Node> = bytes[HEADER_SIZE..]
            .chunks_exact(N)
            .map(|c| c.try_into().expect("16 bytes"))
            .collect();
        let h = Hasher::new(pk_seed);
        let mut top = layer.clone();
        let mut height = FXMSS_HEIGHT - cache_depth;
        while top.len() > 1 {
            top = parent_layer(&h, &top, 0, height);
            height += 1;
        }
        if top[0] != root {
            return None;
        }
        Some(TreeCache {
            tree_depth,
            cache_depth,
            root,
            layer,
        })
    }
}

/// Builds the [`TreeCache`] of a balanced tree a few cached nodes at a time, so that a caller
/// without threads can spread key generation over many short turns. The result is the cache
/// [`crate::keygen_with_cache`] returns for the same seed and depths.
#[derive(Clone)]
pub struct CacheBuilder {
    h: Hasher,
    sk_seed: Node,
    tree_depth: u8,
    cache_depth: u8,
    layer: Vec<Node>,
}

impl core::fmt::Debug for CacheBuilder {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CacheBuilder")
            .field("tree_depth", &self.tree_depth)
            .field("cache_depth", &self.cache_depth)
            .field("done", &self.layer.len())
            .finish()
    }
}

impl CacheBuilder {
    /// Starts the cache of the balanced tree of depth `tree_depth` of the key generated from
    /// `seed`, keeping depth `cache_depth`. Nothing is computed yet.
    pub fn new(
        seed: &[u8; crate::SEED_SIZE],
        tree_depth: u8,
        cache_depth: u8,
    ) -> Result<Self, crate::Error> {
        if cache_depth > tree_depth || tree_depth > 30 {
            return Err(crate::Error::InvalidFxmssStructure);
        }
        let sk_seed: Node = seed[0..16].try_into().expect("16 bytes");
        let pk_seed: Node = seed[32..48].try_into().expect("16 bytes");
        Ok(CacheBuilder {
            h: Hasher::new(&pk_seed),
            sk_seed,
            tree_depth,
            cache_depth,
            layer: Vec::with_capacity(1usize << cache_depth),
        })
    }

    /// The number of cached nodes computed so far, and the number in all.
    pub fn progress(&self) -> (usize, usize) {
        (self.layer.len(), 1usize << self.cache_depth)
    }

    /// Whether every cached node has been computed.
    pub fn is_done(&self) -> bool {
        self.layer.len() == 1usize << self.cache_depth
    }

    /// Computes up to `nodes` more cached nodes. Each costs one subtree of
    /// `2**(tree_depth - cache_depth)` leaves. Returns whether the layer is complete.
    pub fn step(&mut self, nodes: usize) -> bool {
        let height = FXMSS_HEIGHT - self.cache_depth;
        let total = 1usize << self.cache_depth;
        let end = total.min(self.layer.len().saturating_add(nodes));
        for i in self.layer.len()..end {
            let node = fxmss_node(
                &self.h,
                &self.sk_seed,
                i as u64,
                height,
                true,
                self.tree_depth,
            );
            self.layer.push(node);
        }
        self.is_done()
    }

    /// The finished cache, once [`Self::step`] has computed every node.
    pub fn finish(self) -> Option<TreeCache> {
        if !self.is_done() {
            return None;
        }
        let mut top = self.layer.clone();
        let mut height = FXMSS_HEIGHT - self.cache_depth;
        while top.len() > 1 {
            top = parent_layer(&self.h, &top, 0, height);
            height += 1;
        }
        Some(TreeCache {
            tree_depth: self.tree_depth,
            cache_depth: self.cache_depth,
            root: top[0],
            layer: self.layer,
        })
    }
}
