//! Merkle sum tree whose hashes show that the account ids are in order.
//!
//! An absence proof from [`crate::sum::MerkleSumTree`] shows
//! two neighbouring leaves with the missing id between them. That is only
//! worth something if the rest of the leaves are sorted, and nothing in the
//! root says so. A publisher can put an account in the wrong place, count it
//! in the total, and still hand its owner a valid absence proof.
//!
//! Here every node also carries the smallest and largest account id below it,
//! and a parent is only valid when everything on its left is smaller than
//! everything on its right. Those ranges are hashed, so a verifier checks the
//! order along whatever path it is given:
//!
//! - Leaf: `SHA-256(0x33 || account_id || amount_be128)`
//! - Node: `SHA-256(0x34 || L || R)`, where a child is
//!   `hash || sum_be128 || first_id || last_id`
//! - Published root: `SHA-256(0x35 || leaf_count_be64 || root node)`
//!
//! # What this rules out
//!
//! For one published commitment, an id cannot have both a valid inclusion
//! proof and a valid absence proof, and it cannot have inclusion proofs at two
//! positions. This holds for a dishonest publisher too, who may hash any
//! ranges they like. Take a valid path from the root down to a leaf `x`. At
//! each parent the two ranges must not overlap and neither may be inverted, so
//! `x` lies inside the range of every node on its path. An absence proof opens
//! one parent where `x` falls between the two ranges, or the root with `x`
//! outside it. The hashes fix what both proofs saw at the node where they
//! meet, so `x` would have to be inside and outside the same range.
//!
//! It does not make a publisher list everyone. An account that was left out,
//! or that sits where its path breaks the order, has no inclusion proof. Its
//! owner finds out by asking for one.
//!
//! ```
//! use merkle_tree::ordered::OrderedSumTree;
//! use merkle_tree::sum::SumLeaf;
//!
//! let leaves = [
//!     SumLeaf::new([1u8; 32], 40),
//!     SumLeaf::new([3u8; 32], 8),
//!     SumLeaf::new([5u8; 32], 2),
//! ];
//! let tree = OrderedSumTree::from_sorted_leaves(leaves)?;
//! let commitment = tree.commitment().expect("not empty");
//!
//! let present = tree.prove_account(&[3u8; 32]).expect("listed");
//! assert!(present.verify(&leaves[1], &commitment).is_ok());
//!
//! let missing = tree.prove_absent(&[4u8; 32]).expect("not listed");
//! assert!(missing.verify(&commitment).is_ok());
//! # Ok::<(), merkle_tree::sum::SumBuildError>(())
//! ```

#[cfg(not(feature = "std"))]
use alloc::vec::Vec;

use sha2::{Digest, Sha256};

use crate::commitment::{parse_counted_digest, ParseCommitmentError};
use crate::hashing::to_hex32;
use crate::proof::SiblingSide;
use crate::sum::{
    expected_sides, first_sorted_error, AccountId, SumBuildError, SumLeaf, SumOverflow,
};

pub use crate::ordered_text::OrderedProof;

/// Domain tag for a leaf hash (`0x33`).
pub const ORDERED_LEAF_PREFIX: u8 = 0x33;

/// Domain tag for a parent hash (`0x34`).
pub const ORDERED_NODE_PREFIX: u8 = 0x34;

/// Domain tag for a published root bound to its leaf count (`0x35`).
pub const ORDERED_ROOT_COMMIT_PREFIX: u8 = 0x35;

/// A node: a hash, the total below it, and the range of account ids below it.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrderedNode {
    /// Domain-separated hash of the subtree.
    pub hash: [u8; 32],
    /// Sum of all leaf amounts in the subtree.
    pub sum: u128,
    /// Smallest account id in the subtree.
    pub first: AccountId,
    /// Largest account id in the subtree.
    pub last: AccountId,
}

impl OrderedNode {
    /// The node a single account contributes. Its range is its own id.
    pub fn from_leaf(leaf: &SumLeaf) -> Self {
        let mut hasher = Sha256::new();
        hasher.update([ORDERED_LEAF_PREFIX]);
        hasher.update(leaf.account_id);
        hasher.update(leaf.amount.to_be_bytes());
        Self {
            hash: hasher.finalize().into(),
            sum: leaf.amount,
            first: leaf.account_id,
            last: leaf.account_id,
        }
    }

    /// Combine two children, checking the order and the total.
    ///
    /// Everything under `left` must be smaller than everything under `right`.
    /// A child whose own range is inverted is refused as well: without that a
    /// publisher could hide an id behind a range that contains nothing.
    pub fn parent(left: &Self, right: &Self) -> Result<Self, OrderedProofError> {
        if left.first > left.last || right.first > right.last || left.last >= right.first {
            return Err(OrderedProofError::OutOfOrder);
        }
        Self::join(left, right).map_err(OrderedProofError::Overflow)
    }

    /// Parent of two children that are already known to be in order.
    fn join(left: &Self, right: &Self) -> Result<Self, SumOverflow> {
        let sum = left.sum.checked_add(right.sum).ok_or(SumOverflow {
            left: left.sum,
            right: right.sum,
        })?;
        Ok(Self {
            hash: hash_ordered_nodes(left, right),
            sum,
            first: left.first,
            last: right.last,
        })
    }

    fn absorb(&self, hasher: &mut Sha256) {
        hasher.update(self.hash);
        hasher.update(self.sum.to_be_bytes());
        hasher.update(self.first);
        hasher.update(self.last);
    }
}

/// Parent hash: `SHA-256(0x34 || left node || right node)`.
///
/// This only hashes. Use [`OrderedNode::parent`] to check the order and the
/// total as well.
pub fn hash_ordered_nodes(left: &OrderedNode, right: &OrderedNode) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([ORDERED_NODE_PREFIX]);
    left.absorb(&mut hasher);
    right.absorb(&mut hasher);
    hasher.finalize().into()
}

/// The value to publish: the root node bound to its leaf count.
///
/// It prints as `<leaf_count>:<64 hex digits>` and parses back with
/// `str::parse`. The digest uses its own tag, so a
/// [`SumCommitment`](crate::sum::SumCommitment) read as one of these does not
/// verify anything.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct OrderedCommitment {
    /// `SHA-256(0x35 || leaf_count_be64 || root node)`.
    pub digest: [u8; 32],
    /// Number of leaves the tree was built from.
    pub leaf_count: u64,
}

impl OrderedCommitment {
    /// Commit to a root node that is known to cover `leaf_count` leaves.
    pub fn from_root(root: &OrderedNode, leaf_count: u64) -> Self {
        let mut hasher = Sha256::new();
        hasher.update([ORDERED_ROOT_COMMIT_PREFIX]);
        hasher.update(leaf_count.to_be_bytes());
        root.absorb(&mut hasher);
        Self {
            digest: hasher.finalize().into(),
            leaf_count,
        }
    }

    /// `true` when `root` is the node behind this commitment.
    pub fn opens_to(&self, root: &OrderedNode) -> bool {
        Self::from_root(root, self.leaf_count) == *self
    }
}

impl core::fmt::Display for OrderedCommitment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}:{}", self.leaf_count, to_hex32(&self.digest))
    }
}

impl core::str::FromStr for OrderedCommitment {
    type Err = ParseCommitmentError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (leaf_count, digest) = parse_counted_digest(input)?;
        Ok(Self { digest, leaf_count })
    }
}

/// Why a proof against an [`OrderedCommitment`] was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedProofError {
    /// The proof was made for a different number of leaves.
    CountMismatch {
        /// Leaf count carried in the proof.
        claimed: usize,
        /// Leaf count that was published.
        expected: u64,
    },
    /// `leaf_index` is not below `leaf_count`.
    IndexOutOfRange {
        /// Claimed leaf index.
        index: usize,
        /// Claimed leaf count.
        leaf_count: usize,
    },
    /// The proof has a different number of steps than the tree shape needs.
    PathLength {
        /// Steps needed for this index and leaf count.
        expected: usize,
        /// Steps in the proof.
        actual: usize,
    },
    /// A step's side does not match the leaf's position.
    WrongSide {
        /// Step number, counted from the leaf.
        step: usize,
    },
    /// Two children on the path are not in account order.
    OutOfOrder,
    /// Two sums on the path overflow `u128`.
    Overflow(SumOverflow),
    /// The queried id is not outside the ranges the absence proof opens.
    NotAbsent,
    /// The rebuilt root is not the published one.
    CommitmentMismatch,
    /// The proof is about an account other than the one that was asked for.
    WrongAccount,
}

impl core::fmt::Display for OrderedProofError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::CountMismatch { claimed, expected } => write!(
                f,
                "proof is for {claimed} leaves, published count is {expected}"
            ),
            Self::IndexOutOfRange { index, leaf_count } => {
                write!(f, "leaf index {index} out of range for {leaf_count} leaves")
            }
            Self::PathLength { expected, actual } => {
                write!(f, "proof has {actual} steps, expected {expected}")
            }
            Self::WrongSide { step } => write!(f, "step {step} has the wrong side"),
            Self::OutOfOrder => write!(f, "account ids on the path are not in order"),
            Self::Overflow(err) => write!(f, "{err}"),
            Self::NotAbsent => write!(f, "the account id is not in the gap this proof opens"),
            Self::CommitmentMismatch => write!(f, "rebuilt root does not match the commitment"),
            Self::WrongAccount => write!(f, "the proof is about another account"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for OrderedProofError {}

/// One step of a path: the sibling and the side it sits on.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrderedProofStep {
    /// Sibling node, with its total and its range.
    pub sibling: OrderedNode,
    /// Side of the sibling relative to the running node.
    pub side: SiblingSide,
}

impl OrderedProofStep {
    fn climb(&self, node: &OrderedNode) -> Result<OrderedNode, OrderedProofError> {
        match self.side {
            SiblingSide::Left => OrderedNode::parent(&self.sibling, node),
            SiblingSide::Right => OrderedNode::parent(node, &self.sibling),
        }
    }
}

/// Proof that one account is listed and counts toward the total.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedInclusionProof {
    /// Position of the leaf in the tree.
    pub leaf_index: usize,
    /// Number of leaves in the tree the proof was made for.
    pub leaf_count: usize,
    /// Siblings from the leaf layer up to just below the root.
    pub steps: Vec<OrderedProofStep>,
}

impl OrderedInclusionProof {
    /// Check `leaf` against a published [`OrderedCommitment`].
    ///
    /// The leaf count, the index, every side, the account order and the total
    /// are all checked on the way up.
    pub fn verify(
        &self,
        leaf: &SumLeaf,
        commitment: &OrderedCommitment,
    ) -> Result<(), OrderedProofError> {
        self.open(leaf, commitment).map(|_| ())
    }

    /// Like [`Self::verify`], returning the root node that the proof rebuilt.
    ///
    /// It is the published one, so its `sum` is the total that this leaf's
    /// amount counts toward.
    pub fn open(
        &self,
        leaf: &SumLeaf,
        commitment: &OrderedCommitment,
    ) -> Result<OrderedNode, OrderedProofError> {
        if self.leaf_count as u64 != commitment.leaf_count {
            return Err(OrderedProofError::CountMismatch {
                claimed: self.leaf_count,
                expected: commitment.leaf_count,
            });
        }
        if self.leaf_index >= self.leaf_count {
            return Err(OrderedProofError::IndexOutOfRange {
                index: self.leaf_index,
                leaf_count: self.leaf_count,
            });
        }
        let sides = expected_sides(self.leaf_index, self.leaf_count);
        if sides.len() != self.steps.len() {
            return Err(OrderedProofError::PathLength {
                expected: sides.len(),
                actual: self.steps.len(),
            });
        }

        let mut node = OrderedNode::from_leaf(leaf);
        for (i, (step, side)) in self.steps.iter().zip(sides).enumerate() {
            if step.side != side {
                return Err(OrderedProofError::WrongSide { step: i });
            }
            node = step.climb(&node)?;
        }
        if !commitment.opens_to(&node) {
            return Err(OrderedProofError::CommitmentMismatch);
        }
        Ok(node)
    }
}

/// Where in the tree a missing account id falls.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedGap {
    /// Below the smallest or above the largest id in the whole tree.
    Outside {
        /// The root node, whose range does not reach the id.
        root: OrderedNode,
    },
    /// Between two sibling subtrees.
    Between {
        /// Subtree whose largest id is below the missing one.
        left: OrderedNode,
        /// Subtree whose smallest id is above the missing one.
        right: OrderedNode,
        /// Path from the parent of `left` and `right` up to the root.
        steps: Vec<OrderedProofStep>,
    },
}

/// Proof that an account id is not listed.
///
/// It opens the one parent whose two ranges leave the id out, so it is a
/// single path and never longer than an inclusion proof. An id outside the
/// whole tree only needs the root node.
///
/// It gives away the ids on both sides of the gap and the totals of the
/// subtrees it opens. When the gap is between two paired leaves, those totals
/// are the two balances.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedAbsenceProof {
    /// Account id claimed to be missing.
    pub query: AccountId,
    /// The part of the tree that leaves it out.
    pub gap: OrderedGap,
}

impl OrderedAbsenceProof {
    /// Check that `query` is missing from the tree behind `commitment`.
    ///
    /// Compare `query` with your own account id as well. A proof for someone
    /// else's id verifies too.
    pub fn verify(&self, commitment: &OrderedCommitment) -> Result<(), OrderedProofError> {
        self.open(commitment).map(|_| ())
    }

    /// Like [`Self::verify`], returning the root node that the proof rebuilt.
    pub fn open(&self, commitment: &OrderedCommitment) -> Result<OrderedNode, OrderedProofError> {
        let root = match &self.gap {
            OrderedGap::Outside { root } => {
                if root.first > root.last {
                    return Err(OrderedProofError::OutOfOrder);
                }
                if root.first <= self.query && self.query <= root.last {
                    return Err(OrderedProofError::NotAbsent);
                }
                *root
            }
            OrderedGap::Between { left, right, steps } => {
                if self.query <= left.last || right.first <= self.query {
                    return Err(OrderedProofError::NotAbsent);
                }
                let mut node = OrderedNode::parent(left, right)?;
                for step in steps {
                    node = step.climb(&node)?;
                }
                node
            }
        };
        if !commitment.opens_to(&root) {
            return Err(OrderedProofError::CommitmentMismatch);
        }
        Ok(root)
    }
}

/// Merkle sum tree over strictly increasing account ids.
///
/// The layout is the same as [`MerkleSumTree`](crate::sum::MerkleSumTree):
/// the last node of an odd layer moves up unchanged, so no amount is counted
/// twice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedSumTree {
    leaves: Vec<SumLeaf>,
    /// Layer 0 is the leaf nodes; the last layer holds the root.
    layers: Vec<Vec<OrderedNode>>,
}

impl OrderedSumTree {
    /// Build a tree from leaves whose ids are already strictly increasing.
    ///
    /// The leaves are not sorted for you, because that would move accounts to
    /// other indices than the ones in your export. A repeated or out-of-order
    /// id is an error.
    pub fn from_sorted_leaves<I>(leaves: I) -> Result<Self, SumBuildError>
    where
        I: IntoIterator<Item = SumLeaf>,
    {
        let leaves: Vec<SumLeaf> = leaves.into_iter().collect();
        if let Some(err) = first_sorted_error(&leaves) {
            return Err(err);
        }
        let mut layers = Vec::new();
        let mut layer: Vec<OrderedNode> = leaves.iter().map(OrderedNode::from_leaf).collect();
        while layer.len() > 1 {
            let mut next = Vec::with_capacity(layer.len().div_ceil(2));
            for pair in layer.chunks(2) {
                next.push(match pair {
                    [left, right] => OrderedNode::join(left, right)?,
                    _ => pair[0],
                });
            }
            layers.push(core::mem::replace(&mut layer, next));
        }
        if !layer.is_empty() {
            layers.push(layer);
        }
        Ok(Self { leaves, layers })
    }

    /// Leaves in account order.
    pub fn leaves(&self) -> &[SumLeaf] {
        &self.leaves
    }

    /// Number of leaves.
    pub fn len(&self) -> usize {
        self.leaves.len()
    }

    /// True when there are no leaves.
    pub fn is_empty(&self) -> bool {
        self.leaves.is_empty()
    }

    /// Root node with the total and the full id range, or `None` when empty.
    pub fn root_node(&self) -> Option<OrderedNode> {
        self.layers.last().and_then(|layer| layer.first()).copied()
    }

    /// The value to publish, or `None` when the tree is empty.
    pub fn commitment(&self) -> Option<OrderedCommitment> {
        self.root_node()
            .map(|root| OrderedCommitment::from_root(&root, self.len() as u64))
    }

    /// Index of `account_id`, or the index where it would go.
    fn search(&self, account_id: &AccountId) -> Result<usize, usize> {
        self.leaves
            .binary_search_by(|leaf| leaf.account_id.cmp(account_id))
    }

    /// Siblings from node `index` of layer `level` up to the root.
    fn steps_from(&self, level: usize, mut index: usize) -> Vec<OrderedProofStep> {
        let mut steps = Vec::new();
        for layer in &self.layers[level..self.layers.len() - 1] {
            // A promoted last node has no sibling on this layer.
            if let Some(sibling) = layer.get(index ^ 1) {
                steps.push(OrderedProofStep {
                    sibling: *sibling,
                    side: if index % 2 == 1 {
                        SiblingSide::Left
                    } else {
                        SiblingSide::Right
                    },
                });
            }
            index /= 2;
        }
        steps
    }

    /// Inclusion proof for the leaf at `index`, or `None` if out of range.
    pub fn prove(&self, index: usize) -> Option<OrderedInclusionProof> {
        if index >= self.leaves.len() {
            return None;
        }
        Some(OrderedInclusionProof {
            leaf_index: index,
            leaf_count: self.leaves.len(),
            steps: self.steps_from(0, index),
        })
    }

    /// Inclusion proof for `account_id`, or `None` if it is not listed.
    pub fn prove_account(&self, account_id: &AccountId) -> Option<OrderedInclusionProof> {
        self.search(account_id)
            .ok()
            .and_then(|index| self.prove(index))
    }

    /// Whichever proof fits `account_id`, or `None` when the tree is empty.
    pub fn answer(&self, account_id: &AccountId) -> Option<OrderedProof> {
        if let Ok(index) = self.search(account_id) {
            return Some(OrderedProof::Listed {
                leaf: self.leaves[index],
                proof: self.prove(index)?,
            });
        }
        self.prove_absent(account_id).map(OrderedProof::Missing)
    }

    /// Absence proof for `account_id`, or `None` if it is listed or the tree
    /// is empty.
    pub fn prove_absent(&self, account_id: &AccountId) -> Option<OrderedAbsenceProof> {
        let root = self.root_node()?;
        let insert_at = self.search(account_id).err()?;
        let gap = if insert_at == 0 || insert_at == self.leaves.len() {
            OrderedGap::Outside { root }
        } else {
            // Climb from the two leaves around the gap until they are siblings.
            let (mut level, mut left, mut right) = (0, insert_at - 1, insert_at);
            while left / 2 != right / 2 {
                level += 1;
                left /= 2;
                right /= 2;
            }
            OrderedGap::Between {
                left: self.layers[level][left],
                right: self.layers[level][right],
                steps: self.steps_from(level + 1, left / 2),
            }
        };
        Some(OrderedAbsenceProof {
            query: *account_id,
            gap,
        })
    }
}
