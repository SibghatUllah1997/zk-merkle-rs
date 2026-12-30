//! The value a verifier should hold: a root together with its leaf count.
//!
//! A bare root says less than it seems to. Odd layers repeat their last hash,
//! so `[a, b, c]` and `[a, b, c, c]` share one root, and a path that rebuilds
//! that root does not say which leaf it started from. [`TreeCommitment`] fixes
//! the leaf count, which fixes the shape of the tree, and with it the index and
//! the length of every valid path.

#[cfg(not(feature = "std"))]
use alloc::string::String;

use crate::error::HexError;
use crate::hashing::{commit_root, to_hex32, try_from_hex32};

/// A published Merkle root bound to the number of leaves under it.
///
/// Get one from [`MerkleTree::commitment`](crate::MerkleTree::commitment) and
/// pass it to the `verify` method of any proof. It prints as
/// `<leaf_count>:<64 hex digits>` and parses back with `str::parse`.
///
/// ```
/// use merkle_tree::{MerkleTree, TreeCommitment};
///
/// let tree = MerkleTree::from_leaves(["a", "b", "c"]);
/// let published = tree.commitment().expect("not empty").to_string();
///
/// // On the verifier's side.
/// let commitment: TreeCommitment = published.parse()?;
/// assert_eq!(commitment.leaf_count, 3);
/// assert!(tree.prove_indexed(2).expect("in range").verify(&commitment));
/// # Ok::<(), merkle_tree::ParseCommitmentError>(())
/// ```
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreeCommitment {
    /// `commit_root(root, leaf_count)`, not the bare root.
    pub digest: [u8; 32],
    /// Number of leaves the tree was built from.
    pub leaf_count: u64,
}

impl TreeCommitment {
    /// Commit to a bare root that is known to cover `leaf_count` leaves.
    pub fn from_root(root: &[u8; 32], leaf_count: u64) -> Self {
        Self {
            digest: commit_root(root, leaf_count),
            leaf_count,
        }
    }

    /// `true` when `root` is the bare root behind this commitment.
    pub fn opens_to(&self, root: &[u8; 32]) -> bool {
        commit_root(root, self.leaf_count) == self.digest
    }

    /// Leaf count as a `usize`, or `None` when this target cannot index that
    /// many leaves. Casting instead would check a 32-bit verifier against a
    /// smaller tree than the one that was published.
    pub(crate) fn leaves(&self) -> Option<usize> {
        usize::try_from(self.leaf_count).ok()
    }
}

impl core::fmt::Display for TreeCommitment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}:{}", self.leaf_count, to_hex32(&self.digest))
    }
}

impl core::str::FromStr for TreeCommitment {
    type Err = ParseCommitmentError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let (leaf_count, digest) = parse_counted_digest(input)?;
        Ok(Self { digest, leaf_count })
    }
}

/// Read `<leaf_count>:<64 hex digits>`, the text form of every commitment.
pub(crate) fn parse_counted_digest(input: &str) -> Result<(u64, [u8; 32]), ParseCommitmentError> {
    let (count, digest) = input
        .trim()
        .split_once(':')
        .ok_or(ParseCommitmentError::MissingColon)?;
    // u64::from_str also takes a leading `+`; one commitment, one spelling.
    if count.is_empty() || !count.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ParseCommitmentError::BadLeafCount(String::from(count)));
    }
    let leaf_count = count
        .parse()
        .map_err(|_| ParseCommitmentError::BadLeafCount(String::from(count)))?;
    Ok((leaf_count, try_from_hex32(digest)?))
}

/// Why a string is not a `<leaf_count>:<hex>` commitment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseCommitmentError {
    /// No `:` between the leaf count and the digest.
    MissingColon,
    /// The part before the colon is not a decimal `u64`.
    BadLeafCount(String),
    /// The part after the colon is not 32 bytes of hex.
    Digest(HexError),
}

impl core::fmt::Display for ParseCommitmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::MissingColon => write!(f, "commitment must look like <leaf_count>:<hex>"),
            Self::BadLeafCount(found) => write!(f, "invalid leaf count {found:?}"),
            Self::Digest(err) => write!(f, "commitment digest: {err}"),
        }
    }
}

impl From<HexError> for ParseCommitmentError {
    fn from(err: HexError) -> Self {
        Self::Digest(err)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for ParseCommitmentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Digest(err) => Some(err),
            Self::MissingColon | Self::BadLeafCount(_) => None,
        }
    }
}
