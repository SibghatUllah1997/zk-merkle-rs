//! merkle-tree: SHA-256 Merkle tree with inclusion proofs.
//!
//! This crate provides a small, easy-to-read Merkle tree implementation with
//! explicit domain separation and a clear API for building trees and verifying
//! inclusion proofs.
//!
//! Quickstart:
//!
//! ```
//! use merkle_tree::{verify_inclusion, MerkleTree};
//!
//! let leaves = [b"a".as_ref(), b"b", b"c", b"d"];
//! let tree = MerkleTree::from_leaves(leaves);
//! let collected: MerkleTree = ["a", "b", "c", "d"].into_iter().collect();
//! assert_eq!(tree.root(), collected.root());
//!
//! // Publish this: the root together with the number of leaves.
//! let commitment = tree.commitment().expect("not empty");
//!
//! // Create and verify a proof for the leaf at index 2 ("c")
//! let proof = tree.prove_indexed(2).expect("proof");
//! assert!(proof.verify(&commitment));
//!
//! // Or verify using the free function with raw leaf data:
//! assert!(verify_inclusion(b"c", 2, proof.steps(), &commitment));
//!
//! // Naive multiproof: independent paths, no sibling sharing
//! let multi = tree.prove_many([0, 2]).expect("in range");
//! assert!(multi.verify(&commitment));
//!
//! // Compact multiproof: overlapping siblings stored once
//! let compact = tree.prove_compact([0, 2]).expect("in range");
//! assert!(compact.verify(&commitment));
//! ```
//!
//! Design choices:
//! - Leaf hash: H(0x00 || data)
//! - Internal node hash: H(0x01 || left || right)
//! - Odd layers are padded by duplicating the last element (except a single-leaf
//!   tree, whose root is exactly the leaf hash)
//! - [`MerkleTree::commitment`] binds the root to the leaf count, and `verify`
//!   checks against that, so a duplicated last leaf cannot pass as a different
//!   tree; `matches_root` is the weaker check against a bare root
//! - Hash function: sha2::Sha256 (audited crate; no hand-rolled crypto)
//! - Domain tags: [`DomainKind`] names the `0x00`/`0x01`/`0x02` prefixes and
//!   the reserved Poseidon/Rescue values
//! - Multiproofs are a list of independent paths; [`CompactMultiProof`]
//!   stores overlapping siblings once
//! - Poseidon (feature `poseidon`) is circom-compatible BN254 hashing; Rescue
//!   is still a placeholder
//! - Range proofs (feature `zk-range`) prove `0 <= amount < 2^64` with Halo 2
//! - Hashes are stored leaf-to-root in one buffer; see [`MerkleTree::hash_count`]
//!
//! Layout:
//! - [`hashing`] — domain-separated SHA-256, BLAKE3, Poseidon, and hex helpers
//! - [`error`] — length, hex, proof-step, and placeholder-hash errors
//! - [`proof`] — inclusion proofs, naive and compact multiproofs, verification
//! - [`commitment`] — [`TreeCommitment`], the root and leaf count a verifier holds
//! - [`tree`] — [`MerkleTree`], [`MerkleRoot`], and a contiguous hash buffer
//! - [`cache`] — [`ProofIndexCache`] for many proofs from one tree
//! - [`chunk`] — split byte buffers into fixed-size leaves
//! - [`log`] — append-only log with successive Merkle-root checkpoints
//! - [`features`] — which optional crate features this build compiled with
//! - `sum` (feature `merkle_sum`) — Merkle sum tree, inclusion proofs, a naive multi-account bundle (`prove_many`), sorted unique leaves, non-inclusion proofs, a published root bound to its leaf count (`commit_sum_root`), CSV leaves, layer totals, and serde-ready roots
//! - `ordered` (feature `merkle_sum`) — sum tree that also hashes the range of account ids under each node, so an id cannot be proved both listed and missing
//! - `solvency` (feature `merkle_sum`) — compare a published root and total with an independent liabilities snapshot, including whether account ids are strictly sorted
//! - `range` (feature `zk-range`) — 64-bit Halo 2 range-check circuit (`0 <= amount < 2^64`)
//! - `wasm` (feature `wasm`) — wasm-bindgen verifier for plain and sum-tree inclusion proofs
//!   and non-inclusion proofs (optional `verifyRangeProof` when `zk-range` is also enabled)

#![cfg_attr(not(feature = "std"), no_std)]

// When building without the `std` feature, child modules pull Vec/String from `alloc`.
#[cfg(not(feature = "std"))]
extern crate alloc;

/// Command-line demo: build a tree, print the root, prove and verify inclusion.
///
/// Available when the `std` feature is enabled (the crate default).
#[cfg(feature = "std")]
pub mod cli;

/// Cached parent/sibling positions for repeated proof generation.
pub mod cache;
/// Split byte buffers into fixed-size Merkle-tree leaves.
pub mod chunk;
/// A root bound to its leaf count, the value proofs are verified against.
pub mod commitment;
/// Recoverable conversion and parse errors.
pub mod error;
/// Compile-time crate feature flags for this build.
pub mod features;
/// Domain-separated hashing, domain tags, hex helpers, and hash placeholders.
pub mod hashing;
/// Append-only log with successive Merkle-root checkpoints.
pub mod log;
/// Merkle sum tree whose hashes show that the account ids are in order.
#[cfg(feature = "merkle_sum")]
pub mod ordered;
#[cfg(feature = "merkle_sum")]
mod ordered_text;
/// Inclusion proofs, compact L/R step encoding, and multi-leaf proofs.
pub mod proof;
/// 64-bit Halo 2 range-check circuit for proof-of-reserves amounts.
#[cfg(feature = "zk-range")]
pub mod range;
/// Merkle sum tree, inclusion proofs, and CSV helpers for proof of reserves.
#[cfg(feature = "merkle_sum")]
pub mod solvency;
#[cfg(feature = "merkle_sum")]
pub mod sum;
/// Merkle tree construction, typed roots, and leaf metadata.
pub mod tree;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use cache::ProofIndexCache;
#[cfg(feature = "std")]
pub use chunk::chunk_reader;
pub use chunk::{chunk_bytes, chunk_bytes_owned, chunk_count, ChunkSizeError, Chunks};
pub use commitment::{ParseCommitmentError, TreeCommitment};
pub use error::{
    try_array32, HashError, HashNotImplemented, HexError, LengthError, NonCanonicalHash,
    ParseStepsError, UnknownAlgorithm,
};
#[cfg(feature = "blake3")]
pub use hashing::{blake3_hash_leaf, blake3_hash_nodes};
pub use hashing::{
    commit_root, from_hex, hash_leaf, hash_leaf_with, hash_nodes, hash_nodes_with, to_hex,
    to_hex32, try_from_hex32, DomainKind, HashAlgorithm, LEAF_PREFIX, NODE_PREFIX,
    POSEIDON_LEAF_PREFIX, POSEIDON_NODE_PREFIX, RESCUE_LEAF_PREFIX, RESCUE_NODE_PREFIX,
    ROOT_COMMIT_PREFIX,
};
#[cfg(feature = "poseidon")]
pub use hashing::{poseidon_hash_leaf, poseidon_hash_nodes};
#[cfg(feature = "rescue")]
pub use hashing::{rescue_hash_leaf, rescue_hash_nodes};
pub use log::{LogCheckpoint, MerkleLog};
#[cfg(feature = "merkle_sum")]
pub use ordered::{
    hash_ordered_nodes, OrderedAbsenceProof, OrderedCommitment, OrderedGap, OrderedInclusionProof,
    OrderedNode, OrderedProof, OrderedProofError, OrderedProofStep, OrderedSumTree,
};
pub use proof::{
    parse_proof_steps, proof_depth, verify_inclusion, verify_inclusion_compact,
    verify_inclusion_compact_with, verify_inclusion_many, verify_inclusion_many_with,
    verify_inclusion_with, CompactMultiProof, InclusionProof, IndexedInclusionProof, MultiProof,
    ProofStep, SiblingSide,
};
#[cfg(feature = "zk-range")]
pub use range::{
    amount_in_range, generate_range_proof, verify_range_proof, RangeCheckCircuit, RangeProof,
    RangeProofError, RANGE_BITS, RANGE_K, RANGE_MAX,
};
#[cfg(feature = "merkle_sum")]
pub use solvency::{compare_liabilities, SolvencyError, SolvencyReport, TotalStatus};
#[cfg(feature = "merkle_sum")]
pub use sum::{
    commit_sum_root, diff_sum_leaves, parse_sum_absent_multi_text, parse_sum_absent_text,
    parse_sum_compact_absent_text, parse_sum_compact_text, parse_sum_csv, parse_sum_multi_text,
    parse_sum_proof_text, sum_absent_multi_to_text, sum_absent_to_text, sum_compact_absent_to_text,
    sum_compact_to_text, sum_diff_churn, sum_diff_directions, sum_diff_flows,
    sum_diff_largest_churn, sum_diff_largest_flows, sum_diff_summary, sum_diff_to_text,
    sum_multi_to_text, sum_proof_to_text, AbsenceError, AccountId, MerkleSumTree,
    SumAbsenceNeighbor, SumAbsenceProof, SumAbsentMultiProof, SumAmountChange, SumBuildError,
    SumChangeDirection, SumCommitment, SumCompactAbsentProof, SumCompactMultiProof, SumCsvError,
    SumDiff, SumDiffError, SumDiffLimits, SumDiffViolation, SumInclusionProof, SumLeaf,
    SumMultiItem, SumMultiProof, SumNetChange, SumNode, SumOverflow, SumProofError, SumProofStep,
    SumProofTextError, UnknownSumDiffLimit,
};
pub use tree::{LeafInfo, MerkleRoot, MerkleTree};
