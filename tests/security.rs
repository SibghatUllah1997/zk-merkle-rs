//! Attacks the hashing and proof rules are meant to stop, written as tests.

use merkle_tree::{
    commit_root, hash_leaf, hash_nodes, proof_depth, CompactMultiProof, InclusionProof,
    IndexedInclusionProof, MerkleTree, ProofStep, SiblingSide, TreeCommitment,
};
use sha2::{Digest, Sha256};

fn leaves(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("leaf-{i}")).collect()
}

fn tree_of(items: &[String]) -> MerkleTree {
    MerkleTree::from_leaves(items.iter().map(|s| s.as_bytes()))
}

/// Plain SHA-256 with no domain prefix, used only to show the attack the
/// prefixes block.
fn raw(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[test]
fn unprefixed_tree_admits_a_second_preimage_that_ours_rejects() {
    // Unprefixed tree over four leaves: root = H(H(H0 || H1) || H(H2 || H3)).
    let items = leaves(4);
    let h: Vec<[u8; 32]> = items.iter().map(|s| raw(s.as_bytes())).collect();
    let pair = |l: &[u8; 32], r: &[u8; 32]| {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(l);
        buf[32..].copy_from_slice(r);
        buf
    };
    let n01 = raw(&pair(&h[0], &h[1]));
    let n23 = raw(&pair(&h[2], &h[3]));
    let raw_root = raw(&pair(&n01, &n23));
    // Forgery: claim the 64 bytes H0 || H1 are a leaf one level up.
    let forged_leaf = pair(&h[0], &h[1]);
    assert_eq!(raw(&pair(&raw(&forged_leaf), &n23)), raw_root);

    // The same trick against this crate: hash the two real leaf hashes as
    // leaf data and use the real sibling from level 1.
    let tree = tree_of(&items);
    let root = tree.root().expect("root");
    let level0 = tree.layer_hashes(0).expect("leaves");
    let level1 = tree.layer_hashes(1).expect("level 1");
    let forged = pair(&level0[0], &level0[1]);
    let steps = [ProofStep {
        sibling: level1[1],
        side: SiblingSide::Right,
    }];
    assert!(!InclusionProof::from_leaf(&forged, steps.to_vec()).matches_root(root));
    // Only the honest parent hash rebuilds the root.
    assert_eq!(hash_nodes(&level1[0], &level1[1]), root);
    assert_ne!(hash_leaf(&forged), level1[0]);
}

#[test]
fn duplicate_last_padding_is_ambiguous_until_the_count_is_committed() {
    let three = leaves(3);
    let mut four = three.clone();
    four.push(three[2].clone());
    let t3 = tree_of(&three);
    let t4 = tree_of(&four);
    assert_eq!(t3.root(), t4.root(), "padding makes these roots equal");
    assert_ne!(t3.commitment(), t4.commitment());

    // The padded copy proves at index 3 against the plain root...
    let ghost = t4.prove_indexed(3).expect("proof");
    assert!(ghost.proof.matches_root(t3.root().expect("root")));
    // ...but not against the 3-leaf commitment.
    let c3 = t3.commitment().expect("root");
    assert!(!ghost.verify(&c3));
    assert!(ghost.verify(&t4.commitment().expect("root")));
}

#[test]
fn committed_verification_accepts_every_honest_proof() {
    for n in 1..=33 {
        let items = leaves(n);
        let tree = tree_of(&items);
        let commitment = tree.commitment().expect("root");
        let root = tree.root().expect("root");
        assert_eq!(commitment.digest, commit_root(&root, n as u64));
        // A right digest with a wrong leaf count is a different claim.
        let miscounted = TreeCommitment {
            leaf_count: n as u64 + 1,
            ..commitment
        };
        for i in 0..n {
            let proof = tree.prove_indexed(i).expect("proof");
            assert_eq!(proof.steps().len(), proof_depth(n), "n={n} i={i}");
            assert!(proof.verify(&commitment), "n={n} i={i}");
            assert!(!proof.verify(&miscounted), "n={n} i={i}");
        }
    }
}

#[test]
fn committed_verification_binds_the_claimed_index() {
    let tree = tree_of(&leaves(8));
    let commitment = tree.commitment().expect("root");
    let honest = tree.prove_indexed(5).expect("proof");

    let mut moved = honest.clone();
    moved.index = 4;
    assert!(!moved.verify(&commitment));

    let out_of_range = IndexedInclusionProof {
        index: 8,
        proof: honest.proof.clone(),
    };
    assert!(!out_of_range.verify(&commitment));

    let mut flipped = honest.clone();
    flipped.proof.steps[0].side = SiblingSide::Right;
    assert!(!flipped.verify(&commitment));
}

#[test]
fn committed_verification_rejects_wrong_length_paths() {
    let tree = tree_of(&leaves(4));
    let commitment = tree.commitment().expect("root");
    let honest = tree.prove_indexed(0).expect("proof");

    let mut short = honest.clone();
    short.proof.steps.pop();
    assert!(!short.verify(&commitment));

    let mut long = honest.clone();
    long.proof.steps.push(ProofStep {
        sibling: [0u8; 32],
        side: SiblingSide::Right,
    });
    assert!(!long.verify(&commitment));

    // A single-leaf tree takes zero steps, and its root is the leaf hash.
    let one = tree_of(&leaves(1));
    let p = one.prove_indexed(0).expect("proof");
    assert!(p.steps().is_empty());
    assert!(p.verify(&one.commitment().expect("root")));
}

#[test]
fn a_bundle_cannot_smuggle_in_the_repeated_leaf() {
    // Both bundles say "c is at index 2 and at index 3" of a three-leaf tree.
    let three = MerkleTree::from_leaves(["a", "b", "c"]);
    let four = MerkleTree::from_leaves(["a", "b", "c", "c"]);
    let root = three.root().expect("root");
    let commitment = three.commitment().expect("root");

    let naive = four.prove_many([2, 3]).expect("in range");
    assert!(naive.matches_root(root));
    assert!(!naive.verify(&commitment));

    let mut compact = four.prove_compact([2, 3]).expect("in range");
    assert!(compact.matches_root(root));
    assert!(!compact.verify(&commitment));
    // Owning up to three leaves puts index 3 out of range.
    compact.leaf_count = 3;
    assert!(!compact.verify(&commitment));
}

#[test]
fn a_compact_proof_cannot_pick_its_own_leaf_count() {
    let tree = tree_of(&leaves(4));
    let commitment = tree.commitment().expect("root");
    let level1 = tree.layer_hashes(1).expect("level 1");
    // Pretend the two inner nodes are the leaves of a two-leaf tree.
    let forged = CompactMultiProof {
        leaf_count: 2,
        indices: vec![0, 1],
        leaves: level1.to_vec(),
        siblings: Vec::new(),
    };
    assert!(forged.matches_root(tree.root().expect("root")));
    assert!(!forged.verify(&commitment));
}

#[test]
fn a_compact_proof_claiming_usize_max_leaves_is_only_wrong() {
    // Rounding this width up to pairs used to overflow: a panic in debug
    // builds, and in release a width of zero that ended the walk after one
    // layer.
    let (left, right) = (hash_leaf(b"a"), hash_leaf(b"b"));
    let proof = CompactMultiProof {
        leaf_count: usize::MAX,
        indices: vec![0],
        leaves: vec![left],
        siblings: vec![right],
    };
    let root = hash_nodes(&left, &right);
    assert!(!proof.matches_root(root));
    assert!(!proof.verify(&TreeCommitment::from_root(&root, u64::MAX)));
    assert_eq!(MerkleTree::parent_count(usize::MAX), usize::MAX / 2 + 1);
}

#[test]
fn a_proof_of_nothing_does_not_verify() {
    let tree = tree_of(&leaves(3));
    let (root, commitment) = (tree.root().expect("root"), tree.commitment().expect("root"));
    let naive = tree.prove_many([]).expect("empty");
    let compact = tree.prove_compact([]).expect("empty");
    assert!(naive.matches_root(root) && compact.matches_root(root));
    assert!(!naive.verify(&commitment));
    assert!(!compact.verify(&commitment));

    // Leaves without indices are not an empty claim, they are a broken proof.
    let mut stray = compact;
    stray.leaves.push([7u8; 32]);
    assert!(!stray.matches_root(root));
}

#[test]
fn proof_depth_edges() {
    assert_eq!(proof_depth(0), 0);
    assert_eq!(proof_depth(1), 0);
    assert_eq!(proof_depth(2), 1);
    assert_eq!(proof_depth(3), 2);
    assert_eq!(proof_depth(1024), 10);
    assert_eq!(proof_depth(1025), 11);
    assert_eq!(proof_depth(usize::MAX), usize::BITS as usize);
}

#[cfg(feature = "blake3")]
#[test]
fn committed_verification_with_blake3() {
    use merkle_tree::HashAlgorithm;
    let tree =
        MerkleTree::try_from_leaves_with(HashAlgorithm::Blake3, leaves(5).iter()).expect("blake3");
    let commitment = tree.commitment().expect("root");
    let proof = tree.prove_indexed(4).expect("proof");
    assert!(proof
        .verify_with(HashAlgorithm::Blake3, &commitment)
        .expect("blake3"));
    assert!(!proof.verify(&commitment));
}

#[cfg(feature = "poseidon")]
#[test]
fn committed_verification_with_poseidon() {
    use merkle_tree::HashAlgorithm;
    let tree = MerkleTree::try_from_leaves_with(HashAlgorithm::Poseidon, leaves(3).iter())
        .expect("poseidon");
    let commitment = tree.commitment().expect("root");
    let proof = tree.prove_indexed(1).expect("proof");
    assert!(proof
        .verify_with(HashAlgorithm::Poseidon, &commitment)
        .expect("poseidon"));
    assert!(!proof.verify(&commitment));
}

#[cfg(feature = "rescue")]
#[test]
fn committed_verification_with_rescue_is_not_implemented() {
    use merkle_tree::HashAlgorithm;
    let tree = tree_of(&leaves(2));
    let proof = tree.prove_indexed(0).expect("proof");
    assert!(proof
        .verify_with(HashAlgorithm::Rescue, &tree.commitment().expect("root"))
        .is_err());
}
