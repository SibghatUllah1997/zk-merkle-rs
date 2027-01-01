//! Integration tests for Poseidon-backed trees and proofs.
#![cfg(feature = "poseidon")]

use merkle_tree::{
    hash_leaf_with, hash_nodes_with, poseidon_hash_leaf, poseidon_hash_nodes,
    verify_inclusion_compact_with, verify_inclusion_many_with, verify_inclusion_with,
    HashAlgorithm, HashError, InclusionProof, MerkleTree, MultiProof, NonCanonicalHash,
};

fn leaves(n: usize) -> Vec<Vec<u8>> {
    (0..n).map(|i| format!("leaf-{i}").into_bytes()).collect()
}

#[test]
fn poseidon_proofs_verify_for_every_leaf_and_size() {
    for n in 1..=9 {
        let data = leaves(n);
        let tree = MerkleTree::try_from_leaves_with(HashAlgorithm::Poseidon, &data).expect("p");
        let commitment = tree.commitment().expect("not empty");
        for (i, leaf) in data.iter().enumerate() {
            let proof = tree.prove_indexed(i).expect("in range");
            assert_eq!(proof.proof.leaf_hash, poseidon_hash_leaf(leaf));
            assert_eq!(
                proof.verify_with(HashAlgorithm::Poseidon, &commitment),
                Ok(true)
            );
            assert_eq!(
                verify_inclusion_with(HashAlgorithm::Poseidon, leaf, i, proof.steps(), &commitment),
                Ok(true)
            );
        }
    }
}

#[test]
fn poseidon_proofs_do_not_verify_as_sha256() {
    let data = leaves(4);
    let tree = MerkleTree::try_from_leaves_with(HashAlgorithm::Poseidon, &data).expect("p");
    let commitment = tree.commitment().expect("not empty");
    let proof = tree.prove_indexed(2).expect("in range");
    assert!(!proof.verify(&commitment));
    assert_eq!(
        proof.verify_with(HashAlgorithm::Sha256, &commitment),
        Ok(false)
    );
    assert_eq!(
        verify_inclusion_with(
            HashAlgorithm::Poseidon,
            b"other",
            2,
            proof.steps(),
            &commitment
        ),
        Ok(false)
    );
}

#[test]
fn poseidon_multiproof_and_compact_check_leaf_data() {
    let data = leaves(6);
    let tree = MerkleTree::try_from_leaves_with(HashAlgorithm::Poseidon, &data).expect("p");
    let commitment = tree.commitment().expect("not empty");
    let multi = tree.prove_many([1, 4]).expect("in range");
    assert_eq!(
        multi.verify_with(HashAlgorithm::Poseidon, &commitment),
        Ok(true)
    );
    assert!(!multi.verify(&commitment));

    let good = [(1, data[1].as_slice()), (4, data[4].as_slice())];
    assert_eq!(
        verify_inclusion_many_with(HashAlgorithm::Poseidon, good, &multi, &commitment),
        Ok(true)
    );
    let bad = [(1, data[1].as_slice()), (4, b"tampered".as_slice())];
    assert_eq!(
        verify_inclusion_many_with(HashAlgorithm::Poseidon, bad, &multi, &commitment),
        Ok(false)
    );

    let compact = tree.prove_compact([1, 4]).expect("in range");
    assert_eq!(
        compact.verify_with(HashAlgorithm::Poseidon, &commitment),
        Ok(true)
    );
    assert!(!compact.verify(&commitment));
    assert_eq!(
        verify_inclusion_compact_with(HashAlgorithm::Poseidon, good, &compact, &commitment),
        Ok(true)
    );
    assert_eq!(
        verify_inclusion_compact_with(HashAlgorithm::Poseidon, bad, &compact, &commitment),
        Ok(false)
    );
}

#[test]
fn prehashed_poseidon_leaves_match_raw_constructor() {
    let data = leaves(5);
    let hashes: Vec<[u8; 32]> = data
        .iter()
        .map(|l| hash_leaf_with(HashAlgorithm::Poseidon, l).expect("p"))
        .collect();
    let from_raw = MerkleTree::try_from_leaves_with(HashAlgorithm::Poseidon, &data).expect("p");
    let from_hashed =
        MerkleTree::try_from_hashed_leaves_with(HashAlgorithm::Poseidon, hashes).expect("p");
    assert_eq!(from_raw.root(), from_hashed.root());
}

/// BN254 scalar field modulus, big-endian.
const MODULUS: [u8; 32] = [
    0x30, 0x64, 0x4e, 0x72, 0xe1, 0x31, 0xa0, 0x29, 0xb8, 0x50, 0x45, 0xb6, 0x81, 0x81, 0x58, 0x5d,
    0x28, 0x33, 0xe8, 0x48, 0x79, 0xb9, 0x70, 0x91, 0x43, 0xe1, 0xf5, 0x93, 0xf0, 0x00, 0x00, 0x01,
];

/// Every other 32-byte number that reduces to the same field element.
fn other_spellings(hash: &[u8; 32]) -> Vec<[u8; 32]> {
    let mut out = Vec::new();
    let mut current = *hash;
    loop {
        let mut carry = 0u16;
        for (byte, add) in current.iter_mut().zip(&MODULUS).rev() {
            let sum = u16::from(*byte) + u16::from(*add) + carry;
            *byte = (sum & 0xff) as u8;
            carry = sum >> 8;
        }
        if carry != 0 {
            return out;
        }
        out.push(current);
    }
}

#[test]
fn a_poseidon_proof_has_one_spelling() {
    const P: HashAlgorithm = HashAlgorithm::Poseidon;
    let data = leaves(7);
    let tree = MerkleTree::try_from_leaves_with(P, &data).expect("p");
    let commitment = tree.commitment().expect("not empty");
    let root = tree.root().expect("not empty");
    let honest = tree.prove_indexed(2).expect("in range");
    assert_eq!(honest.verify_with(P, &commitment), Ok(true));

    for leaf_hash in other_spellings(&honest.proof.leaf_hash) {
        let mut proof = honest.clone();
        proof.proof.leaf_hash = leaf_hash;
        assert_eq!(proof.verify_with(P, &commitment), Ok(false));
        assert_eq!(proof.proof.matches_root_with(P, root), Ok(false));
        let bundle = MultiProof {
            proofs: vec![honest.clone(), proof],
        };
        assert_eq!(bundle.verify_with(P, &commitment), Ok(false));
        assert_eq!(bundle.matches_root_with(P, root), Ok(false));
    }
    for step in 0..honest.steps().len() {
        let spellings = other_spellings(&honest.steps()[step].sibling);
        // 2^256 is a little over five times the modulus.
        assert!((4..=5).contains(&spellings.len()));
        for sibling in spellings {
            let mut proof = honest.clone();
            proof.proof.steps[step].sibling = sibling;
            assert_eq!(proof.verify_with(P, &commitment), Ok(false));
            assert_eq!(
                verify_inclusion_with(P, &data[2], 2, proof.steps(), &commitment),
                Ok(false)
            );
        }
    }

    let compact = tree.prove_compact([1, 4]).expect("in range");
    for slot in 0..compact.leaves.len() {
        for hash in other_spellings(&compact.leaves[slot]) {
            let mut proof = compact.clone();
            proof.leaves[slot] = hash;
            assert_eq!(proof.verify_with(P, &commitment), Ok(false));
        }
    }
    for slot in 0..compact.siblings.len() {
        for hash in other_spellings(&compact.siblings[slot]) {
            let mut proof = compact.clone();
            proof.siblings[slot] = hash;
            assert_eq!(proof.verify_with(P, &commitment), Ok(false));
            assert_eq!(proof.matches_root_with(P, root), Ok(false));
        }
    }
}

#[test]
fn a_single_leaf_root_has_one_spelling_too() {
    let hash = poseidon_hash_leaf(b"solo");
    for root in other_spellings(&hash) {
        let proof = InclusionProof {
            leaf_hash: root,
            steps: Vec::new(),
        };
        assert_eq!(
            proof.matches_root_with(HashAlgorithm::Poseidon, root),
            Ok(false)
        );
    }
}

#[test]
fn poseidon_trees_refuse_hashes_outside_the_field() {
    let good = poseidon_hash_leaf(b"a");
    let bad = other_spellings(&good)[0];
    let outside = |index| NonCanonicalHash {
        algorithm: "poseidon",
        index,
    };
    assert_eq!(poseidon_hash_nodes(&bad, &good), Err(outside(0)));
    assert_eq!(
        hash_nodes_with(HashAlgorithm::Poseidon, &good, &bad),
        Err(HashError::NonCanonical(outside(1)))
    );
    assert_eq!(
        MerkleTree::try_from_hashed_leaves_with(HashAlgorithm::Poseidon, [good, good, bad])
            .map(|tree| tree.root()),
        Err(outside(2).into())
    );

    let mut tree = MerkleTree::try_from_leaves_with(HashAlgorithm::Poseidon, ["a"]).expect("p");
    let before = tree.root();
    assert_eq!(tree.append_hashed(bad), Err(outside(0)));
    assert_eq!(tree.extend_hashed([good, bad]), Err(outside(1)));
    assert_eq!((tree.root(), tree.leaf_count()), (before, 1));
    assert_eq!(tree.append_hashed(good), Ok(1));
    assert_eq!(tree.append("a"), 2);

    // Every 32-byte string is a valid digest for a plain hash.
    let mut plain = MerkleTree::from_leaves(["a"]);
    assert_eq!(plain.append_hashed([0xff; 32]), Ok(1));
}
