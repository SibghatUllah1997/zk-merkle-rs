//! Compact sum-tree multiproofs share siblings that independent paths repeat.

use merkle_tree::sum::{
    parse_sum_compact_text, sum_compact_to_text, MerkleSumTree, SumCommitment,
    SumCompactMultiProof, SumLeaf, SumNode, SumProofError,
};

fn tree_n(n: usize) -> MerkleSumTree {
    let leaves: Vec<SumLeaf> = (0..n)
        .map(|i| {
            let mut id = [0u8; 32];
            id[31] = (i + 1) as u8;
            SumLeaf::new(id, (i as u128 + 1) * 10)
        })
        .collect();
    MerkleSumTree::from_leaves(leaves).expect("no overflow")
}

#[test]
fn compact_empty_request_and_empty_tree() {
    let empty = MerkleSumTree::from_leaves(core::iter::empty::<SumLeaf>()).unwrap();
    let none = empty
        .prove_compact(core::iter::empty::<usize>())
        .expect("empty");
    assert!(none.is_empty());
    assert_eq!(none.leaf_count, 0);
    assert!(empty.prove_compact([0]).is_none());
    assert!(empty.prove_compact_all().is_empty());

    let tree = tree_n(3);
    let none = tree
        .prove_compact(core::iter::empty::<usize>())
        .expect("empty");
    assert!(none.is_empty());
    assert_eq!(none.leaf_count, 3);
    assert!(none.siblings.is_empty());
    assert!(none.matches_root(&tree.root_node().unwrap()).is_ok());
    assert_eq!(
        none.verify(&tree.commitment().unwrap()),
        Err(SumProofError::EmptyProof)
    );
}

#[test]
fn compact_sorts_and_dedups_and_verifies() {
    let tree = tree_n(3);
    let root = tree.root_node().unwrap();
    let compact = tree.prove_compact([2, 0, 2]).expect("in range");
    assert_eq!(compact.indices(), &[0, 2]);
    assert_eq!(compact.leaves[0], tree.leaves()[0]);
    assert_eq!(compact.leaves[1], tree.leaves()[2]);
    assert!(compact.matches_root(&root).is_ok());
    assert!(tree.prove_compact([0, 99]).is_none());
}

#[test]
fn compact_uses_fewer_siblings_than_independent_proofs() {
    let tree = tree_n(8);
    let compact = tree.prove_compact([0, 1]).expect("in range");
    let naive = tree.prove_many([0, 1]).unwrap();
    let naive_steps: usize = naive.items.iter().map(|item| item.proof.steps.len()).sum();
    assert!(compact.sibling_count() < naive_steps);
    assert!(compact.matches_root(&tree.root_node().unwrap()).is_ok());

    let all = tree.prove_compact_all();
    assert_eq!(all.len(), 8);
    assert_eq!(all.sibling_count(), 0);
    assert!(all.matches_root(&tree.root_node().unwrap()).is_ok());
}

#[test]
fn compact_odd_leaf_count_promotes_without_padding() {
    let tree = tree_n(3);
    let compact = tree.prove_compact([2]).expect("in range");
    assert_eq!(compact.indices(), &[2]);
    assert!(compact.sibling_count() >= 1);
    assert!(compact.matches_root(&tree.root_node().unwrap()).is_ok());

    let first_and_last = tree.prove_compact([0, 2]).expect("in range");
    assert!(first_and_last
        .matches_root(&tree.root_node().unwrap())
        .is_ok());
}

#[test]
fn compact_text_round_trips_and_checks_commitment() {
    let tree = tree_n(5);
    let compact = tree.prove_compact([4, 1]).unwrap();
    let text = sum_compact_to_text(&compact);
    let parsed = parse_sum_compact_text(&text).unwrap();
    assert_eq!(parsed, compact);
    assert!(parsed.matches_root(&tree.root_node().unwrap()).is_ok());
    let commitment = tree.commitment().unwrap();
    assert!(parsed.verify(&commitment).is_ok());
    let mut wrong = commitment;
    wrong.leaf_count = 4;
    assert!(matches!(
        parsed.verify(&wrong),
        Err(SumProofError::CountMismatch { .. })
    ));
}

#[test]
fn compact_rejects_tampered_leaf_amount_and_sibling() {
    let tree = tree_n(4);
    let root = tree.root_node().unwrap();
    let mut compact = tree.prove_compact([0, 3]).unwrap();
    compact.leaves[0].amount += 1;
    assert!(compact.matches_root(&root).is_err());

    let mut compact = tree.prove_compact([0, 3]).unwrap();
    compact.siblings[0].sum = compact.siblings[0].sum.saturating_add(1);
    assert!(compact.matches_root(&root).is_err());
}

#[test]
fn prove_accounts_compact_requires_every_id() {
    let tree = tree_n(3);
    let ids = tree
        .leaves()
        .iter()
        .map(|l| l.account_id)
        .collect::<Vec<_>>();
    let compact = tree
        .prove_accounts_compact([ids[2], ids[0]])
        .expect("present");
    assert_eq!(compact.indices(), &[0, 2]);
    assert!(tree.prove_accounts_compact([[0xff; 32]]).is_none());
}

#[test]
fn empty_compact_text_is_rejected_without_headers() {
    let err = parse_sum_compact_text("").unwrap_err();
    let _ = err;
    let empty = SumCompactMultiProof {
        leaf_count: 2,
        indices: Vec::new(),
        leaves: Vec::new(),
        siblings: Vec::new(),
    };
    let text = sum_compact_to_text(&empty);
    let parsed = parse_sum_compact_text(&text).unwrap();
    assert_eq!(parsed, empty);
}

#[test]
fn a_compact_sum_proof_claiming_usize_max_leaves_is_only_wrong() {
    let left = SumLeaf::new([1u8; 32], 1);
    let right = SumLeaf::new([2u8; 32], 2).node();
    let proof = SumCompactMultiProof {
        leaf_count: usize::MAX,
        indices: vec![0],
        leaves: vec![left],
        siblings: vec![right],
    };
    let root = SumNode::parent(&left.node(), &right).unwrap();
    assert!(proof.matches_root(&root).is_err());
    let commitment = SumCommitment::from_root(&root, u64::MAX);
    assert!(proof.verify(&commitment).is_err());
}
