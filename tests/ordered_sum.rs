//! The ordered sum tree, honest and dishonest.
#![cfg(feature = "merkle_sum")]

use merkle_tree::ordered::{
    hash_ordered_nodes, OrderedAbsenceProof, OrderedCommitment, OrderedGap, OrderedInclusionProof,
    OrderedNode, OrderedProofError, OrderedProofStep, OrderedSumTree,
};
use merkle_tree::sum::{
    MerkleSumTree, SumAbsenceNeighbor, SumAbsenceProof, SumBuildError, SumCommitment, SumLeaf,
};
use merkle_tree::SiblingSide;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Ids 2, 4, 6, ... with amounts 10, 20, 30, ...
fn even_leaves(count: u8) -> Vec<SumLeaf> {
    (1..=count)
        .map(|n| SumLeaf::new(id(2 * n), u128::from(n) * 10))
        .collect()
}

#[test]
fn every_account_is_provable_and_every_gap_is_too() {
    for count in 1..=17u8 {
        let leaves = even_leaves(count);
        let tree = OrderedSumTree::from_sorted_leaves(leaves.clone()).unwrap();
        let commitment = tree.commitment().unwrap();
        let total: u128 = leaves.iter().map(|leaf| leaf.amount).sum();
        assert_eq!(tree.root_node().unwrap().sum, total);

        for (index, leaf) in leaves.iter().enumerate() {
            let proof = tree.prove_account(&leaf.account_id).unwrap();
            assert_eq!(proof.leaf_index, index);
            assert_eq!(proof.verify(leaf, &commitment), Ok(()));
            assert!(tree.prove_absent(&leaf.account_id).is_none());
        }
        for n in 0..=count {
            let missing = id(2 * n + 1);
            let proof = tree.prove_absent(&missing).unwrap();
            assert_eq!(proof.verify(&commitment), Ok(()), "{count} leaves, gap {n}");
            assert!(tree.prove_account(&missing).is_none());
        }
    }
}

#[test]
fn an_absence_proof_is_one_path() {
    let tree = OrderedSumTree::from_sorted_leaves(even_leaves(16)).unwrap();
    // Between leaves 7 and 8, which only meet at the root.
    match tree.prove_absent(&id(17)).unwrap().gap {
        OrderedGap::Between { left, right, steps } => {
            assert_eq!((left.last, right.first), (id(16), id(18)));
            assert!(steps.is_empty());
        }
        other => panic!("{other:?}"),
    }
    // Between leaves 0 and 1, which are siblings.
    match tree.prove_absent(&id(3)).unwrap().gap {
        OrderedGap::Between { steps, .. } => assert_eq!(steps.len(), 3),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        tree.prove_absent(&id(1)).unwrap().gap,
        OrderedGap::Outside { .. }
    ));
}

#[test]
fn a_changed_proof_is_rejected() {
    let leaves = even_leaves(5);
    let tree = OrderedSumTree::from_sorted_leaves(leaves.clone()).unwrap();
    let commitment = tree.commitment().unwrap();
    let proof = tree.prove(2).unwrap();

    let richer = SumLeaf::new(leaves[2].account_id, leaves[2].amount + 1);
    assert_eq!(
        proof.verify(&richer, &commitment),
        Err(OrderedProofError::CommitmentMismatch)
    );

    let mut moved = proof.clone();
    moved.leaf_index = 3;
    assert_eq!(
        moved.verify(&leaves[2], &commitment),
        Err(OrderedProofError::WrongSide { step: 0 })
    );
    let mut beyond = proof.clone();
    beyond.leaf_index = 5;
    assert!(matches!(
        beyond.verify(&leaves[2], &commitment),
        Err(OrderedProofError::IndexOutOfRange { .. })
    ));
    let mut short = proof.clone();
    short.steps.pop();
    assert!(matches!(
        short.verify(&leaves[2], &commitment),
        Err(OrderedProofError::PathLength { .. })
    ));
    let mut resized = proof.clone();
    resized.leaf_count = 6;
    assert!(matches!(
        resized.verify(&leaves[2], &commitment),
        Err(OrderedProofError::CountMismatch { .. })
    ));

    // Moving value between siblings keeps the total and breaks the hash.
    let mut shifted = proof.clone();
    shifted.steps[0].sibling.sum += 1;
    shifted.steps[1].sibling.sum -= 1;
    assert_eq!(
        shifted.verify(&leaves[2], &commitment),
        Err(OrderedProofError::CommitmentMismatch)
    );
    // So does widening a range that still passes the order check.
    let mut widened = proof;
    widened.steps[0].sibling.last = id(9);
    assert_eq!(
        widened.verify(&leaves[2], &commitment),
        Err(OrderedProofError::CommitmentMismatch)
    );
}

#[test]
fn an_absence_proof_cannot_be_pointed_at_a_listed_account() {
    let tree = OrderedSumTree::from_sorted_leaves(even_leaves(5)).unwrap();
    let commitment = tree.commitment().unwrap();
    for missing in [id(1), id(3), id(5), id(11)] {
        let mut proof = tree.prove_absent(&missing).unwrap();
        for leaf in tree.leaves() {
            proof.query = leaf.account_id;
            assert_eq!(
                proof.verify(&commitment),
                Err(OrderedProofError::NotAbsent),
                "gap at {missing:?}"
            );
        }
    }
}

#[test]
fn bad_leaves_do_not_build() {
    let leaf = |n: u8, amount| SumLeaf::new(id(n), amount);
    assert_eq!(
        OrderedSumTree::from_sorted_leaves([leaf(3, 1), leaf(1, 1)]),
        Err(SumBuildError::Unsorted { index: 1 })
    );
    assert!(matches!(
        OrderedSumTree::from_sorted_leaves([leaf(3, 1), leaf(3, 1)]),
        Err(SumBuildError::Duplicate { .. })
    ));
    assert!(matches!(
        OrderedSumTree::from_sorted_leaves([leaf(1, u128::MAX), leaf(2, 1)]),
        Err(SumBuildError::Overflow(_))
    ));
}

#[test]
fn an_empty_tree_has_nothing_to_publish_or_prove() {
    let tree = OrderedSumTree::from_sorted_leaves([]).unwrap();
    assert!(tree.is_empty());
    assert!(tree.root_node().is_none());
    assert!(tree.commitment().is_none());
    assert!(tree.prove(0).is_none());
    assert!(tree.prove_absent(&id(1)).is_none());
}

#[test]
fn an_overflowing_path_is_an_error_not_a_wrap() {
    let leaf = SumLeaf::new(id(1), u128::MAX);
    let sibling = OrderedNode::from_leaf(&SumLeaf::new(id(2), 1));
    let proof = OrderedInclusionProof {
        leaf_index: 0,
        leaf_count: 2,
        steps: vec![OrderedProofStep {
            sibling,
            side: SiblingSide::Right,
        }],
    };
    let commitment = OrderedCommitment::from_root(&sibling, 2);
    assert!(matches!(
        proof.verify(&leaf, &commitment),
        Err(OrderedProofError::Overflow(_))
    ));
}

#[test]
fn the_commitment_prints_and_parses() {
    let tree = OrderedSumTree::from_sorted_leaves(even_leaves(3)).unwrap();
    let commitment = tree.commitment().unwrap();
    let text = commitment.to_string();
    // Any change to the tags or the node encoding moves this value.
    assert_eq!(text, FROZEN);
    assert_eq!(text.parse(), Ok(commitment));
    assert!("+3:00".parse::<OrderedCommitment>().is_err());

    // The plain sum tree over the same accounts publishes something else.
    let plain = MerkleSumTree::from_sorted_leaves(even_leaves(3)).unwrap();
    let plain = plain.commitment().unwrap();
    let confused: OrderedCommitment = plain.to_string().parse().unwrap();
    assert_eq!(
        tree.prove(0).unwrap().verify(&tree.leaves()[0], &confused),
        Err(OrderedProofError::CommitmentMismatch)
    );
}

/// Commitment for ids 2, 4, 6 with amounts 10, 20, 30.
const FROZEN: &str = "3:0b7c639dffb092e7c488f6b27c0892f61ba6b8b0a9ad6f7c22dc8c74aab25d52";

/// The attack this tree exists for, against the older absence proof.
///
/// Account 5 is listed and counted in the total, but it sits last. Leaves 0
/// and 1 are neighbours with a gap around 5, so the older proof accepts that
/// 5 is missing while its inclusion proof also verifies.
#[test]
fn the_plain_sum_tree_lets_a_misplaced_account_be_denied() {
    let leaves = [
        SumLeaf::new(id(2), 10),
        SumLeaf::new(id(9), 20),
        SumLeaf::new(id(11), 30),
        SumLeaf::new(id(5), 40),
    ];
    let tree = MerkleSumTree::from_leaves(leaves).unwrap();
    let commitment: SumCommitment = tree.commitment().unwrap();
    let neighbor = |index: usize| {
        Some(SumAbsenceNeighbor {
            leaf: leaves[index],
            proof: tree.prove(index).unwrap(),
        })
    };
    let denial = SumAbsenceProof {
        query: id(5),
        left: neighbor(0),
        right: neighbor(1),
    };
    assert_eq!(denial.verify(&commitment), Ok(()));
    assert!(tree
        .prove(3)
        .unwrap()
        .verify(&leaves[3], &commitment)
        .is_ok());

    // The same leaves in a tree that hashes its ranges. The last pair is
    // inverted, so no path through the root verifies at all.
    let honest = Forged::build(&leaves, |range, _| range);
    assert!(!honest.denies(&id(5)));
    assert_eq!(
        honest.inclusion(0).verify(&leaves[0], &honest.commitment),
        Err(OrderedProofError::OutOfOrder)
    );

    // Claiming that the last pair only holds 11 repairs every path but the
    // one to account 5. It can be denied now, and can no longer be shown.
    let lying = Forged::build(
        &leaves,
        |range, made| {
            if made == 1 {
                (id(11), id(11))
            } else {
                range
            }
        },
    );
    assert!(lying.denies(&id(5)));
    assert_eq!(
        lying.inclusion(0).verify(&leaves[0], &lying.commitment),
        Ok(())
    );
    assert_eq!(
        lying.inclusion(3).verify(&leaves[3], &lying.commitment),
        Err(OrderedProofError::OutOfOrder)
    );
}

/// A tree made by a publisher who hashes whatever ranges they like.
struct Forged {
    layers: Vec<Vec<OrderedNode>>,
    commitment: OrderedCommitment,
}

impl Forged {
    /// `lie` gets each honest parent range and a counter, and returns the
    /// range the publisher claims instead.
    fn build(
        leaves: &[SumLeaf],
        mut lie: impl FnMut(([u8; 32], [u8; 32]), usize) -> ([u8; 32], [u8; 32]),
    ) -> Self {
        let mut layers = vec![leaves
            .iter()
            .map(OrderedNode::from_leaf)
            .collect::<Vec<_>>()];
        let mut made = 0;
        while layers.last().unwrap().len() > 1 {
            let next = layers
                .last()
                .unwrap()
                .chunks(2)
                .map(|pair| match pair {
                    [left, right] => {
                        let (first, last) = lie((left.first, right.last), made);
                        made += 1;
                        OrderedNode {
                            hash: hash_ordered_nodes(left, right),
                            sum: left.sum + right.sum,
                            first,
                            last,
                        }
                    }
                    _ => pair[0],
                })
                .collect();
            layers.push(next);
        }
        let root = layers.last().unwrap()[0];
        Self {
            commitment: OrderedCommitment::from_root(&root, leaves.len() as u64),
            layers,
        }
    }

    fn steps(&self, level: usize, mut index: usize) -> Vec<OrderedProofStep> {
        let mut steps = Vec::new();
        for layer in &self.layers[level..self.layers.len() - 1] {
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

    fn inclusion(&self, index: usize) -> OrderedInclusionProof {
        OrderedInclusionProof {
            leaf_index: index,
            leaf_count: self.layers[0].len(),
            steps: self.steps(0, index),
        }
    }

    /// Whether any absence proof this tree can support verifies for `query`.
    fn denies(&self, query: &[u8; 32]) -> bool {
        let root = self.layers.last().unwrap()[0];
        let mut gaps = vec![OrderedGap::Outside { root }];
        for (level, layer) in self.layers.iter().enumerate() {
            for (pair_index, pair) in layer.chunks_exact(2).enumerate() {
                gaps.push(OrderedGap::Between {
                    left: pair[0],
                    right: pair[1],
                    steps: self.steps(level + 1, pair_index),
                });
            }
        }
        gaps.into_iter().any(|gap| {
            OrderedAbsenceProof { query: *query, gap }
                .verify(&self.commitment)
                .is_ok()
        })
    }
}

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 1_000,
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    /// Any order, repeated ids, and invented ranges on any parent: an id that
    /// can be shown as listed can never be shown as missing, and it is only
    /// ever listed once.
    #[test]
    fn no_publisher_can_prove_both(
        ids in prop::collection::vec(0u8..12, 1..=9),
        lies in prop::collection::vec(prop::option::weighted(0.3, (0u8..12, 0u8..12)), 9),
    ) {
        let leaves: Vec<SumLeaf> =
            ids.iter().map(|n| SumLeaf::new(id(*n), u128::from(*n) + 1)).collect();
        let tree = Forged::build(&leaves, |honest, made| match lies[made] {
            Some((first, last)) => (id(first), id(last)),
            None => honest,
        });
        for n in 0u8..12 {
            let listed = leaves
                .iter()
                .enumerate()
                .filter(|(index, leaf)| {
                    leaf.account_id == id(n)
                        && tree.inclusion(*index).verify(leaf, &tree.commitment).is_ok()
                })
                .count();
            prop_assert!(listed <= 1, "id {n} listed {listed} times");
            prop_assert!(listed == 0 || !tree.denies(&id(n)), "id {n} listed and missing");
        }
    }

    /// The honest builder and the forging one agree when there is no lie.
    #[test]
    fn sorted_accounts_are_all_listed(ids in prop::collection::btree_set(any::<u8>(), 1..=40)) {
        let leaves: Vec<SumLeaf> =
            ids.iter().map(|n| SumLeaf::new(id(*n), u128::from(*n))).collect();
        let tree = OrderedSumTree::from_sorted_leaves(leaves.clone()).unwrap();
        let commitment = tree.commitment().unwrap();
        prop_assert_eq!(Forged::build(&leaves, |honest, _| honest).commitment, commitment);
        for n in 0..=u8::MAX {
            match tree.prove_account(&id(n)) {
                Some(proof) => {
                    let leaf = tree.leaves()[proof.leaf_index];
                    prop_assert_eq!(leaf.account_id, id(n));
                    prop_assert_eq!(proof.verify(&leaf, &commitment), Ok(()));
                }
                None => prop_assert_eq!(
                    tree.prove_absent(&id(n)).unwrap().verify(&commitment), Ok(())
                ),
            }
        }
    }
}

#[cfg(feature = "serde")]
#[test]
fn proofs_survive_json() {
    let tree = OrderedSumTree::from_sorted_leaves(even_leaves(6)).unwrap();
    let commitment = tree.commitment().unwrap();
    let json = serde_json::to_string(&tree.prove_absent(&id(5)).unwrap()).unwrap();
    let back: OrderedAbsenceProof = serde_json::from_str(&json).unwrap();
    assert_eq!(back.verify(&commitment), Ok(()));
}
