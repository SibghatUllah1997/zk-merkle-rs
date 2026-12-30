//! Compact absence proofs share neighbour siblings across missing ids.

use merkle_tree::sum::{
    parse_sum_compact_absent_text, sum_compact_absent_to_text, sum_compact_to_text, AbsenceError,
    MerkleSumTree, SumCompactAbsentProof, SumLeaf, SumProofTextError,
};

/// Leaves with ids 2, 4, 6, ... so every odd id is a gap.
fn even_tree(n: usize) -> MerkleSumTree {
    let leaves: Vec<SumLeaf> = (0..n)
        .map(|i| {
            let mut id = [0u8; 32];
            id[31] = ((i + 1) * 2) as u8;
            SumLeaf::new(id, (i as u128 + 1) * 10)
        })
        .collect();
    MerkleSumTree::from_sorted_leaves(leaves).expect("sorted")
}

fn id(byte: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[31] = byte;
    out
}

#[test]
fn proves_gaps_below_between_and_above() {
    let tree = even_tree(6);
    let root = tree.root_node().unwrap();
    let proof = tree
        .prove_absent_compact([id(1), id(5), id(7), id(13)])
        .expect("all missing");
    assert_eq!(proof.len(), 4);
    assert!(proof.matches_root(&root).is_ok());
    assert!(proof.verify(&tree.commitment().unwrap()).is_ok());
}

#[test]
fn shares_siblings_compared_with_independent_proofs() {
    let tree = even_tree(16);
    let queries = [id(3), id(5), id(7), id(9), id(11)];
    let compact = tree.prove_absent_compact(queries).expect("missing");
    let naive = tree.prove_absent_many(queries).expect("missing");
    let naive_siblings: usize = naive
        .items
        .iter()
        .flat_map(|item| [item.left.as_ref(), item.right.as_ref()])
        .flatten()
        .map(|neighbor| neighbor.proof.steps.len())
        .sum();
    assert!(compact.compact.sibling_count() < naive_siblings);
    assert!(compact.matches_root(&tree.root_node().unwrap()).is_ok());
}

#[test]
fn keeps_query_order_and_duplicates() {
    let tree = even_tree(4);
    let proof = tree
        .prove_absent_compact([id(5), id(1), id(5)])
        .expect("missing");
    assert_eq!(proof.queries, vec![id(5), id(1), id(5)]);
    assert!(proof.matches_root(&tree.root_node().unwrap()).is_ok());
}

#[test]
fn refuses_a_present_id_or_unusable_tree() {
    let tree = even_tree(4);
    assert!(tree.prove_absent_compact([id(1), id(4)]).is_none());
    let empty = MerkleSumTree::from_leaves(core::iter::empty::<SumLeaf>()).unwrap();
    assert!(empty.prove_absent_compact([id(1)]).is_none());
    let unsorted = MerkleSumTree::from_leaves([SumLeaf::new(id(9), 1), SumLeaf::new(id(2), 1)])
        .expect("no overflow");
    assert!(unsorted.prove_absent_compact([id(5)]).is_none());
}

#[test]
fn empty_request_is_vacuous() {
    let tree = even_tree(3);
    let proof = tree
        .prove_absent_compact(core::iter::empty())
        .expect("empty request");
    assert!(proof.is_empty());
    assert_eq!(proof.neighbor_count(), 0);
    assert!(proof.matches_root(&tree.root_node().unwrap()).is_ok());
    assert!(SumCompactAbsentProof::default()
        .matches_root(&tree.root_node().unwrap())
        .is_ok());
}

#[test]
fn rejects_a_different_root_or_wrong_count() {
    let tree = even_tree(5);
    let other = even_tree(6);
    let proof = tree.prove_absent_compact([id(3), id(5)]).expect("missing");
    assert!(proof.matches_root(&other.root_node().unwrap()).is_err());
    let commitment = tree.commitment().unwrap();
    assert!(proof.verify(&commitment).is_ok());
    let mut wrong = commitment;
    wrong.leaf_count = 6;
    assert!(proof.verify(&wrong).is_err());
}

#[test]
fn rejects_a_query_that_is_actually_present() {
    let tree = even_tree(5);
    let mut proof = tree.prove_absent_compact([id(3)]).expect("missing");
    // Leaf 4 is in the tree, and is also the right neighbour of id 3.
    proof.queries = vec![id(4)];
    assert_eq!(
        proof.matches_root(&tree.root_node().unwrap()),
        Err(AbsenceError::NotBounded)
    );
}

#[test]
fn rejects_neighbours_that_are_not_adjacent() {
    let tree = even_tree(8);
    // Leaves 0 and 5 are not consecutive, so they cannot prove that id 7
    // is missing: leaves 1 to 4 sit between them.
    let wide = tree.prove_compact([0, 5]).expect("in range");
    let forged = SumCompactAbsentProof {
        queries: vec![id(7)],
        compact: wide,
    };
    assert!(matches!(
        forged.matches_root(&tree.root_node().unwrap()),
        Err(AbsenceError::NotAdjacent { left: 0, right: 5 })
    ));
}

#[test]
fn rejects_end_gaps_that_skip_leaves() {
    let tree = even_tree(8);
    // Leaf at index 1 is not the first leaf, so id 1 is not proven absent.
    let skip_first = SumCompactAbsentProof {
        queries: vec![id(1)],
        compact: tree.prove_compact([1]).expect("in range"),
    };
    assert!(matches!(
        skip_first.matches_root(&tree.root_node().unwrap()),
        Err(AbsenceError::NotFirst { index: 1 })
    ));
    let skip_last = SumCompactAbsentProof {
        queries: vec![id(250)],
        compact: tree.prove_compact([6]).expect("in range"),
    };
    assert!(matches!(
        skip_last.matches_root(&tree.root_node().unwrap()),
        Err(AbsenceError::NotLast {
            index: 6,
            leaf_count: 8
        })
    ));
}

#[test]
fn rejects_a_tampered_neighbour_amount() {
    let tree = even_tree(6);
    let mut proof = tree.prove_absent_compact([id(3), id(9)]).expect("missing");
    proof.compact.leaves[0].amount += 1;
    assert!(matches!(
        proof.matches_root(&tree.root_node().unwrap()),
        Err(AbsenceError::Inclusion(_))
    ));
}

#[test]
fn works_for_every_tree_size_up_to_nineteen() {
    for n in 1..=19usize {
        let tree = even_tree(n);
        let root = tree.root_node().unwrap();
        let queries: Vec<[u8; 32]> = (0..=n as u8).map(|i| id(i * 2 + 1)).collect();
        let proof = tree
            .prove_absent_compact(queries.iter().copied())
            .expect("odd ids are missing");
        assert!(proof.matches_root(&root).is_ok(), "size {n}");
        assert!(
            proof.verify(&tree.commitment().unwrap()).is_ok(),
            "size {n} committed"
        );
    }
}

#[test]
fn text_round_trips_and_still_verifies() {
    let tree = even_tree(9);
    let proof = tree
        .prove_absent_compact([id(1), id(7), id(9), id(30)])
        .expect("missing");
    let text = sum_compact_absent_to_text(&proof);
    assert!(text.starts_with("kind=sum-compact-absent\n"));
    assert_eq!(text.matches("query=").count(), 4);
    let parsed = parse_sum_compact_absent_text(&text).expect("parses");
    assert_eq!(parsed, proof);
    assert!(parsed.matches_root(&tree.root_node().unwrap()).is_ok());
}

#[test]
fn text_for_an_empty_proof_round_trips() {
    let tree = even_tree(3);
    let proof = tree
        .prove_absent_compact(core::iter::empty())
        .expect("empty request");
    let parsed =
        parse_sum_compact_absent_text(&sum_compact_absent_to_text(&proof)).expect("parses");
    assert_eq!(parsed, proof);
}

#[test]
fn text_skips_comments_and_blank_lines() {
    let tree = even_tree(4);
    let proof = tree.prove_absent_compact([id(3)]).expect("missing");
    let text = format!("# exported\n\n{}\n", sum_compact_absent_to_text(&proof));
    assert_eq!(parse_sum_compact_absent_text(&text).expect("parses"), proof);
}

#[test]
fn text_refuses_the_plain_compact_kind() {
    let tree = even_tree(4);
    let plain = sum_compact_to_text(&tree.prove_compact([0, 1]).expect("in range"));
    assert!(matches!(
        parse_sum_compact_absent_text(&plain),
        Err(SumProofTextError::BadLine { line: 1, .. })
    ));
}

#[test]
fn text_rejects_bad_queries_and_missing_kind() {
    let tree = even_tree(4);
    let proof = tree.prove_absent_compact([id(3)]).expect("missing");
    let text = sum_compact_absent_to_text(&proof);
    let bad_query = text.replace(&format!("query={}", "00".repeat(31) + "03"), "query=zz");
    assert!(matches!(
        parse_sum_compact_absent_text(&bad_query),
        Err(SumProofTextError::BadLine { .. })
    ));
    let no_kind = text.replacen("kind=sum-compact-absent\n", "", 1);
    assert!(matches!(
        parse_sum_compact_absent_text(&no_kind),
        Err(SumProofTextError::Missing("kind"))
    ));
}

#[test]
fn edited_text_fails_verification_not_parsing() {
    let tree = even_tree(6);
    let proof = tree.prove_absent_compact([id(5)]).expect("missing");
    let text = sum_compact_absent_to_text(&proof);
    let edited = text.replacen("0.amount=20", "0.amount=21", 1);
    let parsed = parse_sum_compact_absent_text(&edited).expect("still parses");
    assert!(parsed.matches_root(&tree.root_node().unwrap()).is_err());
}
