//! Ordered-tree proofs as text.
#![cfg(feature = "merkle_sum")]

use merkle_tree::ordered::{OrderedProof, OrderedProofError, OrderedSumTree};
use merkle_tree::sum::{SumLeaf, SumProofTextError};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;

fn id(n: u8) -> [u8; 32] {
    [n; 32]
}

/// Ids 2, 4, 6, ... with amounts 10, 20, 30, ...
fn even_tree(count: u8) -> OrderedSumTree {
    OrderedSumTree::from_sorted_leaves(
        (1..=count).map(|n| SumLeaf::new(id(2 * n), u128::from(n) * 10)),
    )
    .expect("sorted")
}

#[test]
fn every_answer_survives_the_round_trip() {
    for count in 1..=9u8 {
        let tree = even_tree(count);
        let published = tree.commitment().expect("not empty");
        for n in 1..=2 * count + 1 {
            let answer = tree.answer(&id(n)).expect("not empty");
            let parsed: OrderedProof = answer.to_string().parse().expect("own text");
            assert_eq!(parsed, answer);
            assert_eq!(parsed.account(), &id(n));
            let listed = n % 2 == 0;
            assert_eq!(parsed.amount(), listed.then(|| u128::from(n / 2) * 10));
            assert_eq!(
                parsed.verify(&id(n), &published),
                Ok(tree.root_node().expect("not empty"))
            );
        }
    }
    let empty = OrderedSumTree::from_sorted_leaves([]).expect("no leaves");
    assert_eq!(empty.answer(&id(1)), None);
}

#[test]
fn a_proof_about_someone_else_is_not_an_answer() {
    let tree = even_tree(4);
    let published = tree.commitment().expect("not empty");
    for n in [3, 4] {
        let answer = tree.answer(&id(n)).expect("not empty");
        assert_eq!(
            answer.verify(&id(5), &published),
            Err(OrderedProofError::WrongAccount)
        );
    }
    let mut bigger = published;
    bigger.leaf_count = 5;
    assert!(tree
        .answer(&id(3))
        .expect("not empty")
        .verify(&id(3), &bigger)
        .is_err());
}

#[test]
fn the_text_is_strict() {
    let tree = even_tree(3);
    let listed = tree.answer(&id(4)).expect("not empty").to_string();
    let between = tree.answer(&id(3)).expect("not empty").to_string();
    let outside = tree.answer(&id(1)).expect("not empty").to_string();
    let error = |text: &str| text.parse::<OrderedProof>().unwrap_err();
    let line_of = |text: &str, key: &str| {
        let line = text.lines().find(|line| line.starts_with(key));
        format!("{}\n", line.expect("present"))
    };

    for (text, keys) in [
        (
            &listed,
            &["kind", "account", "amount", "index", "leaf_count"][..],
        ),
        (&between, &["kind", "account", "left", "right"]),
        (&outside, &["kind", "account"]),
    ] {
        for key in keys {
            let line = line_of(text, &format!("{key}="));
            assert_eq!(
                error(&text.replace(&line, "")),
                SumProofTextError::Missing(key)
            );
            assert_eq!(
                error(&format!("{text}{line}")),
                SumProofTextError::Duplicate(key)
            );
        }
    }

    // A field from one kind of proof must not sit unread in another.
    let root = line_of(&outside, "root=");
    let left = line_of(&between, "left=");
    let step = line_of(&listed, "step=");
    for (text, line, key) in [
        (&listed, root.as_str(), "root"),
        (&listed, &left, "left"),
        (&between, "amount=5\n", "amount"),
        (&between, "index=0\n", "index"),
        (&between, "leaf_count=3\n", "leaf_count"),
        (&between, &root, "left"),
        (&outside, &left, "left"),
        (&outside, &step, "step"),
    ] {
        assert_eq!(
            error(&format!("{text}{line}")),
            SumProofTextError::Misplaced(key)
        );
    }

    assert_eq!(
        error(&listed.replace("kind=ordered", "kind=multi")).to_string(),
        "kind=multi is not an ordered-tree proof"
    );
    for bad in [
        listed.replace("amount=20", "amount=+20"),
        listed.replace("amount=20", "amount="),
        listed.replace("index=1", "index=-1"),
        listed.replace("step=L:", "step=X:"),
        listed.replace("step=L:", "step=L"),
        format!("{listed}colour=blue\n"),
        format!("{listed}note\n"),
    ] {
        assert!(
            matches!(error(&bad), SumProofTextError::BadLine { .. }),
            "{bad}"
        );
    }

    let pasted = format!(
        "# from the exchange\n\n  {}",
        listed.replace('\n', "  \r\n")
    );
    assert_eq!(pasted.parse(), listed.parse::<OrderedProof>());
}

proptest! {
    #![proptest_config(ProptestConfig {
        failure_persistence: Some(Box::new(FileFailurePersistence::Off)),
        ..ProptestConfig::default()
    })]

    /// Changing any one character gives other text, a broken file, or a proof
    /// that says exactly the same thing.
    #[test]
    fn no_single_edit_changes_what_is_proved(
        query in 1u8..14, at in any::<prop::sample::Index>(), with in "[0-9a-fLR:=]"
    ) {
        let tree = even_tree(6);
        let published = tree.commitment().expect("not empty");
        let answer = tree.answer(&id(query)).expect("not empty");
        let mut text = answer.to_string();
        let at = at.index(text.len());
        text.replace_range(at..at + 1, &with);
        if let Ok(edited) = text.parse::<OrderedProof>() {
            if edited.verify(&id(query), &published).is_ok() {
                prop_assert_eq!(edited, answer);
            }
        }
    }
}
