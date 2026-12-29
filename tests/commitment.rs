//! The printed form of a commitment is what people publish, so it is pinned here.

use merkle_tree::{commit_root, MerkleTree, ParseCommitmentError, TreeCommitment};

#[test]
fn text_form_is_frozen_and_reads_back() {
    let commitment = MerkleTree::from_leaves(["a", "b", "c"])
        .commitment()
        .expect("not empty");
    let text = commitment.to_string();
    assert_eq!(
        text,
        "3:e280965d0aece89d464e4744ea6c4f7e382d4cd59efc2126acb149c0be9b17de"
    );
    assert_eq!(text.parse(), Ok(commitment));
    assert_eq!(format!(" {text}\n").parse(), Ok(commitment));
    assert_eq!(text.replace("3:", "3:0x").parse(), Ok(commitment));
}

#[test]
fn malformed_text_is_rejected_with_a_reason() {
    let hex = "ab".repeat(32);
    let parse = |text: String| text.parse::<TreeCommitment>().unwrap_err();
    assert_eq!(parse(hex.clone()), ParseCommitmentError::MissingColon);
    for count in ["", "+3", "-1", "3.0", "3 ", "18446744073709551616"] {
        assert_eq!(
            parse(format!("{count}:{hex}")),
            ParseCommitmentError::BadLeafCount(count.to_string())
        );
    }
    assert!(matches!(
        parse(String::from("3:abcd")),
        ParseCommitmentError::Digest(_)
    ));
    assert!(parse(format!("x:{hex}")).to_string().contains("leaf count"));
}

#[test]
fn opens_only_to_its_own_root() {
    let tree = MerkleTree::from_leaves(["a", "b"]);
    let root = tree.root().expect("root");
    let commitment = tree.commitment().expect("not empty");
    assert_eq!(commitment, TreeCommitment::from_root(&root, 2));
    assert_eq!(commitment.digest, commit_root(&root, 2));
    assert!(commitment.opens_to(&root));
    assert!(!commitment.opens_to(&[0u8; 32]));
    let empty: [&str; 0] = [];
    assert_eq!(MerkleTree::from_leaves(empty).commitment(), None);
}

#[cfg(feature = "serde")]
#[test]
fn serde_roundtrip() {
    let commitment = TreeCommitment::from_root(&[9u8; 32], 5);
    let json = serde_json::to_string(&commitment).expect("serialize");
    assert_eq!(
        serde_json::from_str::<TreeCommitment>(&json).expect("deserialize"),
        commitment
    );
}
