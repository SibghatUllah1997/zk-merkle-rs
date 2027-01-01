//! Browser-facing verifiers built with `wasm-bindgen`.
//!
//! A user who downloads their proof of reserves should not have to install a
//! CLI to check it. These functions take the same text the `merkle` CLI
//! prints and answer with a [`Verdict`], so a static page can verify a proof
//! entirely client side.
//!
//! Every input is a string on purpose: a printed `n:hex` commitment and a
//! decimal index survive a copy and paste, and `u128` balances do not fit in
//! a JavaScript number.
//!
//! Nothing here throws. A bad hex string, a malformed proof, and a proof that
//! simply does not match all come back as `ok = false` with a reason, which
//! keeps the JavaScript side to a single `if`.
//!
//! ```
//! use merkle_tree::sum::{sum_proof_to_text, MerkleSumTree, SumLeaf};
//! use merkle_tree::wasm::verify_sum_proof;
//!
//! let leaves = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 2)];
//! let tree = MerkleSumTree::from_leaves(leaves).expect("no overflow");
//! let published = tree.commitment().expect("non-empty").to_string();
//! let text = sum_proof_to_text(&leaves[1], &tree.prove(1).expect("in range"));
//!
//! let verdict = verify_sum_proof(&text, &published);
//! assert!(verdict.ok());
//! assert_eq!(verdict.amount(), "2");
//!
//! let mut wrong = tree.commitment().expect("non-empty");
//! wrong.leaf_count += 1;
//! let wrong_count = verify_sum_proof(&text, &wrong.to_string());
//! assert!(!wrong_count.ok());
//! ```

use wasm_bindgen::prelude::wasm_bindgen;

#[cfg(feature = "zk-range")]
use crate::hashing::from_hex;
use crate::hashing::{to_hex32, try_from_hex32};
use crate::ordered::{OrderedCommitment, OrderedProof};
use crate::proof::parse_proof_steps;
use crate::sum::{parse_sum_absent_text, parse_sum_proof_text, SumCommitment};
use crate::verify_inclusion;
use crate::TreeCommitment;

/// Result of a browser-side verification.
///
/// `account` and `amount` are filled only for a sum-tree proof that parsed,
/// so a page can show which balance was checked even when the check fails.
/// `listed` and `total` are results, so they stay empty until a proof passes.
#[wasm_bindgen]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Verdict {
    ok: bool,
    listed: bool,
    reason: String,
    account: String,
    amount: String,
    total: String,
}

impl Verdict {
    fn pass() -> Self {
        Self {
            ok: true,
            ..Self::default()
        }
    }

    /// A pass that shows something to be in the tree.
    fn pass_listed() -> Self {
        Self {
            listed: true,
            ..Self::pass()
        }
    }

    fn fail(reason: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            ..Self::default()
        }
    }
}

#[wasm_bindgen]
impl Verdict {
    /// `true` only when the proof matched the published commitment.
    #[wasm_bindgen(getter)]
    pub fn ok(&self) -> bool {
        self.ok
    }

    /// `true` when the proof passed and shows the account, or the leaf, to be
    /// in the tree.
    ///
    /// An absence proof passes with `ok` set and this left `false`. Use this
    /// one to tell a customer that their balance is included.
    #[wasm_bindgen(getter)]
    pub fn listed(&self) -> bool {
        self.listed
    }

    /// Why verification failed; empty when [`Verdict::ok`] is `true`.
    #[wasm_bindgen(getter)]
    pub fn reason(&self) -> String {
        self.reason.clone()
    }

    /// Account id from a sum-tree proof as 64 hex characters, or empty.
    #[wasm_bindgen(getter)]
    pub fn account(&self) -> String {
        self.account.clone()
    }

    /// Balance from a sum-tree proof as a decimal string, or empty.
    #[wasm_bindgen(getter)]
    pub fn amount(&self) -> String {
        self.amount.clone()
    }

    /// Total of all balances behind the commitment, as a decimal string.
    ///
    /// Only an ordered-tree proof that passed fills it.
    #[wasm_bindgen(getter)]
    pub fn total(&self) -> String {
        self.total.clone()
    }
}

/// Verify a sum-tree proof written by `merkle sum-prove`.
///
/// `commitment` is the `n:hex` wrap the exchange published (`sum-build`
/// prints it). The proof text never carries it, so a forged file cannot
/// vouch for itself.
#[wasm_bindgen(js_name = verifySumProof)]
pub fn verify_sum_proof(proof_text: &str, commitment: &str) -> Verdict {
    let commitment: SumCommitment = match commitment.trim().parse() {
        Ok(commitment) => commitment,
        Err(err) => return Verdict::fail(format!("commitment: {err}")),
    };
    let (leaf, proof) = match parse_sum_proof_text(proof_text) {
        Ok(parsed) => parsed,
        Err(err) => return Verdict::fail(format!("proof: {err}")),
    };

    let mut verdict = match proof.verify(&leaf, &commitment) {
        Ok(()) => Verdict::pass_listed(),
        Err(err) => Verdict::fail(err.to_string()),
    };
    verdict.account = to_hex32(&leaf.account_id);
    verdict.amount = leaf.amount.to_string();
    verdict
}

/// Verify a non-inclusion proof written by `merkle sum-absent`.
///
/// `commitment` is the `n:hex` wrap the exchange published. The proof text
/// never carries it. `account` is the missing id; `amount` stays empty
/// because an absence proof has no single balance.
///
/// ```
/// use merkle_tree::sum::{sum_absent_to_text, MerkleSumTree, SumLeaf};
/// use merkle_tree::wasm::verify_sum_absent;
///
/// let tree = MerkleSumTree::from_sorted_leaves([
///     SumLeaf::new([1u8; 32], 40),
///     SumLeaf::new([3u8; 32], 8),
/// ])
/// .expect("sorted");
/// let published = tree.commitment().expect("non-empty").to_string();
/// let text = sum_absent_to_text(&tree.prove_absent(&[2u8; 32]).expect("missing"));
///
/// let verdict = verify_sum_absent(&text, &published);
/// assert!(verdict.ok());
/// assert_eq!(verdict.account(), merkle_tree::to_hex32(&[2u8; 32]));
///
/// let mut wrong = tree.commitment().expect("non-empty");
/// wrong.leaf_count += 1;
/// let wrong_count = verify_sum_absent(&text, &wrong.to_string());
/// assert!(!wrong_count.ok());
/// ```
#[wasm_bindgen(js_name = verifySumAbsent)]
pub fn verify_sum_absent(proof_text: &str, commitment: &str) -> Verdict {
    let commitment: SumCommitment = match commitment.trim().parse() {
        Ok(commitment) => commitment,
        Err(err) => return Verdict::fail(format!("commitment: {err}")),
    };
    let proof = match parse_sum_absent_text(proof_text) {
        Ok(parsed) => parsed,
        Err(err) => return Verdict::fail(format!("proof: {err}")),
    };

    let mut verdict = match proof.verify(&commitment) {
        Ok(()) => Verdict::pass(),
        Err(err) => Verdict::fail(err.to_string()),
    };
    verdict.account = to_hex32(&proof.query);
    verdict
}

/// Verify the answer written by `merkle ordered-prove`.
///
/// The text holds an inclusion proof or an absence proof, and `ok` only says
/// that it is valid. [`Verdict::listed`] says which answer it gives. `account`
/// is the customer's own id, typed by them and not read from the file, because
/// a proof about somebody else is valid too. `commitment` is the `n:hex` wrap
/// that `merkle ordered-build` printed.
///
/// ```
/// use merkle_tree::ordered::OrderedSumTree;
/// use merkle_tree::sum::SumLeaf;
/// use merkle_tree::to_hex32;
/// use merkle_tree::wasm::verify_ordered_proof;
///
/// let leaves = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([3u8; 32], 8)];
/// let tree = OrderedSumTree::from_sorted_leaves(leaves).expect("sorted");
/// let published = tree.commitment().expect("not empty").to_string();
///
/// let mine = [3u8; 32];
/// let text = tree.answer(&mine).expect("not empty").to_string();
/// let verdict = verify_ordered_proof(&text, &to_hex32(&mine), &published);
/// assert!(verdict.ok() && verdict.listed());
/// assert_eq!((verdict.amount(), verdict.total()), ("8".into(), "48".into()));
///
/// let gone = [2u8; 32];
/// let text = tree.answer(&gone).expect("not empty").to_string();
/// let verdict = verify_ordered_proof(&text, &to_hex32(&gone), &published);
/// assert!(verdict.ok() && !verdict.listed());
/// ```
#[wasm_bindgen(js_name = verifyOrderedProof)]
pub fn verify_ordered_proof(proof_text: &str, account: &str, commitment: &str) -> Verdict {
    let commitment: OrderedCommitment = match commitment.trim().parse() {
        Ok(commitment) => commitment,
        Err(err) => return Verdict::fail(format!("commitment: {err}")),
    };
    let account = match try_from_hex32(account.trim()) {
        Ok(account) => account,
        Err(err) => return Verdict::fail(format!("account: {err}")),
    };
    let proof: OrderedProof = match proof_text.parse() {
        Ok(proof) => proof,
        Err(err) => return Verdict::fail(format!("proof: {err}")),
    };

    let mut verdict = match proof.verify(&account, &commitment) {
        Ok(root) => Verdict {
            listed: proof.amount().is_some(),
            total: root.sum.to_string(),
            ..Verdict::pass()
        },
        Err(err) => Verdict::fail(err.to_string()),
    };
    verdict.account = to_hex32(proof.account());
    verdict.amount = proof
        .amount()
        .map_or_else(String::new, |amount| amount.to_string());
    verdict
}

/// Verify a plain-tree inclusion proof for `leaf` (UTF-8 bytes, as in the CLI).
///
/// `steps` uses the CLI path format, `R:<hex>,L:<hex>`; an empty string is the
/// path of a single-leaf tree. `commitment` is the `n:hex` wrap printed by
/// `merkle prove`, and `index` is the leaf's position in that tree.
#[wasm_bindgen(js_name = verifyInclusionProof)]
pub fn verify_inclusion_proof(leaf: &str, steps: &str, commitment: &str, index: &str) -> Verdict {
    let commitment: TreeCommitment = match commitment.trim().parse() {
        Ok(commitment) => commitment,
        Err(err) => return Verdict::fail(format!("commitment: {err}")),
    };
    let index_raw = index.trim();
    let index = match index_raw.parse::<usize>() {
        Ok(index) => index,
        Err(_) => return Verdict::fail(format!("index: invalid index {index_raw:?}")),
    };
    let steps = match parse_proof_steps(steps) {
        Ok(steps) => steps,
        Err(err) => return Verdict::fail(format!("steps: {err}")),
    };
    if verify_inclusion(leaf.as_bytes(), index, &steps, &commitment) {
        Verdict::pass_listed()
    } else {
        Verdict::fail("proof does not match the commitment")
    }
}

/// Verify a Halo 2 range proof that `amount` fits in 64 bits.
///
/// `amount` is a decimal `u128`. `proof_hex` is the transcript from
/// [`crate::generate_range_proof`]. The amount is a public instance; this
/// does not hide it. Needs the `zk-range` feature in addition to `wasm`.
#[cfg(feature = "zk-range")]
#[wasm_bindgen(js_name = verifyRangeProof)]
pub fn verify_range_proof_js(amount: &str, proof_hex: &str) -> Verdict {
    use crate::range::{verify_range_proof, RangeProof};

    let amount_raw = amount.trim();
    let parsed = match amount_raw.parse::<u128>() {
        Ok(parsed) => parsed,
        Err(_) => return Verdict::fail(format!("amount: invalid amount {amount_raw:?}")),
    };
    let bytes = match from_hex(proof_hex) {
        Ok(bytes) => bytes,
        Err(err) => return Verdict::fail(format!("proof: {err}")),
    };
    let mut verdict = match verify_range_proof(parsed, &RangeProof::from_bytes(bytes)) {
        Ok(()) => Verdict::pass(),
        Err(err) => Verdict::fail(err.to_string()),
    };
    verdict.amount = parsed.to_string();
    verdict
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ordered::OrderedSumTree;
    use crate::sum::{
        sum_absent_to_text, sum_proof_to_text, MerkleSumTree, SumCommitment, SumLeaf, SumNode,
    };
    use crate::MerkleTree;

    fn sum_fixture() -> (String, String) {
        let leaves = [
            SumLeaf::new([1u8; 32], 40),
            SumLeaf::new([2u8; 32], 2),
            SumLeaf::new([3u8; 32], 8),
        ];
        let tree = MerkleSumTree::from_leaves(leaves).expect("no overflow");
        let text = sum_proof_to_text(&leaves[2], &tree.prove(2).expect("in range"));
        (text, tree.commitment().expect("non-empty").to_string())
    }

    fn ordered_fixture() -> (OrderedSumTree, String) {
        let leaves = [2u8, 4, 6].map(|n| SumLeaf::new([n; 32], u128::from(n) * 10));
        let tree = OrderedSumTree::from_sorted_leaves(leaves).expect("sorted");
        let published = tree.commitment().expect("not empty").to_string();
        (tree, published)
    }

    #[test]
    fn ordered_answers_say_whether_the_account_is_listed() {
        let (tree, published) = ordered_fixture();
        for n in 1..=7u8 {
            let account = to_hex32(&[n; 32]);
            let text = tree.answer(&[n; 32]).expect("not empty").to_string();
            let pasted = format!("  0x{account}\n");
            let verdict = verify_ordered_proof(&text, &pasted, &format!(" {published} "));
            assert!(verdict.ok(), "{}", verdict.reason());
            assert_eq!(verdict.listed(), n % 2 == 0);
            assert_eq!(verdict.account(), account);
            assert_eq!(verdict.total(), "120");
            let amount = if n % 2 == 0 {
                (u32::from(n) * 10).to_string()
            } else {
                String::new()
            };
            assert_eq!(verdict.amount(), amount);
        }
    }

    #[test]
    fn ordered_failures_never_look_like_a_result() {
        let (tree, published) = ordered_fixture();
        let text = tree.answer(&[4u8; 32]).expect("not empty").to_string();
        let mine = to_hex32(&[4u8; 32]);
        let theirs = to_hex32(&[6u8; 32]);
        let richer = text.replace("amount=40", "amount=41");
        for (text, account, commitment, reason) in [
            (
                text.as_str(),
                theirs.as_str(),
                published.as_str(),
                "another account",
            ),
            (&richer, &mine, &published, "does not match the commitment"),
            (
                &text,
                &mine,
                &published.replace("3:", "4:"),
                "published count is 4",
            ),
            (&text, &mine, "zz", "commitment: "),
            (&text, "zz", &published, "account: "),
            ("kind=ordered\n", &mine, &published, "proof: "),
        ] {
            let verdict = verify_ordered_proof(text, account, commitment);
            assert!(!verdict.ok() && !verdict.listed());
            assert!(verdict.reason().contains(reason), "{}", verdict.reason());
            assert!(verdict.total().is_empty());
        }
    }

    #[test]
    fn only_an_inclusion_proof_counts_as_listed() {
        let (text, commitment) = sum_fixture();
        assert!(verify_sum_proof(&text, &commitment).listed());
        assert!(!verify_sum_proof(&text, "3:zz").listed());
        let (text, commitment) = absent_fixture();
        let verdict = verify_sum_absent(&text, &commitment);
        assert!(verdict.ok() && !verdict.listed());
    }

    #[test]
    fn sum_proof_passes_and_reports_the_leaf() {
        let (text, commitment) = sum_fixture();
        let verdict = verify_sum_proof(&text, &commitment);
        assert!(verdict.ok(), "{}", verdict.reason());
        assert!(verdict.reason().is_empty());
        assert_eq!(verdict.account(), to_hex32(&[3u8; 32]));
        assert_eq!(verdict.amount(), "8");
    }

    #[test]
    fn sum_proof_tolerates_pasted_whitespace() {
        let (text, commitment) = sum_fixture();
        let verdict = verify_sum_proof(&text, &format!("  {commitment}\n"));
        assert!(verdict.ok(), "{}", verdict.reason());
    }

    #[test]
    fn wrong_wrap_fails_but_still_names_the_leaf() {
        let (text, _commitment) = sum_fixture();
        let leaves = [
            SumLeaf::new([1u8; 32], 40),
            SumLeaf::new([2u8; 32], 2),
            SumLeaf::new([3u8; 32], 8),
        ];
        let tree = MerkleSumTree::from_leaves(leaves).expect("no overflow");
        let root = tree.root_node().expect("non-empty");
        let wrong = SumCommitment::from_root(&SumNode::new(root.hash, 49), 3);
        let verdict = verify_sum_proof(&text, &wrong.to_string());
        assert!(!verdict.ok());
        assert!(!verdict.reason().is_empty(), "{}", verdict.reason());
        assert_eq!(verdict.amount(), "8");
    }

    #[test]
    fn wrong_leaf_count_fails() {
        let (text, _commitment) = sum_fixture();
        let mut wrong: SumCommitment = sum_fixture().1.parse().unwrap();
        wrong.leaf_count += 1;
        let verdict = verify_sum_proof(&text, &wrong.to_string());
        assert!(!verdict.ok());
        assert!(verdict.reason().contains("4"), "{}", verdict.reason());
        assert_eq!(verdict.amount(), "8");
    }

    #[test]
    fn bad_inputs_fail_without_leaf_fields() {
        let (text, commitment) = sum_fixture();
        for verdict in [
            verify_sum_proof(&text, "zz"),
            verify_sum_proof(&text, "3:zz"),
            verify_sum_proof("amount=1\n", &commitment),
        ] {
            assert!(!verdict.ok());
            assert!(!verdict.reason().is_empty());
            assert!(verdict.account().is_empty());
            assert!(verdict.amount().is_empty());
        }
    }

    fn absent_fixture() -> (String, String) {
        let leaves = [
            SumLeaf::new([1u8; 32], 40),
            SumLeaf::new([3u8; 32], 8),
            SumLeaf::new([5u8; 32], 2),
        ];
        let tree = MerkleSumTree::from_sorted_leaves(leaves).expect("sorted");
        let text = sum_absent_to_text(&tree.prove_absent(&[2u8; 32]).expect("missing"));
        (text, tree.commitment().expect("non-empty").to_string())
    }

    #[test]
    fn sum_absent_passes_and_names_the_query() {
        let (text, commitment) = absent_fixture();
        let verdict = verify_sum_absent(&text, &commitment);
        assert!(verdict.ok(), "{}", verdict.reason());
        assert!(verdict.reason().is_empty());
        assert_eq!(verdict.account(), to_hex32(&[2u8; 32]));
        assert!(verdict.amount().is_empty());
    }

    #[test]
    fn sum_absent_tolerates_pasted_whitespace() {
        let (text, commitment) = absent_fixture();
        let verdict = verify_sum_absent(&text, &format!("  {commitment}\n"));
        assert!(verdict.ok(), "{}", verdict.reason());
    }

    #[test]
    fn sum_absent_wrong_wrap_fails_but_still_names_the_query() {
        let (text, _commitment) = absent_fixture();
        let leaves = [
            SumLeaf::new([1u8; 32], 40),
            SumLeaf::new([3u8; 32], 8),
            SumLeaf::new([5u8; 32], 2),
        ];
        let tree = MerkleSumTree::from_sorted_leaves(leaves).expect("sorted");
        let root = tree.root_node().expect("non-empty");
        let wrong = SumCommitment::from_root(&SumNode::new(root.hash, 49), 3);
        let verdict = verify_sum_absent(&text, &wrong.to_string());
        assert!(!verdict.ok());
        assert!(!verdict.reason().is_empty(), "{}", verdict.reason());
        assert_eq!(verdict.account(), to_hex32(&[2u8; 32]));
        assert!(verdict.amount().is_empty());
    }

    #[test]
    fn sum_absent_bad_inputs_fail_without_account() {
        let (text, commitment) = absent_fixture();
        for verdict in [
            verify_sum_absent(&text, "zz"),
            verify_sum_absent(&text, "3:zz"),
            verify_sum_absent("account=aa\n", &commitment),
        ] {
            assert!(!verdict.ok());
            assert!(!verdict.reason().is_empty());
            assert!(verdict.account().is_empty());
            assert!(verdict.amount().is_empty());
        }
    }

    #[test]
    fn sum_absent_rejects_a_query_rewritten_onto_a_neighbour() {
        let (text, commitment) = absent_fixture();
        let neighbour = to_hex32(&[1u8; 32]);
        let tampered = text.replacen(&to_hex32(&[2u8; 32]), &neighbour, 1);
        assert_ne!(tampered, text);
        let verdict = verify_sum_absent(&tampered, &commitment);
        assert!(!verdict.ok());
        assert!(verdict.reason().contains("bounded"), "{}", verdict.reason());
        assert_eq!(verdict.account(), neighbour);
    }

    #[test]
    fn sum_absent_covers_below_first_and_above_last() {
        let leaves = [SumLeaf::new([2u8; 32], 1), SumLeaf::new([4u8; 32], 1)];
        let tree = MerkleSumTree::from_sorted_leaves(leaves).expect("sorted");
        let commitment = tree.commitment().expect("non-empty").to_string();

        let below = sum_absent_to_text(&tree.prove_absent(&[1u8; 32]).expect("below"));
        let v = verify_sum_absent(&below, &commitment);
        assert!(v.ok(), "{}", v.reason());
        assert_eq!(v.account(), to_hex32(&[1u8; 32]));

        let above = sum_absent_to_text(&tree.prove_absent(&[9u8; 32]).expect("above"));
        let v = verify_sum_absent(&above, &commitment);
        assert!(v.ok(), "{}", v.reason());
        assert_eq!(v.account(), to_hex32(&[9u8; 32]));
    }

    #[test]
    fn plain_proof_round_trip() {
        let tree = MerkleTree::from_leaves(["a", "b", "c"]);
        let commitment = tree.commitment().expect("root").to_string();
        let proof = tree.prove(1).expect("proof");
        let steps: Vec<String> = proof.steps.iter().map(|s| s.to_string()).collect();
        let steps = steps.join(",");

        assert!(verify_inclusion_proof("b", &steps, &commitment, "1").ok());
        let wrong = verify_inclusion_proof("c", &steps, &commitment, "1");
        assert!(!wrong.ok());
        assert_eq!(wrong.reason(), "proof does not match the commitment");
        assert!(!verify_inclusion_proof("b", "X:00", &commitment, "1").ok());
        let wrong_index = verify_inclusion_proof("b", &steps, &commitment, "0");
        assert!(!wrong_index.ok());
        assert!(!verify_inclusion_proof("b", &steps, &commitment, "nope").ok());
    }

    #[test]
    fn single_leaf_tree_has_an_empty_path() {
        let tree = MerkleTree::from_leaves(["only"]);
        let commitment = tree.commitment().expect("root").to_string();
        assert!(verify_inclusion_proof("only", "", &commitment, "0").ok());
    }

    #[cfg(feature = "zk-range")]
    #[test]
    fn range_proof_rejects_a_non_numeric_amount() {
        let verdict = verify_range_proof_js("nope", "00");
        assert!(!verdict.ok());
        assert!(
            verdict.reason().contains("invalid amount"),
            "{}",
            verdict.reason()
        );
        assert!(verdict.amount().is_empty());
    }
}
