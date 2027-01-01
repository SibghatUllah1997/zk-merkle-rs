//! Text form of ordered-tree proofs, for files and for pasting into a page.

#[cfg(not(feature = "std"))]
use alloc::{format, string::String, string::ToString, vec::Vec};

use crate::hashing::{to_hex32, try_from_hex32};
use crate::ordered::{
    OrderedAbsenceProof, OrderedCommitment, OrderedGap, OrderedInclusionProof, OrderedNode,
    OrderedProofError, OrderedProofStep,
};
use crate::proof::SiblingSide;
use crate::sum::{set_once, AccountId, SumLeaf, SumProofTextError};

const LISTED: &str = "ordered";
const MISSING: &str = "ordered-absent";

/// The answer an exchange gives one customer: your balance is in the total, or
/// you are not listed.
///
/// It prints as `key=value` lines and parses back with `str::parse`:
///
/// ```text
/// kind=ordered                      kind=ordered-absent
/// account=<64 hex>                  account=<64 hex>
/// amount=<decimal>                  left=<node>
/// index=<leaf index>                right=<node>
/// leaf_count=<leaves>               step=<L|R>:<node>
/// step=<L|R>:<node>
/// ```
///
/// A `<node>` is `<hash>:<sum>:<first id>:<last id>`. An id outside the whole
/// tree has one `root=<node>` line in place of `left`, `right` and the steps.
/// The commitment is left out on purpose: it has to come from wherever it was
/// published, not from the file being checked.
///
/// ```
/// use merkle_tree::ordered::{OrderedProof, OrderedSumTree};
/// use merkle_tree::sum::SumLeaf;
///
/// let leaves = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([3u8; 32], 8)];
/// let tree = OrderedSumTree::from_sorted_leaves(leaves).expect("sorted");
/// let published = tree.commitment().expect("not empty");
///
/// let text = tree.answer(&[3u8; 32]).expect("not empty").to_string();
/// let answer: OrderedProof = text.parse().expect("same text");
/// assert_eq!(answer.amount(), Some(8));
/// let root = answer.verify(&[3u8; 32], &published).expect("valid");
/// assert_eq!(root.sum, 48);
///
/// let missing = tree.answer(&[2u8; 32]).expect("not empty");
/// assert_eq!(missing.amount(), None);
/// assert!(missing.verify(&[2u8; 32], &published).is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OrderedProof {
    /// The account is a leaf with this balance.
    Listed {
        /// Account id and balance.
        leaf: SumLeaf,
        /// Path to the root.
        proof: OrderedInclusionProof,
    },
    /// The account is not a leaf.
    Missing(OrderedAbsenceProof),
}

impl OrderedProof {
    /// The account this proof is about.
    pub fn account(&self) -> &AccountId {
        match self {
            Self::Listed { leaf, .. } => &leaf.account_id,
            Self::Missing(proof) => &proof.query,
        }
    }

    /// The claimed balance, or `None` for a missing account.
    pub fn amount(&self) -> Option<u128> {
        match self {
            Self::Listed { leaf, .. } => Some(leaf.amount),
            Self::Missing(_) => None,
        }
    }

    /// Check the proof for `account`, and return the published root node.
    ///
    /// The root holds the total that the balance counts toward. A valid proof
    /// about another account fails with [`OrderedProofError::WrongAccount`].
    /// `Ok` does not say which of the two answers it was; match on `self` or
    /// read [`Self::amount`].
    pub fn verify(
        &self,
        account: &AccountId,
        commitment: &OrderedCommitment,
    ) -> Result<OrderedNode, OrderedProofError> {
        if self.account() != account {
            return Err(OrderedProofError::WrongAccount);
        }
        match self {
            Self::Listed { leaf, proof } => proof.open(leaf, commitment),
            Self::Missing(proof) => proof.open(commitment),
        }
    }
}

struct Node<'a>(&'a OrderedNode);

impl core::fmt::Display for Node<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            to_hex32(&self.0.hash),
            self.0.sum,
            to_hex32(&self.0.first),
            to_hex32(&self.0.last)
        )
    }
}

impl core::fmt::Display for OrderedProof {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let steps: &[OrderedProofStep] = match self {
            Self::Listed { leaf, proof } => {
                writeln!(f, "kind={LISTED}\naccount={}", to_hex32(&leaf.account_id))?;
                writeln!(f, "amount={}", leaf.amount)?;
                writeln!(f, "index={}", proof.leaf_index)?;
                writeln!(f, "leaf_count={}", proof.leaf_count)?;
                &proof.steps
            }
            Self::Missing(proof) => {
                writeln!(f, "kind={MISSING}\naccount={}", to_hex32(&proof.query))?;
                match &proof.gap {
                    OrderedGap::Outside { root } => {
                        writeln!(f, "root={}", Node(root))?;
                        &[]
                    }
                    OrderedGap::Between { left, right, steps } => {
                        writeln!(f, "left={}\nright={}", Node(left), Node(right))?;
                        steps
                    }
                }
            }
        };
        for step in steps {
            writeln!(f, "step={}:{}", step.side.as_char(), Node(&step.sibling))?;
        }
        Ok(())
    }
}

/// `str::parse` also takes a leading `+`, so the digits are checked first.
fn parse_number<T: core::str::FromStr>(value: &str) -> Result<T, String> {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        if let Ok(number) = value.parse() {
            return Ok(number);
        }
    }
    Err(format!("invalid number {value:?}"))
}

fn parse_id(value: &str) -> Result<[u8; 32], String> {
    try_from_hex32(value).map_err(|err| err.to_string())
}

fn parse_node(value: &str) -> Result<OrderedNode, String> {
    let parts: Vec<&str> = value.split(':').collect();
    match parts.as_slice() {
        [hash, sum, first, last] => Ok(OrderedNode {
            hash: parse_id(hash)?,
            sum: parse_number(sum)?,
            first: parse_id(first)?,
            last: parse_id(last)?,
        }),
        _ => Err(String::from("a node is hash:sum:first:last")),
    }
}

fn parse_step(value: &str) -> Result<OrderedProofStep, String> {
    let (side, node) = value.split_once(':').unwrap_or((value, ""));
    Ok(OrderedProofStep {
        side: SiblingSide::from_label(side)
            .ok_or_else(|| format!("step side {side:?} is not L or R"))?,
        sibling: parse_node(node)?,
    })
}

/// Everything a proof file can hold, before its kind decides what it must.
#[derive(Default)]
struct Fields {
    kind: Option<String>,
    account: Option<AccountId>,
    amount: Option<u128>,
    index: Option<usize>,
    leaf_count: Option<usize>,
    root: Option<OrderedNode>,
    left: Option<OrderedNode>,
    right: Option<OrderedNode>,
    steps: Vec<OrderedProofStep>,
}

impl core::str::FromStr for OrderedProof {
    type Err = SumProofTextError;

    /// Blank lines and `#` comments are skipped. An unknown, repeated or
    /// misplaced key is an error. Parsing does not verify anything.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let mut fields = Fields::default();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = |message| SumProofTextError::BadLine {
                line: i + 1,
                message,
            };
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| bad(String::from("expected key=value")))?;
            let (key, value) = (key.trim(), value.trim());
            match key {
                "kind" => set_once(&mut fields.kind, String::from(value), "kind")?,
                "account" => {
                    let id = parse_id(value).map_err(bad)?;
                    set_once(&mut fields.account, id, "account")?;
                }
                "amount" => {
                    let amount = parse_number(value).map_err(bad)?;
                    set_once(&mut fields.amount, amount, "amount")?;
                }
                "index" => {
                    let index = parse_number(value).map_err(bad)?;
                    set_once(&mut fields.index, index, "index")?;
                }
                "leaf_count" => {
                    let count = parse_number(value).map_err(bad)?;
                    set_once(&mut fields.leaf_count, count, "leaf_count")?;
                }
                "root" => {
                    let node = parse_node(value).map_err(bad)?;
                    set_once(&mut fields.root, node, "root")?;
                }
                "left" => {
                    let node = parse_node(value).map_err(bad)?;
                    set_once(&mut fields.left, node, "left")?;
                }
                "right" => {
                    let node = parse_node(value).map_err(bad)?;
                    set_once(&mut fields.right, node, "right")?;
                }
                "step" => fields.steps.push(parse_step(value).map_err(bad)?),
                other => return Err(bad(format!("unknown key {other:?}"))),
            }
        }
        fields.finish()
    }
}

impl Fields {
    fn finish(self) -> Result<OrderedProof, SumProofTextError> {
        use SumProofTextError::{Misplaced, Missing};

        let kind = self.kind.ok_or(Missing("kind"))?;
        let account = self.account.ok_or(Missing("account"))?;
        let no_node = |node: &Option<OrderedNode>, key| match node {
            Some(_) => Err(Misplaced(key)),
            None => Ok(()),
        };
        match kind.as_str() {
            LISTED => {
                no_node(&self.root, "root")?;
                no_node(&self.left, "left")?;
                no_node(&self.right, "right")?;
                Ok(OrderedProof::Listed {
                    leaf: SumLeaf::new(account, self.amount.ok_or(Missing("amount"))?),
                    proof: OrderedInclusionProof {
                        leaf_index: self.index.ok_or(Missing("index"))?,
                        leaf_count: self.leaf_count.ok_or(Missing("leaf_count"))?,
                        steps: self.steps,
                    },
                })
            }
            MISSING => {
                if self.amount.is_some() {
                    return Err(Misplaced("amount"));
                }
                if self.index.is_some() {
                    return Err(Misplaced("index"));
                }
                if self.leaf_count.is_some() {
                    return Err(Misplaced("leaf_count"));
                }
                let gap = if let Some(root) = self.root {
                    no_node(&self.left, "left")?;
                    no_node(&self.right, "right")?;
                    if !self.steps.is_empty() {
                        return Err(Misplaced("step"));
                    }
                    OrderedGap::Outside { root }
                } else {
                    OrderedGap::Between {
                        left: self.left.ok_or(Missing("left"))?,
                        right: self.right.ok_or(Missing("right"))?,
                        steps: self.steps,
                    }
                };
                Ok(OrderedProof::Missing(OrderedAbsenceProof {
                    query: account,
                    gap,
                }))
            }
            _ => Err(SumProofTextError::UnknownKind(kind)),
        }
    }
}
