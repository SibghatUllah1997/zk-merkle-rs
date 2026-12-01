/// How a known node at a compact-sum layer combines with its neighbour.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SumCompactKind {
    /// Odd last node: it is copied to the next layer with no extra hash.
    PromoteAlone,
    /// The next known index is this node's sibling.
    KnownPair,
    /// The sibling is not among the known indices; it comes from the proof.
    External,
}

fn classify_sum_compact_sibling(
    index: usize,
    next_known: Option<usize>,
    layer_len: usize,
) -> SumCompactKind {
    let sibling = index ^ 1;
    if sibling >= layer_len {
        SumCompactKind::PromoteAlone
    } else if next_known == Some(sibling) {
        SumCompactKind::KnownPair
    } else {
        SumCompactKind::External
    }
}

fn unique_sorted_indices<I>(indices: I, leaf_count: usize) -> Option<Vec<usize>>
where
    I: IntoIterator<Item = usize>,
{
    let mut out: Vec<usize> = indices.into_iter().collect();
    for &index in &out {
        if index >= leaf_count {
            return None;
        }
    }
    out.sort_unstable();
    out.dedup();
    Some(out)
}

/// Compact multi-account inclusion proof: shared siblings stored once.
///
/// `indices` are unique and sorted. `leaves[i]` is the leaf at `indices[i]`.
/// `siblings` is the extra `(hash, sum)` nodes a verifier needs, in the
/// order a bottom-up walk consumes them. Odd last nodes are promoted, not
/// padded, matching [`MerkleSumTree::from_leaves`].
///
/// An empty index list is a vacuous proof. Proving every leaf yields an
/// empty sibling list, because every parent is determined by the provided
/// leaves (and promotions).
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SumCompactMultiProof {
    /// Number of leaves in the tree this proof was generated from.
    pub leaf_count: usize,
    /// Sorted unique leaf indices covered by this proof.
    pub indices: Vec<usize>,
    /// Leaves matching [`Self::indices`].
    pub leaves: Vec<SumLeaf>,
    /// Sibling nodes consumed left-to-right, leaf layer toward the root.
    pub siblings: Vec<SumNode>,
}

impl SumCompactMultiProof {
    /// Number of accounts covered by this proof.
    pub fn len(&self) -> usize {
        self.indices.len()
    }

    /// `true` when no accounts are claimed.
    pub fn is_empty(&self) -> bool {
        self.indices.is_empty()
    }

    /// Borrow the sorted unique indices.
    pub fn indices(&self) -> &[usize] {
        &self.indices
    }

    /// Number of extra sibling nodes stored in this proof.
    pub fn sibling_count(&self) -> usize {
        self.siblings.len()
    }

    /// Account ids covered by this proof, in index order.
    pub fn accounts(&self) -> Vec<AccountId> {
        self.leaves.iter().map(|leaf| leaf.account_id).collect()
    }

    fn structure_ok(&self) -> bool {
        if self.indices.len() != self.leaves.len() {
            return false;
        }
        for (i, &index) in self.indices.iter().enumerate() {
            if index >= self.leaf_count {
                return false;
            }
            if i > 0 && self.indices[i - 1] >= index {
                return false;
            }
        }
        true
    }

    /// Verify every claimed leaf against the same published root.
    ///
    /// An empty index list is treated as vacuously true for any root.
    pub fn verify(&self, root: &SumNode) -> Result<(), SumProofError> {
        if !self.structure_ok() {
            return Err(SumProofError::CompactShape);
        }
        if self.indices.is_empty() {
            return Ok(());
        }

        let mut known_idx = self.indices.clone();
        let mut known_node: Vec<SumNode> = self.leaves.iter().map(SumLeaf::node).collect();
        let mut sib_pos = 0usize;
        let mut layer_len = self.leaf_count;

        while layer_len > 1 {
            let mut parents_idx = Vec::with_capacity(known_idx.len());
            let mut parents_node = Vec::with_capacity(known_idx.len());
            let mut i = 0;
            while i < known_idx.len() {
                let idx = known_idx[i];
                if idx >= layer_len {
                    return Err(SumProofError::CompactShape);
                }
                let node = known_node[i];
                let next = known_idx.get(i + 1).copied();
                let parent_node = match classify_sum_compact_sibling(idx, next, layer_len) {
                    SumCompactKind::PromoteAlone => node,
                    SumCompactKind::KnownPair => {
                        let right = known_node[i + 1];
                        i += 1;
                        SumNode::parent(&node, &right)?
                    }
                    SumCompactKind::External => {
                        let Some(&sibling) = self.siblings.get(sib_pos) else {
                            return Err(SumProofError::MissingSibling);
                        };
                        sib_pos += 1;
                        if idx % 2 == 1 {
                            SumNode::parent(&sibling, &node)?
                        } else {
                            SumNode::parent(&node, &sibling)?
                        }
                    }
                };
                let parent = idx / 2;
                if parents_idx.last().copied() == Some(parent) {
                    return Err(SumProofError::CompactShape);
                }
                parents_idx.push(parent);
                parents_node.push(parent_node);
                i += 1;
            }
            known_idx = parents_idx;
            known_node = parents_node;
            layer_len = (layer_len + 1) / 2;
        }

        if sib_pos != self.siblings.len() {
            return Err(SumProofError::ExtraSiblings);
        }
        if known_node.len() != 1 {
            return Err(SumProofError::CompactShape);
        }
        if known_node[0].hash != root.hash {
            return Err(SumProofError::HashMismatch);
        }
        if known_node[0].sum != root.sum {
            return Err(SumProofError::SumMismatch {
                computed: known_node[0].sum,
                expected: root.sum,
            });
        }
        Ok(())
    }

    /// Verify against a published [`commit_sum_root`] wrap for `leaf_count`
    /// accounts.
    pub fn verify_committed(
        &self,
        commitment: [u8; 32],
        leaf_count: usize,
    ) -> Result<(), SumProofError> {
        if self.leaf_count != leaf_count {
            return Err(SumProofError::CountMismatch {
                claimed: self.leaf_count,
                expected: leaf_count,
            });
        }
        if self.indices.is_empty() {
            return Ok(());
        }
        // Rebuild the bare root first so a bad path fails before the wrap.
        // We need the reconstructed SumNode; verify() only checks it. Walk
        // once more via a helper that returns the node.
        let root = self.rebuilt_root()?;
        if commit_sum_root(&root, leaf_count as u64) != commitment {
            return Err(SumProofError::CommitmentMismatch);
        }
        Ok(())
    }

    fn rebuilt_root(&self) -> Result<SumNode, SumProofError> {
        // verify() already checks hash/sum against a given root. Reconstruct
        // by running the same walk and returning the parent.
        if !self.structure_ok() {
            return Err(SumProofError::CompactShape);
        }
        if self.indices.is_empty() {
            return Err(SumProofError::CompactShape);
        }
        let mut known_idx = self.indices.clone();
        let mut known_node: Vec<SumNode> = self.leaves.iter().map(SumLeaf::node).collect();
        let mut sib_pos = 0usize;
        let mut layer_len = self.leaf_count;
        while layer_len > 1 {
            let mut parents_idx = Vec::with_capacity(known_idx.len());
            let mut parents_node = Vec::with_capacity(known_idx.len());
            let mut i = 0;
            while i < known_idx.len() {
                let idx = known_idx[i];
                if idx >= layer_len {
                    return Err(SumProofError::CompactShape);
                }
                let node = known_node[i];
                let next = known_idx.get(i + 1).copied();
                let parent_node = match classify_sum_compact_sibling(idx, next, layer_len) {
                    SumCompactKind::PromoteAlone => node,
                    SumCompactKind::KnownPair => {
                        let right = known_node[i + 1];
                        i += 1;
                        SumNode::parent(&node, &right)?
                    }
                    SumCompactKind::External => {
                        let Some(&sibling) = self.siblings.get(sib_pos) else {
                            return Err(SumProofError::MissingSibling);
                        };
                        sib_pos += 1;
                        if idx % 2 == 1 {
                            SumNode::parent(&sibling, &node)?
                        } else {
                            SumNode::parent(&node, &sibling)?
                        }
                    }
                };
                let parent = idx / 2;
                if parents_idx.last().copied() == Some(parent) {
                    return Err(SumProofError::CompactShape);
                }
                parents_idx.push(parent);
                parents_node.push(parent_node);
                i += 1;
            }
            known_idx = parents_idx;
            known_node = parents_node;
            layer_len = (layer_len + 1) / 2;
        }
        if sib_pos != self.siblings.len() || known_node.len() != 1 {
            return Err(SumProofError::CompactShape);
        }
        Ok(known_node[0])
    }
}

impl MerkleSumTree {
    /// Bundle a compact inclusion proof for `indices`, storing each unique
    /// sibling once.
    ///
    /// Indices are sorted and de-duplicated. Returns `None` if any index is
    /// out of range. An empty request succeeds with no siblings.
    ///
    /// ```
    /// use merkle_tree::sum::{MerkleSumTree, SumLeaf};
    ///
    /// let tree = MerkleSumTree::from_leaves([
    ///     SumLeaf::new([1u8; 32], 40),
    ///     SumLeaf::new([2u8; 32], 2),
    ///     SumLeaf::new([3u8; 32], 8),
    /// ])
    /// .expect("no overflow");
    /// let compact = tree.prove_compact([2, 0, 2]).expect("in range");
    /// assert_eq!(compact.indices(), &[0, 2]);
    /// assert!(compact.verify(&tree.root_node().unwrap()).is_ok());
    /// ```
    pub fn prove_compact<I>(&self, indices: I) -> Option<SumCompactMultiProof>
    where
        I: IntoIterator<Item = usize>,
    {
        let leaf_count = self.len();
        let indices = unique_sorted_indices(indices, leaf_count)?;
        if indices.is_empty() {
            return Some(SumCompactMultiProof {
                leaf_count,
                indices,
                leaves: Vec::new(),
                siblings: Vec::new(),
            });
        }

        let leaves: Vec<SumLeaf> = indices.iter().map(|&i| self.leaves[i]).collect();
        let mut siblings = Vec::new();
        let mut known = indices.clone();
        let mut layer_len = leaf_count;
        let last_level = self.layer_count().saturating_sub(1);

        for level in 0..last_level {
            let layer = self.layer_nodes(level)?;
            let mut parents = Vec::with_capacity(known.len());
            let mut i = 0;
            while i < known.len() {
                let idx = known[i];
                let next = known.get(i + 1).copied();
                match classify_sum_compact_sibling(idx, next, layer_len) {
                    SumCompactKind::PromoteAlone => {}
                    SumCompactKind::KnownPair => {
                        i += 1;
                    }
                    SumCompactKind::External => {
                        siblings.push(*layer.get(idx ^ 1)?);
                    }
                }
                let parent = idx / 2;
                if parents.last().copied() != Some(parent) {
                    parents.push(parent);
                }
                i += 1;
            }
            known = parents;
            layer_len = (layer_len + 1) / 2;
        }

        Some(SumCompactMultiProof {
            leaf_count,
            indices,
            leaves,
            siblings,
        })
    }

    /// Compact multiproof covering every leaf, in index order.
    ///
    /// Always succeeds. Because every leaf is provided, the sibling list is
    /// empty.
    pub fn prove_compact_all(&self) -> SumCompactMultiProof {
        self.prove_compact(0..self.len()).unwrap_or_default()
    }

    /// Compact proof for the given account ids, sorted by leaf index.
    ///
    /// Returns `None` if any id is missing.
    pub fn prove_accounts_compact<I>(&self, accounts: I) -> Option<SumCompactMultiProof>
    where
        I: IntoIterator<Item = AccountId>,
    {
        let mut indices = Vec::new();
        for account in accounts {
            indices.push(self.position(&account)?);
        }
        self.prove_compact(indices)
    }
}

/// Export a compact sum-tree multiproof as `key=value` lines.
pub fn sum_compact_to_text(proof: &SumCompactMultiProof) -> String {
    let mut out = format!(
        "kind=sum-compact\nleaf_count={}\ncount={}\n",
        proof.leaf_count,
        proof.indices.len()
    );
    for (i, (index, leaf)) in proof.indices.iter().zip(proof.leaves.iter()).enumerate() {
        out.push_str(&format!(
            "{i}.account={}\n{i}.amount={}\n{i}.index={}\n",
            to_hex32(&leaf.account_id),
            leaf.amount,
            index,
        ));
    }
    for sibling in &proof.siblings {
        out.push_str(&format!(
            "sibling={}:{}\n",
            to_hex32(&sibling.hash),
            sibling.sum
        ));
    }
    out
}

/// Parse text written by [`sum_compact_to_text`].
///
/// Blank lines and `#` comments are skipped. Unknown keys are rejected.
/// Parsing does not verify; call [`SumCompactMultiProof::verify`] afterwards.
pub fn parse_sum_compact_text(text: &str) -> Result<SumCompactMultiProof, SumProofTextError> {
    let mut kind = None;
    let mut leaf_count = None;
    let mut count = None;
    let mut accounts: Vec<Option<AccountId>> = Vec::new();
    let mut amounts: Vec<Option<u128>> = Vec::new();
    let mut indices: Vec<Option<usize>> = Vec::new();
    let mut siblings = Vec::new();

    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let bad = |message: String| SumProofTextError::BadLine {
            line: idx + 1,
            message,
        };
        let (key, value) = line
            .split_once('=')
            .ok_or_else(|| bad(String::from("expected key=value")))?;
        let value = value.trim();
        let key = key.trim();
        match key {
            "kind" => {
                if value != "sum-compact" {
                    return Err(bad(format!("expected kind=sum-compact, got {value:?}")));
                }
                set_once(&mut kind, (), "kind")?;
            }
            "leaf_count" => {
                let v = value
                    .parse::<usize>()
                    .map_err(|_| bad(format!("invalid leaf_count {value:?}")))?;
                set_once(&mut leaf_count, v, "leaf_count")?;
            }
            "count" => {
                let v = value
                    .parse::<usize>()
                    .map_err(|_| bad(format!("invalid count {value:?}")))?;
                set_once(&mut count, v, "count")?;
            }
            "sibling" => {
                let (hash_raw, sum_raw) = value.split_once(':').ok_or_else(|| {
                    bad(String::from("sibling must be hash:sum"))
                })?;
                let hash = try_from_hex32(hash_raw).map_err(|err| bad(err.to_string()))?;
                let sum = sum_raw
                    .parse::<u128>()
                    .map_err(|_| bad(format!("invalid sibling sum {sum_raw:?}")))?;
                siblings.push(SumNode { hash, sum });
            }
            other => {
                let (item, field) = parse_item_key(other).ok_or_else(|| {
                    bad(format!("unknown key {other:?}"))
                })?;
                while accounts.len() <= item {
                    accounts.push(None);
                    amounts.push(None);
                    indices.push(None);
                }
                match field {
                    "account" => {
                        let id = try_from_hex32(value).map_err(|err| bad(err.to_string()))?;
                        if accounts[item].is_some() {
                            return Err(SumProofTextError::Duplicate("account"));
                        }
                        accounts[item] = Some(id);
                    }
                    "amount" => {
                        let amount = value
                            .parse::<u128>()
                            .map_err(|_| bad(format!("invalid amount {value:?}")))?;
                        if amounts[item].is_some() {
                            return Err(SumProofTextError::Duplicate("amount"));
                        }
                        amounts[item] = Some(amount);
                    }
                    "index" => {
                        let index = value
                            .parse::<usize>()
                            .map_err(|_| bad(format!("invalid index {value:?}")))?;
                        if indices[item].is_some() {
                            return Err(SumProofTextError::Duplicate("index"));
                        }
                        indices[item] = Some(index);
                    }
                    _ => return Err(bad(format!("unknown key {other:?}"))),
                }
            }
        }
    }

    kind.ok_or(SumProofTextError::Missing("kind"))?;
    let leaf_count = leaf_count.ok_or(SumProofTextError::Missing("leaf_count"))?;
    let count = count.ok_or(SumProofTextError::Missing("count"))?;
    if accounts.len() != count || amounts.len() != count || indices.len() != count {
        return Err(SumProofTextError::BadLine {
            line: 0,
            message: format!("expected {count} items"),
        });
    }
    let mut leaves = Vec::with_capacity(count);
    let mut out_indices = Vec::with_capacity(count);
    for i in 0..count {
        let account = accounts[i].ok_or(SumProofTextError::Missing("account"))?;
        let amount = amounts[i].ok_or(SumProofTextError::Missing("amount"))?;
        let index = indices[i].ok_or(SumProofTextError::Missing("index"))?;
        leaves.push(SumLeaf::new(account, amount));
        out_indices.push(index);
    }
    Ok(SumCompactMultiProof {
        leaf_count,
        indices: out_indices,
        leaves,
        siblings,
    })
}
