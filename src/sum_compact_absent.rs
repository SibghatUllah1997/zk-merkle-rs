/// Compact absence proof: several missing account ids, one shared neighbour set.
///
/// `compact` is a [`SumCompactMultiProof`] over every neighbour leaf the
/// queries need, so siblings that independent gap proofs would repeat are
/// stored once. `queries` keeps the order the caller asked in.
///
/// Verification checks the compact inclusion proof first, then that each
/// query sits strictly between two neighbours at consecutive leaf indices,
/// or below leaf 0, or above the last leaf. Like [`SumAbsenceProof`], this
/// assumes the tree was built from strictly sorted unique ids.
///
/// ```
/// use merkle_tree::sum::{MerkleSumTree, SumLeaf};
///
/// let tree = MerkleSumTree::from_sorted_leaves([
///     SumLeaf::new([1u8; 32], 40),
///     SumLeaf::new([3u8; 32], 8),
///     SumLeaf::new([5u8; 32], 2),
/// ])
/// .expect("sorted");
/// let proof = tree
///     .prove_absent_compact([[2u8; 32], [4u8; 32]])
///     .expect("missing");
/// assert_eq!(proof.len(), 2);
/// assert!(proof.matches_root(&tree.root_node().unwrap()).is_ok());
/// ```
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SumCompactAbsentProof {
    /// Account ids claimed to be missing, in caller order.
    pub queries: Vec<AccountId>,
    /// Compact inclusion proof for the neighbour leaves.
    pub compact: SumCompactMultiProof,
}

impl SumCompactAbsentProof {
    /// Number of account ids claimed to be missing.
    pub fn len(&self) -> usize {
        self.queries.len()
    }

    /// `true` when no accounts are claimed.
    pub fn is_empty(&self) -> bool {
        self.queries.is_empty()
    }

    /// Number of neighbour leaves the compact proof carries.
    pub fn neighbor_count(&self) -> usize {
        self.compact.len()
    }

    /// Check that every query is bounded by adjacent proven neighbours.
    fn check_bounds(&self) -> Result<(), AbsenceError> {
        if self.queries.is_empty() {
            return Ok(());
        }
        let leaves = &self.compact.leaves;
        let indices = &self.compact.indices;
        if leaves.is_empty() {
            return Err(AbsenceError::EmptyNeighbors);
        }
        if leaves
            .windows(2)
            .any(|pair| pair[0].account_id >= pair[1].account_id)
        {
            return Err(AbsenceError::NotBounded);
        }
        for query in &self.queries {
            let pos = leaves.partition_point(|leaf| leaf.account_id < *query);
            if leaves.get(pos).map(|leaf| leaf.account_id) == Some(*query) {
                return Err(AbsenceError::NotBounded);
            }
            match (pos.checked_sub(1), leaves.get(pos)) {
                (Some(left), Some(_)) => {
                    if indices[left] + 1 != indices[pos] {
                        return Err(AbsenceError::NotAdjacent {
                            left: indices[left],
                            right: indices[pos],
                        });
                    }
                }
                (Some(left), None) => {
                    if indices[left] + 1 != self.compact.leaf_count {
                        return Err(AbsenceError::NotLast {
                            index: indices[left],
                            leaf_count: self.compact.leaf_count,
                        });
                    }
                }
                (None, Some(_)) => {
                    if indices[0] != 0 {
                        return Err(AbsenceError::NotFirst { index: indices[0] });
                    }
                }
                (None, None) => return Err(AbsenceError::EmptyNeighbors),
            }
        }
        Ok(())
    }

    /// Verify the neighbours against a bare `root`, then that they bound every
    /// query.
    ///
    /// An empty query list matches any root. Use [`Self::verify`] against a
    /// [`SumCommitment`] to bind the published leaf count.
    pub fn matches_root(&self, root: &SumNode) -> Result<(), AbsenceError> {
        if self.queries.is_empty() {
            return Ok(());
        }
        self.compact.matches_root(root)?;
        self.check_bounds()
    }

    /// Like [`Self::matches_root`], but neighbour paths must match a
    /// published [`SumCommitment`].
    ///
    /// An empty query list proves nothing, so it does not verify.
    ///
    /// ```
    /// use merkle_tree::sum::{MerkleSumTree, SumLeaf};
    ///
    /// let tree = MerkleSumTree::from_sorted_leaves([
    ///     SumLeaf::new([1u8; 32], 40),
    ///     SumLeaf::new([3u8; 32], 8),
    /// ])
    /// .expect("sorted");
    /// let commitment = tree.commitment().expect("non-empty");
    /// let proof = tree.prove_absent_compact([[2u8; 32]]).expect("missing");
    /// assert!(proof.verify(&commitment).is_ok());
    /// let mut wrong = commitment;
    /// wrong.leaf_count = 3;
    /// assert!(proof.verify(&wrong).is_err());
    /// ```
    pub fn verify(&self, commitment: &SumCommitment) -> Result<(), AbsenceError> {
        if self.queries.is_empty() {
            return Err(AbsenceError::EmptyProof);
        }
        self.compact.verify(commitment)?;
        self.check_bounds()
    }
}

impl MerkleSumTree {
    /// Compact absence proof for `accounts`, sharing neighbour siblings.
    ///
    /// Returns `None` if the tree is empty or unsorted, or any requested id
    /// is present. Queries keep the caller's order and duplicates. An empty
    /// request yields an empty proof, including on an empty tree.
    ///
    /// ```
    /// use merkle_tree::sum::{MerkleSumTree, SumLeaf};
    ///
    /// let tree = MerkleSumTree::from_sorted_leaves([
    ///     SumLeaf::new([1u8; 32], 40),
    ///     SumLeaf::new([3u8; 32], 8),
    /// ])
    /// .expect("sorted");
    /// let proof = tree
    ///     .prove_absent_compact([[0u8; 32], [2u8; 32], [9u8; 32]])
    ///     .expect("missing");
    /// assert_eq!(proof.neighbor_count(), 2);
    /// assert!(tree.prove_absent_compact([[1u8; 32]]).is_none());
    /// ```
    pub fn prove_absent_compact<I>(&self, accounts: I) -> Option<SumCompactAbsentProof>
    where
        I: IntoIterator<Item = AccountId>,
    {
        let queries: Vec<AccountId> = accounts.into_iter().collect();
        if queries.is_empty() {
            return Some(SumCompactAbsentProof {
                queries,
                compact: self.prove_compact(core::iter::empty::<usize>())?,
            });
        }
        if self.leaves.is_empty() || !self.is_sorted_unique() {
            return None;
        }
        let mut indices = Vec::new();
        for query in &queries {
            match self
                .leaves
                .binary_search_by(|leaf| leaf.account_id.cmp(query))
            {
                Ok(_) => return None,
                Err(insert_at) => {
                    if let Some(left) = insert_at.checked_sub(1) {
                        indices.push(left);
                    }
                    if insert_at < self.leaves.len() {
                        indices.push(insert_at);
                    }
                }
            }
        }
        Some(SumCompactAbsentProof {
            queries,
            compact: self.prove_compact(indices)?,
        })
    }
}

/// Export a compact absence proof as `key=value` lines.
///
/// The neighbour leaves and siblings use the same lines as
/// [`sum_compact_to_text`]; each missing id follows as `query=<hex>`.
pub fn sum_compact_absent_to_text(proof: &SumCompactAbsentProof) -> String {
    let body = sum_compact_to_text(&proof.compact);
    let mut out = body.replacen("kind=sum-compact\n", "kind=sum-compact-absent\n", 1);
    for query in &proof.queries {
        out.push_str(&format!("query={}\n", to_hex32(query)));
    }
    out
}

/// Parse text written by [`sum_compact_absent_to_text`].
///
/// Blank lines and `#` comments are skipped. Unknown keys are rejected, and
/// a plain `kind=sum-compact` file is refused so the two formats cannot be
/// mixed up. Parsing does not verify; call [`SumCompactAbsentProof::verify`]
/// afterwards.
pub fn parse_sum_compact_absent_text(
    text: &str,
) -> Result<SumCompactAbsentProof, SumProofTextError> {
    let mut queries = Vec::new();
    let mut rest = String::new();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let bad = |message: String| SumProofTextError::BadLine {
            line: idx + 1,
            message,
        };
        if let Some((key, value)) = line.split_once('=') {
            match key.trim() {
                "query" => {
                    queries.push(try_from_hex32(value.trim()).map_err(|err| bad(err.to_string()))?);
                    rest.push('\n');
                    continue;
                }
                "kind" => {
                    if value.trim() != "sum-compact-absent" {
                        return Err(bad(format!(
                            "expected kind=sum-compact-absent, got {:?}",
                            value.trim()
                        )));
                    }
                    rest.push_str("kind=sum-compact\n");
                    continue;
                }
                _ => {}
            }
        }
        rest.push_str(line);
        rest.push('\n');
    }
    let compact = parse_sum_compact_text(&rest)?;
    Ok(SumCompactAbsentProof { queries, compact })
}
