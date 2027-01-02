/// One account whose balance differs between two snapshots.
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SumAmountChange {
    /// Account whose balance moved.
    pub account_id: AccountId,
    /// Balance in the earlier snapshot.
    pub before: u128,
    /// Balance in the later snapshot.
    pub after: u128,
}

/// Which way one account's balance moved between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumChangeDirection {
    /// The later balance is larger.
    Increased,
    /// The later balance is smaller.
    Decreased,
    /// Both balances are equal. A diff never lists such an account as changed.
    Unchanged,
}

impl SumAmountChange {
    /// How far the balance moved, whichever way it went.
    ///
    /// ```
    /// use merkle_tree::sum::SumAmountChange;
    ///
    /// let up = SumAmountChange { account_id: [1u8; 32], before: 10, after: 25 };
    /// let down = SumAmountChange { account_id: [1u8; 32], before: 25, after: 10 };
    /// assert_eq!(up.abs_change(), 15);
    /// assert_eq!(down.abs_change(), 15);
    /// ```
    pub fn abs_change(&self) -> u128 {
        self.before.abs_diff(self.after)
    }

    /// Which way the balance moved.
    ///
    /// ```
    /// use merkle_tree::sum::{SumAmountChange, SumChangeDirection};
    ///
    /// let up = SumAmountChange { account_id: [1u8; 32], before: 10, after: 25 };
    /// assert_eq!(up.direction(), SumChangeDirection::Increased);
    /// ```
    pub fn direction(&self) -> SumChangeDirection {
        match self.after.cmp(&self.before) {
            core::cmp::Ordering::Greater => SumChangeDirection::Increased,
            core::cmp::Ordering::Less => SumChangeDirection::Decreased,
            core::cmp::Ordering::Equal => SumChangeDirection::Unchanged,
        }
    }
}

/// Net movement of the published liability total between two snapshots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumNetChange {
    /// Both snapshots add up to the same total.
    Unchanged,
    /// The later total is larger by this much.
    Increase(u128),
    /// The later total is smaller by this much.
    Decrease(u128),
}

/// Why two sets of sum leaves could not be compared.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumDiffError {
    /// The earlier snapshot lists this account id more than once.
    DuplicateBefore(AccountId),
    /// The later snapshot lists this account id more than once.
    DuplicateAfter(AccountId),
    /// A snapshot total overflowed `u128`.
    Overflow(SumOverflow),
}

impl core::fmt::Display for SumDiffError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SumDiffError::DuplicateBefore(id) => {
                write!(f, "earlier snapshot repeats account {}", to_hex32(id))
            }
            SumDiffError::DuplicateAfter(id) => {
                write!(f, "later snapshot repeats account {}", to_hex32(id))
            }
            SumDiffError::Overflow(err) => write!(f, "{err}"),
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for SumDiffError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SumDiffError::Overflow(err) => Some(err),
            _ => None,
        }
    }
}

impl From<SumOverflow> for SumDiffError {
    fn from(err: SumOverflow) -> Self {
        SumDiffError::Overflow(err)
    }
}

/// What changed between two proof-of-reserves snapshots.
///
/// Every list is sorted by account id, so the same pair of snapshots always
/// gives the same diff no matter what order the leaves were listed in.
///
/// ```
/// use merkle_tree::sum::{diff_sum_leaves, SumLeaf, SumNetChange};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([2u8; 32], 25), SumLeaf::new([3u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(diff.removed.len(), 1);
/// assert_eq!(diff.added.len(), 1);
/// assert_eq!(diff.changed[0].after, 25);
/// assert_eq!(diff.net_change(), SumNetChange::Decrease(20));
/// ```
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SumDiff {
    /// Accounts only in the later snapshot.
    pub added: Vec<SumLeaf>,
    /// Accounts only in the earlier snapshot.
    pub removed: Vec<SumLeaf>,
    /// Accounts in both snapshots with different balances.
    pub changed: Vec<SumAmountChange>,
    /// Accounts in both snapshots with the same balance.
    pub unchanged: usize,
    /// Liability total of the earlier snapshot.
    pub total_before: u128,
    /// Liability total of the later snapshot.
    pub total_after: u128,
}

impl SumDiff {
    /// True when the two snapshots hold the same accounts and balances.
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    /// Number of accounts that were added, removed or changed.
    pub fn len(&self) -> usize {
        self.added.len() + self.removed.len() + self.changed.len()
    }

    /// How many changed accounts gained balance.
    pub fn increased_count(&self) -> usize {
        self.count_direction(SumChangeDirection::Increased)
    }

    /// How many changed accounts lost balance.
    pub fn decreased_count(&self) -> usize {
        self.count_direction(SumChangeDirection::Decreased)
    }

    /// How much the risen balances increased, added together.
    ///
    /// Added and removed accounts are ignored. For a well-formed diff the
    /// total cannot overflow `u128`, because it cannot exceed `total_after`.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([1u8; 32], 55), SumLeaf::new([2u8; 32], 5)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.increased_total(), 15);
    /// assert_eq!(diff.decreased_total(), 5);
    /// ```
    pub fn increased_total(&self) -> u128 {
        self.total_direction(SumChangeDirection::Increased)
    }

    /// How much the fallen balances decreased, added together.
    ///
    /// Added and removed accounts are ignored. For a well-formed diff the
    /// total cannot overflow `u128`, because it cannot exceed `total_before`.
    pub fn decreased_total(&self) -> u128 {
        self.total_direction(SumChangeDirection::Decreased)
    }

    /// How much value moved among existing accounts, both ways.
    ///
    /// This is inflow plus outflow. Added and removed accounts are ignored.
    /// A swap that leaves the published total flat still shows the full
    /// two-way movement. Saturates at `u128::MAX` if the two directional
    /// totals cannot be added.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([1u8; 32], 55), SumLeaf::new([2u8; 32], 5)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.increased_total(), 15);
    /// assert_eq!(diff.decreased_total(), 5);
    /// assert_eq!(diff.turnover(), 20);
    /// ```
    pub fn turnover(&self) -> u128 {
        self.increased_total()
            .saturating_add(self.decreased_total())
    }

    /// How much value the later snapshot holds in accounts that were not
    /// in the earlier one.
    ///
    /// Changed balances are ignored. For a well-formed diff the total cannot
    /// overflow `u128`, because it cannot exceed `total_after`.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([2u8; 32], 10), SumLeaf::new([3u8; 32], 5)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.added_total(), 5);
    /// assert_eq!(diff.removed_total(), 40);
    /// ```
    pub fn added_total(&self) -> u128 {
        Self::leaf_amount_total(&self.added)
    }

    /// How much value the earlier snapshot held in accounts that are gone
    /// from the later one.
    ///
    /// Changed balances are ignored. For a well-formed diff the total cannot
    /// overflow `u128`, because it cannot exceed `total_before`.
    pub fn removed_total(&self) -> u128 {
        Self::leaf_amount_total(&self.removed)
    }

    /// How much value appeared or disappeared with new and dropped accounts.
    ///
    /// This is added amount plus removed amount. Changed balances are ignored.
    /// Replacing one account with another of the same size still shows the
    /// full two-sided movement. Saturates at `u128::MAX` if the two sides
    /// cannot be added.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([2u8; 32], 10), SumLeaf::new([3u8; 32], 5)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.added_total(), 5);
    /// assert_eq!(diff.removed_total(), 40);
    /// assert_eq!(diff.churn(), 45);
    /// ```
    pub fn churn(&self) -> u128 {
        self.added_total().saturating_add(self.removed_total())
    }

    /// How much value moved in total: changed balances plus opens and closes.
    ///
    /// This is turnover plus churn. A mix of reallocating existing accounts
    /// and replacing them still shows the full movement, even when the
    /// published total is flat. Saturates at `u128::MAX` if the two buckets
    /// cannot be added.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([2u8; 32], 25), SumLeaf::new([3u8; 32], 5)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.turnover(), 15);
    /// assert_eq!(diff.churn(), 45);
    /// assert_eq!(diff.volume(), 60);
    /// ```
    pub fn volume(&self) -> u128 {
        self.turnover().saturating_add(self.churn())
    }

    fn leaf_amount_total(leaves: &[SumLeaf]) -> u128 {
        leaves
            .iter()
            .fold(0u128, |acc, leaf| acc.saturating_add(leaf.amount))
    }

    fn count_direction(&self, direction: SumChangeDirection) -> usize {
        self.changed
            .iter()
            .filter(|change| change.direction() == direction)
            .count()
    }

    fn total_direction(&self, direction: SumChangeDirection) -> u128 {
        self.changed
            .iter()
            .filter(|change| change.direction() == direction)
            .fold(0u128, |acc, change| acc.saturating_add(change.abs_change()))
    }

    /// The changed account whose balance moved the most, up or down. Ties go
    /// to the lowest account id. `None` when no balance changed.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([1u8; 32], 45), SumLeaf::new([2u8; 32], 100)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.largest_change().unwrap().account_id, [2u8; 32]);
    /// ```
    pub fn largest_change(&self) -> Option<&SumAmountChange> {
        self.largest_move(None)
    }

    /// The changed account whose balance rose the most. Ties go to the lowest
    /// account id. `None` when no balance increased.
    ///
    /// Added and removed accounts are ignored. Use [`Self::largest_added`] for
    /// a newly appearing balance.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([1u8; 32], 45), SumLeaf::new([2u8; 32], 100)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.largest_increase().unwrap().account_id, [2u8; 32]);
    /// ```
    pub fn largest_increase(&self) -> Option<&SumAmountChange> {
        self.largest_move(Some(SumChangeDirection::Increased))
    }

    /// The changed account whose balance fell the most. Ties go to the lowest
    /// account id. `None` when no balance decreased.
    ///
    /// Added and removed accounts are ignored. Use [`Self::largest_removed`]
    /// for a disappearing balance.
    pub fn largest_decrease(&self) -> Option<&SumAmountChange> {
        self.largest_move(Some(SumChangeDirection::Decreased))
    }

    fn largest_move(&self, direction: Option<SumChangeDirection>) -> Option<&SumAmountChange> {
        // `changed` is sorted by id, so keeping the first maximum breaks ties low.
        let mut best: Option<&SumAmountChange> = None;
        for change in &self.changed {
            if let Some(wanted) = direction {
                if change.direction() != wanted {
                    continue;
                }
            }
            match best {
                Some(current) if current.abs_change() >= change.abs_change() => {}
                _ => best = Some(change),
            }
        }
        best
    }

    /// The newly appearing account with the largest balance. Ties go to the
    /// lowest account id. `None` when no account was added.
    ///
    /// ```
    /// use merkle_tree::sum::{diff_sum_leaves, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 10)];
    /// let after = [
    ///     SumLeaf::new([1u8; 32], 10),
    ///     SumLeaf::new([2u8; 32], 40),
    ///     SumLeaf::new([3u8; 32], 40),
    /// ];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// assert_eq!(diff.largest_added().unwrap().account_id, [2u8; 32]);
    /// ```
    pub fn largest_added(&self) -> Option<&SumLeaf> {
        Self::largest_leaf(&self.added)
    }

    /// The disappearing account with the largest balance. Ties go to the
    /// lowest account id. `None` when no account was removed.
    pub fn largest_removed(&self) -> Option<&SumLeaf> {
        Self::largest_leaf(&self.removed)
    }

    fn largest_leaf(leaves: &[SumLeaf]) -> Option<&SumLeaf> {
        // `added`/`removed` are sorted by id, so keeping the first maximum breaks ties low.
        let mut best: Option<&SumLeaf> = None;
        for leaf in leaves {
            match best {
                Some(current) if current.amount >= leaf.amount => {}
                _ => best = Some(leaf),
            }
        }
        best
    }

    /// How far the published liability total moved.
    pub fn net_change(&self) -> SumNetChange {
        match self.total_after.cmp(&self.total_before) {
            core::cmp::Ordering::Greater => {
                SumNetChange::Increase(self.total_after - self.total_before)
            }
            core::cmp::Ordering::Less => {
                SumNetChange::Decrease(self.total_before - self.total_after)
            }
            core::cmp::Ordering::Equal => SumNetChange::Unchanged,
        }
    }
}

fn sorted_unique(
    leaves: &[SumLeaf],
    duplicate: fn(AccountId) -> SumDiffError,
) -> Result<Vec<SumLeaf>, SumDiffError> {
    let mut sorted = leaves.to_vec();
    sorted.sort_by_key(|leaf| leaf.account_id);
    for pair in sorted.windows(2) {
        if pair[0].account_id == pair[1].account_id {
            return Err(duplicate(pair[0].account_id));
        }
    }
    Ok(sorted)
}

fn total_of(leaves: &[SumLeaf]) -> Result<u128, SumOverflow> {
    let mut total = 0u128;
    for leaf in leaves {
        total = total.checked_add(leaf.amount).ok_or(SumOverflow {
            left: total,
            right: leaf.amount,
        })?;
    }
    Ok(total)
}

/// Compare two snapshots of account balances.
///
/// Each snapshot may list its leaves in any order, but an account id may
/// appear only once per snapshot. Totals use checked addition, like the tree
/// itself.
pub fn diff_sum_leaves(before: &[SumLeaf], after: &[SumLeaf]) -> Result<SumDiff, SumDiffError> {
    let old = sorted_unique(before, SumDiffError::DuplicateBefore)?;
    let new = sorted_unique(after, SumDiffError::DuplicateAfter)?;
    let mut diff = SumDiff {
        total_before: total_of(&old)?,
        total_after: total_of(&new)?,
        ..SumDiff::default()
    };
    let (mut i, mut j) = (0, 0);
    while i < old.len() && j < new.len() {
        match old[i].account_id.cmp(&new[j].account_id) {
            core::cmp::Ordering::Less => {
                diff.removed.push(old[i]);
                i += 1;
            }
            core::cmp::Ordering::Greater => {
                diff.added.push(new[j]);
                j += 1;
            }
            core::cmp::Ordering::Equal => {
                if old[i].amount == new[j].amount {
                    diff.unchanged += 1;
                } else {
                    diff.changed.push(SumAmountChange {
                        account_id: old[i].account_id,
                        before: old[i].amount,
                        after: new[j].amount,
                    });
                }
                i += 1;
                j += 1;
            }
        }
    }
    diff.removed.extend_from_slice(&old[i..]);
    diff.added.extend_from_slice(&new[j..]);
    Ok(diff)
}

/// Limits a snapshot diff must stay within before a new root is published.
///
/// A limit left as `None` is not checked, so `SumDiffLimits::default()`
/// accepts every diff.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SumDiffLimits {
    /// Most accounts that may disappear from the later snapshot.
    pub max_removed: Option<usize>,
    /// Largest drop in the liability total that is still accepted.
    pub max_net_decrease: Option<u128>,
    /// Most accounts that may appear in the later snapshot and not the earlier one.
    pub max_added: Option<usize>,
    /// Largest rise in the liability total that is still accepted.
    pub max_net_increase: Option<u128>,
    /// Largest move, up or down, that any one account's balance may make.
    pub max_account_change: Option<u128>,
    /// Largest total rise across changed accounts that is still accepted.
    pub max_inflow: Option<u128>,
    /// Largest total fall across changed accounts that is still accepted.
    pub max_outflow: Option<u128>,
    /// Largest total of newly appearing account balances that is still accepted.
    pub max_added_amount: Option<u128>,
    /// Largest total of disappearing account balances that is still accepted.
    pub max_removed_amount: Option<u128>,
    /// Largest balance any one newly appearing account may hold.
    pub max_added_account: Option<u128>,
    /// Largest balance any one disappearing account may have held.
    pub max_removed_account: Option<u128>,
    /// Largest rise any one existing account's balance may make.
    pub max_increase: Option<u128>,
    /// Largest fall any one existing account's balance may make.
    pub max_decrease: Option<u128>,
    /// Most existing accounts whose balance may rise.
    pub max_increased: Option<usize>,
    /// Most existing accounts whose balance may fall.
    pub max_decreased: Option<usize>,
    /// Most existing accounts whose balance may move, either way.
    pub max_changed: Option<usize>,
    /// Largest combined rise and fall across changed accounts that is still accepted.
    pub max_turnover: Option<u128>,
    /// Largest combined appearance and disappearance of balances that is still accepted.
    pub max_churn: Option<u128>,
    /// Largest combined movement of changed, new, and dropped balances that is still accepted.
    pub max_volume: Option<u128>,
}

impl SumDiffLimits {
    /// The name of every limit, in the order [`SumDiff::check_limits`] checks
    /// them. A name is the field without `max_`, with dashes.
    pub const NAMES: [&'static str; 19] = [
        "removed",
        "net-decrease",
        "added",
        "net-increase",
        "account-change",
        "inflow",
        "outflow",
        "added-amount",
        "removed-amount",
        "added-account",
        "removed-account",
        "increase",
        "decrease",
        "increased",
        "decreased",
        "changed",
        "turnover",
        "churn",
        "volume",
    ];

    /// Set one limit by its name, for limits that come from a flag or a file.
    ///
    /// A limit that counts accounts takes any number too. One larger than
    /// `usize::MAX` can never be passed, so it is stored as that.
    ///
    /// ```
    /// use merkle_tree::sum::SumDiffLimits;
    ///
    /// let mut limits = SumDiffLimits::default();
    /// limits.set("net-decrease", 500).expect("known name");
    /// assert_eq!(limits.max_net_decrease, Some(500));
    /// assert!(limits.set("net-decrase", 500).is_err());
    /// ```
    pub fn set(&mut self, name: &str, max: u128) -> Result<(), UnknownSumDiffLimit> {
        let count = usize::try_from(max).unwrap_or(usize::MAX);
        match name {
            "removed" => self.max_removed = Some(count),
            "net-decrease" => self.max_net_decrease = Some(max),
            "added" => self.max_added = Some(count),
            "net-increase" => self.max_net_increase = Some(max),
            "account-change" => self.max_account_change = Some(max),
            "inflow" => self.max_inflow = Some(max),
            "outflow" => self.max_outflow = Some(max),
            "added-amount" => self.max_added_amount = Some(max),
            "removed-amount" => self.max_removed_amount = Some(max),
            "added-account" => self.max_added_account = Some(max),
            "removed-account" => self.max_removed_account = Some(max),
            "increase" => self.max_increase = Some(max),
            "decrease" => self.max_decrease = Some(max),
            "increased" => self.max_increased = Some(count),
            "decreased" => self.max_decreased = Some(count),
            "changed" => self.max_changed = Some(count),
            "turnover" => self.max_turnover = Some(max),
            "churn" => self.max_churn = Some(max),
            "volume" => self.max_volume = Some(max),
            _ => {
                return Err(UnknownSumDiffLimit {
                    name: String::from(name),
                })
            }
        }
        Ok(())
    }
}

/// A name that is not in [`SumDiffLimits::NAMES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnknownSumDiffLimit {
    /// The name as it was given.
    pub name: String,
}

impl core::fmt::Display for UnknownSumDiffLimit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "unknown limit {:?}", self.name)
    }
}

#[cfg(feature = "std")]
impl std::error::Error for UnknownSumDiffLimit {}

/// One limit from [`SumDiffLimits`] that a diff went past.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumDiffViolation {
    /// More accounts were removed than allowed.
    TooManyRemoved {
        /// Accounts removed in this diff.
        removed: usize,
        /// The limit that was set.
        max: usize,
    },
    /// The liability total fell by more than allowed.
    NetDecreaseTooLarge {
        /// How far the total fell.
        decrease: u128,
        /// The limit that was set.
        max: u128,
    },
    /// More accounts were added than allowed.
    TooManyAdded {
        /// Accounts added in this diff.
        added: usize,
        /// The limit that was set.
        max: usize,
    },
    /// The liability total rose by more than allowed.
    NetIncreaseTooLarge {
        /// How far the total rose.
        increase: u128,
        /// The limit that was set.
        max: u128,
    },
    /// One account's balance moved by more than allowed.
    AccountChangeTooLarge {
        /// The account with the biggest move (lowest id if several tie).
        account_id: AccountId,
        /// How far its balance moved.
        change: u128,
        /// The limit that was set.
        max: u128,
    },
    /// Changed balances rose by more than allowed in total.
    InflowTooLarge {
        /// How much the risen balances increased, added together.
        inflow: u128,
        /// The limit that was set.
        max: u128,
    },
    /// Changed balances fell by more than allowed in total.
    OutflowTooLarge {
        /// How much the fallen balances decreased, added together.
        outflow: u128,
        /// The limit that was set.
        max: u128,
    },
    /// Newly appearing accounts hold more value than allowed, added together.
    AddedAmountTooLarge {
        /// How much value the later snapshot holds in new accounts.
        added: u128,
        /// The limit that was set.
        max: u128,
    },
    /// Disappearing accounts held more value than allowed, added together.
    RemovedAmountTooLarge {
        /// How much value the earlier snapshot held in dropped accounts.
        removed: u128,
        /// The limit that was set.
        max: u128,
    },
    /// One newly appearing account holds more value than allowed.
    AddedAccountTooLarge {
        /// The new account with the biggest balance (lowest id if several tie).
        account_id: AccountId,
        /// That account's balance in the later snapshot.
        amount: u128,
        /// The limit that was set.
        max: u128,
    },
    /// One disappearing account held more value than allowed.
    RemovedAccountTooLarge {
        /// The dropped account with the biggest balance (lowest id if several tie).
        account_id: AccountId,
        /// That account's balance in the earlier snapshot.
        amount: u128,
        /// The limit that was set.
        max: u128,
    },
    /// One existing account's balance rose by more than allowed.
    AccountIncreaseTooLarge {
        /// The account with the biggest rise (lowest id if several tie).
        account_id: AccountId,
        /// How far its balance rose.
        increase: u128,
        /// The limit that was set.
        max: u128,
    },
    /// One existing account's balance fell by more than allowed.
    AccountDecreaseTooLarge {
        /// The account with the biggest fall (lowest id if several tie).
        account_id: AccountId,
        /// How far its balance fell.
        decrease: u128,
        /// The limit that was set.
        max: u128,
    },
    /// More existing accounts rose than allowed.
    TooManyIncreased {
        /// Accounts whose balance rose.
        increased: usize,
        /// The limit that was set.
        max: usize,
    },
    /// More existing accounts fell than allowed.
    TooManyDecreased {
        /// Accounts whose balance fell.
        decreased: usize,
        /// The limit that was set.
        max: usize,
    },
    /// More existing accounts moved than allowed, either way.
    TooManyChanged {
        /// Accounts whose balance moved.
        changed: usize,
        /// The limit that was set.
        max: usize,
    },
    /// Changed balances moved too much value in total, both ways.
    TurnoverTooLarge {
        /// Inflow plus outflow.
        turnover: u128,
        /// The limit that was set.
        max: u128,
    },
    /// New and dropped accounts moved too much value in total, both ways.
    ChurnTooLarge {
        /// Added amount plus removed amount.
        churn: u128,
        /// The limit that was set.
        max: u128,
    },
    /// Changed, new, and dropped balances moved too much value in total.
    VolumeTooLarge {
        /// Turnover plus churn.
        volume: u128,
        /// The limit that was set.
        max: u128,
    },
}

impl core::fmt::Display for SumDiffViolation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SumDiffViolation::TooManyRemoved { removed, max } => {
                write!(f, "{removed} accounts removed, limit is {max}")
            }
            SumDiffViolation::NetDecreaseTooLarge { decrease, max } => {
                write!(f, "total fell by {decrease}, limit is {max}")
            }
            SumDiffViolation::TooManyAdded { added, max } => {
                write!(f, "{added} accounts added, limit is {max}")
            }
            SumDiffViolation::NetIncreaseTooLarge { increase, max } => {
                write!(f, "total rose by {increase}, limit is {max}")
            }
            SumDiffViolation::AccountChangeTooLarge {
                account_id,
                change,
                max,
            } => {
                write!(
                    f,
                    "account {} moved by {change}, limit is {max}",
                    to_hex32(account_id)
                )
            }
            SumDiffViolation::InflowTooLarge { inflow, max } => {
                write!(f, "inflow of {inflow}, limit is {max}")
            }
            SumDiffViolation::OutflowTooLarge { outflow, max } => {
                write!(f, "outflow of {outflow}, limit is {max}")
            }
            SumDiffViolation::AddedAmountTooLarge { added, max } => {
                write!(f, "added amount of {added}, limit is {max}")
            }
            SumDiffViolation::RemovedAmountTooLarge { removed, max } => {
                write!(f, "removed amount of {removed}, limit is {max}")
            }
            SumDiffViolation::AddedAccountTooLarge {
                account_id,
                amount,
                max,
            } => {
                write!(
                    f,
                    "account {} added with {amount}, limit is {max}",
                    to_hex32(account_id)
                )
            }
            SumDiffViolation::RemovedAccountTooLarge {
                account_id,
                amount,
                max,
            } => {
                write!(
                    f,
                    "account {} removed with {amount}, limit is {max}",
                    to_hex32(account_id)
                )
            }
            SumDiffViolation::AccountIncreaseTooLarge {
                account_id,
                increase,
                max,
            } => {
                write!(
                    f,
                    "account {} rose by {increase}, limit is {max}",
                    to_hex32(account_id)
                )
            }
            SumDiffViolation::AccountDecreaseTooLarge {
                account_id,
                decrease,
                max,
            } => {
                write!(
                    f,
                    "account {} fell by {decrease}, limit is {max}",
                    to_hex32(account_id)
                )
            }
            SumDiffViolation::TooManyIncreased { increased, max } => {
                write!(f, "{increased} accounts increased, limit is {max}")
            }
            SumDiffViolation::TooManyDecreased { decreased, max } => {
                write!(f, "{decreased} accounts decreased, limit is {max}")
            }
            SumDiffViolation::TooManyChanged { changed, max } => {
                write!(f, "{changed} accounts changed, limit is {max}")
            }
            SumDiffViolation::TurnoverTooLarge { turnover, max } => {
                write!(f, "turnover of {turnover}, limit is {max}")
            }
            SumDiffViolation::ChurnTooLarge { churn, max } => {
                write!(f, "churn of {churn}, limit is {max}")
            }
            SumDiffViolation::VolumeTooLarge { volume, max } => {
                write!(f, "volume of {volume}, limit is {max}")
            }
        }
    }
}

impl SumDiff {
    /// Every limit in `limits` that this diff goes past, in a fixed order
    /// (removed accounts, net decrease, added accounts, net increase, biggest
    /// single-account move, inflow, outflow, added amount, removed amount,
    /// biggest added account, biggest removed account, biggest single-account
    /// rise, biggest single-account fall, increased-account count,
    /// decreased-account count, changed-account count, turnover, churn,
    /// volume).
    /// Empty means the diff is within bounds.
    ///
    /// ```
    /// use merkle_tree::{diff_sum_leaves, SumDiffLimits, SumDiffViolation, SumLeaf};
    ///
    /// let before = [SumLeaf::new([1u8; 32], 90), SumLeaf::new([2u8; 32], 10)];
    /// let after = [SumLeaf::new([2u8; 32], 10)];
    /// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
    /// let limits = SumDiffLimits {
    ///     max_net_decrease: Some(50),
    ///     ..SumDiffLimits::default()
    /// };
    /// assert_eq!(
    ///     diff.check_limits(&limits),
    ///     vec![SumDiffViolation::NetDecreaseTooLarge { decrease: 90, max: 50 }]
    /// );
    /// ```
    pub fn check_limits(&self, limits: &SumDiffLimits) -> Vec<SumDiffViolation> {
        let mut found = Vec::new();
        if let Some(max) = limits.max_removed {
            if self.removed.len() > max {
                found.push(SumDiffViolation::TooManyRemoved {
                    removed: self.removed.len(),
                    max,
                });
            }
        }
        if let (Some(max), SumNetChange::Decrease(decrease)) =
            (limits.max_net_decrease, self.net_change())
        {
            if decrease > max {
                found.push(SumDiffViolation::NetDecreaseTooLarge { decrease, max });
            }
        }
        if let Some(max) = limits.max_added {
            if self.added.len() > max {
                found.push(SumDiffViolation::TooManyAdded {
                    added: self.added.len(),
                    max,
                });
            }
        }
        if let (Some(max), SumNetChange::Increase(increase)) =
            (limits.max_net_increase, self.net_change())
        {
            if increase > max {
                found.push(SumDiffViolation::NetIncreaseTooLarge { increase, max });
            }
        }
        if let (Some(max), Some(change)) = (limits.max_account_change, self.largest_change()) {
            if change.abs_change() > max {
                found.push(SumDiffViolation::AccountChangeTooLarge {
                    account_id: change.account_id,
                    change: change.abs_change(),
                    max,
                });
            }
        }
        if let Some(max) = limits.max_inflow {
            let inflow = self.increased_total();
            if inflow > max {
                found.push(SumDiffViolation::InflowTooLarge { inflow, max });
            }
        }
        if let Some(max) = limits.max_outflow {
            let outflow = self.decreased_total();
            if outflow > max {
                found.push(SumDiffViolation::OutflowTooLarge { outflow, max });
            }
        }
        if let Some(max) = limits.max_added_amount {
            let added = self.added_total();
            if added > max {
                found.push(SumDiffViolation::AddedAmountTooLarge { added, max });
            }
        }
        if let Some(max) = limits.max_removed_amount {
            let removed = self.removed_total();
            if removed > max {
                found.push(SumDiffViolation::RemovedAmountTooLarge { removed, max });
            }
        }
        if let (Some(max), Some(leaf)) = (limits.max_added_account, self.largest_added()) {
            if leaf.amount > max {
                found.push(SumDiffViolation::AddedAccountTooLarge {
                    account_id: leaf.account_id,
                    amount: leaf.amount,
                    max,
                });
            }
        }
        if let (Some(max), Some(leaf)) = (limits.max_removed_account, self.largest_removed()) {
            if leaf.amount > max {
                found.push(SumDiffViolation::RemovedAccountTooLarge {
                    account_id: leaf.account_id,
                    amount: leaf.amount,
                    max,
                });
            }
        }
        if let (Some(max), Some(change)) = (limits.max_increase, self.largest_increase()) {
            if change.abs_change() > max {
                found.push(SumDiffViolation::AccountIncreaseTooLarge {
                    account_id: change.account_id,
                    increase: change.abs_change(),
                    max,
                });
            }
        }
        if let (Some(max), Some(change)) = (limits.max_decrease, self.largest_decrease()) {
            if change.abs_change() > max {
                found.push(SumDiffViolation::AccountDecreaseTooLarge {
                    account_id: change.account_id,
                    decrease: change.abs_change(),
                    max,
                });
            }
        }
        if let Some(max) = limits.max_increased {
            let increased = self.increased_count();
            if increased > max {
                found.push(SumDiffViolation::TooManyIncreased { increased, max });
            }
        }
        if let Some(max) = limits.max_decreased {
            let decreased = self.decreased_count();
            if decreased > max {
                found.push(SumDiffViolation::TooManyDecreased { decreased, max });
            }
        }
        if let Some(max) = limits.max_changed {
            let changed = self.changed.len();
            if changed > max {
                found.push(SumDiffViolation::TooManyChanged { changed, max });
            }
        }
        if let Some(max) = limits.max_turnover {
            let inflow = self.increased_total();
            let outflow = self.decreased_total();
            // A sum that does not fit in `u128` is over any cap, including
            // `u128::MAX`. The reported figure saturates so the message stays
            // a number.
            let over = match inflow.checked_add(outflow) {
                Some(turnover) => turnover > max,
                None => true,
            };
            if over {
                found.push(SumDiffViolation::TurnoverTooLarge {
                    turnover: inflow.saturating_add(outflow),
                    max,
                });
            }
        }
        if let Some(max) = limits.max_churn {
            let added = self.added_total();
            let removed = self.removed_total();
            // A sum that does not fit in `u128` is over any cap, including
            // `u128::MAX`. The reported figure saturates so the message stays
            // a number.
            let over = match added.checked_add(removed) {
                Some(churn) => churn > max,
                None => true,
            };
            if over {
                found.push(SumDiffViolation::ChurnTooLarge {
                    churn: added.saturating_add(removed),
                    max,
                });
            }
        }
        if let Some(max) = limits.max_volume {
            let inflow = self.increased_total();
            let outflow = self.decreased_total();
            let added = self.added_total();
            let removed = self.removed_total();
            // Turnover plus churn. A sum that does not fit in `u128` is over
            // any cap, including `u128::MAX`. The reported figure saturates
            // so the message stays a number.
            let over = match (inflow.checked_add(outflow), added.checked_add(removed)) {
                (Some(turnover), Some(churn)) => match turnover.checked_add(churn) {
                    Some(volume) => volume > max,
                    None => true,
                },
                _ => true,
            };
            if over {
                found.push(SumDiffViolation::VolumeTooLarge {
                    volume: self.volume(),
                    max,
                });
            }
        }
        found
    }
}

impl MerkleSumTree {
    /// What changed from this tree's leaves to `later`'s leaves.
    ///
    /// Trees built with [`MerkleSumTree::from_leaves`] may hold repeated ids;
    /// those are reported as [`SumDiffError`] rather than merged.
    pub fn diff(&self, later: &MerkleSumTree) -> Result<SumDiff, SumDiffError> {
        diff_sum_leaves(self.leaves(), later.leaves())
    }
}

/// Export a snapshot diff as `key=value` lines.
///
/// The header carries both totals and the unchanged count. Each account
/// then has one line, in account-id order: `added=<id>:<amount>`,
/// `removed=<id>:<amount>` or `changed=<id>:<before>:<after>`.
pub fn sum_diff_to_text(diff: &SumDiff) -> String {
    let mut out = format!(
        "kind=sum-diff\ntotal_before={}\ntotal_after={}\nunchanged={}\n",
        diff.total_before, diff.total_after, diff.unchanged
    );
    for leaf in &diff.added {
        out.push_str(&format!(
            "added={}:{}\n",
            to_hex32(&leaf.account_id),
            leaf.amount
        ));
    }
    for leaf in &diff.removed {
        out.push_str(&format!(
            "removed={}:{}\n",
            to_hex32(&leaf.account_id),
            leaf.amount
        ));
    }
    for change in &diff.changed {
        out.push_str(&format!(
            "changed={}:{}:{}\n",
            to_hex32(&change.account_id),
            change.before,
            change.after
        ));
    }
    out
}

/// One-line summary of a snapshot diff, for logs and CI output.
///
/// The counts come first, then the net movement of the liability total with
/// an explicit sign: `net=+20`, `net=-80` or `net=0`.
///
/// ```
/// use merkle_tree::{diff_sum_leaves, sum_diff_summary, SumLeaf};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([2u8; 32], 25), SumLeaf::new([3u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(
///     sum_diff_summary(&diff),
///     "added=1 removed=1 changed=1 unchanged=0 net=-20"
/// );
/// ```
pub fn sum_diff_summary(diff: &SumDiff) -> String {
    let net = match diff.net_change() {
        SumNetChange::Unchanged => String::from("0"),
        SumNetChange::Increase(amount) => format!("+{amount}"),
        SumNetChange::Decrease(amount) => format!("-{amount}"),
    };
    format!(
        "added={} removed={} changed={} unchanged={} net={}",
        diff.added.len(),
        diff.removed.len(),
        diff.changed.len(),
        diff.unchanged,
        net
    )
}

/// Split of the changed accounts in a snapshot diff by direction, for logs.
///
/// ```
/// use merkle_tree::{diff_sum_leaves, sum_diff_directions, SumLeaf};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([1u8; 32], 45), SumLeaf::new([2u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(sum_diff_directions(&diff), "increased=1 decreased=1");
/// ```
pub fn sum_diff_directions(diff: &SumDiff) -> String {
    format!(
        "increased={} decreased={}",
        diff.increased_count(),
        diff.decreased_count()
    )
}

/// How much value moved up versus down among changed accounts, for logs.
///
/// Added and removed accounts are not included. A swap of two balances
/// shows as equal inflow and outflow even when the published total is flat.
///
/// ```
/// use merkle_tree::{diff_sum_leaves, sum_diff_flows, SumLeaf};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([1u8; 32], 55), SumLeaf::new([2u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(sum_diff_flows(&diff), "inflow=15 outflow=5");
/// ```
pub fn sum_diff_flows(diff: &SumDiff) -> String {
    format!(
        "inflow={} outflow={}",
        diff.increased_total(),
        diff.decreased_total()
    )
}

/// How much value appeared or disappeared with new and dropped accounts.
///
/// Changed balances are not included. Replacing one account with another of
/// the same size shows matching amounts even when the published total and
/// the flow totals are flat.
///
/// ```
/// use merkle_tree::{diff_sum_leaves, sum_diff_churn, SumLeaf};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([2u8; 32], 10), SumLeaf::new([3u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(sum_diff_churn(&diff), "added_amount=5 removed_amount=40");
/// ```
pub fn sum_diff_churn(diff: &SumDiff) -> String {
    format!(
        "added_amount={} removed_amount={}",
        diff.added_total(),
        diff.removed_total()
    )
}

fn format_largest_leaf(leaf: Option<&SumLeaf>) -> String {
    match leaf {
        Some(leaf) => format!("{}:{}", to_hex32(&leaf.account_id), leaf.amount),
        None => String::from("none"),
    }
}

/// The new and dropped accounts with the biggest balances, for logs.
///
/// Each side is `<id>:<amount>`, or `none` when that side is empty. Ties
/// follow [`SumDiff::largest_added`] and [`SumDiff::largest_removed`]: the
/// lowest account id wins. Changed balances are not included.
///
/// ```
/// use merkle_tree::{diff_sum_leaves, sum_diff_largest_churn, SumLeaf};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([2u8; 32], 10), SumLeaf::new([3u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(
///     sum_diff_largest_churn(&diff),
///     format!(
///         "largest_added={}:5 largest_removed={}:40",
///         "03".repeat(32),
///         "01".repeat(32)
///     )
/// );
/// ```
pub fn sum_diff_largest_churn(diff: &SumDiff) -> String {
    format!(
        "largest_added={} largest_removed={}",
        format_largest_leaf(diff.largest_added()),
        format_largest_leaf(diff.largest_removed())
    )
}

fn format_largest_change(change: Option<&SumAmountChange>) -> String {
    match change {
        Some(change) => format!("{}:{}", to_hex32(&change.account_id), change.abs_change()),
        None => String::from("none"),
    }
}

/// The risen and fallen accounts with the biggest moves, for logs.
///
/// Each side is `<id>:<amount>`, where `amount` is how far that balance moved,
/// or `none` when that side is empty. Ties follow
/// [`SumDiff::largest_increase`] and [`SumDiff::largest_decrease`]: the lowest
/// account id wins. Added and removed accounts are not included.
///
/// ```
/// use merkle_tree::{diff_sum_leaves, sum_diff_largest_flows, SumLeaf};
///
/// let before = [SumLeaf::new([1u8; 32], 40), SumLeaf::new([2u8; 32], 10)];
/// let after = [SumLeaf::new([1u8; 32], 55), SumLeaf::new([2u8; 32], 5)];
/// let diff = diff_sum_leaves(&before, &after).expect("unique ids");
/// assert_eq!(
///     sum_diff_largest_flows(&diff),
///     format!(
///         "largest_increase={}:15 largest_decrease={}:5",
///         "01".repeat(32),
///         "02".repeat(32)
///     )
/// );
/// ```
pub fn sum_diff_largest_flows(diff: &SumDiff) -> String {
    format!(
        "largest_increase={} largest_decrease={}",
        format_largest_change(diff.largest_increase()),
        format_largest_change(diff.largest_decrease())
    )
}
