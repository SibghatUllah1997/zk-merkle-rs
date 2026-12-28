//! Comparing two proof-of-reserves snapshots.

use merkle_tree::hashing::to_hex32;
use merkle_tree::sum::{
    diff_sum_leaves, sum_diff_churn, sum_diff_directions, sum_diff_flows, sum_diff_largest_churn,
    sum_diff_largest_flows, sum_diff_summary, sum_diff_to_text, MerkleSumTree, SumAmountChange,
    SumChangeDirection, SumDiffError, SumDiffLimits, SumDiffViolation, SumLeaf, SumNetChange,
    SumOverflow,
};

fn id(byte: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[31] = byte;
    out
}

fn leaf(byte: u8, amount: u128) -> SumLeaf {
    SumLeaf::new(id(byte), amount)
}

#[test]
fn identical_snapshots_have_an_empty_diff() {
    let leaves = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert!(diff.is_empty());
    assert_eq!(diff.len(), 0);
    assert_eq!(diff.unchanged, 3);
    assert_eq!(diff.total_before, 55);
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
}

#[test]
fn sorts_added_removed_and_changed_by_account_id() {
    let before = [leaf(9, 1), leaf(1, 40), leaf(4, 7), leaf(2, 10)];
    let after = [leaf(8, 3), leaf(2, 25), leaf(5, 6), leaf(4, 7)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.removed, vec![leaf(1, 40), leaf(9, 1)]);
    assert_eq!(diff.added, vec![leaf(5, 6), leaf(8, 3)]);
    assert_eq!(
        diff.changed,
        vec![SumAmountChange {
            account_id: id(2),
            before: 10,
            after: 25
        }]
    );
    assert_eq!(diff.unchanged, 1);
    assert_eq!(diff.len(), 5);
    assert_eq!((diff.total_before, diff.total_after), (58, 41));
    assert_eq!(diff.net_change(), SumNetChange::Decrease(17));
}

#[test]
fn listing_order_does_not_change_the_diff() {
    let a = [leaf(1, 5), leaf(2, 6), leaf(3, 7)];
    let b = [leaf(3, 9), leaf(4, 1)];
    let forward = diff_sum_leaves(&a, &b).unwrap();
    let reversed_a = [leaf(3, 7), leaf(2, 6), leaf(1, 5)];
    let reversed_b = [leaf(4, 1), leaf(3, 9)];
    assert_eq!(forward, diff_sum_leaves(&reversed_a, &reversed_b).unwrap());
}

#[test]
fn an_empty_side_adds_or_removes_everything() {
    let leaves = [leaf(1, 4), leaf(2, 6)];
    let grown = diff_sum_leaves(&[], &leaves).unwrap();
    assert_eq!(grown.added.len(), 2);
    assert_eq!(grown.net_change(), SumNetChange::Increase(10));
    let shrunk = diff_sum_leaves(&leaves, &[]).unwrap();
    assert_eq!(shrunk.removed.len(), 2);
    assert_eq!(shrunk.net_change(), SumNetChange::Decrease(10));
}

#[test]
fn a_repeated_id_names_the_snapshot_it_came_from() {
    let ok = [leaf(1, 1)];
    let dup = [leaf(7, 1), leaf(7, 2)];
    assert_eq!(
        diff_sum_leaves(&dup, &ok),
        Err(SumDiffError::DuplicateBefore(id(7)))
    );
    assert_eq!(
        diff_sum_leaves(&ok, &dup),
        Err(SumDiffError::DuplicateAfter(id(7)))
    );
}

#[test]
fn a_total_that_overflows_is_an_error_not_a_wrap() {
    let huge = [leaf(1, u128::MAX), leaf(2, 1)];
    let err = diff_sum_leaves(&huge, &[]).unwrap_err();
    assert_eq!(
        err,
        SumDiffError::Overflow(SumOverflow {
            left: u128::MAX,
            right: 1
        })
    );
    assert!(err.to_string().contains("overflows u128"));
}

#[test]
fn trees_compare_through_their_leaves() {
    let old = MerkleSumTree::from_sorted_leaves([leaf(1, 40), leaf(2, 10)]).unwrap();
    let new = MerkleSumTree::from_sorted_leaves([leaf(1, 40), leaf(2, 12), leaf(3, 1)]).unwrap();
    let diff = old.diff(&new).unwrap();
    assert_eq!(diff.added, vec![leaf(3, 1)]);
    assert_eq!(diff.changed.len(), 1);
    assert_eq!(diff.net_change(), SumNetChange::Increase(3));
    assert!(old.diff(&old).unwrap().is_empty());
}

#[test]
fn text_export_lists_the_header_then_each_account_in_id_order() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let after = [leaf(2, 25), leaf(3, 5), leaf(4, 7)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let text = sum_diff_to_text(&diff);
    let hex = |byte: u8| format!("{}{byte:02x}", "00".repeat(31));
    let expected = format!(
        "kind=sum-diff\ntotal_before=55\ntotal_after=37\nunchanged=1\nadded={}:7\nremoved={}:40\nchanged={}:10:25\n",
        hex(4),
        hex(1),
        hex(2)
    );
    assert_eq!(text, expected);
}

#[test]
fn text_export_of_an_empty_diff_is_only_the_header() {
    let leaves = [leaf(1, 4)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(
        sum_diff_to_text(&diff),
        "kind=sum-diff\ntotal_before=4\ntotal_after=4\nunchanged=1\n"
    );
}

#[test]
fn default_limits_accept_every_diff() {
    let diff = diff_sum_leaves(&[leaf(1, 100), leaf(2, 50)], &[]).unwrap();
    assert!(diff.check_limits(&SumDiffLimits::default()).is_empty());
}

#[test]
fn flags_too_many_removed_accounts() {
    let diff = diff_sum_leaves(&[leaf(1, 1), leaf(2, 1), leaf(3, 1)], &[leaf(3, 1)]).unwrap();
    let limits = SumDiffLimits {
        max_removed: Some(1),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TooManyRemoved { removed: 2, max: 1 }]
    );
    let at_limit = SumDiffLimits {
        max_removed: Some(2),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
}

#[test]
fn flags_a_net_decrease_but_not_an_increase() {
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[leaf(1, 60)]).unwrap();
    let limits = SumDiffLimits {
        max_net_decrease: Some(30),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        drop.check_limits(&limits),
        vec![SumDiffViolation::NetDecreaseTooLarge {
            decrease: 40,
            max: 30
        }]
    );
    let rise = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 100)]).unwrap();
    assert!(rise.check_limits(&limits).is_empty());
    let exact = SumDiffLimits {
        max_net_decrease: Some(40),
        ..SumDiffLimits::default()
    };
    assert!(drop.check_limits(&exact).is_empty());
}

#[test]
fn reports_both_violations_in_a_fixed_order() {
    let diff = diff_sum_leaves(&[leaf(1, 70), leaf(2, 30)], &[]).unwrap();
    let limits = SumDiffLimits {
        max_removed: Some(0),
        max_net_decrease: Some(10),
        ..SumDiffLimits::default()
    };
    let found = diff.check_limits(&limits);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].to_string(), "2 accounts removed, limit is 0");
    assert_eq!(found[1].to_string(), "total fell by 100, limit is 10");
}

#[test]
fn summary_counts_each_kind_and_signs_the_net_change() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(4, 7)];
    let after = [leaf(2, 25), leaf(3, 5), leaf(4, 7)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_summary(&diff),
        "added=1 removed=1 changed=1 unchanged=1 net=-20"
    );
}

#[test]
fn summary_shows_a_rise_with_a_plus_and_no_movement_as_zero() {
    let rise = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 100), leaf(2, 5)]).unwrap();
    assert_eq!(
        sum_diff_summary(&rise),
        "added=1 removed=0 changed=1 unchanged=0 net=+45"
    );
    let same = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 60)]).unwrap();
    assert_eq!(
        sum_diff_summary(&same),
        "added=0 removed=0 changed=0 unchanged=1 net=0"
    );
    // A swap of balances changes accounts but not the total.
    let swap = diff_sum_leaves(&[leaf(1, 10), leaf(2, 20)], &[leaf(1, 20), leaf(2, 10)]).unwrap();
    assert!(sum_diff_summary(&swap).ends_with("changed=2 unchanged=0 net=0"));
}

#[test]
fn flags_too_many_added_accounts() {
    let diff = diff_sum_leaves(&[leaf(1, 5)], &[leaf(1, 5), leaf(2, 1), leaf(3, 1)]).unwrap();
    let limits = SumDiffLimits {
        max_added: Some(1),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TooManyAdded { added: 2, max: 1 }]
    );
    let at_limit = SumDiffLimits {
        max_added: Some(2),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
}

#[test]
fn flags_a_net_increase_but_not_a_decrease() {
    let rise = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 100)]).unwrap();
    let limits = SumDiffLimits {
        max_net_increase: Some(30),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        rise.check_limits(&limits),
        vec![SumDiffViolation::NetIncreaseTooLarge {
            increase: 40,
            max: 30
        }]
    );
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[leaf(1, 60)]).unwrap();
    assert!(drop.check_limits(&limits).is_empty());
    let exact = SumDiffLimits {
        max_net_increase: Some(40),
        ..SumDiffLimits::default()
    };
    assert!(rise.check_limits(&exact).is_empty());
}

#[test]
fn growth_limits_come_after_the_shrink_limits_in_the_report() {
    let diff = diff_sum_leaves(&[leaf(1, 10)], &[leaf(2, 90), leaf(3, 10)]).unwrap();
    let limits = SumDiffLimits {
        max_removed: Some(0),
        max_net_decrease: Some(0),
        max_added: Some(1),
        max_net_increase: Some(50),
        max_account_change: None,
        max_inflow: None,
        max_outflow: None,
        max_added_amount: None,
        max_removed_amount: None,
        max_added_account: None,
        max_removed_account: None,
        max_increase: None,
        max_decrease: None,
        max_increased: None,
        max_decreased: None,
        max_changed: None,
        max_turnover: None,
        max_churn: None,
        max_volume: None,
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "1 accounts removed, limit is 0",
            "2 accounts added, limit is 1",
            "total rose by 90, limit is 50",
        ]
    );
}

#[test]
fn abs_change_is_the_same_for_a_rise_and_a_fall() {
    let up = SumAmountChange {
        account_id: id(1),
        before: 10,
        after: 25,
    };
    let down = SumAmountChange {
        account_id: id(1),
        before: 25,
        after: 10,
    };
    assert_eq!(up.abs_change(), 15);
    assert_eq!(down.abs_change(), 15);
    let huge = SumAmountChange {
        account_id: id(1),
        before: 0,
        after: u128::MAX,
    };
    assert_eq!(huge.abs_change(), u128::MAX);
}

#[test]
fn largest_change_picks_the_biggest_move_in_either_direction() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50)];
    let after = [leaf(1, 20), leaf(2, 60), leaf(3, 50)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let biggest = diff.largest_change().unwrap();
    assert_eq!(biggest.account_id, id(1));
    assert_eq!(biggest.abs_change(), 80);
}

#[test]
fn largest_change_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(7, 10), leaf(3, 50)];
    let after = [leaf(7, 40), leaf(3, 20)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.largest_change().unwrap().account_id, id(3));
}

#[test]
fn largest_change_is_none_without_changed_balances() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 99)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert!(diff.largest_change().is_none());
    assert!(diff_sum_leaves(&[], &[])
        .unwrap()
        .largest_change()
        .is_none());
}

#[test]
fn largest_increase_picks_the_biggest_rise() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50)];
    let after = [leaf(1, 20), leaf(2, 60), leaf(3, 55)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let biggest = diff.largest_increase().unwrap();
    assert_eq!(biggest.account_id, id(2));
    assert_eq!(biggest.abs_change(), 50);
    assert_eq!(diff.largest_decrease().unwrap().account_id, id(1));
}

#[test]
fn largest_decrease_picks_the_biggest_fall() {
    let before = [leaf(1, 20), leaf(2, 80), leaf(3, 50)];
    let after = [leaf(1, 25), leaf(2, 10), leaf(3, 40)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let biggest = diff.largest_decrease().unwrap();
    assert_eq!(biggest.account_id, id(2));
    assert_eq!(biggest.abs_change(), 70);
    assert_eq!(diff.largest_increase().unwrap().account_id, id(1));
}

#[test]
fn largest_increase_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(7, 10), leaf(3, 10), leaf(1, 50)];
    let after = [leaf(7, 40), leaf(3, 40), leaf(1, 20)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.largest_increase().unwrap().account_id, id(3));
    assert_eq!(diff.largest_decrease().unwrap().account_id, id(1));
}

#[test]
fn largest_decrease_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(7, 50), leaf(3, 50), leaf(1, 10)];
    let after = [leaf(7, 20), leaf(3, 20), leaf(1, 40)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.largest_decrease().unwrap().account_id, id(3));
    assert_eq!(diff.largest_increase().unwrap().account_id, id(1));
}

#[test]
fn largest_increase_and_decrease_are_none_without_that_direction() {
    let only_up = diff_sum_leaves(&[leaf(1, 10)], &[leaf(1, 40)]).unwrap();
    assert_eq!(only_up.largest_increase().unwrap().account_id, id(1));
    assert!(only_up.largest_decrease().is_none());

    let only_down = diff_sum_leaves(&[leaf(1, 40)], &[leaf(1, 10)]).unwrap();
    assert!(only_down.largest_increase().is_none());
    assert_eq!(only_down.largest_decrease().unwrap().account_id, id(1));

    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert!(empty.largest_increase().is_none());
    assert!(empty.largest_decrease().is_none());
}

#[test]
fn largest_increase_and_decrease_ignore_added_and_removed_accounts() {
    let before = [leaf(1, 10), leaf(9, 1_000)];
    let after = [leaf(1, 15), leaf(8, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let rise = diff.largest_increase().unwrap();
    assert_eq!(rise.account_id, id(1));
    assert_eq!(rise.abs_change(), 5);
    assert!(diff.largest_decrease().is_none());
}

#[test]
fn account_change_limit_catches_one_big_mover_even_when_the_total_is_flat() {
    // one account drops by 90 and another rises by 90, so the total does not move
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(1, 10), leaf(2, 100)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    let limits = SumDiffLimits {
        max_account_change: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::AccountChangeTooLarge {
            account_id: id(1),
            change: 90,
            max: 50
        }]
    );
}

#[test]
fn account_change_limit_accepts_a_move_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 10)], &[leaf(1, 60)]).unwrap();
    let at_limit = SumDiffLimits {
        max_account_change: Some(50),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_account_change: Some(49),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 1);
}

#[test]
fn account_change_limit_ignores_added_and_removed_accounts() {
    let diff = diff_sum_leaves(&[leaf(1, 1_000)], &[leaf(2, 1_000)]).unwrap();
    let limits = SumDiffLimits {
        max_account_change: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn account_change_violation_reads_clearly_and_comes_last() {
    let before = [leaf(1, 100), leaf(9, 5)];
    let after = [leaf(1, 10), leaf(9, 5), leaf(5, 500)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_added: Some(0),
        max_account_change: Some(10),
        ..SumDiffLimits::default()
    };
    let found = diff.check_limits(&limits);
    assert_eq!(found.len(), 2);
    assert_eq!(found[0].to_string(), "1 accounts added, limit is 0");
    assert_eq!(
        found[1].to_string(),
        format!(
            "account {} moved by 90, limit is 10",
            "00".repeat(31) + "01"
        )
    );
}

#[test]
fn direction_tells_a_rise_from_a_fall() {
    let up = SumAmountChange {
        account_id: id(1),
        before: 10,
        after: 25,
    };
    let down = SumAmountChange {
        account_id: id(1),
        before: 25,
        after: 10,
    };
    let same = SumAmountChange {
        account_id: id(1),
        before: 7,
        after: 7,
    };
    assert_eq!(up.direction(), SumChangeDirection::Increased);
    assert_eq!(down.direction(), SumChangeDirection::Decreased);
    assert_eq!(same.direction(), SumChangeDirection::Unchanged);
}

#[test]
fn increased_and_decreased_counts_split_the_changed_accounts() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50), leaf(4, 5)];
    let after = [
        leaf(1, 20),
        leaf(2, 60),
        leaf(3, 51),
        leaf(4, 5),
        leaf(5, 9),
    ];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.changed.len(), 3);
    assert_eq!(diff.increased_count(), 2);
    assert_eq!(diff.decreased_count(), 1);
}

#[test]
fn direction_counts_are_zero_without_changed_balances() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 3)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_count(), 0);
    assert_eq!(diff.decreased_count(), 0);
    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert_eq!(empty.increased_count(), 0);
    assert_eq!(empty.decreased_count(), 0);
}

#[test]
fn directions_line_counts_rises_and_falls() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50)];
    let after = [leaf(1, 20), leaf(2, 60), leaf(3, 51)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(sum_diff_directions(&diff), "increased=2 decreased=1");
}

#[test]
fn directions_line_is_all_zero_for_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(sum_diff_directions(&diff), "increased=0 decreased=0");
}

#[test]
fn increased_and_decreased_totals_sum_the_moved_amounts() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50), leaf(4, 5)];
    let after = [
        leaf(1, 20),
        leaf(2, 60),
        leaf(3, 51),
        leaf(4, 5),
        leaf(5, 9),
    ];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 51);
    assert_eq!(diff.decreased_total(), 80);
}

#[test]
fn flow_totals_are_zero_without_changed_balances() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 3)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 0);
    assert_eq!(diff.decreased_total(), 0);
    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert_eq!(empty.increased_total(), 0);
    assert_eq!(empty.decreased_total(), 0);
}

#[test]
fn a_flat_total_can_still_have_inflow_and_outflow() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.increased_total(), 10);
    assert_eq!(diff.decreased_total(), 10);
}

#[test]
fn flows_line_prints_inflow_and_outflow() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50)];
    let after = [leaf(1, 20), leaf(2, 60), leaf(3, 51)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(sum_diff_flows(&diff), "inflow=51 outflow=80");
}

#[test]
fn flows_line_is_all_zero_for_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(sum_diff_flows(&diff), "inflow=0 outflow=0");
}

#[test]
fn inflow_limit_catches_a_reallocation_even_when_the_total_is_flat() {
    // one account drops by 90 and another rises by 90, so the total does not move
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(1, 10), leaf(2, 100)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    let limits = SumDiffLimits {
        max_inflow: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::InflowTooLarge {
            inflow: 90,
            max: 50
        }]
    );
}

#[test]
fn outflow_limit_catches_a_reallocation_even_when_the_total_is_flat() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(1, 10), leaf(2, 100)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_outflow: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::OutflowTooLarge {
            outflow: 90,
            max: 50
        }]
    );
}

#[test]
fn flow_limits_accept_a_move_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 10), leaf(2, 60)], &[leaf(1, 60), leaf(2, 10)]).unwrap();
    assert_eq!(diff.increased_total(), 50);
    assert_eq!(diff.decreased_total(), 50);
    let at_limit = SumDiffLimits {
        max_inflow: Some(50),
        max_outflow: Some(50),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_inflow: Some(49),
        max_outflow: Some(49),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 2);
}

#[test]
fn flow_limits_ignore_added_and_removed_accounts() {
    let diff = diff_sum_leaves(&[leaf(1, 1_000)], &[leaf(2, 1_000)]).unwrap();
    let limits = SumDiffLimits {
        max_inflow: Some(0),
        max_outflow: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn flow_limits_catch_many_small_moves_that_pass_the_account_limit() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 10), leaf(4, 10)];
    let after = [leaf(1, 20), leaf(2, 20), leaf(3, 20), leaf(4, 20)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 40);
    let account_only = SumDiffLimits {
        max_account_change: Some(10),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&account_only).is_empty());
    let with_inflow = SumDiffLimits {
        max_account_change: Some(10),
        max_inflow: Some(20),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&with_inflow),
        vec![SumDiffViolation::InflowTooLarge {
            inflow: 40,
            max: 20
        }]
    );
}

#[test]
fn an_inflow_limit_ignores_a_pure_fall_and_an_outflow_limit_ignores_a_pure_rise() {
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[leaf(1, 60)]).unwrap();
    let inflow_only = SumDiffLimits {
        max_inflow: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(drop.check_limits(&inflow_only).is_empty());
    let rise = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 100)]).unwrap();
    let outflow_only = SumDiffLimits {
        max_outflow: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(rise.check_limits(&outflow_only).is_empty());
}

#[test]
fn flow_violations_read_clearly_and_come_after_account_change() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(1, 10), leaf(2, 100)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_account_change: Some(50),
        max_inflow: Some(40),
        max_outflow: Some(40),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            format!(
                "account {} moved by 90, limit is 50",
                "00".repeat(31) + "01"
            ),
            "inflow of 90, limit is 40".to_string(),
            "outflow of 90, limit is 40".to_string(),
        ]
    );
}

#[test]
fn added_and_removed_totals_sum_the_account_amounts() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let after = [leaf(2, 25), leaf(3, 5), leaf(4, 7)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added, vec![leaf(4, 7)]);
    assert_eq!(diff.removed, vec![leaf(1, 40)]);
    assert_eq!(diff.added_total(), 7);
    assert_eq!(diff.removed_total(), 40);
}

#[test]
fn added_and_removed_totals_are_zero_without_opens_or_closes() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), 0);
    assert_eq!(diff.removed_total(), 0);
    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert_eq!(empty.added_total(), 0);
    assert_eq!(empty.removed_total(), 0);
}

#[test]
fn a_flat_total_can_still_churn_through_added_and_removed_accounts() {
    // one account of 1000 is replaced by another of 1000, so the total and
    // the changed-balance flows are both flat
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.increased_total(), 0);
    assert_eq!(diff.decreased_total(), 0);
    assert_eq!(diff.added_total(), 1_000);
    assert_eq!(diff.removed_total(), 1_000);
}

#[test]
fn several_opens_and_closes_add_up() {
    let before = [leaf(1, 10), leaf(2, 20), leaf(3, 30)];
    let after = [leaf(3, 30), leaf(4, 7), leaf(5, 8)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), 15);
    assert_eq!(diff.removed_total(), 30);
}

#[test]
fn published_totals_equal_adds_removes_and_changed_flows() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let after = [leaf(2, 25), leaf(4, 7), leaf(5, 1)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), 8);
    assert_eq!(diff.removed_total(), 45);
    assert_eq!(diff.increased_total(), 15);
    assert_eq!(diff.decreased_total(), 0);
    assert_eq!(
        diff.total_before + diff.added_total() + diff.increased_total(),
        diff.total_after + diff.removed_total() + diff.decreased_total()
    );
}

#[test]
fn an_empty_side_puts_every_amount_into_added_or_removed() {
    let leaves = [leaf(1, 4), leaf(2, 6)];
    let grown = diff_sum_leaves(&[], &leaves).unwrap();
    assert_eq!(grown.added_total(), 10);
    assert_eq!(grown.removed_total(), 0);
    let shrunk = diff_sum_leaves(&leaves, &[]).unwrap();
    assert_eq!(shrunk.added_total(), 0);
    assert_eq!(shrunk.removed_total(), 10);
}

#[test]
fn churn_line_prints_added_and_removed_amounts() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let after = [leaf(2, 25), leaf(4, 7), leaf(5, 1)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(sum_diff_churn(&diff), "added_amount=8 removed_amount=45");
}

#[test]
fn churn_line_is_all_zero_for_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(sum_diff_churn(&diff), "added_amount=0 removed_amount=0");
}

#[test]
fn churn_line_catches_a_replacement_that_flows_miss() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(sum_diff_flows(&diff), "inflow=0 outflow=0");
    assert_eq!(
        sum_diff_churn(&diff),
        "added_amount=1000 removed_amount=1000"
    );
}

#[test]
fn added_amount_limit_catches_a_replacement_even_when_the_total_is_flat() {
    // one account of 1000 is replaced by another of 1000, so the published
    // total and the changed-balance flows are both flat
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.increased_total(), 0);
    assert_eq!(diff.decreased_total(), 0);
    let limits = SumDiffLimits {
        max_added_amount: Some(500),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::AddedAmountTooLarge {
            added: 1_000,
            max: 500
        }]
    );
}

#[test]
fn removed_amount_limit_catches_a_replacement_even_when_the_total_is_flat() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_removed_amount: Some(500),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::RemovedAmountTooLarge {
            removed: 1_000,
            max: 500
        }]
    );
}

#[test]
fn churn_amount_limits_accept_a_move_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 40), leaf(2, 10)], &[leaf(2, 10), leaf(3, 50)]).unwrap();
    assert_eq!(diff.added_total(), 50);
    assert_eq!(diff.removed_total(), 40);
    let at_limit = SumDiffLimits {
        max_added_amount: Some(50),
        max_removed_amount: Some(40),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_added_amount: Some(49),
        max_removed_amount: Some(39),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 2);
}

#[test]
fn churn_amount_limits_ignore_changed_balances() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 10);
    assert_eq!(diff.decreased_total(), 10);
    let limits = SumDiffLimits {
        max_added_amount: Some(0),
        max_removed_amount: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn added_amount_limit_catches_many_small_opens_that_pass_the_count_limit() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 8), leaf(3, 7), leaf(4, 5)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added.len(), 3);
    assert_eq!(diff.added_total(), 20);
    let count_only = SumDiffLimits {
        max_added: Some(3),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&count_only).is_empty());
    let with_amount = SumDiffLimits {
        max_added: Some(3),
        max_added_amount: Some(15),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&with_amount),
        vec![SumDiffViolation::AddedAmountTooLarge { added: 20, max: 15 }]
    );
}

#[test]
fn removed_amount_limit_catches_many_small_closes_that_pass_the_count_limit() {
    let before = [leaf(1, 10), leaf(2, 8), leaf(3, 7), leaf(4, 5)];
    let after = [leaf(1, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.removed.len(), 3);
    assert_eq!(diff.removed_total(), 20);
    let count_only = SumDiffLimits {
        max_removed: Some(3),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&count_only).is_empty());
    let with_amount = SumDiffLimits {
        max_removed: Some(3),
        max_removed_amount: Some(15),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&with_amount),
        vec![SumDiffViolation::RemovedAmountTooLarge {
            removed: 20,
            max: 15
        }]
    );
}

#[test]
fn an_added_amount_limit_ignores_a_pure_close_and_a_removed_amount_limit_ignores_a_pure_open() {
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[]).unwrap();
    let added_only = SumDiffLimits {
        max_added_amount: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(drop.check_limits(&added_only).is_empty());
    let rise = diff_sum_leaves(&[], &[leaf(1, 100)]).unwrap();
    let removed_only = SumDiffLimits {
        max_removed_amount: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(rise.check_limits(&removed_only).is_empty());
}

#[test]
fn flow_limits_do_not_catch_a_replacement_that_churn_amount_limits_do() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let flow_only = SumDiffLimits {
        max_inflow: Some(0),
        max_outflow: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&flow_only).is_empty());
    let with_churn = SumDiffLimits {
        max_inflow: Some(0),
        max_outflow: Some(0),
        max_added_amount: Some(0),
        max_removed_amount: Some(0),
        ..SumDiffLimits::default()
    };
    let found = diff.check_limits(&with_churn);
    assert_eq!(
        found,
        vec![
            SumDiffViolation::AddedAmountTooLarge {
                added: 1_000,
                max: 0
            },
            SumDiffViolation::RemovedAmountTooLarge {
                removed: 1_000,
                max: 0
            },
        ]
    );
}

#[test]
fn churn_amount_violations_read_clearly_and_come_after_flows() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(2, 100), leaf(3, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_inflow: Some(50),
        max_outflow: Some(50),
        max_added_amount: Some(40),
        max_removed_amount: Some(40),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "inflow of 90, limit is 50".to_string(),
            "added amount of 90, limit is 40".to_string(),
            "removed amount of 100, limit is 40".to_string(),
        ]
    );
}

#[test]
fn zero_churn_amount_limits_accept_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_added_amount: Some(0),
        max_removed_amount: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn largest_added_picks_the_biggest_new_account() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 8), leaf(4, 20), leaf(3, 7)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let biggest = diff.largest_added().unwrap();
    assert_eq!(biggest.account_id, id(4));
    assert_eq!(biggest.amount, 20);
}

#[test]
fn largest_added_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(7, 40), leaf(3, 40)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.largest_added().unwrap().account_id, id(3));
}

#[test]
fn largest_added_is_none_without_new_accounts() {
    let before = [leaf(1, 10), leaf(2, 5)];
    let after = [leaf(1, 20), leaf(2, 5)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert!(diff.largest_added().is_none());
    assert!(diff_sum_leaves(&[], &[]).unwrap().largest_added().is_none());
}

#[test]
fn largest_removed_picks_the_biggest_dropped_account() {
    let before = [leaf(1, 10), leaf(2, 8), leaf(4, 20), leaf(3, 7)];
    let after = [leaf(1, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let biggest = diff.largest_removed().unwrap();
    assert_eq!(biggest.account_id, id(4));
    assert_eq!(biggest.amount, 20);
}

#[test]
fn largest_removed_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(1, 10), leaf(7, 40), leaf(3, 40)];
    let after = [leaf(1, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.largest_removed().unwrap().account_id, id(3));
}

#[test]
fn largest_removed_is_none_without_dropped_accounts() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 20), leaf(2, 99)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert!(diff.largest_removed().is_none());
}

#[test]
fn added_account_limit_catches_one_whale_even_when_the_total_passes() {
    // three small opens total 20, under a 20 cap, but one of them is 12
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 12), leaf(3, 5), leaf(4, 3)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), 20);
    let totals_only = SumDiffLimits {
        max_added_amount: Some(20),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&totals_only).is_empty());
    let limits = SumDiffLimits {
        max_added_amount: Some(20),
        max_added_account: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::AddedAccountTooLarge {
            account_id: id(2),
            amount: 12,
            max: 10
        }]
    );
}

#[test]
fn removed_account_limit_catches_one_whale_even_when_the_total_passes() {
    let before = [leaf(1, 10), leaf(2, 12), leaf(3, 5), leaf(4, 3)];
    let after = [leaf(1, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.removed_total(), 20);
    let totals_only = SumDiffLimits {
        max_removed_amount: Some(20),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&totals_only).is_empty());
    let limits = SumDiffLimits {
        max_removed_amount: Some(20),
        max_removed_account: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::RemovedAccountTooLarge {
            account_id: id(2),
            amount: 12,
            max: 10
        }]
    );
}

#[test]
fn added_account_limit_catches_a_replacement_even_when_the_total_is_flat() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    let limits = SumDiffLimits {
        max_added_account: Some(500),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::AddedAccountTooLarge {
            account_id: id(2),
            amount: 1_000,
            max: 500
        }]
    );
}

#[test]
fn removed_account_limit_catches_a_replacement_even_when_the_total_is_flat() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_removed_account: Some(500),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::RemovedAccountTooLarge {
            account_id: id(1),
            amount: 1_000,
            max: 500
        }]
    );
}

#[test]
fn per_account_churn_limits_accept_a_move_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 40), leaf(2, 10)], &[leaf(2, 10), leaf(3, 50)]).unwrap();
    let at_limit = SumDiffLimits {
        max_added_account: Some(50),
        max_removed_account: Some(40),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_added_account: Some(49),
        max_removed_account: Some(39),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 2);
}

#[test]
fn per_account_churn_limits_ignore_changed_balances() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_added_account: Some(0),
        max_removed_account: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn an_added_account_limit_ignores_a_pure_close_and_a_removed_account_limit_ignores_a_pure_open() {
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[]).unwrap();
    let added_only = SumDiffLimits {
        max_added_account: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(drop.check_limits(&added_only).is_empty());
    let rise = diff_sum_leaves(&[], &[leaf(1, 100)]).unwrap();
    let removed_only = SumDiffLimits {
        max_removed_account: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(rise.check_limits(&removed_only).is_empty());
}

#[test]
fn churn_amount_limits_do_not_catch_a_whale_that_per_account_limits_do() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 12), leaf(3, 5), leaf(4, 3)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let amount_only = SumDiffLimits {
        max_added_amount: Some(20),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&amount_only).is_empty());
    let with_account = SumDiffLimits {
        max_added_amount: Some(20),
        max_added_account: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&with_account),
        vec![SumDiffViolation::AddedAccountTooLarge {
            account_id: id(2),
            amount: 12,
            max: 10
        }]
    );
}

#[test]
fn per_account_churn_violations_read_clearly_and_come_after_amount_totals() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(2, 10), leaf(3, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_added_amount: Some(40),
        max_removed_amount: Some(40),
        max_added_account: Some(50),
        max_removed_account: Some(50),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "added amount of 90, limit is 40".to_string(),
            "removed amount of 100, limit is 40".to_string(),
            format!(
                "account {} added with 90, limit is 50",
                "00".repeat(31) + "03"
            ),
            format!(
                "account {} removed with 100, limit is 50",
                "00".repeat(31) + "01"
            ),
        ]
    );
}

#[test]
fn zero_per_account_churn_limits_accept_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_added_account: Some(0),
        max_removed_account: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn increase_limit_catches_one_whale_even_when_the_inflow_total_passes() {
    // three small rises total 20, under a 20 cap, but one of them is 12
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 10), leaf(4, 10)];
    let after = [leaf(1, 10), leaf(2, 22), leaf(3, 15), leaf(4, 13)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 20);
    let totals_only = SumDiffLimits {
        max_inflow: Some(20),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&totals_only).is_empty());
    let limits = SumDiffLimits {
        max_inflow: Some(20),
        max_increase: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::AccountIncreaseTooLarge {
            account_id: id(2),
            increase: 12,
            max: 10
        }]
    );
}

#[test]
fn decrease_limit_catches_one_whale_even_when_the_outflow_total_passes() {
    let before = [leaf(1, 10), leaf(2, 22), leaf(3, 15), leaf(4, 13)];
    let after = [leaf(1, 10), leaf(2, 10), leaf(3, 10), leaf(4, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.decreased_total(), 20);
    let totals_only = SumDiffLimits {
        max_outflow: Some(20),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&totals_only).is_empty());
    let limits = SumDiffLimits {
        max_outflow: Some(20),
        max_decrease: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::AccountDecreaseTooLarge {
            account_id: id(2),
            decrease: 12,
            max: 10
        }]
    );
}

#[test]
fn increase_limit_fails_a_rise_that_the_decrease_limit_ignores() {
    let diff = diff_sum_leaves(&[leaf(1, 10)], &[leaf(1, 100)]).unwrap();
    let increase_only = SumDiffLimits {
        max_increase: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&increase_only),
        vec![SumDiffViolation::AccountIncreaseTooLarge {
            account_id: id(1),
            increase: 90,
            max: 50
        }]
    );
    let decrease_only = SumDiffLimits {
        max_decrease: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&decrease_only).is_empty());
}

#[test]
fn decrease_limit_fails_a_fall_that_the_increase_limit_ignores() {
    let diff = diff_sum_leaves(&[leaf(1, 100)], &[leaf(1, 10)]).unwrap();
    let decrease_only = SumDiffLimits {
        max_decrease: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&decrease_only),
        vec![SumDiffViolation::AccountDecreaseTooLarge {
            account_id: id(1),
            decrease: 90,
            max: 50
        }]
    );
    let increase_only = SumDiffLimits {
        max_increase: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&increase_only).is_empty());
}

#[test]
fn directional_account_limits_catch_a_swap_even_when_the_total_is_flat() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(1, 10), leaf(2, 100)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    let limits = SumDiffLimits {
        max_increase: Some(50),
        max_decrease: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![
            SumDiffViolation::AccountIncreaseTooLarge {
                account_id: id(2),
                increase: 90,
                max: 50
            },
            SumDiffViolation::AccountDecreaseTooLarge {
                account_id: id(1),
                decrease: 90,
                max: 50
            },
        ]
    );
}

#[test]
fn directional_account_limits_accept_a_move_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 10), leaf(2, 60)], &[leaf(1, 60), leaf(2, 10)]).unwrap();
    let at_limit = SumDiffLimits {
        max_increase: Some(50),
        max_decrease: Some(50),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_increase: Some(49),
        max_decrease: Some(49),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 2);
}

#[test]
fn directional_account_limits_ignore_added_and_removed_accounts() {
    let diff = diff_sum_leaves(&[leaf(1, 1_000)], &[leaf(2, 1_000)]).unwrap();
    let limits = SumDiffLimits {
        max_increase: Some(0),
        max_decrease: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn an_increase_limit_ignores_a_pure_fall_and_a_decrease_limit_ignores_a_pure_rise() {
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[leaf(1, 60)]).unwrap();
    let increase_only = SumDiffLimits {
        max_increase: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(drop.check_limits(&increase_only).is_empty());
    let rise = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 100)]).unwrap();
    let decrease_only = SumDiffLimits {
        max_decrease: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(rise.check_limits(&decrease_only).is_empty());
}

#[test]
fn directional_account_violations_read_clearly_and_come_after_per_account_churn() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(2, 100), leaf(3, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_added_account: Some(50),
        max_removed_account: Some(50),
        max_increase: Some(40),
        max_decrease: Some(40),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            format!(
                "account {} added with 90, limit is 50",
                "00".repeat(31) + "03"
            ),
            format!(
                "account {} removed with 100, limit is 50",
                "00".repeat(31) + "01"
            ),
            format!("account {} rose by 90, limit is 40", "00".repeat(31) + "02"),
        ]
    );
}

#[test]
fn zero_directional_account_limits_accept_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_increase: Some(0),
        max_decrease: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn largest_churn_line_names_the_biggest_open_and_close() {
    let before = [leaf(1, 10), leaf(2, 8), leaf(4, 20), leaf(3, 7)];
    let after = [leaf(1, 10), leaf(5, 6), leaf(7, 15), leaf(6, 4)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&diff),
        format!(
            "largest_added={}:15 largest_removed={}:20",
            to_hex32(&id(7)),
            to_hex32(&id(4))
        )
    );
}

#[test]
fn largest_churn_line_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(1, 10), leaf(7, 40), leaf(3, 40)];
    let after = [leaf(1, 10), leaf(8, 25), leaf(2, 25)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&diff),
        format!(
            "largest_added={}:25 largest_removed={}:40",
            to_hex32(&id(2)),
            to_hex32(&id(3))
        )
    );
}

#[test]
fn largest_churn_line_uses_none_when_a_side_is_empty() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let identical = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&identical),
        "largest_added=none largest_removed=none"
    );
    let grown = diff_sum_leaves(&[], &leaves).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&grown),
        format!("largest_added={}:40 largest_removed=none", to_hex32(&id(1)))
    );
    let shrunk = diff_sum_leaves(&leaves, &[]).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&shrunk),
        format!("largest_added=none largest_removed={}:40", to_hex32(&id(1)))
    );
}

#[test]
fn largest_churn_line_ignores_changed_balances() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&diff),
        "largest_added=none largest_removed=none"
    );
}

#[test]
fn largest_churn_line_catches_a_replacement_that_flows_miss() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(sum_diff_flows(&diff), "inflow=0 outflow=0");
    assert_eq!(
        sum_diff_largest_churn(&diff),
        format!(
            "largest_added={}:1000 largest_removed={}:1000",
            to_hex32(&id(2)),
            to_hex32(&id(1))
        )
    );
}

#[test]
fn largest_flows_line_names_the_biggest_rise_and_fall() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50)];
    let after = [leaf(1, 20), leaf(2, 60), leaf(3, 55)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_flows(&diff),
        format!(
            "largest_increase={}:50 largest_decrease={}:80",
            to_hex32(&id(2)),
            to_hex32(&id(1))
        )
    );
}

#[test]
fn largest_flows_line_breaks_ties_with_the_lowest_account_id() {
    let before = [leaf(7, 10), leaf(3, 10), leaf(1, 50), leaf(4, 50)];
    let after = [leaf(7, 40), leaf(3, 40), leaf(1, 20), leaf(4, 20)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_flows(&diff),
        format!(
            "largest_increase={}:30 largest_decrease={}:30",
            to_hex32(&id(3)),
            to_hex32(&id(1))
        )
    );
}

#[test]
fn largest_flows_line_uses_none_when_a_side_is_empty() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let identical = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(
        sum_diff_largest_flows(&identical),
        "largest_increase=none largest_decrease=none"
    );
    let only_up = diff_sum_leaves(&[leaf(1, 10)], &[leaf(1, 40)]).unwrap();
    assert_eq!(
        sum_diff_largest_flows(&only_up),
        format!(
            "largest_increase={}:30 largest_decrease=none",
            to_hex32(&id(1))
        )
    );
    let only_down = diff_sum_leaves(&[leaf(1, 40)], &[leaf(1, 10)]).unwrap();
    assert_eq!(
        sum_diff_largest_flows(&only_down),
        format!(
            "largest_increase=none largest_decrease={}:30",
            to_hex32(&id(1))
        )
    );
}

#[test]
fn largest_flows_line_ignores_added_and_removed_accounts() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_flows(&diff),
        "largest_increase=none largest_decrease=none"
    );
}

#[test]
fn largest_flows_line_catches_a_swap_that_churn_misses() {
    let before = [leaf(1, 10), leaf(2, 90)];
    let after = [leaf(1, 90), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(
        sum_diff_largest_churn(&diff),
        "largest_added=none largest_removed=none"
    );
    assert_eq!(
        sum_diff_largest_flows(&diff),
        format!(
            "largest_increase={}:80 largest_decrease={}:80",
            to_hex32(&id(1)),
            to_hex32(&id(2))
        )
    );
}

#[test]
fn increased_count_limit_catches_many_small_rises_even_when_each_move_passes() {
    // three rises of 1 stay under a 10 per-account cap and a 10 inflow cap
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 10), leaf(4, 10)];
    let after = [leaf(1, 10), leaf(2, 11), leaf(3, 11), leaf(4, 11)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_count(), 3);
    assert_eq!(diff.increased_total(), 3);
    let amounts_only = SumDiffLimits {
        max_inflow: Some(10),
        max_increase: Some(10),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&amounts_only).is_empty());
    let limits = SumDiffLimits {
        max_inflow: Some(10),
        max_increase: Some(10),
        max_increased: Some(2),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TooManyIncreased {
            increased: 3,
            max: 2
        }]
    );
}

#[test]
fn decreased_count_limit_catches_many_small_falls_even_when_each_move_passes() {
    let before = [leaf(1, 10), leaf(2, 11), leaf(3, 11), leaf(4, 11)];
    let after = [leaf(1, 10), leaf(2, 10), leaf(3, 10), leaf(4, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.decreased_count(), 3);
    assert_eq!(diff.decreased_total(), 3);
    let amounts_only = SumDiffLimits {
        max_outflow: Some(10),
        max_decrease: Some(10),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&amounts_only).is_empty());
    let limits = SumDiffLimits {
        max_outflow: Some(10),
        max_decrease: Some(10),
        max_decreased: Some(2),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TooManyDecreased {
            decreased: 3,
            max: 2
        }]
    );
}

#[test]
fn increased_count_limit_fails_rises_that_the_decreased_count_limit_ignores() {
    let before = [leaf(1, 10), leaf(2, 10)];
    let after = [leaf(1, 11), leaf(2, 12)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let increased_only = SumDiffLimits {
        max_increased: Some(1),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&increased_only),
        vec![SumDiffViolation::TooManyIncreased {
            increased: 2,
            max: 1
        }]
    );
    let decreased_only = SumDiffLimits {
        max_decreased: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&decreased_only).is_empty());
}

#[test]
fn decreased_count_limit_fails_falls_that_the_increased_count_limit_ignores() {
    let before = [leaf(1, 12), leaf(2, 11)];
    let after = [leaf(1, 10), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let decreased_only = SumDiffLimits {
        max_decreased: Some(1),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&decreased_only),
        vec![SumDiffViolation::TooManyDecreased {
            decreased: 2,
            max: 1
        }]
    );
    let increased_only = SumDiffLimits {
        max_increased: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&increased_only).is_empty());
}

#[test]
fn direction_count_limits_catch_a_swap_even_when_the_total_is_flat() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 20), leaf(4, 20)];
    let after = [leaf(1, 20), leaf(2, 20), leaf(3, 10), leaf(4, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.increased_count(), 2);
    assert_eq!(diff.decreased_count(), 2);
    let limits = SumDiffLimits {
        max_increased: Some(1),
        max_decreased: Some(1),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![
            SumDiffViolation::TooManyIncreased {
                increased: 2,
                max: 1
            },
            SumDiffViolation::TooManyDecreased {
                decreased: 2,
                max: 1
            },
        ]
    );
}

#[test]
fn direction_count_limits_accept_a_count_at_the_limit() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 20)];
    let after = [leaf(1, 20), leaf(2, 20), leaf(3, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let at_limit = SumDiffLimits {
        max_increased: Some(2),
        max_decreased: Some(1),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_increased: Some(1),
        max_decreased: Some(0),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 2);
}

#[test]
fn direction_count_limits_ignore_added_and_removed_accounts() {
    let diff = diff_sum_leaves(
        &[leaf(1, 1_000), leaf(2, 50)],
        &[leaf(3, 1_000), leaf(4, 50)],
    )
    .unwrap();
    let limits = SumDiffLimits {
        max_increased: Some(0),
        max_decreased: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn an_increased_count_limit_ignores_a_pure_fall_and_a_decreased_count_limit_ignores_a_pure_rise() {
    let drop = diff_sum_leaves(&[leaf(1, 100), leaf(2, 80)], &[leaf(1, 60), leaf(2, 40)]).unwrap();
    let increased_only = SumDiffLimits {
        max_increased: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(drop.check_limits(&increased_only).is_empty());
    let rise = diff_sum_leaves(&[leaf(1, 60), leaf(2, 40)], &[leaf(1, 100), leaf(2, 80)]).unwrap();
    let decreased_only = SumDiffLimits {
        max_decreased: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(rise.check_limits(&decreased_only).is_empty());
}

#[test]
fn direction_count_violations_read_clearly_and_come_after_directional_account_limits() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 100)];
    let after = [leaf(1, 11), leaf(2, 12), leaf(3, 10), leaf(4, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_increase: Some(40),
        max_decrease: Some(40),
        max_increased: Some(1),
        max_decreased: Some(0),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            format!("account {} fell by 90, limit is 40", "00".repeat(31) + "03"),
            "2 accounts increased, limit is 1".to_string(),
            "1 accounts decreased, limit is 0".to_string(),
        ]
    );
}

#[test]
fn zero_direction_count_limits_accept_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_increased: Some(0),
        max_decreased: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn changed_count_limit_catches_mixed_moves_even_when_each_direction_passes() {
    // two rises and two falls stay under a cap of 2 each way, but four accounts moved
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 20), leaf(4, 20)];
    let after = [leaf(1, 20), leaf(2, 20), leaf(3, 10), leaf(4, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_count(), 2);
    assert_eq!(diff.decreased_count(), 2);
    assert_eq!(diff.changed.len(), 4);
    let directions_only = SumDiffLimits {
        max_increased: Some(2),
        max_decreased: Some(2),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&directions_only).is_empty());
    let limits = SumDiffLimits {
        max_increased: Some(2),
        max_decreased: Some(2),
        max_changed: Some(3),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TooManyChanged { changed: 4, max: 3 }]
    );
}

#[test]
fn changed_count_limit_fails_moves_that_split_across_directions() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let changed_only = SumDiffLimits {
        max_changed: Some(1),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&changed_only),
        vec![SumDiffViolation::TooManyChanged { changed: 2, max: 1 }]
    );
    let increased_only = SumDiffLimits {
        max_increased: Some(1),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&increased_only).is_empty());
    let decreased_only = SumDiffLimits {
        max_decreased: Some(1),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&decreased_only).is_empty());
}

#[test]
fn changed_count_limit_accepts_a_count_at_the_limit() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 20)];
    let after = [leaf(1, 20), leaf(2, 20), leaf(3, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.changed.len(), 3);
    let at_limit = SumDiffLimits {
        max_changed: Some(3),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_changed: Some(2),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 1);
}

#[test]
fn changed_count_limit_ignores_added_and_removed_accounts() {
    let diff = diff_sum_leaves(
        &[leaf(1, 1_000), leaf(2, 50)],
        &[leaf(3, 1_000), leaf(4, 50)],
    )
    .unwrap();
    let limits = SumDiffLimits {
        max_changed: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn changed_count_violations_read_clearly_and_come_after_direction_counts() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 100)];
    let after = [leaf(1, 11), leaf(2, 12), leaf(3, 10), leaf(4, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_increased: Some(1),
        max_decreased: Some(0),
        max_changed: Some(1),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "2 accounts increased, limit is 1".to_string(),
            "1 accounts decreased, limit is 0".to_string(),
            "3 accounts changed, limit is 1".to_string(),
        ]
    );
}

#[test]
fn zero_changed_count_limit_accepts_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_changed: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn turnover_is_inflow_plus_outflow() {
    let before = [leaf(1, 100), leaf(2, 10), leaf(3, 50), leaf(4, 5)];
    let after = [
        leaf(1, 20),
        leaf(2, 60),
        leaf(3, 51),
        leaf(4, 5),
        leaf(5, 9),
    ];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 51);
    assert_eq!(diff.decreased_total(), 80);
    assert_eq!(diff.turnover(), 131);
}

#[test]
fn turnover_is_zero_without_changed_balances() {
    let before = [leaf(1, 10)];
    let after = [leaf(1, 10), leaf(2, 3)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.turnover(), 0);
    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert_eq!(empty.turnover(), 0);
}

#[test]
fn a_flat_total_can_still_have_turnover() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.increased_total(), 10);
    assert_eq!(diff.decreased_total(), 10);
    assert_eq!(diff.turnover(), 20);
}

#[test]
fn turnover_limit_catches_two_way_flow_even_when_each_direction_passes() {
    // 50 up and 50 down stay under a cap of 50 each way, but 100 moved in total
    let before = [leaf(1, 10), leaf(2, 60)];
    let after = [leaf(1, 60), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 50);
    assert_eq!(diff.decreased_total(), 50);
    assert_eq!(diff.turnover(), 100);
    let flows_only = SumDiffLimits {
        max_inflow: Some(50),
        max_outflow: Some(50),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&flows_only).is_empty());
    let limits = SumDiffLimits {
        max_inflow: Some(50),
        max_outflow: Some(50),
        max_turnover: Some(80),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TurnoverTooLarge {
            turnover: 100,
            max: 80
        }]
    );
}

#[test]
fn turnover_limit_fails_a_mix_that_splits_across_directions() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let turnover_only = SumDiffLimits {
        max_turnover: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&turnover_only),
        vec![SumDiffViolation::TurnoverTooLarge {
            turnover: 20,
            max: 10
        }]
    );
    let inflow_only = SumDiffLimits {
        max_inflow: Some(10),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&inflow_only).is_empty());
    let outflow_only = SumDiffLimits {
        max_outflow: Some(10),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&outflow_only).is_empty());
}

#[test]
fn turnover_limit_accepts_a_total_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 10), leaf(2, 60)], &[leaf(1, 60), leaf(2, 10)]).unwrap();
    assert_eq!(diff.turnover(), 100);
    let at_limit = SumDiffLimits {
        max_turnover: Some(100),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_turnover: Some(99),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 1);
}

#[test]
fn turnover_limit_ignores_added_and_removed_accounts() {
    let diff = diff_sum_leaves(
        &[leaf(1, 1_000), leaf(2, 50)],
        &[leaf(3, 1_000), leaf(4, 50)],
    )
    .unwrap();
    let limits = SumDiffLimits {
        max_turnover: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn turnover_limit_catches_a_flat_swap() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 20), leaf(4, 20)];
    let after = [leaf(1, 20), leaf(2, 20), leaf(3, 10), leaf(4, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.increased_total(), 20);
    assert_eq!(diff.decreased_total(), 20);
    assert_eq!(diff.turnover(), 40);
    let limits = SumDiffLimits {
        max_inflow: Some(20),
        max_outflow: Some(20),
        max_turnover: Some(30),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TurnoverTooLarge {
            turnover: 40,
            max: 30
        }]
    );
}

#[test]
fn a_turnover_limit_fails_a_pure_rise_and_a_pure_fall() {
    let rise = diff_sum_leaves(&[leaf(1, 60)], &[leaf(1, 100)]).unwrap();
    let limits = SumDiffLimits {
        max_turnover: Some(20),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        rise.check_limits(&limits),
        vec![SumDiffViolation::TurnoverTooLarge {
            turnover: 40,
            max: 20
        }]
    );
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[leaf(1, 60)]).unwrap();
    assert_eq!(
        drop.check_limits(&limits),
        vec![SumDiffViolation::TurnoverTooLarge {
            turnover: 40,
            max: 20
        }]
    );
}

#[test]
fn turnover_violations_read_clearly_and_come_after_the_changed_count() {
    let before = [leaf(1, 10), leaf(2, 10), leaf(3, 100)];
    let after = [leaf(1, 11), leaf(2, 12), leaf(3, 10), leaf(4, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_changed: Some(1),
        max_turnover: Some(10),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "3 accounts changed, limit is 1".to_string(),
            "turnover of 93, limit is 10".to_string(),
        ]
    );
}

#[test]
fn zero_turnover_limit_accepts_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_turnover: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn turnover_limit_treats_an_overflowing_sum_as_over_any_cap() {
    // inflow and outflow each fit in u128, but together they do not
    let before = [leaf(1, 0), leaf(2, u128::MAX)];
    let after = [leaf(1, u128::MAX), leaf(2, 0)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), u128::MAX);
    assert_eq!(diff.decreased_total(), u128::MAX);
    assert_eq!(diff.turnover(), u128::MAX);
    let limits = SumDiffLimits {
        max_turnover: Some(u128::MAX),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::TurnoverTooLarge {
            turnover: u128::MAX,
            max: u128::MAX
        }]
    );
}

#[test]
fn churn_is_added_amount_plus_removed_amount() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let after = [leaf(2, 25), leaf(4, 7), leaf(5, 1)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), 8);
    assert_eq!(diff.removed_total(), 45);
    assert_eq!(diff.churn(), 53);
}

#[test]
fn churn_is_zero_without_opens_or_closes() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.churn(), 0);
    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert_eq!(empty.churn(), 0);
}

#[test]
fn a_flat_total_can_still_have_churn() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.added_total(), 1_000);
    assert_eq!(diff.removed_total(), 1_000);
    assert_eq!(diff.churn(), 2_000);
}

#[test]
fn churn_limit_catches_two_sided_opens_and_closes_even_when_each_side_passes() {
    // 50 opened and 40 closed stay under a cap of 50 each way, but 90 moved in total
    let before = [leaf(1, 40), leaf(2, 10)];
    let after = [leaf(2, 10), leaf(3, 50)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), 50);
    assert_eq!(diff.removed_total(), 40);
    assert_eq!(diff.churn(), 90);
    let sides_only = SumDiffLimits {
        max_added_amount: Some(50),
        max_removed_amount: Some(40),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&sides_only).is_empty());
    let limits = SumDiffLimits {
        max_added_amount: Some(50),
        max_removed_amount: Some(40),
        max_churn: Some(80),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::ChurnTooLarge { churn: 90, max: 80 }]
    );
}

#[test]
fn churn_limit_fails_a_mix_that_splits_across_opens_and_closes() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(3, 10), leaf(4, 20)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let churn_only = SumDiffLimits {
        max_churn: Some(20),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&churn_only),
        vec![SumDiffViolation::ChurnTooLarge { churn: 60, max: 20 }]
    );
    let added_only = SumDiffLimits {
        max_added_amount: Some(30),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&added_only).is_empty());
    let removed_only = SumDiffLimits {
        max_removed_amount: Some(30),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&removed_only).is_empty());
}

#[test]
fn churn_limit_accepts_a_total_at_the_limit() {
    let diff = diff_sum_leaves(&[leaf(1, 40), leaf(2, 10)], &[leaf(2, 10), leaf(3, 50)]).unwrap();
    assert_eq!(diff.churn(), 90);
    let at_limit = SumDiffLimits {
        max_churn: Some(90),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_churn: Some(89),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 1);
}

#[test]
fn churn_limit_ignores_changed_balances() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.turnover(), 20);
    let limits = SumDiffLimits {
        max_churn: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn churn_limit_catches_a_flat_replacement() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.turnover(), 0);
    assert_eq!(diff.churn(), 2_000);
    let limits = SumDiffLimits {
        max_added_amount: Some(1_000),
        max_removed_amount: Some(1_000),
        max_churn: Some(1_500),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::ChurnTooLarge {
            churn: 2_000,
            max: 1_500
        }]
    );
}

#[test]
fn a_churn_limit_fails_a_pure_open_and_a_pure_close() {
    let rise = diff_sum_leaves(&[], &[leaf(1, 100)]).unwrap();
    let limits = SumDiffLimits {
        max_churn: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        rise.check_limits(&limits),
        vec![SumDiffViolation::ChurnTooLarge {
            churn: 100,
            max: 50
        }]
    );
    let drop = diff_sum_leaves(&[leaf(1, 100)], &[]).unwrap();
    assert_eq!(
        drop.check_limits(&limits),
        vec![SumDiffViolation::ChurnTooLarge {
            churn: 100,
            max: 50
        }]
    );
}

#[test]
fn churn_violations_read_clearly_and_come_after_turnover() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(2, 100), leaf(3, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_turnover: Some(10),
        max_churn: Some(50),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "turnover of 90, limit is 10".to_string(),
            "churn of 190, limit is 50".to_string(),
        ]
    );
}

#[test]
fn zero_churn_limit_accepts_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_churn: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn churn_limit_treats_an_overflowing_sum_as_over_any_cap() {
    // added and removed amounts each fit in u128, but together they do not
    let before = [leaf(1, u128::MAX)];
    let after = [leaf(2, u128::MAX)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.added_total(), u128::MAX);
    assert_eq!(diff.removed_total(), u128::MAX);
    assert_eq!(diff.churn(), u128::MAX);
    let limits = SumDiffLimits {
        max_churn: Some(u128::MAX),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::ChurnTooLarge {
            churn: u128::MAX,
            max: u128::MAX
        }]
    );
}

#[test]
fn volume_is_turnover_plus_churn() {
    let before = [leaf(1, 40), leaf(2, 10), leaf(3, 5)];
    let after = [leaf(2, 25), leaf(4, 7), leaf(5, 1)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), 15);
    assert_eq!(diff.decreased_total(), 0);
    assert_eq!(diff.turnover(), 15);
    assert_eq!(diff.added_total(), 8);
    assert_eq!(diff.removed_total(), 45);
    assert_eq!(diff.churn(), 53);
    assert_eq!(diff.volume(), 68);
}

#[test]
fn volume_is_zero_without_any_movement() {
    let leaves = [leaf(1, 10), leaf(2, 20)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    assert_eq!(diff.volume(), 0);
    let empty = diff_sum_leaves(&[], &[]).unwrap();
    assert_eq!(empty.volume(), 0);
}

#[test]
fn volume_equals_turnover_when_nothing_opened_or_closed() {
    let before = [leaf(1, 10), leaf(2, 20)];
    let after = [leaf(1, 20), leaf(2, 10)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.churn(), 0);
    assert_eq!(diff.turnover(), 20);
    assert_eq!(diff.volume(), 20);
}

#[test]
fn volume_equals_churn_when_no_balance_changed() {
    let before = [leaf(1, 1_000)];
    let after = [leaf(2, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.turnover(), 0);
    assert_eq!(diff.churn(), 2_000);
    assert_eq!(diff.volume(), 2_000);
}

#[test]
fn a_flat_total_can_still_have_volume_from_both_buckets() {
    // one existing account swaps 10, and a 1000-unit account is replaced
    let before = [leaf(1, 10), leaf(2, 20), leaf(3, 1_000)];
    let after = [leaf(1, 20), leaf(2, 10), leaf(4, 1_000)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.net_change(), SumNetChange::Unchanged);
    assert_eq!(diff.turnover(), 20);
    assert_eq!(diff.churn(), 2_000);
    assert_eq!(diff.volume(), 2_020);
}

#[test]
fn volume_limit_catches_mixed_movement_even_when_each_bucket_passes() {
    // 50 of turnover and 50 of churn stay under a cap of 50 each, but 100 moved
    let before = [leaf(1, 10), leaf(2, 60), leaf(3, 50)];
    let after = [leaf(1, 60), leaf(2, 10), leaf(4, 50)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.turnover(), 100);
    assert_eq!(diff.churn(), 100);
    assert_eq!(diff.volume(), 200);
    let buckets_only = SumDiffLimits {
        max_turnover: Some(100),
        max_churn: Some(100),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&buckets_only).is_empty());
    let limits = SumDiffLimits {
        max_turnover: Some(100),
        max_churn: Some(100),
        max_volume: Some(150),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::VolumeTooLarge {
            volume: 200,
            max: 150
        }]
    );
}

#[test]
fn volume_limit_fails_a_mix_that_splits_across_turnover_and_churn() {
    let before = [leaf(1, 10), leaf(2, 20), leaf(3, 30)];
    let after = [leaf(1, 20), leaf(2, 10), leaf(4, 30)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.turnover(), 20);
    assert_eq!(diff.churn(), 60);
    assert_eq!(diff.volume(), 80);
    let volume_only = SumDiffLimits {
        max_volume: Some(50),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&volume_only),
        vec![SumDiffViolation::VolumeTooLarge {
            volume: 80,
            max: 50
        }]
    );
    let turnover_only = SumDiffLimits {
        max_turnover: Some(20),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&turnover_only).is_empty());
    let churn_only = SumDiffLimits {
        max_churn: Some(60),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&churn_only).is_empty());
}

#[test]
fn volume_limit_accepts_a_total_at_the_limit() {
    let before = [leaf(1, 10), leaf(2, 20), leaf(3, 30)];
    let after = [leaf(1, 20), leaf(2, 10), leaf(4, 30)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.volume(), 80);
    let at_limit = SumDiffLimits {
        max_volume: Some(80),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&at_limit).is_empty());
    let tighter = SumDiffLimits {
        max_volume: Some(79),
        ..SumDiffLimits::default()
    };
    assert_eq!(diff.check_limits(&tighter).len(), 1);
}

#[test]
fn volume_limit_catches_pure_turnover_and_pure_churn() {
    let swap = diff_sum_leaves(&[leaf(1, 10), leaf(2, 20)], &[leaf(1, 20), leaf(2, 10)]).unwrap();
    let limits = SumDiffLimits {
        max_volume: Some(10),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        swap.check_limits(&limits),
        vec![SumDiffViolation::VolumeTooLarge {
            volume: 20,
            max: 10
        }]
    );
    let replace = diff_sum_leaves(&[leaf(1, 1_000)], &[leaf(2, 1_000)]).unwrap();
    assert_eq!(
        replace.check_limits(&limits),
        vec![SumDiffViolation::VolumeTooLarge {
            volume: 2_000,
            max: 10
        }]
    );
}

#[test]
fn volume_violations_read_clearly_and_come_after_churn() {
    let before = [leaf(1, 100), leaf(2, 10)];
    let after = [leaf(2, 100), leaf(3, 90)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    let limits = SumDiffLimits {
        max_churn: Some(50),
        max_volume: Some(100),
        ..SumDiffLimits::default()
    };
    let found: Vec<String> = diff
        .check_limits(&limits)
        .iter()
        .map(|v| v.to_string())
        .collect();
    assert_eq!(
        found,
        vec![
            "churn of 190, limit is 50".to_string(),
            "volume of 280, limit is 100".to_string(),
        ]
    );
}

#[test]
fn zero_volume_limit_accepts_identical_snapshots() {
    let leaves = [leaf(1, 40), leaf(2, 10)];
    let diff = diff_sum_leaves(&leaves, &leaves).unwrap();
    let limits = SumDiffLimits {
        max_volume: Some(0),
        ..SumDiffLimits::default()
    };
    assert!(diff.check_limits(&limits).is_empty());
}

#[test]
fn volume_limit_treats_an_overflowing_sum_as_over_any_cap() {
    // turnover and churn each fit in u128, but together they do not
    let before = [leaf(1, 0), leaf(2, u128::MAX)];
    let after = [leaf(1, u128::MAX), leaf(3, 0)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.increased_total(), u128::MAX);
    assert_eq!(diff.decreased_total(), 0);
    assert_eq!(diff.turnover(), u128::MAX);
    assert_eq!(diff.added_total(), 0);
    assert_eq!(diff.removed_total(), u128::MAX);
    assert_eq!(diff.churn(), u128::MAX);
    assert_eq!(diff.volume(), u128::MAX);
    let limits = SumDiffLimits {
        max_volume: Some(u128::MAX),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::VolumeTooLarge {
            volume: u128::MAX,
            max: u128::MAX
        }]
    );
}

#[test]
fn volume_limit_treats_an_overflowing_turnover_as_over_any_cap() {
    let before = [leaf(1, 0), leaf(2, u128::MAX)];
    let after = [leaf(1, u128::MAX), leaf(2, 0)];
    let diff = diff_sum_leaves(&before, &after).unwrap();
    assert_eq!(diff.turnover(), u128::MAX);
    assert_eq!(diff.churn(), 0);
    let limits = SumDiffLimits {
        max_volume: Some(u128::MAX),
        ..SumDiffLimits::default()
    };
    assert_eq!(
        diff.check_limits(&limits),
        vec![SumDiffViolation::VolumeTooLarge {
            volume: u128::MAX,
            max: u128::MAX
        }]
    );
}
