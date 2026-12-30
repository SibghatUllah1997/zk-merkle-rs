//! End-to-end check of `merkle sum-build` (needs `std` and `merkle_sum`).

use merkle_tree::hashing::to_hex32;
use merkle_tree::sum::{commit_sum_root, MerkleSumTree, SumLeaf};
use std::process::Command;

fn merkle() -> Command {
    Command::new(env!("CARGO_BIN_EXE_merkle"))
}

#[test]
fn sum_build_prints_root_hash_and_total() {
    let dir = std::env::temp_dir();
    let path = dir.join("zk-merkle-cli-sum-build.csv");
    let id_a = to_hex32(&[1u8; 32]);
    let id_b = to_hex32(&[2u8; 32]);
    let id_c = to_hex32(&[3u8; 32]);
    std::fs::write(
        &path,
        format!("account_id,amount\n{id_a},40\n{id_b},2\n{id_c},8\n"),
    )
    .expect("write csv");

    let out = merkle()
        .args(["sum-build", path.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&path);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).expect("utf-8");

    let tree = MerkleSumTree::from_leaves([
        SumLeaf::new([1u8; 32], 40),
        SumLeaf::new([2u8; 32], 2),
        SumLeaf::new([3u8; 32], 8),
    ])
    .unwrap();
    let (hash, total) = tree.root().unwrap();
    let commitment = tree.commitment().unwrap();
    assert_eq!(
        printed,
        format!(
            "root={}\nsum={total}\ncount=3\ncommitment={commitment}\n",
            to_hex32(&hash)
        )
    );
    assert_eq!(total, 50);
    assert_eq!(
        commitment.digest,
        commit_sum_root(&tree.root_node().unwrap(), 3)
    );
}

#[test]
fn sum_build_missing_file_exits_nonzero() {
    let out = merkle()
        .args(["sum-build", "/no/such/sum-tree.csv"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("failed to read"));
}

#[test]
fn help_mentions_sum_build() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("merkle sum-build"));
}

fn write_balances(name: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(name);
    let mut rows = String::new();
    for i in 1u8..=5 {
        rows.push_str(&format!("{},{}\n", to_hex32(&[i; 32]), u128::from(i) * 100));
    }
    std::fs::write(&path, format!("account_id,amount\n{rows}")).expect("write csv");
    path
}

#[test]
fn sum_prove_exports_a_proof_that_sum_verify_accepts() {
    let csv = write_balances("zk-merkle-cli-sum-prove.csv");
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-sum-prove.txt");
    let account = to_hex32(&[4u8; 32]);

    let out = merkle()
        .args(["sum-prove", csv.to_str().unwrap(), "--account", &account])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&proof_path, &out.stdout).expect("write proof");

    let leaves: Vec<SumLeaf> = (1u8..=5)
        .map(|i| SumLeaf::new([i; 32], u128::from(i) * 100))
        .collect();
    let tree = MerkleSumTree::from_leaves(leaves).unwrap();
    let (hash, total) = tree.root().unwrap();
    let root = to_hex32(&hash);

    let ok = merkle()
        .args(["sum-verify", proof_path.to_str().unwrap(), "--root", &root])
        .args(["--sum", &total.to_string()])
        .output()
        .expect("run merkle");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8(ok.stdout).unwrap(),
        format!("ok (path only, leaf count not bound)\naccount={account}\namount=400\n")
    );

    let wrap = tree.commitment().unwrap().to_string();
    let via_wrap = merkle()
        .args([
            "sum-verify",
            proof_path.to_str().unwrap(),
            "--commitment",
            &wrap,
        ])
        .output()
        .expect("run merkle");
    assert!(
        via_wrap.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&via_wrap.stderr)
    );
    assert_eq!(
        String::from_utf8(via_wrap.stdout).unwrap(),
        format!("ok\naccount={account}\namount=400\n")
    );

    let counted = merkle()
        .args(["sum-verify", proof_path.to_str().unwrap(), "--root", &root])
        .args(["--sum", &total.to_string(), "--count", "5"])
        .output()
        .expect("run merkle");
    assert!(
        counted.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&counted.stderr)
    );
    let bad_count = merkle()
        .args(["sum-verify", proof_path.to_str().unwrap(), "--root", &root])
        .args(["--sum", &total.to_string(), "--count", "4"])
        .output()
        .expect("run merkle");
    assert_eq!(bad_count.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_count.stderr).contains("published count is 4"));

    let wrong_root = to_hex32(&[0u8; 32]);
    let bad = merkle()
        .args(["sum-verify", proof_path.to_str().unwrap()])
        .args(["--root", &wrong_root, "--sum", &total.to_string()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&proof_path);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("verification failed"));
}

#[test]
fn sum_verify_rejects_a_proof_with_an_edited_amount() {
    let csv = write_balances("zk-merkle-cli-sum-edit.csv");
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-sum-edit.txt");
    let out = merkle()
        .args(["sum-prove", csv.to_str().unwrap()])
        .args(["--account", &to_hex32(&[2u8; 32])])
        .output()
        .expect("run merkle");
    let build = merkle()
        .args(["sum-build", csv.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    let text = String::from_utf8(out.stdout).unwrap();
    std::fs::write(&proof_path, text.replace("amount=200\n", "amount=900\n")).unwrap();

    let built = String::from_utf8(build.stdout).unwrap();
    let mut lines = built.lines();
    let root = lines.next().unwrap().trim_start_matches("root=");
    let sum = lines.next().unwrap().trim_start_matches("sum=");

    let bad = merkle()
        .args(["sum-verify", proof_path.to_str().unwrap()])
        .args(["--root", root, "--sum", sum])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&proof_path);
    assert_eq!(bad.status.code(), Some(1));
}

#[test]
fn sum_prove_unknown_account_exits_nonzero() {
    let csv = write_balances("zk-merkle-cli-sum-unknown.csv");
    let out = merkle()
        .args(["sum-prove", csv.to_str().unwrap()])
        .args(["--account", &to_hex32(&[42u8; 32])])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("is not in the CSV"));
}

#[test]
fn help_mentions_sum_prove_and_verify() {
    let out = merkle().arg("help").output().expect("run merkle");
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("merkle sum-prove"));
    assert!(text.contains("merkle sum-verify"));
    assert!(text.contains("merkle sum-absent"));
    assert!(text.contains("merkle sum-verify-absent"));
    assert!(text.contains("merkle sum-prove-many"));
    assert!(text.contains("merkle sum-verify-many"));
    assert!(text.contains("merkle sum-absent-many"));
    assert!(text.contains("merkle sum-verify-absent-many"));
    assert!(text.contains("merkle sum-prove-compact"));
    assert!(text.contains("merkle sum-verify-compact"));
}

#[test]
fn sum_absent_then_verify_absent_via_the_binary() {
    let csv = write_balances("zk-merkle-cli-sum-absent.csv");
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-sum-absent.txt");
    let missing = to_hex32(&[9u8; 32]);

    let out = merkle()
        .args(["sum-absent", csv.to_str().unwrap(), "--account", &missing])
        .output()
        .expect("run merkle");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&proof_path, &out.stdout).expect("write proof");

    let present = merkle()
        .args([
            "sum-absent",
            csv.to_str().unwrap(),
            "--account",
            &to_hex32(&[2u8; 32]),
        ])
        .output()
        .expect("run merkle");
    assert_eq!(present.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&present.stderr).contains("use sum-prove"));

    let root = balances_root();
    let ok = merkle()
        .args([
            "sum-verify-absent",
            proof_path.to_str().unwrap(),
            "--root",
            &root,
            "--sum",
            "1500",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    let _ = std::fs::remove_file(&proof_path);
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let printed = String::from_utf8(ok.stdout).unwrap();
    assert!(printed.contains("absent"));
    assert!(printed.contains(&missing));
}

#[test]
fn sum_prove_many_exports_a_bundle_that_sum_verify_many_accepts() {
    let csv = write_balances("zk-merkle-cli-sum-prove-many.csv");
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-sum-prove-many.txt");
    let first = to_hex32(&[5u8; 32]);
    let second = to_hex32(&[1u8; 32]);

    let out = merkle()
        .args(["sum-prove-many", csv.to_str().unwrap()])
        .args(["--account", &first, "--account", &second])
        .output()
        .expect("run merkle");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&proof_path, &out.stdout).expect("write proof");

    let tree =
        MerkleSumTree::from_leaves((1u8..=5).map(|i| SumLeaf::new([i; 32], u128::from(i) * 100)))
            .unwrap();
    let (hash, total) = tree.root().unwrap();
    let root = to_hex32(&hash);

    let ok = merkle()
        .args(["sum-verify-many", proof_path.to_str().unwrap()])
        .args(["--root", &root, "--sum", &total.to_string(), "--count", "5"])
        .output()
        .expect("run merkle");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8(ok.stdout).unwrap(),
        format!("ok\ncount=2\naccount={first}\namount=500\naccount={second}\namount=100\n")
    );

    let missing = to_hex32(&[9u8; 32]);
    let bad = merkle()
        .args(["sum-prove-many", csv.to_str().unwrap()])
        .args(["--account", &first, "--account", &missing])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    let _ = std::fs::remove_file(&proof_path);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("is not in the CSV"));
}

#[test]
fn sum_absent_many_exports_a_bundle_that_sum_verify_absent_many_accepts() {
    let csv = write_balances("zk-merkle-cli-sum-absent-many.csv");
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-sum-absent-many.txt");
    let first = to_hex32(&[9u8; 32]);
    let second = to_hex32(&[0u8; 32]);

    let out = merkle()
        .args(["sum-absent-many", csv.to_str().unwrap()])
        .args(["--account", &first, "--account", &second])
        .output()
        .expect("run merkle");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    std::fs::write(&proof_path, &out.stdout).expect("write proof");
    let printed = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(printed.starts_with("kind=absent-multi\ncount=2\n"));
    assert!(printed.contains(&format!("0.account={first}\n")));
    assert!(printed.contains(&format!("1.account={second}\n")));

    let root = balances_root();
    let ok = merkle()
        .args(["sum-verify-absent-many", proof_path.to_str().unwrap()])
        .args(["--root", &root, "--sum", "1500", "--count", "5"])
        .output()
        .expect("run merkle");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8(ok.stdout).unwrap(),
        format!("ok\ncount=2\naccount={first}\nabsent\naccount={second}\nabsent\n")
    );

    let present = to_hex32(&[2u8; 32]);
    let bad = merkle()
        .args(["sum-absent-many", csv.to_str().unwrap()])
        .args(["--account", &first, "--account", &present])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    let _ = std::fs::remove_file(&proof_path);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("use sum-prove"));
}

/// Root and total that `sum-build` prints for `write_balances` (sum 1500).
fn balances_root() -> String {
    let tree =
        MerkleSumTree::from_leaves((1u8..=5).map(|i| SumLeaf::new([i; 32], u128::from(i) * 100)))
            .unwrap();
    to_hex32(&tree.root().unwrap().0)
}

#[test]
fn solvency_matching_snapshot_with_reserves_exits_zero() {
    let csv = write_balances("zk-merkle-cli-solvency-ok.csv");
    let out = merkle()
        .args(["solvency", csv.to_str().unwrap()])
        .args([
            "--root",
            &balances_root(),
            "--sum",
            "1500",
            "--reserves",
            "2000",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.starts_with("status=ok\naccounts=5\npublished_sum=1500\ncomputed_sum=1500\n"));
    assert!(text.ends_with("duplicates=0\nsorted=yes\nreserves=2000\nreserve_shortfall=0\n"));
}

#[test]
fn solvency_understated_total_exits_one() {
    let csv = write_balances("zk-merkle-cli-solvency-under.csv");
    let out = merkle()
        .args(["solvency", csv.to_str().unwrap()])
        .args(["--root", &balances_root(), "--sum", "1400"])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("status=mismatch"));
    assert!(err.contains("total=understated by 100"));
    assert!(err.contains("root=match"));
}

#[test]
fn solvency_flags_duplicate_accounts() {
    let path = std::env::temp_dir().join("zk-merkle-cli-solvency-dup.csv");
    let id = to_hex32(&[1u8; 32]);
    std::fs::write(&path, format!("{id},10\n{id},10\n")).unwrap();
    let tree =
        MerkleSumTree::from_leaves([SumLeaf::new([1; 32], 10), SumLeaf::new([1; 32], 10)]).unwrap();
    let out = merkle()
        .args(["solvency", path.to_str().unwrap()])
        .args(["--root", &to_hex32(&tree.root().unwrap().0), "--sum", "20"])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&path);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("root=match"));
    assert!(err.contains(&format!("duplicates=1\nduplicate={id}")));
    assert!(err.contains("sorted=no"));
}

#[test]
fn solvency_flags_unsorted_unique_accounts() {
    let path = std::env::temp_dir().join("zk-merkle-cli-solvency-unsorted.csv");
    let id_hi = to_hex32(&[3u8; 32]);
    let id_lo = to_hex32(&[1u8; 32]);
    std::fs::write(&path, format!("{id_hi},8\n{id_lo},40\n")).unwrap();
    let tree =
        MerkleSumTree::from_leaves([SumLeaf::new([3; 32], 8), SumLeaf::new([1; 32], 40)]).unwrap();
    let out = merkle()
        .args(["solvency", path.to_str().unwrap()])
        .args(["--root", &to_hex32(&tree.root().unwrap().0), "--sum", "48"])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&path);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("status=mismatch"));
    assert!(err.contains("root=match"));
    assert!(err.contains("total=match"));
    assert!(err.contains("duplicates=0"));
    assert!(err.contains("sorted=no"));
}

#[test]
fn sum_prove_compact_exports_a_proof_that_sum_verify_compact_accepts() {
    let csv = write_balances("zk-merkle-cli-sum-prove-compact.csv");
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-sum-prove-compact.txt");
    let first = to_hex32(&[5u8; 32]);
    let second = to_hex32(&[1u8; 32]);

    let out = merkle()
        .args(["sum-prove-compact", csv.to_str().unwrap()])
        .args(["--account", &first, "--account", &second])
        .output()
        .expect("run merkle");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(printed.contains("kind=sum-compact"));
    std::fs::write(&proof_path, &out.stdout).expect("write proof");

    let tree =
        MerkleSumTree::from_leaves((1u8..=5).map(|i| SumLeaf::new([i; 32], u128::from(i) * 100)))
            .unwrap();
    let (hash, total) = tree.root().unwrap();
    let root = to_hex32(&hash);

    let ok = merkle()
        .args(["sum-verify-compact", proof_path.to_str().unwrap()])
        .args(["--root", &root, "--sum", &total.to_string(), "--count", "5"])
        .output()
        .expect("run merkle");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let verified = String::from_utf8(ok.stdout).unwrap();
    assert!(verified.starts_with("ok\n"));
    assert!(verified.contains(&first));
    assert!(verified.contains(&second));
    assert!(verified.contains("siblings="));

    let missing = to_hex32(&[9u8; 32]);
    let bad = merkle()
        .args(["sum-prove-compact", csv.to_str().unwrap()])
        .args(["--account", &first, "--account", &missing])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    let _ = std::fs::remove_file(&proof_path);
    assert_eq!(bad.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad.stderr).contains("is not in the CSV"));
}

fn write_even_csv(name: &str, n: u8) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(name);
    let mut text = String::from("account_id,amount\n");
    for i in 1..=n {
        let mut id = [0u8; 32];
        id[31] = i * 2;
        text.push_str(&format!("{},{}\n", to_hex32(&id), u128::from(i) * 100));
    }
    std::fs::write(&path, text).expect("write csv");
    path
}

fn odd_id(byte: u8) -> String {
    let mut id = [0u8; 32];
    id[31] = byte;
    to_hex32(&id)
}

#[test]
fn sum_absent_compact_exports_a_proof_that_sum_verify_absent_compact_accepts() {
    let csv = write_even_csv("zk-merkle-cli-absent-compact.csv", 8);
    let proof_path = std::env::temp_dir().join("zk-merkle-cli-absent-compact.txt");
    let (low, mid, high) = (odd_id(1), odd_id(7), odd_id(99));

    let out = merkle()
        .args(["sum-absent-compact", csv.to_str().unwrap()])
        .args(["--account", &mid, "--account", &low, "--account", &high])
        .output()
        .expect("run merkle");
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout.clone()).unwrap();
    assert!(printed.starts_with("kind=sum-compact-absent\n"));
    assert!(printed.contains(&format!("query={mid}\n")));
    std::fs::write(&proof_path, &out.stdout).expect("write proof");

    let leaves: Vec<SumLeaf> = (1u8..=8)
        .map(|i| {
            let mut id = [0u8; 32];
            id[31] = i * 2;
            SumLeaf::new(id, u128::from(i) * 100)
        })
        .collect();
    let tree = MerkleSumTree::from_sorted_leaves(leaves).unwrap();
    let (hash, total) = tree.root().unwrap();
    let root = to_hex32(&hash);

    let ok = merkle()
        .args(["sum-verify-absent-compact", proof_path.to_str().unwrap()])
        .args(["--root", &root, "--sum", &total.to_string(), "--count", "8"])
        .output()
        .expect("run merkle");
    assert!(
        ok.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&ok.stderr)
    );
    let verified = String::from_utf8(ok.stdout).unwrap();
    assert!(verified.starts_with("ok\ncount=3\n"));
    assert!(verified.contains(&format!("account={mid}\nabsent\n")));

    let wrong_count = merkle()
        .args(["sum-verify-absent-compact", proof_path.to_str().unwrap()])
        .args(["--root", &root, "--sum", &total.to_string(), "--count", "9"])
        .output()
        .expect("run merkle");
    assert_eq!(wrong_count.status.code(), Some(1));

    let wrong_sum = merkle()
        .args(["sum-verify-absent-compact", proof_path.to_str().unwrap()])
        .args(["--root", &root, "--sum", "1"])
        .output()
        .expect("run merkle");
    assert_eq!(wrong_sum.status.code(), Some(1));

    let _ = std::fs::remove_file(&csv);
    let _ = std::fs::remove_file(&proof_path);
}

#[test]
fn sum_absent_compact_refuses_a_present_account() {
    let csv = write_even_csv("zk-merkle-cli-absent-compact-present.csv", 4);
    let present = odd_id(4);
    let out = merkle()
        .args(["sum-absent-compact", csv.to_str().unwrap()])
        .args(["--account", &odd_id(3), "--account", &present])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&csv);
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains(&present));
}

fn write_pairs(name: &str, rows: &[(u8, u128)]) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(name);
    let mut text = String::from("account_id,amount\n");
    for (byte, amount) in rows {
        text.push_str(&format!("{},{amount}\n", to_hex32(&[*byte; 32])));
    }
    std::fs::write(&path, text).expect("write csv");
    path
}

#[test]
fn sum_diff_lists_added_removed_and_changed_accounts() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-old.csv",
        &[(1, 40), (2, 10), (3, 5)],
    );
    let new = write_pairs("zk-merkle-cli-sum-diff-new.csv", &[(2, 25), (3, 5), (4, 7)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(
        printed,
        format!(
            "kind=sum-diff\ntotal_before=55\ntotal_after=37\nunchanged=1\nadded={}:7\nremoved={}:40\nchanged={}:10:25\n",
            to_hex32(&[4u8; 32]),
            to_hex32(&[1u8; 32]),
            to_hex32(&[2u8; 32]),
        )
    );
}

#[test]
fn sum_diff_refuses_a_snapshot_that_repeats_an_account() {
    let old = write_pairs("zk-merkle-cli-sum-diff-dup.csv", &[(1, 1), (1, 2)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-ok.csv", &[(1, 1)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("earlier snapshot repeats account"),
        "{stderr}"
    );
}

#[test]
fn sum_diff_missing_file_exits_nonzero() {
    let out = merkle()
        .args(["sum-diff", "/no/such/before.csv", "/no/such/after.csv"])
        .output()
        .expect("run merkle");
    assert!(!out.status.success());
}

#[test]
fn sum_diff_within_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs("zk-merkle-cli-sum-diff-lim-old.csv", &[(1, 40), (2, 10)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-lim-new.csv", &[(2, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-removed",
            "1",
            "--max-net-decrease",
            "40",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).expect("utf-8");
    assert!(printed.starts_with("kind=sum-diff\n"), "{printed}");
    assert!(!printed.contains("limit_exceeded"), "{printed}");
}

#[test]
fn sum_diff_past_a_limit_exits_one_and_names_each_limit() {
    let old = write_pairs("zk-merkle-cli-sum-diff-over-old.csv", &[(1, 70), (2, 30)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-over-new.csv", &[(2, 20)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-removed",
            "0",
            "--max-net-decrease",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("total_before=100"), "{stderr}");
    assert!(
        stderr.contains("limit_exceeded=1 accounts removed, limit is 0"),
        "{stderr}"
    );
    assert!(
        stderr.contains("limit_exceeded=total fell by 80, limit is 50"),
        "{stderr}"
    );
}

#[test]
fn sum_diff_rejects_a_limit_that_is_not_a_number() {
    let out = merkle()
        .args(["sum-diff", "a.csv", "b.csv", "--max-removed", "many"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn sum_diff_summary_prints_a_single_line() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-sum-old.csv",
        &[(1, 40), (2, 10), (4, 7)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-sum-new.csv",
        &[(2, 25), (3, 5), (4, 7)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            "--summary",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).expect("utf-8");
    assert_eq!(printed, "added=1 removed=1 changed=1 unchanged=1 net=-20\n");
}

#[test]
fn sum_diff_summary_of_identical_snapshots_shows_no_movement() {
    let old = write_pairs("zk-merkle-cli-sum-diff-same-old.csv", &[(1, 5), (2, 6)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-same-new.csv", &[(1, 5), (2, 6)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).expect("utf-8"),
        "added=0 removed=0 changed=0 unchanged=2 net=0\n"
    );
}

#[test]
fn sum_diff_summary_still_fails_on_a_limit() {
    let old = write_pairs("zk-merkle-cli-sum-diff-sumlim-old.csv", &[(1, 70), (2, 30)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-sumlim-new.csv", &[(2, 30)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--max-removed",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.starts_with("added=0 removed=1 changed=0 unchanged=1 net=-70\n"),
        "{stderr}"
    );
    assert!(
        stderr.contains("limit_exceeded=1 accounts removed, limit is 0"),
        "{stderr}"
    );
    assert!(!stderr.contains("kind=sum-diff"), "{stderr}");
}

#[test]
fn sum_diff_within_growth_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs("zk-merkle-cli-sum-diff-grow-ok-old.csv", &[(1, 10)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-grow-ok-new.csv", &[(1, 10), (2, 5)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added",
            "1",
            "--max-net-increase",
            "5",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    let printed = String::from_utf8(out.stdout).expect("utf-8");
    assert!(printed.starts_with("kind=sum-diff\n"), "{printed}");
    assert!(!printed.contains("limit_exceeded"), "{printed}");
}

#[test]
fn sum_diff_past_a_growth_limit_exits_one_and_names_each_limit() {
    let old = write_pairs("zk-merkle-cli-sum-diff-grow-over-old.csv", &[(1, 10)]);
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-grow-over-new.csv",
        &[(1, 10), (2, 50), (3, 40)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added",
            "1",
            "--max-net-increase",
            "60",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("total_after=100"), "{stderr}");
    assert!(
        stderr.contains("limit_exceeded=2 accounts added, limit is 1"),
        "{stderr}"
    );
    assert!(
        stderr.contains("limit_exceeded=total rose by 90, limit is 60"),
        "{stderr}"
    );
}

#[test]
fn sum_diff_growth_limits_follow_the_summary_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-grow-sum-old.csv", &[(1, 10)]);
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-grow-sum-new.csv",
        &[(1, 10), (2, 90)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--max-net-increase",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=1 removed=0 changed=0 unchanged=1 net=+90\nlimit_exceeded=total rose by 90, limit is 50"
    );
}

#[test]
fn sum_diff_growth_limits_ignore_a_shrinking_snapshot() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-grow-shrink-old.csv",
        &[(1, 70), (2, 30)],
    );
    let new = write_pairs("zk-merkle-cli-sum-diff-grow-shrink-new.csv", &[(2, 30)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added",
            "0",
            "--max-net-increase",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_rejects_a_growth_limit_that_is_not_a_number() {
    for flag in ["--max-added", "--max-net-increase"] {
        let out = merkle()
            .args(["sum-diff", "a.csv", "b.csv", flag, "lots"])
            .output()
            .expect("run merkle");
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
}

#[test]
fn sum_diff_within_the_account_change_limit_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-acct-ok-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acct-ok-new.csv",
        &[(1, 60), (2, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-account-change",
            "40",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_the_account_change_limit_fails_even_when_the_total_is_flat() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-acct-over-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acct-over-new.csv",
        &[(1, 10), (2, 100)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-account-change",
            "50",
            "--max-net-decrease",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("total_after=110"), "{stderr}");
    let expected = format!(
        "limit_exceeded=account {} moved by 90, limit is 50",
        to_hex32(&[1u8; 32])
    );
    assert!(stderr.contains(&expected), "{stderr}");
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_account_change_limit_follows_the_summary_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-acct-sum-old.csv", &[(1, 5)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-acct-sum-new.csv", &[(1, 500)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--max-account-change",
            "100",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let expected = format!(
        "added=0 removed=0 changed=1 unchanged=0 net=+495\nlimit_exceeded=account {} moved by 495, limit is 100",
        to_hex32(&[1u8; 32])
    );
    assert_eq!(stderr.trim_end(), expected);
}

#[test]
fn sum_diff_account_change_limit_ignores_added_and_removed_accounts() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-acct-skip-old.csv",
        &[(1, 900), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acct-skip-new.csv",
        &[(2, 10), (3, 900)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-account-change",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_rejects_an_account_change_limit_that_is_not_a_number() {
    let out = merkle()
        .args(["sum-diff", "a.csv", "b.csv", "--max-account-change", "lots"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn sum_diff_directions_follows_the_full_diff() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dir-old.csv",
        &[(1, 100), (2, 10), (3, 5)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dir-new.csv",
        &[(1, 10), (2, 60), (3, 51)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--directions",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("kind=sum-diff\n"), "{stdout}");
    assert!(stdout.ends_with("increased=2 decreased=1\n"), "{stdout}");
}

#[test]
fn sum_diff_directions_follows_the_summary_line() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dir-sum-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dir-sum-new.csv",
        &[(1, 40), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--directions",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "added=0 removed=0 changed=1 unchanged=1 net=-60\nincreased=0 decreased=1"
    );
}

#[test]
fn sum_diff_directions_comes_before_limit_lines_and_still_fails() {
    let old = write_pairs("zk-merkle-cli-sum-diff-dir-limit-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-dir-limit-new.csv", &[(1, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--directions",
            "--max-account-change",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.trim_end().lines().collect();
    assert_eq!(lines.len(), 3, "{stderr}");
    assert_eq!(lines[1], "increased=0 decreased=1");
    assert!(lines[2].starts_with("limit_exceeded=account "), "{stderr}");
}

#[test]
fn sum_diff_without_directions_prints_no_directions_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-dir-off-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-dir-off-new.csv", &[(1, 10)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("increased="));
}

#[test]
fn sum_diff_flows_follows_the_full_diff() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-flow-old.csv",
        &[(1, 100), (2, 10), (3, 5)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-flow-new.csv",
        &[(1, 10), (2, 60), (3, 51)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--flows",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("kind=sum-diff\n"), "{stdout}");
    assert!(stdout.ends_with("inflow=96 outflow=90\n"), "{stdout}");
}

#[test]
fn sum_diff_flows_follows_the_summary_line() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-flow-sum-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-flow-sum-new.csv",
        &[(1, 40), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--flows",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "added=0 removed=0 changed=1 unchanged=1 net=-60\ninflow=0 outflow=60"
    );
}

#[test]
fn sum_diff_flows_comes_after_directions_and_before_limits() {
    let old = write_pairs("zk-merkle-cli-sum-diff-flow-limit-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-flow-limit-new.csv", &[(1, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--directions",
            "--flows",
            "--max-account-change",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.trim_end().lines().collect();
    assert_eq!(lines.len(), 4, "{stderr}");
    assert_eq!(lines[1], "increased=0 decreased=1");
    assert_eq!(lines[2], "inflow=0 outflow=90");
    assert!(lines[3].starts_with("limit_exceeded=account "), "{stderr}");
}

#[test]
fn sum_diff_without_flows_prints_no_flows_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-flow-off-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-flow-off-new.csv", &[(1, 10)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert!(!String::from_utf8_lossy(&out.stdout).contains("inflow="));
}

#[test]
fn sum_diff_within_flow_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-flowlim-ok-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-flowlim-ok-new.csv",
        &[(1, 40), (2, 70)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "60",
            "--max-outflow",
            "60",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_flow_limit_fails_even_when_the_total_is_flat() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-flowlim-over-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-flowlim-over-new.csv",
        &[(1, 10), (2, 100)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "50",
            "--max-outflow",
            "50",
            "--max-net-decrease",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("total_after=110"), "{stderr}");
    assert!(
        stderr.contains("limit_exceeded=inflow of 90, limit is 50"),
        "{stderr}"
    );
    assert!(
        stderr.contains("limit_exceeded=outflow of 90, limit is 50"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 2, "{stderr}");
}

#[test]
fn sum_diff_flow_limits_follow_the_summary_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-flowlim-sum-old.csv", &[(1, 5)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-flowlim-sum-new.csv", &[(1, 500)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--max-inflow",
            "100",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=0 removed=0 changed=1 unchanged=0 net=+495\nlimit_exceeded=inflow of 495, limit is 100"
    );
}

#[test]
fn sum_diff_flow_limits_ignore_added_and_removed_accounts() {
    let old = write_pairs("zk-merkle-cli-sum-diff-flowlim-skip-old.csv", &[(1, 1_000)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-flowlim-skip-new.csv", &[(2, 1_000)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "0",
            "--max-outflow",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_flow_limits_catch_many_small_moves() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-flowlim-many-old.csv",
        &[(1, 10), (2, 10), (3, 10), (4, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-flowlim-many-new.csv",
        &[(1, 20), (2, 20), (3, 20), (4, 20)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-account-change",
            "10",
            "--max-inflow",
            "20",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=inflow of 40, limit is 20"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_flow_limit_that_is_not_a_number() {
    for flag in ["--max-inflow", "--max-outflow"] {
        let out = merkle()
            .args(["sum-diff", "a.csv", "b.csv", flag, "lots"])
            .output()
            .expect("run merkle");
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
}

#[test]
fn sum_diff_churn_follows_the_full_diff() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-churn-old.csv",
        &[(1, 40), (2, 10), (3, 5)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-churn-new.csv",
        &[(2, 25), (4, 7), (5, 1)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--churn",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("kind=sum-diff\n"), "{stdout}");
    assert!(
        stdout.ends_with("added_amount=8 removed_amount=45\n"),
        "{stdout}"
    );
}

#[test]
fn sum_diff_churn_follows_the_summary_line() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-churn-sum-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-churn-sum-new.csv",
        &[(2, 10), (3, 5)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "added=1 removed=1 changed=0 unchanged=1 net=-35\nadded_amount=5 removed_amount=40"
    );
}

#[test]
fn sum_diff_churn_comes_after_flows_and_before_limits() {
    let old = write_pairs("zk-merkle-cli-sum-diff-churn-limit-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-churn-limit-new.csv", &[(2, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--flows",
            "--churn",
            "--max-removed",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.trim_end().lines().collect();
    assert_eq!(lines.len(), 4, "{stderr}");
    assert_eq!(lines[1], "inflow=0 outflow=0");
    assert_eq!(lines[2], "added_amount=10 removed_amount=100");
    assert_eq!(lines[3], "limit_exceeded=1 accounts removed, limit is 0");
}

#[test]
fn sum_diff_without_churn_prints_no_churn_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-churn-off-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-churn-off-new.csv", &[(2, 10)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("added_amount="), "{stdout}");
    assert!(!stdout.contains("removed_amount="), "{stdout}");
}

#[test]
fn sum_diff_churn_shows_a_replacement_that_flows_miss() {
    let old = write_pairs("zk-merkle-cli-sum-diff-churn-swap-old.csv", &[(1, 1_000)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-churn-swap-new.csv", &[(2, 1_000)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--flows",
            "--churn",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "added=1 removed=1 changed=0 unchanged=0 net=0\ninflow=0 outflow=0\nadded_amount=1000 removed_amount=1000"
    );
}

#[test]
fn sum_diff_largest_churn_follows_the_full_diff() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-lgchurn-old.csv",
        &[(1, 10), (2, 8), (4, 20), (3, 7)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-lgchurn-new.csv",
        &[(1, 10), (5, 6), (7, 15), (6, 4)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--largest-churn",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("kind=sum-diff\n"), "{stdout}");
    let added = to_hex32(&[7u8; 32]);
    let removed = to_hex32(&[4u8; 32]);
    assert!(
        stdout.ends_with(&format!(
            "largest_added={added}:15 largest_removed={removed}:20\n"
        )),
        "{stdout}"
    );
}

#[test]
fn sum_diff_largest_churn_follows_the_summary_and_churn_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-lgchurn-sum-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-lgchurn-sum-new.csv",
        &[(2, 10), (3, 5)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
            "--largest-churn",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let added = to_hex32(&[3u8; 32]);
    let removed = to_hex32(&[1u8; 32]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        format!(
            "added=1 removed=1 changed=0 unchanged=1 net=-35\nadded_amount=5 removed_amount=40\nlargest_added={added}:5 largest_removed={removed}:40"
        )
    );
}

#[test]
fn sum_diff_largest_churn_comes_after_churn_and_before_limits() {
    let old = write_pairs("zk-merkle-cli-sum-diff-lgchurn-limit-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-lgchurn-limit-new.csv", &[(2, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
            "--largest-churn",
            "--max-removed",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.trim_end().lines().collect();
    let added = to_hex32(&[2u8; 32]);
    let removed = to_hex32(&[1u8; 32]);
    assert_eq!(lines.len(), 4, "{stderr}");
    assert_eq!(lines[1], "added_amount=10 removed_amount=100");
    assert_eq!(
        lines[2],
        format!("largest_added={added}:10 largest_removed={removed}:100")
    );
    assert_eq!(lines[3], "limit_exceeded=1 accounts removed, limit is 0");
}

#[test]
fn sum_diff_without_largest_churn_prints_no_largest_churn_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-lgchurn-off-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-lgchurn-off-new.csv", &[(2, 10)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("largest_added="), "{stdout}");
    assert!(!stdout.contains("largest_removed="), "{stdout}");
}

#[test]
fn sum_diff_largest_churn_shows_none_when_only_balances_change() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-lgchurn-skip-old.csv",
        &[(1, 10), (2, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-lgchurn-skip-new.csv",
        &[(1, 20), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--largest-churn",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "added=0 removed=0 changed=2 unchanged=0 net=0\nlargest_added=none largest_removed=none"
    );
}

#[test]
fn help_mentions_largest_churn() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--largest-churn"));
}

#[test]
fn sum_diff_largest_flows_follows_the_full_diff() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-lgflows-old.csv",
        &[(1, 100), (2, 10), (3, 50)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-lgflows-new.csv",
        &[(1, 20), (2, 60), (3, 55)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--largest-flows",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.starts_with("kind=sum-diff\n"), "{stdout}");
    let increased = to_hex32(&[2u8; 32]);
    let decreased = to_hex32(&[1u8; 32]);
    assert!(
        stdout.ends_with(&format!(
            "largest_increase={increased}:50 largest_decrease={decreased}:80\n"
        )),
        "{stdout}"
    );
}

#[test]
fn sum_diff_largest_flows_follows_the_summary_and_largest_churn_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-lgflows-sum-old.csv",
        &[(1, 10), (2, 90)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-lgflows-sum-new.csv",
        &[(1, 90), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--largest-churn",
            "--largest-flows",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let increased = to_hex32(&[1u8; 32]);
    let decreased = to_hex32(&[2u8; 32]);
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        format!(
            "added=0 removed=0 changed=2 unchanged=0 net=0\nlargest_added=none largest_removed=none\nlargest_increase={increased}:80 largest_decrease={decreased}:80"
        )
    );
}

#[test]
fn sum_diff_largest_flows_comes_after_largest_churn_and_before_limits() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-lgflows-limit-old.csv",
        &[(1, 10), (2, 90)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-lgflows-limit-new.csv",
        &[(1, 90), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--largest-churn",
            "--largest-flows",
            "--max-account-change",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let lines: Vec<&str> = stderr.trim_end().lines().collect();
    let increased = to_hex32(&[1u8; 32]);
    let decreased = to_hex32(&[2u8; 32]);
    assert_eq!(lines.len(), 4, "{stderr}");
    assert_eq!(lines[1], "largest_added=none largest_removed=none");
    assert_eq!(
        lines[2],
        format!("largest_increase={increased}:80 largest_decrease={decreased}:80")
    );
    assert_eq!(
        lines[3],
        format!("limit_exceeded=account {increased} moved by 80, limit is 50")
    );
}

#[test]
fn sum_diff_without_largest_flows_prints_no_largest_flows_line() {
    let old = write_pairs("zk-merkle-cli-sum-diff-lgflows-off-old.csv", &[(1, 10)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-lgflows-off-new.csv", &[(1, 90)]);
    let out = merkle()
        .args(["sum-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout.contains("largest_increase="), "{stdout}");
    assert!(!stdout.contains("largest_decrease="), "{stdout}");
}

#[test]
fn sum_diff_largest_flows_shows_none_when_only_accounts_open_or_close() {
    let old = write_pairs("zk-merkle-cli-sum-diff-lgflows-skip-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-lgflows-skip-new.csv", &[(2, 100)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--largest-flows",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end(),
        "added=1 removed=1 changed=0 unchanged=0 net=0\nlargest_increase=none largest_decrease=none"
    );
}

#[test]
fn help_mentions_largest_flows() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--largest-flows"));
}

#[test]
fn sum_diff_within_churn_amount_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-ok-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-ok-new.csv",
        &[(2, 10), (3, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-amount",
            "50",
            "--max-removed-amount",
            "40",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_churn_amount_limit_fails_even_when_the_total_is_flat() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-over-old.csv",
        &[(1, 1_000)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-over-new.csv",
        &[(2, 1_000)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-amount",
            "500",
            "--max-removed-amount",
            "500",
            "--max-inflow",
            "0",
            "--max-outflow",
            "0",
            "--max-net-decrease",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("total_after=1000"), "{stderr}");
    assert!(
        stderr.contains("limit_exceeded=added amount of 1000, limit is 500"),
        "{stderr}"
    );
    assert!(
        stderr.contains("limit_exceeded=removed amount of 1000, limit is 500"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 2, "{stderr}");
}

#[test]
fn sum_diff_churn_amount_limits_follow_the_summary_and_churn_lines() {
    let old = write_pairs("zk-merkle-cli-sum-diff-churnlim-sum-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-churnlim-sum-new.csv", &[(2, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
            "--max-added-amount",
            "5",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=1 removed=1 changed=0 unchanged=0 net=-90\nadded_amount=10 removed_amount=100\nlimit_exceeded=added amount of 10, limit is 5"
    );
}

#[test]
fn sum_diff_churn_amount_limits_ignore_changed_balances() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-skip-old.csv",
        &[(1, 10), (2, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-skip-new.csv",
        &[(1, 20), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-amount",
            "0",
            "--max-removed-amount",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_churn_amount_limits_catch_many_small_opens() {
    let old = write_pairs("zk-merkle-cli-sum-diff-churnlim-many-old.csv", &[(1, 10)]);
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-churnlim-many-new.csv",
        &[(1, 10), (2, 8), (3, 7), (4, 5)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added",
            "3",
            "--max-added-amount",
            "15",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=added amount of 20, limit is 15"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_churn_amount_limit_that_is_not_a_number() {
    for flag in ["--max-added-amount", "--max-removed-amount"] {
        let out = merkle()
            .args(["sum-diff", "a.csv", "b.csv", flag, "lots"])
            .output()
            .expect("run merkle");
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
}

#[test]
fn help_mentions_churn_amount_limits() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-added-amount"));
    assert!(text.contains("--max-removed-amount"));
}

#[test]
fn sum_diff_within_per_account_churn_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-ok-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-ok-new.csv",
        &[(2, 10), (3, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-account",
            "50",
            "--max-removed-account",
            "40",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_per_account_churn_limit_fails_even_when_the_totals_pass() {
    let old = write_pairs("zk-merkle-cli-sum-diff-acctchurn-over-old.csv", &[(1, 10)]);
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-over-new.csv",
        &[(1, 10), (2, 12), (3, 5), (4, 3)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-amount",
            "20",
            "--max-added-account",
            "10",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let whale = to_hex32(&[2u8; 32]);
    assert!(
        stderr.contains(&format!(
            "limit_exceeded=account {whale} added with 12, limit is 10"
        )),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_per_account_churn_limits_follow_the_summary_and_churn_lines() {
    let old = write_pairs("zk-merkle-cli-sum-diff-acctchurn-sum-old.csv", &[(1, 100)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-acctchurn-sum-new.csv", &[(2, 10)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
            "--max-added-account",
            "5",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let added = to_hex32(&[2u8; 32]);
    assert_eq!(
        stderr.trim_end(),
        format!(
            "added=1 removed=1 changed=0 unchanged=0 net=-90\nadded_amount=10 removed_amount=100\nlimit_exceeded=account {added} added with 10, limit is 5"
        )
    );
}

#[test]
fn sum_diff_per_account_churn_limits_ignore_changed_balances() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-skip-old.csv",
        &[(1, 10), (2, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-skip-new.csv",
        &[(1, 20), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-account",
            "0",
            "--max-removed-account",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_per_account_churn_limits_catch_a_flat_replacement() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-swap-old.csv",
        &[(1, 1_000)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-acctchurn-swap-new.csv",
        &[(2, 1_000)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-account",
            "500",
            "--max-removed-account",
            "500",
            "--max-added-amount",
            "1000",
            "--max-removed-amount",
            "1000",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let added = to_hex32(&[2u8; 32]);
    let removed = to_hex32(&[1u8; 32]);
    assert!(
        stderr.contains(&format!(
            "limit_exceeded=account {added} added with 1000, limit is 500"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "limit_exceeded=account {removed} removed with 1000, limit is 500"
        )),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 2, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_per_account_churn_limit_that_is_not_a_number() {
    for flag in ["--max-added-account", "--max-removed-account"] {
        let out = merkle()
            .args(["sum-diff", "a.csv", "b.csv", flag, "lots"])
            .output()
            .expect("run merkle");
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
}

#[test]
fn help_mentions_per_account_churn_limits() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-added-account"));
    assert!(text.contains("--max-removed-account"));
}

#[test]
fn sum_diff_within_directional_account_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-ok-old.csv",
        &[(1, 10), (2, 60)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-ok-new.csv",
        &[(1, 60), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increase",
            "50",
            "--max-decrease",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_directional_account_limit_fails_even_when_the_totals_pass() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-over-old.csv",
        &[(1, 10), (2, 10), (3, 10), (4, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-over-new.csv",
        &[(1, 10), (2, 22), (3, 15), (4, 13)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "20",
            "--max-increase",
            "10",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    let whale = to_hex32(&[2u8; 32]);
    assert!(
        stderr.contains(&format!(
            "limit_exceeded=account {whale} rose by 12, limit is 10"
        )),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_directional_account_limits_follow_the_summary_and_largest_flows_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-sum-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-sum-new.csv",
        &[(1, 10), (2, 100)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--largest-flows",
            "--max-increase",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let increased = to_hex32(&[2u8; 32]);
    let decreased = to_hex32(&[1u8; 32]);
    assert_eq!(
        stderr.trim_end(),
        format!(
            "added=0 removed=0 changed=2 unchanged=0 net=0\nlargest_increase={increased}:90 largest_decrease={decreased}:90\nlimit_exceeded=account {increased} rose by 90, limit is 50"
        )
    );
}

#[test]
fn sum_diff_directional_account_limits_ignore_added_and_removed_accounts() {
    let old = write_pairs("zk-merkle-cli-sum-diff-dirlim-skip-old.csv", &[(1, 1_000)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-dirlim-skip-new.csv", &[(2, 1_000)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increase",
            "0",
            "--max-decrease",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_directional_account_limits_catch_a_flat_swap() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-swap-old.csv",
        &[(1, 100), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dirlim-swap-new.csv",
        &[(1, 10), (2, 100)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increase",
            "50",
            "--max-decrease",
            "50",
            "--max-inflow",
            "90",
            "--max-outflow",
            "90",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    let increased = to_hex32(&[2u8; 32]);
    let decreased = to_hex32(&[1u8; 32]);
    assert!(
        stderr.contains(&format!(
            "limit_exceeded=account {increased} rose by 90, limit is 50"
        )),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!(
            "limit_exceeded=account {decreased} fell by 90, limit is 50"
        )),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 2, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_directional_account_limit_that_is_not_a_number() {
    for flag in ["--max-increase", "--max-decrease"] {
        let out = merkle()
            .args(["sum-diff", "a.csv", "b.csv", flag, "lots"])
            .output()
            .expect("run merkle");
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
}

#[test]
fn help_mentions_directional_account_limits() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-increase"));
    assert!(text.contains("--max-decrease"));
}

#[test]
fn sum_diff_within_direction_count_limits_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-ok-old.csv",
        &[(1, 10), (2, 10), (3, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-ok-new.csv",
        &[(1, 20), (2, 20), (3, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increased",
            "2",
            "--max-decreased",
            "1",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_direction_count_limit_fails_even_when_each_move_passes() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-over-old.csv",
        &[(1, 10), (2, 10), (3, 10), (4, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-over-new.csv",
        &[(1, 10), (2, 11), (3, 11), (4, 11)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "10",
            "--max-increase",
            "10",
            "--max-increased",
            "2",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=3 accounts increased, limit is 2"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_direction_count_limits_follow_the_summary_and_directions_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-sum-old.csv",
        &[(1, 10), (2, 10), (3, 20), (4, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-sum-new.csv",
        &[(1, 20), (2, 20), (3, 10), (4, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--directions",
            "--max-increased",
            "1",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=0 removed=0 changed=4 unchanged=0 net=0\nincreased=2 decreased=2\nlimit_exceeded=2 accounts increased, limit is 1"
    );
}

#[test]
fn sum_diff_direction_count_limits_ignore_added_and_removed_accounts() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-skip-old.csv",
        &[(1, 1_000)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-skip-new.csv",
        &[(2, 1_000)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increased",
            "0",
            "--max-decreased",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_direction_count_limits_catch_a_flat_swap() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-swap-old.csv",
        &[(1, 10), (2, 10), (3, 20), (4, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-dircount-swap-new.csv",
        &[(1, 20), (2, 20), (3, 10), (4, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increased",
            "1",
            "--max-decreased",
            "1",
            "--max-inflow",
            "20",
            "--max-outflow",
            "20",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=2 accounts increased, limit is 1"),
        "{stderr}"
    );
    assert!(
        stderr.contains("limit_exceeded=2 accounts decreased, limit is 1"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 2, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_direction_count_limit_that_is_not_a_number() {
    for flag in ["--max-increased", "--max-decreased"] {
        let out = merkle()
            .args(["sum-diff", "a.csv", "b.csv", flag, "lots"])
            .output()
            .expect("run merkle");
        assert_eq!(out.status.code(), Some(2), "{flag}");
    }
}

#[test]
fn help_mentions_direction_count_limits() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-increased"));
    assert!(text.contains("--max-decreased"));
}

#[test]
fn sum_diff_within_changed_count_limit_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-changed-ok-old.csv",
        &[(1, 10), (2, 10), (3, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-changed-ok-new.csv",
        &[(1, 20), (2, 20), (3, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-changed",
            "3",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_changed_count_limit_fails_even_when_each_direction_passes() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-changed-over-old.csv",
        &[(1, 10), (2, 10), (3, 20), (4, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-changed-over-new.csv",
        &[(1, 20), (2, 20), (3, 10), (4, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increased",
            "2",
            "--max-decreased",
            "2",
            "--max-changed",
            "3",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=4 accounts changed, limit is 3"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_changed_count_limit_follows_the_summary_and_directions_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-changed-sum-old.csv",
        &[(1, 10), (2, 10), (3, 20), (4, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-changed-sum-new.csv",
        &[(1, 20), (2, 20), (3, 10), (4, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--directions",
            "--max-changed",
            "2",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=0 removed=0 changed=4 unchanged=0 net=0\nincreased=2 decreased=2\nlimit_exceeded=4 accounts changed, limit is 2"
    );
}

#[test]
fn sum_diff_changed_count_limit_ignores_added_and_removed_accounts() {
    let old = write_pairs("zk-merkle-cli-sum-diff-changed-skip-old.csv", &[(1, 1_000)]);
    let new = write_pairs("zk-merkle-cli-sum-diff-changed-skip-new.csv", &[(2, 1_000)]);
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-changed",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_changed_count_limit_catches_a_flat_swap() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-changed-swap-old.csv",
        &[(1, 10), (2, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-changed-swap-new.csv",
        &[(1, 20), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-increased",
            "1",
            "--max-decreased",
            "1",
            "--max-changed",
            "1",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=2 accounts changed, limit is 1"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_changed_count_limit_that_is_not_a_number() {
    let out = merkle()
        .args(["sum-diff", "a.csv", "b.csv", "--max-changed", "lots"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn help_mentions_changed_count_limit() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-changed"));
}

#[test]
fn sum_diff_within_turnover_limit_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-ok-old.csv",
        &[(1, 10), (2, 60)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-ok-new.csv",
        &[(1, 60), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-turnover",
            "100",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_turnover_limit_fails_even_when_each_direction_passes() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-over-old.csv",
        &[(1, 10), (2, 60)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-over-new.csv",
        &[(1, 60), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "50",
            "--max-outflow",
            "50",
            "--max-turnover",
            "80",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=turnover of 100, limit is 80"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_turnover_limit_follows_the_summary_and_flows_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-sum-old.csv",
        &[(1, 10), (2, 60)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-sum-new.csv",
        &[(1, 60), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--flows",
            "--max-turnover",
            "80",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=0 removed=0 changed=2 unchanged=0 net=0\ninflow=50 outflow=50\nlimit_exceeded=turnover of 100, limit is 80"
    );
}

#[test]
fn sum_diff_turnover_limit_ignores_added_and_removed_accounts() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-skip-old.csv",
        &[(1, 1_000)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-skip-new.csv",
        &[(2, 1_000)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-turnover",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_turnover_limit_catches_a_flat_swap() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-swap-old.csv",
        &[(1, 10), (2, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-turnover-swap-new.csv",
        &[(1, 20), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-inflow",
            "10",
            "--max-outflow",
            "10",
            "--max-turnover",
            "10",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=turnover of 20, limit is 10"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_turnover_limit_that_is_not_a_number() {
    let out = merkle()
        .args(["sum-diff", "a.csv", "b.csv", "--max-turnover", "lots"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn help_mentions_turnover_limit() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-turnover"));
}

#[test]
fn sum_diff_within_churn_limit_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-ok-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-ok-new.csv",
        &[(2, 10), (3, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-churn",
            "90",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_churn_limit_fails_even_when_each_side_passes() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-over-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-over-new.csv",
        &[(2, 10), (3, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-amount",
            "50",
            "--max-removed-amount",
            "40",
            "--max-churn",
            "80",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=churn of 90, limit is 80"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_churn_limit_follows_the_summary_and_churn_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-sum-old.csv",
        &[(1, 40), (2, 10)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-sum-new.csv",
        &[(2, 10), (3, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
            "--max-churn",
            "80",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=1 removed=1 changed=0 unchanged=1 net=+10\nadded_amount=50 removed_amount=40\nlimit_exceeded=churn of 90, limit is 80"
    );
}

#[test]
fn sum_diff_churn_limit_ignores_changed_balances() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-skip-old.csv",
        &[(1, 10), (2, 20)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-skip-new.csv",
        &[(1, 20), (2, 10)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-churn",
            "0",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn sum_diff_churn_limit_catches_a_flat_replacement() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-swap-old.csv",
        &[(1, 1_000)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxchurn-swap-new.csv",
        &[(2, 1_000)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-added-amount",
            "1000",
            "--max-removed-amount",
            "1000",
            "--max-churn",
            "1500",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=churn of 2000, limit is 1500"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_churn_limit_that_is_not_a_number() {
    let out = merkle()
        .args(["sum-diff", "a.csv", "b.csv", "--max-churn", "lots"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn help_mentions_churn_limit() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-churn"));
}

#[test]
fn sum_diff_within_volume_limit_prints_the_diff_and_succeeds() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-ok-old.csv",
        &[(1, 10), (2, 20), (3, 30)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-ok-new.csv",
        &[(1, 20), (2, 10), (4, 30)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-volume",
            "80",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(String::from_utf8_lossy(&out.stdout).contains("kind=sum-diff"));
}

#[test]
fn sum_diff_past_a_volume_limit_fails_even_when_each_bucket_passes() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-over-old.csv",
        &[(1, 10), (2, 60), (3, 50)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-over-new.csv",
        &[(1, 60), (2, 10), (4, 50)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-turnover",
            "100",
            "--max-churn",
            "100",
            "--max-volume",
            "150",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=volume of 200, limit is 150"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_volume_limit_follows_the_summary_and_churn_lines() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-sum-old.csv",
        &[(1, 10), (2, 20), (3, 30)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-sum-new.csv",
        &[(1, 20), (2, 10), (4, 30)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--summary",
            "--churn",
            "--max-volume",
            "50",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        stderr.trim_end(),
        "added=1 removed=1 changed=2 unchanged=0 net=0\nadded_amount=30 removed_amount=30\nlimit_exceeded=volume of 80, limit is 50"
    );
}

#[test]
fn sum_diff_volume_limit_catches_a_flat_swap_and_a_replacement() {
    let old = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-mix-old.csv",
        &[(1, 10), (2, 20), (3, 1_000)],
    );
    let new = write_pairs(
        "zk-merkle-cli-sum-diff-maxvol-mix-new.csv",
        &[(1, 20), (2, 10), (4, 1_000)],
    );
    let out = merkle()
        .args([
            "sum-diff",
            old.to_str().unwrap(),
            new.to_str().unwrap(),
            "--max-turnover",
            "20",
            "--max-churn",
            "2000",
            "--max-volume",
            "1500",
        ])
        .output()
        .expect("run merkle");
    let _ = std::fs::remove_file(&old);
    let _ = std::fs::remove_file(&new);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("limit_exceeded=volume of 2020, limit is 1500"),
        "{stderr}"
    );
    assert_eq!(stderr.matches("limit_exceeded=").count(), 1, "{stderr}");
}

#[test]
fn sum_diff_rejects_a_volume_limit_that_is_not_a_number() {
    let out = merkle()
        .args(["sum-diff", "a.csv", "b.csv", "--max-volume", "lots"])
        .output()
        .expect("run merkle");
    assert_eq!(out.status.code(), Some(2));
}

#[test]
fn help_mentions_volume_limit() {
    let out = merkle().arg("help").output().expect("run merkle");
    assert!(out.status.success());
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(text.contains("--max-volume"));
}
