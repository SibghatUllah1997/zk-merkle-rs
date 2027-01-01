//! End-to-end check of the `merkle ordered-*` commands.

use merkle_tree::to_hex32;
use std::path::PathBuf;
use std::process::{Command, Output};

/// A scratch directory that is removed again when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("merkle-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn write(&self, name: &str, text: &str) -> String {
        let path = self.0.join(name);
        std::fs::write(&path, text).expect("write file");
        path.to_str().expect("utf-8 path").to_owned()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn merkle(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_merkle"))
        .args(args)
        .output()
        .expect("run merkle")
}

fn stdout(out: &Output) -> String {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout.clone()).expect("utf-8")
}

fn stderr(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(1));
    String::from_utf8(out.stderr.clone()).expect("utf-8")
}

fn hex_id(n: u8) -> String {
    to_hex32(&[n; 32])
}

/// Accounts 2, 4, 6, 8 and 10 with 20, 40, 60, 80 and 100.
fn csv() -> String {
    (1..=5u8)
        .map(|n| format!("{},{}\n", hex_id(2 * n), u32::from(n) * 20))
        .collect()
}

fn commitment(csv: &str) -> String {
    let built = stdout(&merkle(&["ordered-build", csv]));
    assert!(built.starts_with("sum=300\ncount=5\ncommitment=5:"));
    let line = built.lines().last().expect("three lines");
    line.trim_start_matches("commitment=").to_owned()
}

#[test]
fn each_customer_gets_the_answer_that_fits() {
    let dir = Scratch::new("ordered");
    let csv = dir.write("balances.csv", &csv());
    let published = commitment(&csv);

    for n in 1..=11u8 {
        let account = hex_id(n);
        let text = stdout(&merkle(&["ordered-prove", &csv, "--account", &account]));
        let proof = dir.write("proof.txt", &text);
        let check = |command: &str| {
            merkle(&[
                command,
                &proof,
                "--account",
                &account,
                "--commitment",
                &published,
            ])
        };
        let (right, wrong, answer, shown) = if n % 2 == 0 {
            (
                "ordered-verify",
                "ordered-verify-absent",
                format!("amount={}", u32::from(n) * 10),
                "listed",
            )
        } else {
            (
                "ordered-verify-absent",
                "ordered-verify",
                String::from("absent"),
                "missing",
            )
        };
        assert_eq!(
            stdout(&check(right)),
            format!("ok\naccount={account}\n{answer}\nsum=300\ncount=5\n")
        );
        // The exit code alone must not confuse "listed" with "missing".
        assert!(stderr(&check(wrong)).contains(&format!("account {account} is {shown}")));
    }
}

#[test]
fn a_neighbours_proof_and_another_commitment_fail() {
    let dir = Scratch::new("ordered-wrong");
    let csv = dir.write("balances.csv", &csv());
    let published = commitment(&csv);
    let text = stdout(&merkle(&["ordered-prove", &csv, "--account", &hex_id(4)]));
    let proof = dir.write("proof.txt", &text);
    let check = |account: &str, commitment: &str| {
        stderr(&merkle(&[
            "ordered-verify",
            &proof,
            "--account",
            account,
            "--commitment",
            commitment,
        ]))
    };

    assert!(check(&hex_id(6), &published).contains("another account"));
    assert!(check(&hex_id(4), &published.replace("5:", "6:")).contains("published count is 6"));
    // The plain sum tree over the same rows has a different commitment.
    let plain = stdout(&merkle(&["sum-build", &csv]));
    let plain = plain.lines().last().expect("four lines");
    let plain = plain.trim_start_matches("commitment=");
    assert!(check(&hex_id(4), plain).contains("does not match the commitment"));
}

#[test]
fn unsorted_rows_and_missing_flags_are_refused() {
    let dir = Scratch::new("ordered-usage");
    let unsorted = dir.write(
        "unsorted.csv",
        &format!("{},1\n{},2\n", hex_id(4), hex_id(2)),
    );
    for args in [
        &["ordered-build", unsorted.as_str()][..],
        &["ordered-prove", &unsorted, "--account", &hex_id(3)],
    ] {
        assert_eq!(merkle(args).status.code(), Some(1));
    }
    for (args, missing) in [
        (&["ordered-build"][..], "<file>"),
        (&["ordered-prove", "a.csv"], "--account"),
        (&["ordered-verify", "p.txt"], "--commitment"),
    ] {
        let out = merkle(args);
        assert_eq!(out.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&out.stderr).contains(missing));
    }
    let help = stdout(&merkle(&["help"]));
    assert!(help.contains("merkle ordered-verify-absent"));
}
