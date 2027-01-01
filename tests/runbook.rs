//! Keep the CLI runbook aligned with the public `merkle` commands.

fn read(rel: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()))
}

#[test]
fn runbook_names_the_cli_commands() {
    let book = read("book/runbook.md");
    for needle in [
        "merkle build",
        "merkle prove",
        "merkle verify",
        "sum-build",
        "sum-prove",
        "sum-verify",
        "sum-prove-many",
        "sum-verify-many",
        "sum-prove-compact",
        "sum-verify-compact",
        "sum-absent",
        "sum-verify-absent",
        "sum-absent-compact",
        "sum-verify-absent-compact",
        "ordered-build",
        "ordered-prove",
        "ordered-verify",
        "ordered-verify-absent",
        "sum-diff",
        "--summary",
        "--flows",
        "--churn",
        "--largest-churn",
        "--largest-flows",
        "--max-inflow",
        "--max-outflow",
        "--max-added-amount",
        "--max-removed-amount",
        "--max-added-account",
        "--max-removed-account",
        "--max-increase",
        "--max-decrease",
        "--max-increased",
        "--max-decreased",
        "--max-changed",
        "--max-turnover",
        "--max-churn",
        "--max-volume",
        "solvency",
        "verifyInclusionProof",
        "verifySumProof",
        "verifySumAbsent",
        "verifyOrderedProof",
    ] {
        assert!(book.contains(needle), "runbook missing {needle:?}");
    }
}
