# 30-Day Roadmap

This project will evolve from a simple educational Merkle tree to a more featureful library with zk-friendly hash options and tooling.

1. Initialize crate, README, LICENSE, CI, basic SHA-256 tree [x]
2. Add API docs and crate-level docs with examples [x]
3. Add hex/Display helpers for roots and proofs [x]
4. Benchmarks: build and proof generation microbench (criterion) [x]
5. Validate odd-leaf padding choices and document alternatives [x]
6. Add optional leaf indexing and metadata helpers [x]
7. Add serde (optional) for proofs and roots [x]
8. Add no_std (alloc) support feature-flag [x]
9. Add `TryFrom` and safe conversions for byte arrays [x]
10. Add a simple CLI demo (build tree, print root, verify proof) [x]
11. Add cargo `--features` matrix to CI (std/no_std) [x]
12. Split modules: hashing, tree, proof, errors [x]
13. Add `FromIterator` impls for MerkleTree [x]
14. Add `Arbitrary`/quickcheck-style property tests [x]
15. Fuzz basic operations (cargo-fuzz) [x]
16. Add incremental append (rebuild-on-append) API [x]
17. Provide multiproof skeleton (no optimization) [x]
18. Add Poseidon/Rescue skeletons behind feature flags (no impl yet) [x]
19. Integrate blake3 as an alternative hash (feature flag) [x]
20. Add `no_std` CI job [x]
21. Add documentation site (mdbook) scaffold [x]
22. Add example: file chunking into leaves [x]
23. Add example: simple append-only log with roots [x]
24. Optimize memory layout for large trees [x]
25. Optimize proof generation by caching parent indices [x]
26. Add multiproof format and verifier [x]
27. Add zk-friendly hash implementation (Poseidon) via audited crate [x]
28. Add preimage resistance considerations and security notes [x]
29. [x] Add advanced docs: tree variants, padding, and domains
30. [x] 1.0 polish pass: docs, examples, benches, feature flags, release

## Phase 2: Proof of Reserves

Goal: allow an exchange to publish a commitment to all user balances and let each user verify inclusion and non-negativity of their balance, plus demonstrate aggregate solvency vs total liabilities.

Each item is one small, shippable step. Hashing and range proofs must use audited crates only (existing tree hashes, plus `halo2` for the range-check circuit). Do not hand-roll cryptographic primitives.

31. [x] Define the Merkle sum leaf `(account_id, amount: u128)` and domain-separated node hash `(hash, subtree_sum)` types and docs
32. [x] Implement a feature-gated `merkle_sum` tree with `from_leaves` and `root() -> (hash, sum)`
33. [x] Add an inclusion proof that checks path hashing and that sibling sums aggregate to the root sum
34. [x] Add optional serde support for sum-tree proofs and roots
35. [x] Add a CLI command to build a sum tree from CSV and print `(root_hash, total_sum)`
36. [x] Add CLI commands to export a per-account inclusion proof and to verify one
37. [x] Add property tests that subtree sums equal the sum of leaves and that tampered amounts fail verification
38. [x] Add a `zk-range` feature with a 64-bit range-check circuit in the audited `halo2` crate (`0 <= amount < 2^64`)
39. [x] Expose `generate_range_proof` and `verify_range_proof`, with tests against a frozen vector
40. [x] Add solvency tooling that compares a published `total_sum` to an independently computed liabilities snapshot
41. [x] Add a `wasm-bindgen` verifier for inclusion proofs and, optionally, range proofs
42. [x] Add a small demo page, CLI runbook, and threat-model notes (valuation, excluded accounts, timing)

## Phase 3: Sorted uniqueness and non-inclusion

Inclusion shows that one account is in the published tree. It does not show
that some other account id is absent. That needs unique, strictly sorted
ids so two neighbouring leaves can bound a missing id.

43. [x] Reject duplicate account ids when building with `from_unique_leaves`
44. [x] Add `from_sorted_leaves`, binary search, and a non-inclusion proof for a missing account
45. [x] Add property tests that unique/sorted constructors and absence proofs hold, and that tampered neighbours fail
46. [x] Add a `wasm-bindgen` verifier for non-inclusion proofs
47. [x] Pin frozen vectors for absence-proof text and the published root they verify against
48. [x] Report unsorted snapshots in the solvency check so absence proofs remain meaningful

## Phase 4: Bound published sum roots

A sum-tree root hash does not pin how many accounts were listed.
Inclusion and absence proofs carry `leaf_count` only to fix the path
shape. Binding the published `(hash, total)` to that count makes a
proof for a different-sized tree fail closed.

49. [x] Bind `(hash, total, leaf_count)` with `commit_sum_root` (`0x32`) and verify inclusion proofs against it
50. [x] Verify absence proofs against the same wrap, and print `count` / `committed` from `sum-build`

## Phase 5: Batch sum inclusion proofs

An auditor checking several accounts should not run one proof at a time.
A bundle of independent inclusion proofs against the same published root
(and the same count wrap) is enough, without sharing siblings yet.

51. [x] Add `prove_many` that bundles independent sum-tree inclusion proofs for several accounts
52. [x] Verify the bundle against the same committed root, and export/import it as text plus a CLI

## Phase 6: Batch sum absence proofs

An auditor checking that several account ids are missing should not
run one absence proof at a time. A bundle of independent gap proofs
against the same published root (and the same count wrap) is enough,
without sharing neighbours yet.

53. [x] Add `prove_absent_many` that bundles independent sum-tree absence proofs for several missing accounts (2026-11-30)
54. [x] Verify the bundle against the same committed root, and export/import it as text plus a CLI (2026-11-30)

## Phase 7: Compact sum inclusion multiproofs

Independent inclusion proofs repeat the same upper siblings. A compact
proof stores each of those nodes once, then rebuilds the same published
root (and the same count wrap). Odd last nodes are still promoted, not
padded, so the shape stays the same as a single sum-tree proof.

55. [x] Add `prove_compact` that shares siblings across several sum-tree inclusion proofs (2026-12-01)
56. [x] Verify the compact proof against the same committed root, and export/import it as text plus a CLI (2026-12-01)

## Phase 8: Compact sum absence multiproofs

Independent absence proofs repeat the same upper siblings when the missing
ids sit close together. A compact absence proof stores one compact
inclusion proof for every neighbour leaf, then checks each query against
adjacent neighbours. The tree must still be strictly sorted, and the same
published root (and count wrap) is checked.

57. [x] Add `prove_absent_compact` that shares neighbour siblings across several missing sum-tree accounts (2026-12-02)
58. [x] Verify the compact absence proof against the same committed root, and export/import it as text plus a CLI (2026-12-02)

## Phase 9: Sum-tree snapshot diff

Before a new root is published, an operator wants to see what moved since
the last snapshot. The diff compares two liabilities exports by account id
and reports added, removed, and changed accounts with both totals. It does
not rebuild a tree, so it works on unsorted exports too.

59. [x] Add `diff_sum_leaves` that lists added, removed and changed accounts between two snapshots (2026-12-03)
60. [x] Export the diff as text and add a `sum-diff` CLI command (2026-12-07)
61. [x] Add limits to `sum-diff` so a drop in accounts or in the total can fail the command (2026-12-08)
62. [x] Add a one-line `--summary` view of a snapshot diff for `sum-diff` and CI logs (2026-12-09)
63. [x] Add growth limits to `sum-diff` so a jump in new accounts or in the liability total can fail the command (2026-12-10)
64. [x] Add a per-account change limit to `sum-diff` so one balance jumping or crashing can fail the command even when the total is flat (2026-12-11)
65. [x] Add `--directions` to `sum-diff` so the changed accounts are split into balances that rose and balances that fell (2026-12-14)
66. [x] Add inflow and outflow totals for changed accounts in a snapshot diff (2026-12-15)
67. [x] Add `--flows` to `sum-diff` so those totals print as `inflow` and `outflow` (2026-12-15)
68. [x] Add inflow and outflow limits so a large reallocation of existing balances can fail even when the published total is flat (2026-12-16)
69. [x] Add `--max-inflow` and `--max-outflow` to `sum-diff` (2026-12-16)
70. [x] Add added and removed amount totals for accounts that appear or disappear in a snapshot diff (2026-12-17)
71. [x] Add `--churn` to `sum-diff` so those totals print as `added_amount` and `removed_amount` (2026-12-17)
72. [x] Add added-amount and removed-amount limits so a large appearance or disappearance of balances can fail even when the published total is flat (2026-12-18)
73. [x] Add `--max-added-amount` and `--max-removed-amount` to `sum-diff` (2026-12-18)
74. [x] Add per-account added and removed amount limits so one new or dropped account holding too much value can fail even when the totals pass (2026-12-19)
75. [x] Add `--max-added-account` and `--max-removed-account` to `sum-diff` (2026-12-19)
76. [x] Add a one-line view of the largest added and removed accounts for `sum-diff` and CI logs (2026-12-21)
77. [x] Add `--largest-churn` to `sum-diff` so those accounts print as `largest_added` and `largest_removed` (2026-12-21)
78. [x] Add a one-line view of the largest balance increase and decrease for `sum-diff` and CI logs (2026-12-22)
79. [x] Add `--largest-flows` to `sum-diff` so those accounts print as `largest_increase` and `largest_decrease` (2026-12-22)
80. [x] Add per-account increase and decrease limits so one balance jumping or crashing can fail even when the other direction is still allowed (2026-12-23)
81. [x] Add `--max-increase` and `--max-decrease` to `sum-diff` (2026-12-23)
82. [x] Add increase and decrease count limits so too many existing balances moving one way can fail even when each move and the flow totals still pass (2026-12-24)
83. [x] Add `--max-increased` and `--max-decreased` to `sum-diff` (2026-12-24)
84. [x] Add a changed-account count limit so too many existing balances moving either way can fail even when each direction's count still passes (2026-12-25)
85. [x] Add `--max-changed` to `sum-diff` (2026-12-25)
86. [x] Add a turnover total and a turnover limit so two-way reallocation of existing balances can fail even when each direction's flow still passes (2026-12-26)
87. [x] Add `--max-turnover` to `sum-diff` (2026-12-26)
88. [x] Add a churn total and a churn-amount limit so a large appearance and disappearance of balances can fail even when each side still passes (2026-12-27)
89. [x] Add `--max-churn` to `sum-diff` (2026-12-27)
90. [x] Add a volume total and a volume limit so mixed reallocation and replacement of balances can fail even when turnover and churn each still pass (2026-12-28)
91. [x] Add `--max-volume` to `sum-diff` (2026-12-28)

## Phase 10: Hard to misuse

The strict check used to be the one you had to know about. From here on the
short name is the safe one, and anything weaker says so in its name.

92. [x] Make `verify` check index and leaf count for single, naive and compact proofs, and rename the bare-root check to `matches_root` (2026-12-29)
93. [x] Do the same for the sum tree and the browser verifier (2026-12-30)
94. [x] Reject Poseidon hashes that are not canonical field elements (2027-01-01)
95. [x] Prove absence only against a tree that is itself shown to be sorted (2026-12-30)
96. [ ] Keep the amount private in the range proof, and bind it to a sum-tree leaf
97. [x] Replace the separate `sum-diff` limit flags with one `--limit name=value` (2027-01-02)
98. [x] Build with the oldest supported Rust in CI (2027-01-02)
99. [x] Build, prove and check the ordered tree from the CLI, with one file that answers either way (2027-01-01)
100. [x] Check those files in the browser verifier (2027-01-01)
