# Changelog

## 2027-01-02

- **Breaking:** `merkle sum-diff` takes its limits as `--limit <name>=<max>`, for example `--limit removed=0 --limit net-decrease=500`. The nineteen `--max-*` flags are gone. Using one exits 2 and prints the new spelling. The names and the `limit_exceeded=` lines are the same as before.
- Setting the same limit twice is an error. The last one used to win, so a flag added at the end of a script could quietly replace a stricter one.
- `SumDiffLimits::set` sets a limit by its name, and `SumDiffLimits::NAMES` lists the names, so limits can come from a config file. An unknown name returns `UnknownSumDiffLimit`.
- **Breaking:** `cli::Command::SumDiff` holds the limits as a list and the display flags as a `SumDiffView`.
- The oldest supported Rust is 1.75. The manifest said 1.64, but nothing tested that, and it was wrong: the crate itself needs 1.65, and the Poseidon feature needs 1.75. CI now runs the tests with and without features on the version that `Cargo.toml` names.
- `Cargo.lock` is in the repository, with dependencies that build on that version. It also tells you which `wasm-bindgen-cli` to install, as the book always said. The five crates that were listed only to hold back a version are no longer dependencies.
- Splitting data into chunks of nearly `usize::MAX` bytes no longer overflows. It panicked in debug builds, and in release builds `chunk_count` returned 0.

## 2027-01-01

- A Poseidon proof could be written in several ways. Any hash in it still verified after adding the BN254 modulus, because the hasher reduced its inputs. Proofs now verify only with canonical hashes: single, naive and compact, leaf hashes and siblings. Roots and honest proofs do not change.
- **Breaking:** `poseidon_hash_nodes` returns a `Result`, and `hash_nodes_with` and `try_from_hashed_leaves_with` fail with the new `HashError`. `append_hashed` and `extend_hashed` return a `Result` too. They only fail on a Poseidon tree, and then the tree is left as it was. `NonCanonicalHash` names the position of the bad hash.
- The ordered sum tree works from the command line. `merkle ordered-prove` writes the proof that fits an account, listed or missing. `ordered-verify` passes only for a listed account and `ordered-verify-absent` only for a missing one. Both take your account id, so a valid proof about someone else fails.
- `ordered::OrderedProof` holds either proof and has a text form. `open` on the ordered proofs returns the root node, so a customer also sees the total that their balance counts toward. `OrderedProofError` gains `WrongAccount`, and `SumProofTextError` gains `Misplaced` and `UnknownKind`.
- The browser verifier has `verifyOrderedProof(text, account, commitment)`, and the demo page a form for it. `Verdict` gains `listed`, which a valid absence proof leaves false, and `total`. Before, a page had to know which kind of proof it had asked about.

## 2026-12-30

- `ordered::OrderedSumTree` is a sum tree whose nodes also hash the smallest and largest account id below them. Proofs check the order at every step, so one published commitment can never support both an inclusion and an absence proof for the same id, or list an id twice. An absence proof is one path instead of two.
- The absence proof of `MerkleSumTree` relies on sorted leaves, and its root does not show that they are. A publisher could count an account in the total and still prove it missing. The docs said that this could not happen. They now say what the proof assumes.
- **Breaking:** Sum-tree `verify` now takes a `SumCommitment`, the wrap of hash, total and leaf count, from `MerkleSumTree::commitment()`. It checks the published wrap for single, naive and compact proofs. The check against a bare `(hash, total)` is `matches_root`. An empty bundle no longer verifies, and a compact proof that claims `usize::MAX` leaves is rejected.
- `SumCommitment` prints as `<leaf count>:<hex>` and parses back. `sum-build` prints it, and `sum-verify --commitment <n:hex>` checks it. `--root --sum` still works and says that it only checked the path.
- The browser verifier takes the same wrap: `verifySumProof` and `verifySumAbsent` take `n:hex`, and `verifyInclusionProof` takes a commitment and an index.

## 2026-12-29

- **Breaking:** `verify` now takes a `TreeCommitment`, the root together with its leaf count, from `MerkleTree::commitment()`. It checks index, path length and sides for single, naive and compact proofs. Before, only `verify_committed` on a single proof did, and everything else accepted a proof for the repeated last leaf of an odd tree. `verify_inclusion` takes the leaf index too.
- **Breaking:** the check against a bare root is called `matches_root`. `verify_committed`, `committed_root` on the plain tree, `verify_multiproof` and `verify_compact` are gone. An empty multiproof no longer verifies.
- A compact proof that claims `usize::MAX` leaves is rejected. It used to panic in debug builds, and in release the width wrapped to zero and the walk stopped after one layer.
- `TreeCommitment` prints as `<leaf count>:<hex>` and parses back. `merkle prove` prints it, and `merkle verify --commitment <n:hex> --index <i>` checks it. `--root` still works and says that it only checked the path.
- `MerkleRoot` implements `FromStr`, so a printed root reads back with `str::parse`. `TryFrom<&str>` stays and gives the same result. This also clears the `try_from_instead_of_from_str` lint that failed CI on Rust 1.101.
- The `wasm` module documents itself in one place, so its `Verdict` link builds without warnings on both Rust 1.100 and 1.101.

## 2026-12-28

- `SumDiff::volume` is turnover plus churn. `SumDiffLimits` gains `max_volume`, checked after churn. It fails when changed, new and dropped accounts move too much value together, even if each bucket still passes.
- `merkle sum-diff --max-volume <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-27

- `SumDiff::churn` is added amount plus removed amount. `SumDiffLimits` gains `max_churn`, checked after turnover. It fails when new and dropped accounts move too much value together, even if each side's amount still passes. Changed balances are ignored.
- `merkle sum-diff --max-churn <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-26

- `SumDiff::turnover` is inflow plus outflow. `SumDiffLimits` gains `max_turnover`, checked after the changed-account count. It fails when existing balances move too much value both ways, even if each direction's flow still passes. Added and removed accounts are ignored.
- `merkle sum-diff --max-turnover <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-25

- `SumDiffLimits` gains `max_changed`, checked after the directional account counts. It fails when too many existing balances move at all, even if each direction's count still passes. Added and removed accounts are ignored.
- `merkle sum-diff --max-changed <n>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-24

- `SumDiffLimits` gains `max_increased` and `max_decreased`, checked after the per-account rise and fall caps. They fail when too many existing balances move one way, even if each move and the flow totals still pass. Added and removed accounts are ignored.
- `merkle sum-diff --max-increased <n> --max-decreased <n>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-23

- `SumDiffLimits` gains `max_increase` and `max_decrease`, checked after the per-account open and close caps. They fail when one existing balance rises or falls too far, even if a move of that size the other way is still allowed. Added and removed accounts are ignored.
- `merkle sum-diff --max-increase <amount> --max-decrease <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-22

- `SumDiff::largest_increase` and `largest_decrease` pick the changed account with the biggest rise or fall (lowest id wins a tie). `sum_diff_largest_flows` prints that as `largest_increase=<id>:<amount> largest_decrease=<id>:<amount>`, or `none` when that side is empty. Added and removed accounts are ignored.
- `merkle sum-diff --largest-flows` adds that line after the full diff or the `--summary` line, after `--largest-churn` when both are set, and before any `limit_exceeded` lines. Limits behave as before.

## 2026-12-21

- `sum_diff_largest_churn` names the new and dropped accounts with the biggest balances as `largest_added=<id>:<amount> largest_removed=<id>:<amount>`, or `none` when that side is empty. Ties go to the lowest account id. Changed balances are ignored.
- `merkle sum-diff --largest-churn` adds that line after the full diff or the `--summary` line, after `--churn` when both are set, and before any `limit_exceeded` lines. Limits behave as before.

## 2026-12-19

- `SumDiff::largest_added` and `largest_removed` pick the new or dropped account with the biggest balance (lowest id wins a tie). `SumDiffLimits` gains `max_added_account` and `max_removed_account`, checked after the added and removed amount totals. They fail when one open or close is too large, even if those totals still pass.
- `merkle sum-diff --max-added-account <amount> --max-removed-account <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-18

- `SumDiffLimits` gains `max_added_amount` and `max_removed_amount`, checked after inflow and outflow. They fail when new or dropped accounts move too much value in total, even if the published total is flat and the flow limits pass because they ignore opens and closes. Changed balances are ignored.
- `merkle sum-diff --max-added-amount <amount> --max-removed-amount <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-17

- `SumDiff::added_total` and `removed_total` add up the balances of accounts that appeared or disappeared. `sum_diff_churn` prints that as `added_amount=<n> removed_amount=<n>`. Changed balances are ignored, so replacing one account with another of the same size still shows matching amounts even when the published total and the flow totals are flat.
- `merkle sum-diff --churn` adds that line after the full diff or the `--summary` line, after `--flows` when both are set, and before any `limit_exceeded` lines. Limits behave as before.

## 2026-12-16

- `SumDiffLimits` gains `max_inflow` and `max_outflow`, checked after the per-account move. They fail when changed balances rise or fall too much in total, even if the published total is flat and no single account trips `max_account_change`. Added and removed accounts are ignored.
- `merkle sum-diff --max-inflow <amount> --max-outflow <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2.

## 2026-12-15

- `SumDiff::increased_total` and `decreased_total` add up how far risen and fallen balances moved. `sum_diff_flows` prints that as `inflow=<n> outflow=<n>`. Added and removed accounts are ignored, so a swap that leaves the published total flat still shows matching inflow and outflow.
- `merkle sum-diff --flows` adds that line after the full diff or the `--summary` line, after `--directions` when both are set, and before any `limit_exceeded` lines. Limits behave as before.

## 2026-12-14

- `SumAmountChange::direction` says whether a changed balance rose, fell or stayed the same, and `SumDiff::increased_count` / `decreased_count` count each side. `sum_diff_directions` formats them as `increased=<n> decreased=<n>`. All are exported from the crate root.
- `merkle sum-diff --directions` adds that line after the full diff or the `--summary` line, and before any `limit_exceeded` lines. Limits behave as before.

## 2026-12-11

- `SumAmountChange::abs_change` and `SumDiff::largest_change` find the account whose balance moved the most, up or down (lowest id wins a tie). `SumDiffLimits` gains `max_account_change`, checked last, with the new `AccountChangeTooLarge` violation.
- `merkle sum-diff --max-account-change <amount>` prints the diff, adds a `limit_exceeded=account <id> moved by <n>, limit is <m>` line and exits 1. It catches swaps that leave the total flat, and ignores added and removed accounts.

## 2026-12-10

- `SumDiffLimits` gains `max_added` and `max_net_increase`, the mirror of the removed and net-decrease limits. `SumDiff::check_limits` now lists broken limits as removed, net decrease, added, then net increase, using the new `TooManyAdded` and `NetIncreaseTooLarge` violations.
- `merkle sum-diff --max-added <n> --max-net-increase <amount>` prints the diff, adds a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2, and a shrinking snapshot never trips a growth limit.

## 2026-12-09

- `sum_diff_summary` turns a snapshot diff into one line: `added=<n> removed=<n> changed=<n> unchanged=<n> net=<signed amount>`. It is exported from the crate root.
- `merkle sum-diff --summary` prints that line instead of every account. Limits still apply, so a broken `--max-removed` or `--max-net-decrease` follows the summary with `limit_exceeded=` lines and exits 1.

## 2026-12-08

- `SumDiffLimits` sets two optional limits on a snapshot diff: how many accounts may be removed, and how far the liability total may fall. `SumDiff::check_limits` returns each limit that was passed, in a fixed order.
- `merkle sum-diff --max-removed <n> --max-net-decrease <amount>` prints the diff and then a `limit_exceeded=` line per broken limit, and exits 1. A limit that is not a number exits 2. Both limit types are exported from the crate root.

## 2026-12-07

- `sum_diff_to_text` exports a snapshot diff as `key=value` lines: both totals, the unchanged count, then each added, removed, and changed account in id order
- `merkle sum-diff <before-csv> <after-csv>` prints that diff for two liabilities exports, and exits 1 if either file repeats an account id
- `diff_sum_leaves` (added on 2026-12-03) compares two snapshots by account id, so it also works on unsorted exports

## 2026-12-02

- `prove_absent_compact` builds one absence proof for several missing sum-tree accounts that shares the neighbour siblings independent gap proofs repeat
- The proof checks the neighbours against the published root and committed wrap, then that each query sits between consecutive leaves or beyond the first or last one
- `merkle sum-absent-compact` / `sum-verify-absent-compact` export and check that file as `key=value` lines

## 2026-12-01

- `prove_compact` builds a sum-tree inclusion multiproof that shares repeated upper siblings
- The proof checks every leaf against the same published root and committed wrap, so one edited amount still fails
- `merkle sum-prove-compact` / `sum-verify-compact` export and check that file as `key=value` lines

## 2026-11-30

- `prove_absent_many` bundles independent sum-tree absence proofs for several missing accounts, in the order they were asked for
- The bundle checks every gap against the same published root and committed wrap, so one edited neighbour still fails
- `merkle sum-absent-many` / `sum-verify-absent-many` export and check that file as `key=value` lines

## 2026-11-26

- `prove_many` bundles independent sum-tree inclusion proofs for several accounts, in the order they were asked for
- The bundle checks every path against the same published root and committed wrap, so one edited amount still fails
- `merkle sum-prove-many` / `sum-verify-many` export and check that file as `key=value` lines

## 2026-11-25

- `commit_sum_root` wraps the published `(hash, total)` with the leaf count under a new `0x32` tag
- Inclusion and absence proofs can be checked against that wrap, so a proof for a different-sized tree fails
- `merkle sum-build` prints `count` and `committed`; pass `--count` to `sum-verify` / `sum-verify-absent` to check it

## 2026-11-24

- A three-leaf sorted tree now pins the absence-proof text for a missing id, including the gaps below the first leaf and above the last
- Those frozen proofs still have to verify against the published root and a total of 50
- `merkle solvency` prints `sorted=yes` or `sorted=no`; an unsorted snapshot is inconsistent because a missing account cannot be bounded

## 2026-11-23

- Property tests cover unique and sorted sum-tree constructors, honest absence proofs, and tampered neighbours
- `verifySumAbsent` checks a missing-account proof in the browser against the published root and total
- The demo page accepts `merkle sum-absent` text the same way it already accepts inclusion proofs

## 2026-11-21

- Unique and sorted sum-tree constructors refuse a repeated or decreasing account id
- `prove_absent` shows a missing id sits between two neighbouring leaves of a sorted tree
- `merkle sum-absent` / `sum-verify-absent` export and check that proof against the published root

## 2026-11-20 (demo and threat model)

- Optional `verifyRangeProof` on the wasm module when `zk-range` is enabled
- Static demo page and CLI runbook so users can paste proofs into the browser
- Threat-model notes cover valuation, excluded accounts, and timing gaps a sum tree does not close

## 2026-11-20 (wasm verifier)

- New `wasm` feature with `verifySumProof` and `verifyInclusionProof`, built with wasm-bindgen for client-side checks
- Both return a `Verdict` (`ok`, `reason`, `account`, `amount`) instead of throwing; balances stay strings so `u128` survives JavaScript
- CI builds the verifier for `wasm32-unknown-unknown`; range proofs stay CLI-only for now

## 2026-11-19 (solvency check)

- `solvency::compare_liabilities` rebuilds the sum tree from an auditor's own balance snapshot and compares it with the published root and total
- The report flags an understated or overstated total, a root mismatch with equal totals, duplicate account ids, and an optional reserves shortfall
- `merkle solvency <csv> --root <hex> --sum <total> [--reserves <amount>]` prints the report and exits 1 on any mismatch

## 2026-11-19 (zk-range)

- Add a `zk-range` feature with a Halo 2 circuit that proves `0 <= amount < 2^64`
- `generate_range_proof` and `verify_range_proof` emit and check that proof
- Tests pin a frozen transcript for amount 42; values of `2^64` or more are rejected before proving

## 2026-11-18 (sum-tree properties)

- Property tests check that every subtree sum equals the folded leaf amounts
- A changed leaf amount or sibling sum fails inclusion verification
- `layer_nodes` exposes each layer so those totals can be inspected

## 2026-11-18 (sum proof CLI)

- `merkle sum-prove <csv> --account <hex>` prints one account's sum-tree proof as `key=value` lines
- `merkle sum-verify <proof> --root <hex> --sum <total>` checks it against the published root and total; the file never carries the root
- Library helpers `sum_proof_to_text`, `parse_sum_proof_text`, and `MerkleSumTree::position`, so the format needs no serde

## 2026-11-17 (sum serde and CSV)

- Optional serde on Merkle sum leaves, roots (`SumNode`), and inclusion proofs
- `merkle sum-build` reads `account_id,amount` CSV and prints the root hash and total
- The printed total is the sum of the CSV amounts; odd layers still promote the last node

## 2026-11-17

- Add `MerkleSumTree::prove` and `SumInclusionProof::verify` behind the `merkle_sum` feature
- Verification rebuilds each parent from hash and sum, so the path must hash to the root and the sums must add up to the root total
- Index, path length, and step sides are checked against the leaf position; overflow and mismatches return `SumProofError`

## 2026-11-16

- Add `MerkleSumTree::from_leaves` behind the `merkle_sum` feature, with `root()` returning `(hash, total)`
- Odd layers promote the last node instead of duplicating it, so the root total stays equal to the sum of the leaves
- A parent that would overflow `u128` still returns `SumOverflow`

## 2026-11-13 (merkle sum types)

- Add a `merkle_sum` feature with `SumLeaf (account_id, amount: u128)` and `SumNode (hash, sum)` for proof of reserves
- Parent hashes commit to both child hashes and both child sums under new `0x30`/`0x31` domain tags; totals use checked addition
- Book chapter on sum trees; CI checks the feature in the matrix and on bare metal

## 2026-11-13

- Name domain tags and hash algorithms, and expose helpers for duplicate-last padding
- Add book chapters on tree variants, padding, and domain tags
- 1.0 polish: committed-root example, feature-flag module, extra benches, version 1.0.0

## 2026-11-12 (security notes)

- Add `commit_root` and `MerkleTree::committed_root` so a root is bound to its leaf count, which removes the duplicate-last padding ambiguity
- Add `verify_committed`, which also checks the index, path length, and step sides
- New security chapter in the book and attack tests for second preimages, padding, and moved proofs

## 2026-11-12

- Compact multiproofs store shared siblings once and still reconstruct the same root
- Poseidon is a real hash behind the `poseidon` feature: leaves, nodes, trees, and proofs
- Rescue stays a stub; SHA-256 remains the default

## 2026-11-11 (proof cache)

- Add `ProofIndexCache`: parent and sibling positions precomputed once per tree, so each proof is a walk of table lookups
- Cached proofs are identical to `prove`, checked across tree sizes and with property tests
- Bench compares direct and cached `prove_all`; the book explains the memory trade-off

## 2026-11-11

- Store every Merkle hash in one contiguous buffer, with helpers for hash count, byte cost, and per-layer slices
- Add an mdBook site covering hashing, padding, proofs, and that layout; CI builds the book on every push

## 2026-11-10 (no_std CI)

- Add a CI job that builds the library for a bare-metal target with no std, across feature combos
- Add a small `#![no_std]` smoke crate that uses trees, proofs, multiproofs, the log, and chunking
- The smoke crate also runs as host tests, so the no_std path is checked for correct results too

## 2026-11-10

- Split files and byte buffers into fixed-size Merkle leaves, including a streaming reader
- Add an append-only log that snapshots a root after each append or batch
- Examples show chunking a file and growing a log while old entries still prove

## 2026-11-09 (blake3)

- Add an optional `blake3` feature with domain-separated BLAKE3 leaf and node hashing
- Build trees with a chosen algorithm and verify proofs and multiproofs with `verify_with`
- Trees remember their algorithm, so appends keep hashing the same way; SHA-256 stays the default

## 2026-11-09

- Add a naive multiproof API that bundles per-leaf inclusion paths without sharing siblings
- Callers can prove several indices at once and check the original leaf bytes against that bundle
- Poseidon and Rescue hash hooks sit behind feature flags and return a clear not-implemented error until a real binding lands

## 2026-11-05 (append)

- Add `MerkleTree::append`, `append_hashed`, and `extend_hashed` for growing a tree in place
- Implement `Extend` so many leaves can be added with a single rebuild
- Appended trees always match a tree built from scratch over the same leaves

## 2026-11-05

- Build trees from already-hashed leaves, matching the raw-data constructor
- Add proptest coverage for hashing, tree construction, and inclusion proofs
- Add cargo-fuzz targets for prove/verify and proof-step parsing

## 2026-11-04

- Split hashing, errors, proofs, and the tree into dedicated modules
- Collect leaves into a MerkleTree via FromIterator for byte slices and strings
- Crate-root exports stay the same, so existing callers keep compiling

## 2026-11-03

- Add a `merkle` demo CLI to build a tree, print the root, and prove/verify inclusion
- Decode hex roots and compact L/R proof-step lists for copy-paste verification
- Run CI across std and no_std feature combinations (with and without serde)

## 2026-11-02

- Add no_std (alloc) support behind a crate feature; default remains std
- Introduce length-safe [u8; 32] conversions and TryFrom for MerkleRoot

## 2026-11-01

- Add leaf metadata helpers (LeafInfo) and indexed inclusion proofs
- Introduce optional serde support for proofs and a typed MerkleRoot wrapper

## 2026-10-31

- Add harness-free microbench to time tree build and proof steps
- Validate and document odd-leaf padding; note common alternative strategies

## 2026-10-30

- Add crate-level docs with a quickstart doctest and formatting cleanups
- Introduce hex helpers and `root_hex()` for formatted roots
- Implement `Display` for inclusion proofs and add hex-oriented proof helpers

## Day 1

- Initialize Rust library crate: `merkle-tree`
- Add README, MIT LICENSE, `.gitignore`, ROADMAP, and CI workflow
- Implement SHA-256 Merkle tree with inclusion proof generation and verification
