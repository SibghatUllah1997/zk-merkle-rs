# Merkle sum trees

Proof of reserves needs more than "this account is in the set". A user also
wants to know that their balance counted toward the total the exchange
published. A Merkle sum tree carries that total next to every hash.

Enable it with the `merkle_sum` feature. Types live in `merkle_tree::sum`.

## Leaves

A `SumLeaf` is `(account_id: [u8; 32], amount: u128)`:

```text
leaf.hash = SHA-256(0x30 || account_id || amount_be16)
leaf.sum  = amount
```

The account id is fixed width, so no length prefix is needed. Derive it from a
salted user id (for example `SHA-256(salt || user_id)`) so the published tree
does not reveal customer identities. Amounts are in the asset's smallest unit.

## Nodes

A `SumNode` is `(hash, sum)`. Two children fold into a parent:

```text
parent.hash = SHA-256(0x31 || L.hash || L.sum_be16 || R.hash || R.sum_be16)
parent.sum  = L.sum + R.sum   (checked; overflow is an error)
```

Hashing the child sums matters. If only hashes were hashed, a prover could
shift value from one subtree to another while keeping the root hash, and a
user checking their path would see sibling sums that do not match what the
root committed to.

## Domain tags

| Tag    | Use                                      |
|--------|------------------------------------------|
| `0x30` | Sum-tree leaf                            |
| `0x31` | Sum-tree parent                          |
| `0x32` | Published root bound to its leaf count   |

These do not overlap the plain tree (`0x00`-`0x02`), Poseidon (`0x10`/`0x11`),
or Rescue (`0x20`/`0x21`) tags.

## Building the tree

`MerkleSumTree::from_leaves` builds the tree bottom-up and returns the
`(hash, total)` root through `root()`. An empty tree has no root; a
single-leaf tree's root is that leaf's node.

Odd layers promote the last node unchanged. The plain tree's duplicate-last
padding would hash the last leaf with itself and add its amount twice, so the
root total would no longer match the liabilities. Promoting keeps
`root().sum` equal to the sum of the leaves.

```rust
# #[cfg(feature = "merkle_sum")]
# {
use merkle_tree::sum::{MerkleSumTree, SumLeaf};

let tree = MerkleSumTree::from_leaves([
    SumLeaf::new([1u8; 32], 40),
    SumLeaf::new([2u8; 32], 2),
    SumLeaf::new([3u8; 32], 8),
])
.expect("no overflow");
let (_hash, total) = tree.root().expect("non-empty");
assert_eq!(total, 50);
# }
```

A parent whose sums do not fit in `u128` returns `SumOverflow` instead of
wrapping.

`layer_count` and `layer_nodes` expose that layout. Layer 0 is the leaves;
each parent sum is the checked total of its children, and a leftover node is
copied up unchanged. The published root total is therefore the sum of the
leaves. Property tests in `tests/proptest_sum.rs` check this for random
trees, and they check that a changed leaf or sibling amount fails
`SumInclusionProof::verify`.

## Inclusion proofs

`MerkleSumTree::prove(index)` returns a `SumInclusionProof`: the leaf index,
the leaf count, and one `(sibling hash, sibling sum, side)` step per level.
A promoted node has no sibling at that level, so it adds no step.

`verify(&leaf, &root)` rebuilds each parent with `SumNode::parent`, so the
hashes and the sums are checked together:

- the index must be below the leaf count, and the number of steps and each
  step's side must match that position, so a proof cannot be moved or padded
- sums are added with checked arithmetic, so a sibling cannot wrap the total
- the rebuilt hash must equal the root hash, and the rebuilt total must equal
  the root total

Because each parent hash commits to its children's sums, a sibling whose sum
was edited no longer hashes to the root. A user's own amount plus the sibling
sums on their path equals the published total.

```rust
# #[cfg(feature = "merkle_sum")]
# {
use merkle_tree::sum::{MerkleSumTree, SumLeaf};

let leaves = [
    SumLeaf::new([1u8; 32], 40),
    SumLeaf::new([2u8; 32], 2),
    SumLeaf::new([3u8; 32], 8),
];
let tree = MerkleSumTree::from_leaves(leaves).expect("no overflow");
let root = tree.root_node().expect("non-empty");
let proof = tree.prove(2).expect("in range");
assert!(proof.matches_root(&leaves[2], &root).is_ok());
# }
```

The bare root hash does not pin the leaf count. `commit_sum_root` wraps
`(hash, total, leaf_count)` under the `0x32` tag.
`MerkleSumTree::commitment` is that wrap, and `verify` checks a proof
against it, so a path that claims a different tree size fails closed.
`matches_root` is the weaker check against a bare `(hash, total)`.

```rust
# #[cfg(feature = "merkle_sum")]
# {
use merkle_tree::sum::{MerkleSumTree, SumLeaf};

let leaves = [
    SumLeaf::new([1u8; 32], 40),
    SumLeaf::new([2u8; 32], 2),
    SumLeaf::new([3u8; 32], 8),
];
let tree = MerkleSumTree::from_leaves(leaves).expect("no overflow");
let commitment = tree.commitment().expect("non-empty");
let proof = tree.prove(2).expect("in range");
assert!(proof.verify(&leaves[2], &commitment).is_ok());
let mut wrong = commitment;
wrong.leaf_count = 4;
assert!(proof.verify(&leaves[2], &wrong).is_err());
# }
```

## Unique and sorted leaves

`from_leaves` still accepts a repeated account id, so existing snapshots
keep compiling. `from_unique_leaves` refuses a duplicate, and
`from_sorted_leaves` also requires strictly increasing ids. The
constructors do not reorder rows: changing leaf order would change the
published root.

A sorted unique tree can be binary-searched, and it is the shape needed
for a non-inclusion proof.

## Non-inclusion

`prove_absent(account_id)` returns two neighbouring inclusion proofs whose
ids sandwich the query. Consecutive indices mean no leaf sits in the gap.
A query below the first leaf (or above the last) uses only the right (or
left) neighbour.

This assumes the leaves are sorted, and the root does not show that they are.
A publisher who puts an account in the wrong place can count it in the total
and still produce a valid absence proof for it. `prove_absent` refuses an
unsorted tree, but a dishonest publisher does not have to use `prove_absent`.
Use an [ordered tree](#ordered-trees) when the verifier does not trust the
publisher.

```rust
# #[cfg(feature = "merkle_sum")]
# {
use merkle_tree::sum::{MerkleSumTree, SumLeaf};

let tree = MerkleSumTree::from_sorted_leaves([
    SumLeaf::new([1u8; 32], 40),
    SumLeaf::new([3u8; 32], 8),
])
.expect("sorted");
let root = tree.root_node().expect("non-empty");
let proof = tree.prove_absent(&[2u8; 32]).expect("missing");
assert!(proof.matches_root(&root).is_ok());
assert!(tree.prove_absent(&[1u8; 32]).is_none());
# }
```

`merkle sum-absent <file> --account <hex>` prints that proof as
`key=value` lines (`kind=absent`, the query, then `left.*` / `right.*`
neighbour fields). `sum-verify-absent` checks it against the published
commitment, or against `--root --sum` for the path only. The CSV must
already be strictly sorted. The `wasm` feature exposes the same check as
`verifySumAbsent`.

To prove several ids missing at once, `prove_absent_compact` collects the
neighbour leaf of every gap into one `SumCompactMultiProof`, so siblings that
independent gap proofs would repeat are stored once. `verify` checks that
compact proof against the root, then for each query that its neighbours sit at
consecutive leaf indices (or that an end gap starts at leaf 0 or ends at the
last leaf) and strictly bound it. `sum_compact_absent_to_text` and
`parse_sum_compact_absent_text` write and read it as `kind=sum-compact-absent`
with one `query=` line per missing id.

An absence proof only shows that one id is missing from *this* tree. It
does not show that every real customer was listed; see
[Threat model](threat-model.md).

## Ordered trees

`merkle_tree::ordered::OrderedSumTree` is a sum tree that shows its own order.
Every node carries the smallest and largest account id below it, and those are
hashed with the rest:

```text
leaf.hash   = SHA-256(0x33 || account_id || amount_be16)
node        = hash || sum_be16 || first_id || last_id
parent.hash = SHA-256(0x34 || L node || R node)
published   = SHA-256(0x35 || leaf_count_be8 || root node)
```

A parent is valid only if `L.last < R.first`, and neither child's range may be
inverted. Every proof checks this at each step.

For one published commitment, an account id cannot be proved both listed and
missing, and cannot be listed twice. The publisher may hash any ranges they
like. A leaf only verifies if its id lies inside the range of every node above
it, and an absence proof opens a node whose ranges leave the id out. Both
proofs see the same hashed ranges where their paths meet, so at most one of
them can pass. `tests/ordered_sum.rs` tries this with random orders, repeated
ids and invented ranges.

An absence proof is a single path here, not two. It opens the parent where the
id falls between the two children. An id outside the whole tree only needs the
root node.

```rust
# #[cfg(feature = "merkle_sum")]
# {
use merkle_tree::ordered::OrderedSumTree;
use merkle_tree::sum::SumLeaf;

let tree = OrderedSumTree::from_sorted_leaves([
    SumLeaf::new([1u8; 32], 40),
    SumLeaf::new([3u8; 32], 8),
])
.expect("sorted");
let commitment = tree.commitment().expect("non-empty");
let missing = tree.prove_absent(&[2u8; 32]).expect("missing");
assert!(missing.verify(&commitment).is_ok());
assert!(tree.prove_absent(&[1u8; 32]).is_none());
# }
```

The cost is 64 more bytes per node, and more to see: each sibling in a proof
names the ids at both ends of its subtree. That is one more reason to use
salted ids. The root differs from the plain sum tree's root, so publishing an
ordered tree means publishing a new commitment.

`answer(account_id)` returns an `OrderedProof`, whichever of the two proofs fits
the account. It prints as `key=value` lines and parses back with `str::parse`.
`verify(account_id, commitment)` also checks that the proof is about that
account, and returns the root node, whose `sum` is the published total. On the
command line these are `merkle ordered-build`, `ordered-prove`,
`ordered-verify` and `ordered-verify-absent`; see the [runbook](runbook.md).

It does not prove that everyone was listed. An account that was left out, or
that was placed where its path breaks the order, has no inclusion proof, and
its owner only finds out by asking for one.

## Serde

With the `serde` feature, `SumLeaf`, `SumNode` (the published root),
`SumProofStep`, and `SumInclusionProof` serialize and deserialize. A proof
that round-trips through JSON still verifies against the same root.

## CSV and the CLI

`parse_sum_csv` reads `account_id,amount` rows. Account ids are 32-byte hex
(optional `0x`); amounts are decimal `u128`. Comments (`#`) and a header row
are skipped.

`merkle sum-build <file>` (needs `std` and `merkle_sum`) builds that tree and
prints:

```text
root=<64 hex>
sum=<total>
count=<leaves>
commitment=<leaves>:<64 hex>
```

`sum` is the sum of the CSV amounts. `commitment` is `commit_sum_root` of
that root and `count`, printed as `n:hex`. Odd layers still promote the last
node, so the last amount is not counted twice.

## Exporting and checking one account's proof

`merkle sum-prove <file> --account <hex>` rebuilds the tree from the same CSV
and prints the proof for that account as plain `key=value` lines:

```text
account=<64 hex>
amount=<decimal>
index=<leaf index>
leaf_count=<leaves in the tree>
step=<L|R>:<sibling hash hex>:<sibling sum>
```

There is one `step=` line per level, from the leaf up. `sum_proof_to_text`
and `parse_sum_proof_text` write and read the same format from the library,
so it works without `serde`.

`merkle sum-verify <proof-file> --commitment <n:hex>` checks it against the
wrap `sum-build` printed. `--root --sum` still works and only checks that
the path leads to that pair; `--count` binds the wrap the same way as
`--commitment`. It prints `ok` with the account and amount, or exits with
code 1 and says whether the hash, the total, or the leaf count did not match.

The proof file does not carry the root. The user should pass the commitment,
or the root and
total the exchange published, so a proof file cannot vouch for itself.

## Several accounts at once

`MerkleSumTree::prove_many(indices)` returns a `SumMultiProof`: one
independent inclusion path per requested leaf, in caller order. Sibling
hashes are not shared yet. `verify` checks every item against the same
published commitment. `matches_root` is the weaker check against a bare
root. An empty bundle does not verify. `prove_accounts` looks ids up
with `position` first.

```rust
# #[cfg(feature = "merkle_sum")]
# {
use merkle_tree::sum::{MerkleSumTree, SumLeaf};

let leaves = [
    SumLeaf::new([1u8; 32], 40),
    SumLeaf::new([2u8; 32], 2),
    SumLeaf::new([3u8; 32], 8),
];
let tree = MerkleSumTree::from_leaves(leaves).expect("no overflow");
let root = tree.root_node().expect("non-empty");
let multi = tree.prove_many([0, 2]).expect("in range");
assert!(multi.matches_root(&root).is_ok());
assert!(multi.verify(&tree.commitment().unwrap()).is_ok());
# }
```

`sum_multi_to_text` / `parse_sum_multi_text` write the same `key=value`
format the CLI uses (`kind=multi`, then `0.account=...`, `1.account=...`).
`merkle sum-prove-many <file> --account <hex> [--account <hex>]...` prints
that file; `sum-verify-many` checks it against the published root and
total. `--count` binds every path with `commit_sum_root`.

## Range proofs

`u128` already rules out negative amounts in the leaf encoding. The `zk-range`
feature additionally proves `0 <= amount < 2^64` with a Halo 2 circuit, so a
published balance cannot hide a wrap by using more than 64 bits. See
[Range proofs](range.md).

## Checking a published total

`merkle_tree::solvency::compare_liabilities` takes the published
`(hash, total)` and an auditor's own export of balances. It rebuilds the sum
tree and reports:

- `total`: `match`, `understated by N` (liabilities hidden), or
  `overstated by N`
- `root`: whether the rebuilt hash equals the published one. Equal totals
  with a different hash mean balances moved between accounts or the order
  differs
- duplicate account ids, which would count one balance twice
- whether account ids are strictly increasing (`sorted=yes`). An unsorted
  snapshot matches its own root but cannot support absence proofs, so the
  report is inconsistent
- with `--reserves`, the shortfall of reserves against the *snapshot* total,
  not the published one

```text
merkle solvency liabilities.csv --root <hex> --sum <total> --reserves <amount>
```

The root depends on leaf order, so the snapshot must use the publisher's
order. The command exits 1 and prints the report to stderr on any mismatch.
