# CLI runbook

The `merkle` binary is a small demo of the library. It needs the default
`std` feature. Sum-tree commands also need `merkle_sum`. The commands are
`merkle build`, `merkle prove`, `merkle verify`, and with `merkle_sum`,
`merkle sum-build`, `merkle sum-prove`, `merkle sum-verify`,
`merkle sum-prove-many`, `merkle sum-verify-many`,
`merkle sum-prove-compact`, `merkle sum-verify-compact`,
`merkle sum-absent`, `merkle sum-verify-absent`,
`merkle sum-absent-compact`, `merkle sum-verify-absent-compact`,
`merkle ordered-build`, `merkle ordered-prove`, `merkle ordered-verify`,
`merkle ordered-verify-absent`, `merkle sum-diff`, and `merkle solvency`.

```bash
cargo run --bin merkle -- help
cargo run --features merkle_sum --bin merkle -- help
```

Leaves are UTF-8 strings hashed as `H(0x00 || bytes)`. Hex is lowercase;
a `0x` prefix is accepted on roots and account ids.

## Build a tree and print the root

```bash
cargo run --bin merkle -- build a b c d
```

Prints one 64-character hex line: the SHA-256 Merkle root. An empty argument
list is a usage error (exit 2). A single leaf's root is that leaf hash.

## Prove inclusion

```bash
cargo run --bin merkle -- prove --index 2 a b c d
```

`--index` can also be a bare integer before the leaves. Output:

```text
root=<64 hex>
commitment=<leaf count>:<64 hex>
index=<n>
leaf_hash=<64 hex>
steps=R:<hex>,L:<hex>
```

`steps` is empty for a one-leaf tree. The index must be in range (exit 1).

## Verify a proof

```bash
cargo run --bin merkle -- verify --leaf c --commitment <n:hex> --index 2 --steps <L|R:hex,...>
```

`--leaf` is the original UTF-8 leaf, not the leaf hash. `--steps` may be
omitted for a single-leaf tree. Prints `ok` or exits 1 with
`verification failed`. A parse error (bad hex, unknown side) also exits 1.

`--root <root-hex>` in place of `--commitment` and `--index` checks the path
against a bare root. It prints `ok (path only, index and leaf count not
checked)`, because a bare root cannot confirm either. Mixing the two is a
usage error (exit 2).

The commitment or root must come from a source you trust. The CLI does not fetch it.

## Merkle sum tree from CSV

Needs `--features merkle_sum`. CSV is `account_id,amount`: 32-byte hex ids
and decimal `u128` amounts. Comments (`#`) and a header row are skipped.

```bash
cargo run --features merkle_sum --bin merkle -- sum-build balances.csv
```

Prints:

```text
root=<64 hex>
sum=<total>
count=<leaves>
commitment=<leaves>:<64 hex>
```

`sum` is the sum of the CSV amounts. `commitment` wraps that root with
`count` so a proof cannot claim a different tree size. Odd layers promote
the last node, so the last amount is not counted twice. An unreadable file
or empty CSV exits 1 (empty CSV is treated as a usage problem, exit 2).

## Export one account's proof

```bash
cargo run --features merkle_sum --bin merkle -- sum-prove balances.csv --account <id-hex>
```

Prints `key=value` lines (account, amount, index, leaf_count, one `step=`
per level). Redirect that to a file. The file does **not** contain the root.

An unknown account id exits 1.

## Verify a sum-tree proof

```bash
cargo run --features merkle_sum --bin merkle -- sum-verify proof.txt --commitment <n:hex>
cargo run --features merkle_sum --bin merkle -- sum-verify proof.txt --root <hex> --sum <total>
cargo run --features merkle_sum --bin merkle -- sum-verify proof.txt --root <hex> --sum <total> --count <n>
```

Pass the `commitment=` line `sum-build` printed. `--root --sum` only checks
that the path leads to that pair. `--count` (or `--commitment`) binds the
wrap. Prints `ok` with the account and amount, or exits 1 and says whether
the hash, the total, or the count failed.

## Export several accounts at once

```bash
cargo run --features merkle_sum --bin merkle -- sum-prove-many balances.csv --account <id-hex> --account <id-hex>
```

Prints `kind=multi` plus one numbered inclusion proof per account, in the
order the flags were given. Redirect that to a file. An unknown id exits 1.

```bash
cargo run --features merkle_sum --bin merkle -- sum-verify-many multi.txt --commitment <n:hex>
cargo run --features merkle_sum --bin merkle -- sum-verify-many multi.txt --root <hex> --sum <total>
cargo run --features merkle_sum --bin merkle -- sum-verify-many multi.txt --root <hex> --sum <total> --count <n>
```

Prints `ok` with `count` and each account/amount, or exits 1 if any path
fails. `--commitment` (or `--count`) checks every item against the wrap.


## Export a compact proof that shares siblings

Independent proofs repeat the same upper siblings. A compact proof stores
each of those nodes once.

```bash
cargo run --features merkle_sum --bin merkle -- sum-prove-compact balances.csv --account <id-hex> --account <id-hex>
```

Prints `kind=sum-compact` with sorted unique accounts and a shared sibling
list. Redirect that to a file. An unknown id exits 1.

```bash
cargo run --features merkle_sum --bin merkle -- sum-verify-compact compact.txt --commitment <n:hex>
cargo run --features merkle_sum --bin merkle -- sum-verify-compact compact.txt --root <hex> --sum <total>
cargo run --features merkle_sum --bin merkle -- sum-verify-compact compact.txt --root <hex> --sum <total> --count <n>
```

Prints `ok` with `count`, `siblings`, and each account, or exits 1 if the
path fails. `--commitment` (or `--count`) checks the wrap.

## Prove an account id is missing

The CSV must be strictly sorted by account id. A present id exits 1.

```bash
cargo run --features merkle_sum --bin merkle -- sum-absent balances.csv --account <id-hex>
```

Prints `kind=absent` plus the neighbouring inclusion proofs. Redirect that
to a file. Then:

```bash
cargo run --features merkle_sum --bin merkle -- sum-verify-absent absent.txt --commitment <n:hex>
cargo run --features merkle_sum --bin merkle -- sum-verify-absent absent.txt --root <hex> --sum <total>
cargo run --features merkle_sum --bin merkle -- sum-verify-absent absent.txt --root <hex> --sum <total> --count <n>
```

Prints `ok` with the query account, or exits 1 if the neighbours do not
bound the query, fail inclusion, or (with `--commitment` or `--count`)
claim a different tree size.

## Prove several ids are missing with shared neighbours

Independent absence proofs repeat the same upper siblings when the missing
ids sit close together. A compact absence proof carries one compact
inclusion proof for all the neighbour leaves instead.

```bash
cargo run --features merkle_sum --bin merkle -- sum-absent-compact balances.csv --account <id-hex> --account <id-hex> > absent-compact.txt
cargo run --features merkle_sum --bin merkle -- sum-verify-absent-compact absent-compact.txt --commitment <n:hex>
cargo run --features merkle_sum --bin merkle -- sum-verify-absent-compact absent-compact.txt --root <hex> --sum <total>
cargo run --features merkle_sum --bin merkle -- sum-verify-absent-compact absent-compact.txt --root <hex> --sum <total> --count <n>
```

The CSV must be strictly sorted, and a present id exits 1. The file starts
with `kind=sum-compact-absent`, lists the neighbour leaves and shared
siblings, and ends with one `query=<hex>` line per missing id, in the order
the flags were given. Verification prints `ok` with `count`, `neighbors`,
`siblings`, and each missing account, or exits 1 if a neighbour fails
inclusion, two neighbours around a query are not consecutive leaves, an end
gap skips the first or last leaf, or (with `--count`) the proof claims a
different tree size.

## Answer a customer from a tree that proves its order

`sum-absent` shows two neighbours and trusts that the tree was sorted. The
`ordered-*` commands use an [ordered tree](sum-tree.md#ordered-trees), where
an account that counts in the total cannot be shown as missing.

```bash
cargo run --features merkle_sum --bin merkle -- ordered-build balances.csv
cargo run --features merkle_sum --bin merkle -- ordered-prove balances.csv --account <id-hex> > answer.txt
```

`ordered-build` prints `sum`, `count` and the `commitment` to publish. It is
not the one `sum-build` prints, and the `sum-*` commands do not accept it.
The CSV must be strictly sorted. `ordered-prove` writes whichever proof fits
the account: `kind=ordered` when it is listed, `kind=ordered-absent` when it is
not.

```bash
cargo run --features merkle_sum --bin merkle -- ordered-verify answer.txt --account <id-hex> --commitment <n:hex>
cargo run --features merkle_sum --bin merkle -- ordered-verify-absent answer.txt --account <id-hex> --commitment <n:hex>
```

The first passes only when the account is listed, the second only when it is
missing, so a script that looks at nothing but the exit code cannot mix them
up. Both need your own account id, because a proof about somebody else is valid
too. They print `ok`, the account, its `amount` or `absent`, and the total and
count that the commitment stands for.

## Compare two liabilities snapshots

Before you publish a new root, it helps to know what moved since the last
one. `sum-diff` reads two `account_id,amount` CSVs and lists the accounts
that were added, removed, or changed.

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv
```

The output is `key=value` lines. The header is `kind=sum-diff`,
`total_before`, `total_after`, and `unchanged` (accounts with the same
amount in both). Then comes one line per account, in id order within each
group: `added=<id>:<amount>`, `removed=<id>:<amount>`, and
`changed=<id>:<before>:<after>`. The command does not build a tree or check
sorting; it only compares balances by account id.

It exits 1 if either file repeats an account id, since that would count one
balance twice, or if a snapshot total overflows `u128`.

### Fail when too much moved

`--limit <name>=<max>` turns the comparison into a check. It can be repeated:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv \
  --limit removed=0 --limit net-decrease=500 --limit account-change=5000
```

The command still prints the diff. Then it prints one
`limit_exceeded=<reason>` line per limit that the diff went past, such as
`limit_exceeded=61 accounts added, limit is 50`, and exits 1. A value equal to
the limit passes. Broken limits are listed in the order of this table:

| Name | What may not go past the limit |
| --- | --- |
| `removed` | accounts that are gone |
| `net-decrease` | how far the total fell |
| `added` | accounts that are new |
| `net-increase` | how far the total rose |
| `account-change` | the biggest move of one balance, up or down |
| `inflow` | all rises of existing balances, added together |
| `outflow` | all falls of existing balances, added together |
| `added-amount` | the balances of all new accounts, added together |
| `removed-amount` | the balances of all gone accounts, added together |
| `added-account` | the biggest balance of one new account |
| `removed-account` | the biggest balance of one gone account |
| `increase` | the biggest rise of one existing balance |
| `decrease` | the biggest fall of one existing balance |
| `increased` | existing accounts whose balance rose |
| `decreased` | existing accounts whose balance fell |
| `changed` | existing accounts whose balance moved |
| `turnover` | `inflow` plus `outflow` |
| `churn` | `added-amount` plus `removed-amount` |
| `volume` | `turnover` plus `churn` |

Start with `removed=0`, `net-decrease` and `account-change`. The total alone
hides a lot: one account that loses 90 while another gains 90 leaves it flat.
`account-change` catches that pair, and `turnover` catches the same value
spread over many small moves. An account that is closed and opened again under
a new id is not a change but a removal and an addition, so only `removed`,
`added` and the limits on their amounts see it. `volume` covers all of it with
one number.

A typo must not switch a check off. An unknown name, a limit that is set twice
and a value that is not a whole number all exit 2 before the files are read.

In the library, `SumDiff::check_limits` takes a `SumDiffLimits`. Its fields
have the same names with `max_` in front, and `SumDiffLimits::set` takes a
name from the table.

### Print less, or more

For a CI log, `--summary` swaps the full listing for one line:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv --summary
# added=2 removed=1 changed=3 unchanged=120 net=-45
```

`net` is the move in the liability total with an explicit sign (`+`, `-`, or
`0`). Limits still apply: if one is broken the summary line is followed by the
`limit_exceeded` lines and the command exits 1. The library function is
`sum_diff_summary`.

The count of changed accounts does not say which way they went. `--directions` adds that split:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv --directions
# ...
# increased=3 decreased=2
```

The line `increased=<n> decreased=<n>` counts the accounts whose balance went up and
down. It follows the full diff, or the summary line when `--summary` is used, and comes
before any `limit_exceeded` lines. Added and removed accounts are not counted. The library
functions are `sum_diff_directions`, `SumDiff::increased_count` and
`SumDiff::decreased_count`.

Counts do not say how much value moved. `--flows` adds that:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv --flows
# ...
# inflow=400 outflow=120
```

The line `inflow=<n> outflow=<n>` is the sum of the risen balances and the sum
of the fallen ones. It follows `--directions` when both flags are set, and
still comes before any `limit_exceeded` lines. Added and removed accounts are
not included, so two accounts swapping the same amount print equal inflow and
outflow even when `net=0`. The library functions are `sum_diff_flows`,
`SumDiff::increased_total` and `SumDiff::decreased_total`.

Those flow totals miss a closed account that is replaced by a new one. `--churn`
adds the amounts of the accounts that appeared or disappeared:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv --churn
# ...
# added_amount=250 removed_amount=250
```

The line `added_amount=<n> removed_amount=<n>` is the sum of new-account
balances and the sum of dropped-account balances. It follows `--flows` when
both flags are set, and still comes before any `limit_exceeded` lines. Changed
balances are not included, so replacing one account with another of the same
size prints matching amounts even when `net=0` and `inflow=0 outflow=0`. The
library functions are `sum_diff_churn`, `SumDiff::added_total` and
`SumDiff::removed_total`.

Those totals do not name which account moved. `--largest-churn` prints the
new and dropped accounts with the biggest balances:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv --largest-churn
# ...
# largest_added=<64 hex digits>:250 largest_removed=<64 hex digits>:250
```

The line is `largest_added=<id>:<amount> largest_removed=<id>:<amount>`, or
`none` on a side with no open or close. It follows `--churn` when both flags
are set, and still comes before any `limit_exceeded` lines. Changed balances
are not included, so two existing accounts swapping the same amount print
`largest_added=none largest_removed=none`. Ties go to the lowest account id.
The library functions are `sum_diff_largest_churn`, `SumDiff::largest_added`
and `SumDiff::largest_removed`.

Those churn names miss a reallocation that leaves the published total flat.
`--largest-flows` prints the risen and fallen accounts with the biggest moves:

```bash
cargo run --features merkle_sum --bin merkle -- sum-diff before.csv after.csv --largest-flows
# ...
# largest_increase=<64 hex digits>:400 largest_decrease=<64 hex digits>:120
```

The line is `largest_increase=<id>:<amount> largest_decrease=<id>:<amount>`, or
`none` on a side with no rise or fall. `amount` is how far that balance moved.
It follows `--largest-churn` when both flags are set, and still comes before
any `limit_exceeded` lines. Added and removed accounts are not included, so
replacing one account with another of the same size prints
`largest_increase=none largest_decrease=none`. Ties go to the lowest account id.
The library functions are `sum_diff_largest_flows`, `SumDiff::largest_increase`
and `SumDiff::largest_decrease`.

## Solvency check against your own snapshot

```bash
cargo run --features merkle_sum --bin merkle -- solvency liabilities.csv --root <hex> --sum <total> [--reserves <amount>]
```

Rebuilds the tree from *your* CSV and compares it with the published pair.
`--reserves` is optional and is checked against the snapshot total, not the
published one. The report also prints `sorted=yes` when account ids strictly
increase. An unsorted snapshot exits 1 even if the root and total match,
because a missing id cannot be bounded by neighbouring leaves.

The root depends on leaf order, so the snapshot must use the publisher's
order.

## Browser verifier

The `wasm` feature exports `verifyInclusionProof`, `verifyOrderedProof`,
`verifySumProof`, and `verifySumAbsent` for a static page. Build a `cdylib` as in
[Verifying in the browser](wasm.md), then serve `demo/`:

```bash
rustup target add wasm32-unknown-unknown
cargo rustc --lib --release --target wasm32-unknown-unknown \
  --no-default-features --features wasm --crate-type cdylib
wasm-bindgen --target web --out-dir demo/pkg \
  target/wasm32-unknown-unknown/release/merkle_tree.wasm
python3 -m http.server --directory demo 8080
```

Paste CLI output into the forms: the `commitment=` line from `prove`,
`sum-build` or `ordered-build`, plus the leaf index for a plain-tree proof and
your account id for an `ordered-prove` file. `verifyRangeProof`
needs `--features wasm,zk-range`.

## Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success, or `help` |
| 1 | Verification failed, I/O error, unknown account, solvency mismatch |
| 2 | Usage: missing args, unknown flags, empty leaf list, empty CSV |

A valid inclusion proof still does not cover valuation, omitted accounts,
or the time between snapshot and verification. See
[Proof-of-reserves threat model](threat-model.md).
