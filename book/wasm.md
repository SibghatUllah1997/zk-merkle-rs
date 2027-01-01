# Verifying in the browser

Most users will never install a CLI to check a proof of reserves. The `wasm`
feature exposes `wasm-bindgen` functions so a static page can do the
check client side, with nothing sent back to the exchange.

```js
const v = verifySumProof(proofText, publishedCommitment);
if (v.ok) {
  show(`account ${v.account} with ${v.amount} is included`);
} else {
  show(`proof rejected: ${v.reason}`);
}
v.free();

const missing = verifySumAbsent(absentText, publishedCommitment);
if (missing.ok) {
  show(`account ${missing.account} is not in this tree`);
}
missing.free();

const mine = verifyOrderedProof(answerText, myAccountId, orderedCommitment);
if (mine.listed) {
  show(`your ${mine.amount} is part of ${mine.total}`);
} else if (mine.ok) {
  show("the exchange proved that you are not listed");
} else {
  show(`proof rejected: ${mine.reason}`);
}
mine.free();
```

- `verifySumProof(proofText, commitment)` takes the text printed by
  `merkle sum-prove`, plus the `n:hex` wrap `sum-build` printed.
- `verifySumAbsent(proofText, commitment)` takes the text printed by
  `merkle sum-absent` and checks that the query sits in a gap of that tree.
- `verifyOrderedProof(answerText, account, commitment)` takes the text printed
  by `merkle ordered-prove`, the customer's own account id, and the wrap
  `ordered-build` printed. The text may prove either answer, so read `listed`
  and not just `ok`. Prefer this one to `verifySumAbsent`, which trusts the
  exchange to have sorted its tree.
- `verifyInclusionProof(leaf, steps, commitment, index)` checks a plain-tree
  proof in the CLI's `R:<hex>,L:<hex>` path format against the wrap `prove`
  printed, at the claimed index.
- `verifyRangeProof(amount, proofHex)` (needs `zk-range`) checks a Halo 2
  transcript that a public amount fits in 64 bits.

They return a `Verdict` with `ok`, `listed`, `reason`, `account`, `amount`, and
`total`. `listed` is true only when a valid proof shows the account or leaf to
be in the tree. `total` is filled by an ordered proof that passed. They never
throw: bad hex, a malformed file, and a mismatched proof all come back
as `ok = false` with a short reason. An absence check fills `account` with
the missing id and leaves `amount` empty.

## Building

The crate stays an `rlib` so the `no_std` and native builds are unchanged.
Ask for a `cdylib` only for the browser build, then generate the JS glue
with a `wasm-bindgen-cli` that matches the `wasm-bindgen` version in
`Cargo.lock`:

```sh
rustup target add wasm32-unknown-unknown
cargo rustc --lib --release --target wasm32-unknown-unknown \
  --no-default-features --features wasm --crate-type cdylib
wasm-bindgen --target web --out-dir pkg \
  target/wasm32-unknown-unknown/release/merkle_tree.wasm
```

## Design notes

- Inputs are strings. Balances are `u128`, which a JavaScript number cannot
  hold exactly, and hex/decimal text survives copy and paste.
- The commitment is always an argument, never read from the proof file,
  so a forged file cannot vouch for itself.
- A failed sum-tree check still reports the account and amount it parsed, so
  the page can say which balance did not match.
- Range proofs are optional. Build with `--features wasm,zk-range` to
  export `verifyRangeProof(amount, proofHex)`. The amount is public; the
  proof only shows it fits in 64 bits. Halo 2 makes the wasm module much
  larger, so skip it unless the page needs that check.

`demo/index.html` is a ready-made page that calls these functions. Point
`--out-dir` at `demo/pkg` and serve `demo/` as described in `demo/README.md`.
