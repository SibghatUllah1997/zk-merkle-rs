# Security notes

This chapter lists what the tree guarantees, what it relies on, and where a
caller still has to be careful.

## What the hash must provide

| Property | Meaning here | Who provides it |
| --- | --- | --- |
| Preimage resistance | From a root you cannot recover the leaves | SHA-256 / BLAKE3 / Poseidon |
| Second-preimage resistance | Given a tree, you cannot find other data with the same root | The hash, plus domain separation |
| Collision resistance | Nobody can build two different trees with one root | The hash |

The crate never implements these primitives itself. SHA-256 comes from
`sha2`, BLAKE3 from `blake3`, and Poseidon from `light-poseidon-nostd` over
`ark-bn254`.

**Preimage resistance does not hide low-entropy leaves.** If a leaf is a
small number, a yes/no flag, or a known email address, anyone holding its
leaf hash can guess and check. Mix a random salt into such leaves before
hashing if they must stay private.

## Second preimages and domain separation

Without prefixes, the 64 bytes `H0 || H1` hash to the same value as a leaf
and as the parent of `H0` and `H1`. An attacker can then claim those 64 bytes
are a leaf one level up and present a valid-looking proof. The crate blocks
this by hashing leaves as `H(0x00 || data)` and parents as
`H(0x01 || left || right)`; Poseidon uses its own `0x10`/`0x11` domain
tags. `tests/security.rs` runs the forgery against an unprefixed tree, where
it works, and against this crate, where it fails.

## Padding ambiguity and the commitment

Odd layers duplicate their last hash. That keeps proofs short, but it means
`[a, b, c]` and `[a, b, c, c]` have the same plain root, and a path for the
"ghost" leaf at index 3 leads to the 3-leaf root.

So a verifier holds a `TreeCommitment`: the digest
`SHA-256(0x02 || leaf count as u64 big-endian || root)` and the leaf count
next to it. It prints as `<leaf count>:<64 hex>`, and that is the string to
publish.

```rust
use merkle_tree::MerkleTree;

let three = MerkleTree::from_leaves(["a", "b", "c"]);
let four = MerkleTree::from_leaves(["a", "b", "c", "c"]);
let ghost = four.prove_indexed(3).expect("in range");

assert!(ghost.proof.matches_root(three.root().expect("not empty")));
assert!(!ghost.verify(&three.commitment().expect("not empty")));
```

The digest is always SHA-256, even for BLAKE3 or Poseidon trees, because it
wraps the finished root outside any circuit.

With the leaf count known, the shape of the tree is known. `verify` checks
that:

- the claimed index is below the leaf count,
- the path has exactly `proof_depth(leaf_count)` steps,
- every step's left/right side matches the bits of the index, and
- a compact proof was built for that same leaf count.

So an honest proof cannot be replayed at another index, padded, or cut short,
and an inner node cannot be passed off as a leaf hash.

`matches_root(root)` does none of this. It only says that the hashes lead to
the root. Use it when a bare root is all you were given, for example from
another system, and treat the index as unproven.

## What is still on the caller

- **Trusting the root.** A proof only shows a leaf is under *some* root. Get
  the root (or commitment) from a source you trust.
- **`matches_root` is position-free.** So is the CLI's `verify --root`,
  which still takes a bare root. `verifyInclusionProof` in the browser
  takes a commitment and an index, like `verify --commitment`.
- **Hashed-leaf constructors.** `from_hashed_leaves` takes 32-byte values as
  is. If those are not `hash_leaf` outputs, domain separation is up to you.
  A Poseidon tree checks one thing more: each value must be a canonical field
  element, in trees and in proofs.
- **Algorithm agreement.** A verifier must use the same `HashAlgorithm` the
  tree was built with. Mixing them fails closed: proofs simply do not verify.
- **Constant time.** Verification compares public data, so it is not written
  to run in constant time. Do not use it to compare secrets.
- **Rescue.** It is still a placeholder and returns `HashNotImplemented`.

Proof-of-reserves gaps (valuation, omitted leaves, snapshot timing) live in
[Threat model](threat-model.md).
