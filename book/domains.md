# Domain tags

A Merkle tree hashes two kinds of payload that can look alike: raw leaf bytes
and a pair of 32-byte child hashes. Without a tag, `H(data)` and
`H(left || right)` collide whenever `data` is the 64-byte concatenation of
two children. An attacker can then present those 64 bytes as a leaf one
level up and still rebuild the root.

This crate keeps those cases in separate domains. The public `DomainKind`
type names them so callers do not copy magic numbers.

## SHA-256 and BLAKE3 prefixes

SHA-256 (always) and BLAKE3 (the `blake3` feature) prepend a one-byte
prefix:

| Domain | Constant | Byte | Input |
| --- | --- | --- | --- |
| Leaf | `LEAF_PREFIX` | `0x00` | `0x00 \|\| data` |
| Internal node | `NODE_PREFIX` | `0x01` | `0x01 \|\| left \|\| right` |
| Root commitment | `ROOT_COMMIT_PREFIX` | `0x02` | `0x02 \|\| leaf_count_be64 \|\| root` |

`left` and `right` are always 32-byte hashes, so a node input is always 65
bytes. A leaf can be any length, including empty. `DomainKind::prefix()`
returns the same bytes the hash functions consume.

The prefixes only separate leaves from nodes *inside one algorithm*. A
BLAKE3 tree already diverges from a SHA-256 tree because the compression
function differs; the `0x00`/`0x01` bytes are not a second hash.

## Poseidon and Rescue tags

Poseidon (the `poseidon` feature) does not prepend a leading byte. It mixes
a domain value into the capacity slot of a circom-compatible BN254
permutation:

| Domain | Constant | Tag |
| --- | --- | --- |
| Leaf | `POSEIDON_LEAF_PREFIX` | `0x10` |
| Internal node | `POSEIDON_NODE_PREFIX` | `0x11` |

`DomainKind::poseidon_tag()` returns those values for leaf and node, and
`None` for a root commitment. Root commitments are always SHA-256, even
when the tree itself used Poseidon: they wrap a finished 32-byte root
outside any circuit.

Rescue is still a placeholder. The reserved tags `0x20` (leaf) and `0x21`
(node) are public so a later binding can occupy them without colliding with
SHA-256 or Poseidon. `hash_leaf_with(HashAlgorithm::Rescue, …)` returns
`HashNotImplemented`.

The reserved tags are exported even when the matching crate feature is off.
That is the domain *registry*; the hash functions stay behind their flags.

## Merkle sum tags

The `merkle_sum` feature hashes under a separate band, so a sum-tree digest
cannot be replayed as a plain-tree hash:

| Domain | Constant | Byte | Input |
| --- | --- | --- | --- |
| Sum leaf | `SUM_LEAF_PREFIX` | `0x30` | `0x30 \|\| account_id \|\| amount_be128` |
| Sum parent | `SUM_NODE_PREFIX` | `0x31` | `0x31 \|\| L.hash \|\| L.sum_be \|\| R.hash \|\| R.sum_be` |
| Sum root commitment | `SUM_ROOT_COMMIT_PREFIX` | `0x32` | `0x32 \|\| leaf_count_be64 \|\| hash \|\| sum_be128` |

The [ordered sum tree](sum-tree.md#ordered-trees) has its own three tags,
because its nodes also hash a range of account ids. `node` below is
`hash || sum_be || first_id || last_id`:

| Domain | Constant | Byte | Input |
| --- | --- | --- | --- |
| Ordered leaf | `ORDERED_LEAF_PREFIX` | `0x33` | `0x33 \|\| account_id \|\| amount_be128` |
| Ordered parent | `ORDERED_NODE_PREFIX` | `0x34` | `0x34 \|\| L node \|\| R node` |
| Ordered root commitment | `ORDERED_ROOT_COMMIT_PREFIX` | `0x35` | `0x35 \|\| leaf_count_be64 \|\| root node` |

`0x32` is the sum-tree counterpart of `0x02`: it binds the published
`(hash, total)` to how many accounts were listed. See
[Merkle sum trees](sum-tree.md).

## What the tags do not do

- They do not make SHA-256 zk-friendly.
- They do not hide low-entropy leaves. Guessable data still needs a salt.
- They do not bind a plain root to its leaf count. That is `0x02` via
  `commit_root`, described in [Padding](padding.md). Sum trees use `0x32`.
- They do not replace algorithm agreement. A verifier must use the same
  `HashAlgorithm` the tree was built with; mixed algorithms fail closed.

Parse algorithm names with `HashAlgorithm::from_name("sha256")` (also
`"sha-256"` and `"sha2"`). Names whose crate feature is off are unknown in
that build, matching the enum variants that do not exist there.
`HashAlgorithm::is_implemented()` is `false` only for the Rescue
placeholder.
