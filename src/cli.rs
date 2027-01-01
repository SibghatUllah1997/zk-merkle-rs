//! Small SHA-256 Merkle tree demo used by the `merkle` binary.
//!
//! Leaves are UTF-8 strings hashed as `H(0x00 || bytes)`. Proof steps use the
//! crate's compact `L:<hex>,R:<hex>` form (see [`crate::parse_proof_steps`]).

use crate::{
    parse_proof_steps, verify_inclusion, HexError, InclusionProof, MerkleTree,
    ParseCommitmentError, ParseStepsError, ProofStep, TreeCommitment,
};

/// What `merkle verify` checks a path against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyAgainst {
    /// The leaf must sit at `index` of the committed tree.
    Commitment {
        commitment: TreeCommitment,
        index: usize,
    },
    /// The path must lead to this bare root; index and leaf count stay open.
    Root([u8; 32]),
}

/// What a `sum-verify*` command checks a proof against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SumAgainst {
    /// The proof must rebuild this published wrap of `(hash, total, count)`.
    Commitment { digest: [u8; 32], leaf_count: u64 },
    /// The path must lead to this `(hash, total)`.
    ///
    /// When `count` is set, that wrap is bound the same way as [`Self::Commitment`].
    Root {
        hash: [u8; 32],
        sum: u128,
        count: Option<usize>,
    },
}

/// Parsed invocation of the demo CLI.
///
/// `SumDiff` holds many optional limits. The enum is built once per process.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum Command {
    Help,
    Build {
        leaves: Vec<Vec<u8>>,
    },
    Prove {
        index: usize,
        leaves: Vec<Vec<u8>>,
    },
    Verify {
        leaf: Vec<u8>,
        steps: Vec<ProofStep>,
        against: VerifyAgainst,
    },
    /// Build a Merkle sum tree from a CSV file of `account_id,amount` rows.
    SumBuild {
        path: String,
    },
    /// Compare two CSV snapshots and list added, removed and changed accounts.
    SumDiff {
        before: String,
        after: String,
        max_removed: Option<usize>,
        max_net_decrease: Option<u128>,
        max_added: Option<usize>,
        max_net_increase: Option<u128>,
        max_account_change: Option<u128>,
        max_inflow: Option<u128>,
        max_outflow: Option<u128>,
        max_added_amount: Option<u128>,
        max_removed_amount: Option<u128>,
        max_added_account: Option<u128>,
        max_removed_account: Option<u128>,
        max_increase: Option<u128>,
        max_decrease: Option<u128>,
        max_increased: Option<usize>,
        max_decreased: Option<usize>,
        max_changed: Option<usize>,
        max_turnover: Option<u128>,
        max_churn: Option<u128>,
        max_volume: Option<u128>,
        summary: bool,
        directions: bool,
        flows: bool,
        churn: bool,
        largest_churn: bool,
        largest_flows: bool,
    },
    /// Export the inclusion proof for one account in a CSV-built sum tree.
    SumProve {
        path: String,
        account: [u8; 32],
    },
    /// Check an exported sum-tree proof against a published commitment.
    SumVerify {
        path: String,
        against: SumAgainst,
    },
    /// Export a non-inclusion proof for an account missing from a sorted CSV.
    SumAbsent {
        path: String,
        account: [u8; 32],
    },
    /// Check an exported absence proof against a published commitment.
    SumVerifyAbsent {
        path: String,
        against: SumAgainst,
    },
    /// Export independent inclusion proofs for several accounts.
    SumProveMany {
        path: String,
        accounts: Vec<[u8; 32]>,
    },
    /// Check an exported multi-account proof against a published commitment.
    SumVerifyMany {
        path: String,
        against: SumAgainst,
    },
    /// Export independent absence proofs for several missing accounts.
    SumAbsentMany {
        path: String,
        accounts: Vec<[u8; 32]>,
    },
    /// Check an exported absence bundle against a published commitment.
    SumVerifyAbsentMany {
        path: String,
        against: SumAgainst,
    },
    /// Export a compact inclusion proof that stores shared siblings once.
    SumProveCompact {
        path: String,
        accounts: Vec<[u8; 32]>,
    },
    /// Check an exported compact proof against a published commitment.
    SumVerifyCompact {
        path: String,
        against: SumAgainst,
    },
    /// Export one compact absence proof for several missing ids.
    SumAbsentCompact {
        path: String,
        accounts: Vec<[u8; 32]>,
    },
    /// Check an exported compact absence proof against a published commitment.
    SumVerifyAbsentCompact {
        path: String,
        against: SumAgainst,
    },
    /// Build a sum tree that proves its account order from a sorted CSV.
    OrderedBuild {
        path: String,
    },
    /// Export the ordered-tree proof for one account, listed or missing.
    OrderedProve {
        path: String,
        account: [u8; 32],
    },
    /// Check an ordered-tree proof. It has to be about `account` and has to
    /// give the answer that was asked for.
    OrderedVerify {
        path: String,
        account: [u8; 32],
        /// `<leaf count>:<digest>` as published by `ordered-build`.
        commitment: (u64, [u8; 32]),
        /// `true` to check that the account is missing.
        absent: bool,
    },
    /// Compare a published root and total with a liabilities snapshot CSV.
    Solvency {
        path: String,
        root: [u8; 32],
        sum: u128,
        reserves: Option<u128>,
    },
}

/// Recoverable CLI failure, including usage requests that should print help.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    Help,
    Usage(String),
    UnknownCommand(String),
    UnknownFlag(String),
    MissingValue(&'static str),
    InvalidIndex(String),
    InvalidCount(String),
    EmptyLeaves,
    IndexOutOfRange {
        index: usize,
        leaf_count: usize,
    },
    Hex(HexError),
    Commitment(ParseCommitmentError),
    Steps(ParseStepsError),
    VerificationFailed,
    Io(String),
    InvalidSum(String),
    AccountNotFound(String),
    /// The account is present; `sum-absent` only proves a missing id.
    AccountPresent(String),
    /// An ordered-tree proof is valid but shows the opposite of what was asked.
    OppositeAnswer {
        /// Account the proof is about.
        account: String,
        /// Whether the proof shows that the account is listed.
        listed: bool,
    },
    /// The solvency report found a mismatch; the payload is the full report.
    SolvencyMismatch(String),
    /// A `sum-diff` went past one of its `--max-*` limits. Holds
    /// the diff text followed by one `limit_exceeded=` line per limit.
    SumDiffLimits(String),
    #[cfg(feature = "merkle_sum")]
    SumProof(crate::sum::SumProofError),
    #[cfg(feature = "merkle_sum")]
    SumProofText(crate::sum::SumProofTextError),
    #[cfg(feature = "merkle_sum")]
    SumCsv(crate::sum::SumCsvError),
    #[cfg(feature = "merkle_sum")]
    SumOverflow(crate::sum::SumOverflow),
    #[cfg(feature = "merkle_sum")]
    SumBuild(crate::sum::SumBuildError),
    #[cfg(feature = "merkle_sum")]
    Absence(crate::sum::AbsenceError),
    #[cfg(feature = "merkle_sum")]
    Ordered(crate::ordered::OrderedProofError),
    #[cfg(feature = "merkle_sum")]
    SumDiff(crate::sum::SumDiffError),
}

impl std::fmt::Display for CliError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CliError::Help => write!(f, "{}", usage()),
            CliError::Usage(msg) => write!(f, "{msg}\n\n{}", usage()),
            CliError::UnknownCommand(cmd) => {
                write!(f, "unknown command {cmd:?}\n\n{}", usage())
            }
            CliError::UnknownFlag(flag) => write!(f, "unknown flag {flag:?}\n\n{}", usage()),
            CliError::MissingValue(name) => write!(f, "missing value for {name}"),
            CliError::InvalidIndex(raw) => write!(f, "invalid leaf index {raw:?}"),
            CliError::InvalidCount(raw) => write!(f, "invalid leaf count {raw:?}"),
            CliError::EmptyLeaves => write!(f, "expected at least one leaf"),
            CliError::IndexOutOfRange { index, leaf_count } => {
                write!(f, "index {index} is out of range for {leaf_count} leaves")
            }
            CliError::Hex(err) => write!(f, "{err}"),
            CliError::Commitment(err) => write!(f, "{err}"),
            CliError::Steps(err) => write!(f, "{err}"),
            CliError::VerificationFailed => write!(f, "verification failed"),
            CliError::Io(msg) => write!(f, "{msg}"),
            CliError::InvalidSum(raw) => {
                write!(f, "invalid total {raw:?}; expected a decimal u128")
            }
            CliError::AccountNotFound(id) => write!(f, "account {id} is not in the CSV"),
            CliError::AccountPresent(id) => {
                write!(f, "account {id} is in the CSV; use sum-prove for inclusion")
            }
            CliError::OppositeAnswer { account, listed } => {
                let (shown, command) = if *listed {
                    ("listed", "ordered-verify")
                } else {
                    ("missing", "ordered-verify-absent")
                };
                write!(
                    f,
                    "the proof is valid, but it shows that account {account} is {shown}; check that with {command}"
                )
            }
            CliError::SolvencyMismatch(report) => write!(f, "{}", report.trim_end()),
            CliError::SumDiffLimits(report) => write!(f, "{}", report.trim_end()),
            #[cfg(feature = "merkle_sum")]
            CliError::SumProof(err) => write!(f, "verification failed: {err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::SumProofText(err) => write!(f, "{err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::SumCsv(err) => write!(f, "{err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::SumOverflow(err) => write!(f, "{err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::SumBuild(err) => write!(f, "{err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::Absence(err) => write!(f, "verification failed: {err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::Ordered(err) => write!(f, "verification failed: {err}"),
            #[cfg(feature = "merkle_sum")]
            CliError::SumDiff(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for CliError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            CliError::Hex(err) => Some(err),
            CliError::Commitment(err) => Some(err),
            CliError::Steps(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::SumCsv(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::SumOverflow(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::SumProof(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::SumProofText(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::SumBuild(crate::sum::SumBuildError::Overflow(err)) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::Absence(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::Ordered(err) => Some(err),
            #[cfg(feature = "merkle_sum")]
            CliError::SumDiff(err) => Some(err),
            _ => None,
        }
    }
}

impl CliError {
    /// Process exit code: 0 for help, 2 for usage problems, 1 otherwise.
    pub fn exit_code(&self) -> i32 {
        match self {
            CliError::Help => 0,
            CliError::Usage(_)
            | CliError::UnknownCommand(_)
            | CliError::UnknownFlag(_)
            | CliError::MissingValue(_)
            | CliError::InvalidIndex(_)
            | CliError::InvalidCount(_)
            | CliError::InvalidSum(_)
            | CliError::EmptyLeaves => 2,
            #[cfg(feature = "merkle_sum")]
            CliError::SumCsv(crate::sum::SumCsvError::Empty) => 2,
            _ => 1,
        }
    }
}

/// User-facing help text for the `merkle` binary.
pub fn usage() -> &'static str {
    concat!(
        "merkle - SHA-256 Merkle tree demo\n\n",
        "USAGE:\n",
        "    merkle build <leaf>...\n",
        "    merkle prove [--index] <index> <leaf>...\n",
        "    merkle verify --leaf <data> --commitment <n:hex> --index <index> [--steps <L|R:hex,...>]\n",
        "    merkle verify --leaf <data> --root <hex> [--steps <L|R:hex,...>]\n",
        "    merkle sum-build <csv-file>\n",
        "    merkle sum-diff <before-csv> <after-csv> [--max-removed <n>] [--max-net-decrease <amount>] [--max-added <n>] [--max-net-increase <amount>] [--max-account-change <amount>] [--max-inflow <amount>] [--max-outflow <amount>] [--max-added-amount <amount>] [--max-removed-amount <amount>] [--max-added-account <amount>] [--max-removed-account <amount>] [--max-increase <amount>] [--max-decrease <amount>] [--max-increased <n>] [--max-decreased <n>] [--max-changed <n>] [--max-turnover <amount>] [--max-churn <amount>] [--max-volume <amount>] [--summary] [--directions] [--flows] [--churn] [--largest-churn] [--largest-flows]\n",
        "    merkle sum-prove <csv-file> --account <hex>\n",
        "    merkle sum-verify <proof-file> --commitment <n:hex>\n",
        "    merkle sum-verify <proof-file> --root <hex> --sum <total> [--count <n>]\n",
        "    merkle sum-absent <csv-file> --account <hex>\n",
        "    merkle sum-verify-absent <proof-file> --commitment <n:hex>\n",
        "    merkle sum-verify-absent <proof-file> --root <hex> --sum <total> [--count <n>]\n",
        "    merkle sum-prove-many <csv-file> --account <hex> [--account <hex>]...\n",
        "    merkle sum-verify-many <proof-file> --commitment <n:hex>\n",
        "    merkle sum-verify-many <proof-file> --root <hex> --sum <total> [--count <n>]\n",
        "    merkle sum-absent-many <csv-file> --account <hex> [--account <hex>]...\n",
        "    merkle sum-verify-absent-many <proof-file> --commitment <n:hex>\n",
        "    merkle sum-verify-absent-many <proof-file> --root <hex> --sum <total> [--count <n>]\n",
        "    merkle sum-prove-compact <csv-file> --account <hex> [--account <hex>]...\n",
        "    merkle sum-verify-compact <proof-file> --commitment <n:hex>\n",
        "    merkle sum-verify-compact <proof-file> --root <hex> --sum <total> [--count <n>]\n",
        "    merkle sum-absent-compact <csv-file> --account <hex> [--account <hex>]...\n",
        "    merkle sum-verify-absent-compact <proof-file> --commitment <n:hex>\n",
        "    merkle sum-verify-absent-compact <proof-file> --root <hex> --sum <total> [--count <n>]\n",
        "    merkle ordered-build <csv-file>\n",
        "    merkle ordered-prove <csv-file> --account <hex>\n",
        "    merkle ordered-verify <proof-file> --account <hex> --commitment <n:hex>\n",
        "    merkle ordered-verify-absent <proof-file> --account <hex> --commitment <n:hex>\n",
        "    merkle solvency <csv-file> --root <hex> --sum <total> [--reserves <amount>]\n",
        "    merkle help\n\n",
        "Leaves are UTF-8 strings. Proof steps are comma-separated L:/R: hex tokens.\n",
        "prove prints a commitment (leaf count and digest); verify checks the leaf and its index against it.\n",
        "verify --root only checks that the path leads to a bare root, so it cannot tell which leaf that is.\n",
        "sum-build reads account_id,amount CSV (32-byte hex id, decimal u128) and needs merkle_sum.\n",
        "sum-diff compares two liabilities CSVs and lists the accounts that were added, removed or changed, with both totals.\n",
        "sum-diff exits 1 and prints a limit_exceeded line per limit when --max-removed, --max-net-decrease, --max-added, --max-net-increase, --max-account-change, --max-inflow, --max-outflow, --max-added-amount, --max-removed-amount, --max-added-account, --max-removed-account, --max-increase, --max-decrease, --max-increased, --max-decreased, --max-changed, --max-turnover, --max-churn or --max-volume is passed.\n",
        "sum-diff --summary prints one line (added, removed, changed, unchanged, net) instead of every account.\n",
        "sum-diff --directions adds a line saying how many changed balances rose and how many fell.\n",
        "sum-diff --flows adds a line with how much value those risen and fallen balances moved.\n",
        "sum-diff --churn adds a line with how much value appeared or disappeared with new and dropped accounts.\n",
        "sum-diff --largest-churn adds a line naming the new and dropped accounts with the biggest balances.\n",
        "sum-diff --largest-flows adds a line naming the changed accounts with the biggest rise and the biggest fall.\n",
        "sum-prove prints a proof file for one account; sum-verify checks it against the published commitment.\n",
        "sum-build also prints count and commitment (leaf count and wrap of hash, total, count). Pass --commitment to check it.\n",
        "sum-verify --root --sum only checks that the path leads to that pair, so it cannot bind the leaf count.\n",
        "sum-absent prints a non-inclusion proof for a missing id in a strictly sorted CSV; sum-verify-absent checks it.\n",
        "sum-prove-many prints independent proofs for several accounts; sum-verify-many checks that bundle against one root.\n",
        "sum-absent-many prints independent absence proofs for several missing ids; sum-verify-absent-many checks that bundle against one root.\n",
        "sum-prove-compact prints a compact inclusion proof that stores each unique sibling once; sum-verify-compact checks it against one root.\n",
        "sum-absent-compact prints one absence proof for several missing ids that stores each shared neighbour sibling once; sum-verify-absent-compact checks it against one root.\n",
        "sum-absent trusts the publisher to have sorted the tree. The ordered-* commands use a tree that proves its own order, so an account in the total cannot be shown as missing.\n",
        "ordered-build needs a strictly sorted CSV and prints its own commitment, which the sum-* commands do not accept.\n",
        "ordered-prove prints the proof that fits the account, listed or missing. ordered-verify passes only when it is listed, ordered-verify-absent only when it is missing.\n",
        "solvency rebuilds the tree from your own liabilities CSV and compares it with the published root and sum."
    )
}

/// Parse argv *without* `argv[0]` into a [`Command`].
pub fn parse_args<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut args = args.into_iter();
    let command = match args.next() {
        None => return Err(CliError::Help),
        Some(cmd) => cmd,
    };
    match command.as_ref() {
        "-h" | "--help" | "help" => Ok(Command::Help),
        "build" => parse_build(args),
        "prove" => parse_prove(args),
        "verify" => parse_verify(args),
        "sum-build" => parse_sum_build(args),
        "sum-diff" => parse_sum_diff(args),
        "sum-prove" => parse_sum_prove(args),
        "sum-verify" => parse_sum_verify(args),
        "sum-absent" => parse_sum_absent(args),
        "sum-verify-absent" => parse_sum_verify_absent(args),
        "sum-prove-many" => parse_sum_prove_many(args),
        "sum-verify-many" => parse_sum_verify_many(args),
        "sum-absent-many" => parse_sum_absent_many(args),
        "sum-verify-absent-many" => parse_sum_verify_absent_many(args),
        "sum-prove-compact" => parse_sum_prove_compact(args),
        "sum-verify-compact" => parse_sum_verify_compact(args),
        "sum-absent-compact" => parse_sum_absent_compact(args),
        "sum-verify-absent-compact" => parse_sum_verify_absent_compact(args),
        "ordered-build" => match parse_file_and_flags(args, "ordered-build", &[])? {
            None => Ok(Command::Help),
            Some((path, _)) => Ok(Command::OrderedBuild { path }),
        },
        "ordered-prove" => match parse_file_and_flags(args, "ordered-prove", &["--account"])? {
            None => Ok(Command::Help),
            Some((path, values)) => Ok(Command::OrderedProve {
                path,
                account: parse_account(&values[0])?,
            }),
        },
        "ordered-verify" => parse_ordered_verify(args, "ordered-verify", false),
        "ordered-verify-absent" => parse_ordered_verify(args, "ordered-verify-absent", true),
        "solvency" => parse_solvency(args),
        other => Err(CliError::UnknownCommand(String::from(other))),
    }
}

fn parse_build<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut leaves = Vec::new();
    for arg in args {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        leaves.push(arg.as_bytes().to_vec());
    }
    if leaves.is_empty() {
        return Err(CliError::EmptyLeaves);
    }
    Ok(Command::Build { leaves })
}

fn parse_index(raw: &str) -> Result<usize, CliError> {
    raw.parse::<usize>()
        .map_err(|_| CliError::InvalidIndex(String::from(raw)))
}

fn parse_prove<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut index = None;
    let mut leaves = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--index" {
            let value = args.next().ok_or(CliError::MissingValue("--index"))?;
            index = Some(parse_index(value.as_ref())?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--index=") {
            index = Some(parse_index(value)?);
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if index.is_none() && leaves.is_empty() && arg.bytes().all(|b| b.is_ascii_digit()) {
            index = Some(parse_index(arg)?);
            continue;
        }
        leaves.push(arg.as_bytes().to_vec());
    }
    let index = index.ok_or(CliError::MissingValue("--index"))?;
    if leaves.is_empty() {
        return Err(CliError::EmptyLeaves);
    }
    Ok(Command::Prove { index, leaves })
}

fn parse_verify<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut leaf = None;
    let mut root = None;
    let mut steps = None;
    let mut commitment = None;
    let mut index = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--leaf" || arg == "--leaf-data" {
            let value = args.next().ok_or(CliError::MissingValue("--leaf"))?;
            leaf = Some(value.as_ref().as_bytes().to_vec());
            continue;
        }
        if let Some(value) = arg.strip_prefix("--leaf=") {
            leaf = Some(value.as_bytes().to_vec());
            continue;
        }
        if arg == "--root" {
            let value = args.next().ok_or(CliError::MissingValue("--root"))?;
            root = Some(parse_root(value.as_ref())?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--root=") {
            root = Some(parse_root(value)?);
            continue;
        }
        if arg == "--commitment" {
            let value = args.next().ok_or(CliError::MissingValue("--commitment"))?;
            commitment = Some(parse_commitment(value.as_ref())?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--commitment=") {
            commitment = Some(parse_commitment(value)?);
            continue;
        }
        if arg == "--index" {
            let value = args.next().ok_or(CliError::MissingValue("--index"))?;
            index = Some(parse_index(value.as_ref())?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--index=") {
            index = Some(parse_index(value)?);
            continue;
        }
        if arg == "--steps" {
            let value = args.next().ok_or(CliError::MissingValue("--steps"))?;
            steps = Some(parse_steps(value.as_ref())?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--steps=") {
            steps = Some(parse_steps(value)?);
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        return Err(CliError::Usage(format!(
            "unexpected argument {arg:?}; verify takes --leaf, --commitment with --index (or --root), and --steps"
        )));
    }
    let leaf = leaf.ok_or(CliError::MissingValue("--leaf"))?;
    let against = match (commitment, root) {
        (Some(commitment), None) => VerifyAgainst::Commitment {
            commitment,
            index: index.ok_or(CliError::MissingValue("--index"))?,
        },
        (None, Some(root)) if index.is_none() => VerifyAgainst::Root(root),
        (None, Some(_)) => {
            return Err(CliError::Usage(String::from(
                "a bare --root cannot confirm --index; pass --commitment instead",
            )))
        }
        (Some(_), Some(_)) => {
            return Err(CliError::Usage(String::from(
                "pass either --commitment or --root, not both",
            )))
        }
        (None, None) => return Err(CliError::MissingValue("--commitment")),
    };
    Ok(Command::Verify {
        leaf,
        steps: steps.unwrap_or_default(),
        against,
    })
}

fn parse_account(value: &Option<String>) -> Result<[u8; 32], CliError> {
    let account = value
        .as_deref()
        .ok_or(CliError::MissingValue("--account"))?;
    crate::try_from_hex32(account).map_err(CliError::Hex)
}

fn parse_ordered_verify<I, S>(args: I, command: &str, absent: bool) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let flags = &["--account", "--commitment"];
    let (path, values) = match parse_file_and_flags(args, command, flags)? {
        None => return Ok(Command::Help),
        Some(parsed) => parsed,
    };
    let commitment = values[1]
        .as_deref()
        .ok_or(CliError::MissingValue("--commitment"))?;
    let commitment = parse_commitment(commitment)?;
    Ok(Command::OrderedVerify {
        path,
        account: parse_account(&values[0])?,
        commitment: (commitment.leaf_count, commitment.digest),
        absent,
    })
}

fn parse_sum_build<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path = None;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--file" {
            let value = args.next().ok_or(CliError::MissingValue("--file"))?;
            path = Some(String::from(value.as_ref()));
            continue;
        }
        if let Some(value) = arg.strip_prefix("--file=") {
            if value.is_empty() {
                return Err(CliError::MissingValue("--file"));
            }
            path = Some(String::from(value));
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if path.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; sum-build takes one CSV file"
            )));
        }
        path = Some(String::from(arg));
    }
    let path = path.ok_or(CliError::MissingValue("<csv-file>"))?;
    Ok(Command::SumBuild { path })
}

fn parse_sum_diff<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut files: Vec<String> = Vec::new();
    let mut max_removed = None;
    let mut max_net_decrease = None;
    let mut max_added = None;
    let mut max_net_increase = None;
    let mut max_account_change = None;
    let mut max_inflow = None;
    let mut max_outflow = None;
    let mut max_added_amount = None;
    let mut max_removed_amount = None;
    let mut max_added_account = None;
    let mut max_removed_account = None;
    let mut max_increase = None;
    let mut max_decrease = None;
    let mut max_increased = None;
    let mut max_decreased = None;
    let mut max_changed = None;
    let mut max_turnover = None;
    let mut max_churn = None;
    let mut max_volume = None;
    let mut summary = false;
    let mut directions = false;
    let mut flows = false;
    let mut churn = false;
    let mut largest_churn = false;
    let mut largest_flows = false;
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--summary" {
            summary = true;
            continue;
        }
        if arg == "--directions" {
            directions = true;
            continue;
        }
        if arg == "--flows" {
            flows = true;
            continue;
        }
        if arg == "--churn" {
            churn = true;
            continue;
        }
        if arg == "--largest-churn" {
            largest_churn = true;
            continue;
        }
        if arg == "--largest-flows" {
            largest_flows = true;
            continue;
        }
        if arg == "--max-removed" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-removed"))?;
            max_removed = Some(parse_count(raw.as_ref())?);
            continue;
        }
        if arg == "--max-net-decrease" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-net-decrease"))?;
            max_net_decrease = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-added" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-added"))?;
            max_added = Some(parse_count(raw.as_ref())?);
            continue;
        }
        if arg == "--max-net-increase" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-net-increase"))?;
            max_net_increase = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-account-change" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-account-change"))?;
            max_account_change = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-inflow" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-inflow"))?;
            max_inflow = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-outflow" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-outflow"))?;
            max_outflow = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-added-amount" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-added-amount"))?;
            max_added_amount = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-removed-amount" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-removed-amount"))?;
            max_removed_amount = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-added-account" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-added-account"))?;
            max_added_account = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-removed-account" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-removed-account"))?;
            max_removed_account = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-increase" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-increase"))?;
            max_increase = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-decrease" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-decrease"))?;
            max_decrease = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-increased" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-increased"))?;
            max_increased = Some(parse_count(raw.as_ref())?);
            continue;
        }
        if arg == "--max-decreased" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-decreased"))?;
            max_decreased = Some(parse_count(raw.as_ref())?);
            continue;
        }
        if arg == "--max-changed" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-changed"))?;
            max_changed = Some(parse_count(raw.as_ref())?);
            continue;
        }
        if arg == "--max-turnover" {
            let raw = args
                .next()
                .ok_or(CliError::MissingValue("--max-turnover"))?;
            max_turnover = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-churn" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-churn"))?;
            max_churn = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg == "--max-volume" {
            let raw = args.next().ok_or(CliError::MissingValue("--max-volume"))?;
            max_volume = Some(parse_amount(raw.as_ref())?);
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if files.len() == 2 {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; sum-diff takes two CSV files"
            )));
        }
        files.push(String::from(arg));
    }
    let mut files = files.into_iter();
    let before = files.next().ok_or(CliError::MissingValue("<before-csv>"))?;
    let after = files.next().ok_or(CliError::MissingValue("<after-csv>"))?;
    Ok(Command::SumDiff {
        before,
        after,
        max_removed,
        max_net_decrease,
        max_added,
        max_net_increase,
        max_account_change,
        max_inflow,
        max_outflow,
        max_added_amount,
        max_removed_amount,
        max_added_account,
        max_removed_account,
        max_increase,
        max_decrease,
        max_increased,
        max_decreased,
        max_changed,
        max_turnover,
        max_churn,
        max_volume,
        summary,
        directions,
        flows,
        churn,
        largest_churn,
        largest_flows,
    })
}

/// Positional file plus one optional value per requested flag.
type FileAndFlags = (String, Vec<Option<String>>);

/// Shared parser for `<file> --flag <value>...` sum commands.
///
/// Returns the single positional file and the value of each flag in
/// `flags`, in order, or `None` when help was requested. `--file` is
/// accepted as an alias for the positional.
fn parse_file_and_flags<I, S>(
    args: I,
    command: &str,
    flags: &[&'static str],
) -> Result<Option<FileAndFlags>, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path = None;
    let mut values: Vec<Option<String>> = vec![None; flags.len()];
    let mut args = args.into_iter();
    'outer: while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(None);
        }
        for (slot, flag) in values.iter_mut().zip(flags) {
            if arg == *flag {
                let value = args.next().ok_or(CliError::MissingValue(flag))?;
                *slot = Some(String::from(value.as_ref()));
                continue 'outer;
            }
            if let Some(value) = arg.strip_prefix(*flag).and_then(|v| v.strip_prefix('=')) {
                *slot = Some(String::from(value));
                continue 'outer;
            }
        }
        if arg == "--file" {
            let value = args.next().ok_or(CliError::MissingValue("--file"))?;
            path = Some(String::from(value.as_ref()));
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if path.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; {command} takes one file"
            )));
        }
        path = Some(String::from(arg));
    }
    let path = path.ok_or(CliError::MissingValue("<file>"))?;
    Ok(Some((path, values)))
}

fn parse_sum_prove<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let (path, values) = match parse_file_and_flags(args, "sum-prove", &["--account"])? {
        None => return Ok(Command::Help),
        Some(parsed) => parsed,
    };
    let account = values[0]
        .as_deref()
        .ok_or(CliError::MissingValue("--account"))?;
    let account = crate::try_from_hex32(account).map_err(CliError::Hex)?;
    Ok(Command::SumProve { path, account })
}

const SUM_VERIFY_FLAGS: &[&str] = &["--root", "--sum", "--count", "--commitment"];

fn parse_sum_against(values: &[Option<String>]) -> Result<SumAgainst, CliError> {
    let root = values[0].as_deref();
    let sum = values[1].as_deref();
    let count = values[2].as_deref();
    let commitment = values[3].as_deref();
    match (root, sum, count, commitment) {
        (None, None, None, Some(text)) => {
            let parsed = parse_commitment(text)?;
            Ok(SumAgainst::Commitment {
                digest: parsed.digest,
                leaf_count: parsed.leaf_count,
            })
        }
        (_, _, _, Some(_)) => Err(CliError::Usage(String::from(
            "pass either --commitment or --root/--sum, not both",
        ))),
        (Some(root), Some(raw_sum), count, None) => Ok(SumAgainst::Root {
            hash: parse_root(root)?,
            sum: parse_amount(raw_sum)?,
            count: count.map(parse_count).transpose()?,
        }),
        (None, Some(_), _, None) => Err(CliError::MissingValue("--root")),
        (Some(_), None, _, None) => Err(CliError::MissingValue("--sum")),
        (None, None, _, None) => Err(CliError::MissingValue("--commitment")),
    }
}

fn parse_sum_verify_command<I, S, F>(args: I, command: &str, build: F) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    F: FnOnce(String, SumAgainst) -> Command,
{
    let (path, values) = match parse_file_and_flags(args, command, SUM_VERIFY_FLAGS)? {
        None => return Ok(Command::Help),
        Some(parsed) => parsed,
    };
    Ok(build(path, parse_sum_against(&values)?))
}

fn parse_sum_verify<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_sum_verify_command(args, "sum-verify", |path, against| Command::SumVerify {
        path,
        against,
    })
}

fn parse_sum_absent<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let (path, values) = match parse_file_and_flags(args, "sum-absent", &["--account"])? {
        None => return Ok(Command::Help),
        Some(parsed) => parsed,
    };
    let account = values[0]
        .as_deref()
        .ok_or(CliError::MissingValue("--account"))?;
    let account = crate::try_from_hex32(account).map_err(CliError::Hex)?;
    Ok(Command::SumAbsent { path, account })
}

fn parse_sum_verify_absent<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_sum_verify_command(args, "sum-verify-absent", |path, against| {
        Command::SumVerifyAbsent { path, against }
    })
}

fn parse_sum_prove_many<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path = None;
    let mut accounts = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--account" {
            let value = args.next().ok_or(CliError::MissingValue("--account"))?;
            accounts.push(crate::try_from_hex32(value.as_ref()).map_err(CliError::Hex)?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--account=") {
            accounts.push(crate::try_from_hex32(value).map_err(CliError::Hex)?);
            continue;
        }
        if arg == "--file" {
            let value = args.next().ok_or(CliError::MissingValue("--file"))?;
            path = Some(String::from(value.as_ref()));
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if path.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; sum-prove-many takes one file"
            )));
        }
        path = Some(String::from(arg));
    }
    let path = path.ok_or(CliError::MissingValue("<file>"))?;
    if accounts.is_empty() {
        return Err(CliError::MissingValue("--account"));
    }
    Ok(Command::SumProveMany { path, accounts })
}

fn parse_sum_verify_many<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_sum_verify_command(args, "sum-verify-many", |path, against| {
        Command::SumVerifyMany { path, against }
    })
}

fn parse_sum_prove_compact<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path = None;
    let mut accounts = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--account" {
            let value = args.next().ok_or(CliError::MissingValue("--account"))?;
            accounts.push(crate::try_from_hex32(value.as_ref()).map_err(CliError::Hex)?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--account=") {
            accounts.push(crate::try_from_hex32(value).map_err(CliError::Hex)?);
            continue;
        }
        if arg == "--file" {
            let value = args.next().ok_or(CliError::MissingValue("--file"))?;
            path = Some(String::from(value.as_ref()));
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if path.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; sum-prove-compact takes one file"
            )));
        }
        path = Some(String::from(arg));
    }
    let path = path.ok_or(CliError::MissingValue("<file>"))?;
    if accounts.is_empty() {
        return Err(CliError::MissingValue("--account"));
    }
    Ok(Command::SumProveCompact { path, accounts })
}

fn parse_sum_verify_compact<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_sum_verify_command(args, "sum-verify-compact", |path, against| {
        Command::SumVerifyCompact { path, against }
    })
}

fn parse_sum_absent_many<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path = None;
    let mut accounts = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--account" {
            let value = args.next().ok_or(CliError::MissingValue("--account"))?;
            accounts.push(crate::try_from_hex32(value.as_ref()).map_err(CliError::Hex)?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--account=") {
            accounts.push(crate::try_from_hex32(value).map_err(CliError::Hex)?);
            continue;
        }
        if arg == "--file" {
            let value = args.next().ok_or(CliError::MissingValue("--file"))?;
            path = Some(String::from(value.as_ref()));
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if path.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; sum-absent-many takes one file"
            )));
        }
        path = Some(String::from(arg));
    }
    let path = path.ok_or(CliError::MissingValue("<file>"))?;
    if accounts.is_empty() {
        return Err(CliError::MissingValue("--account"));
    }
    Ok(Command::SumAbsentMany { path, accounts })
}

fn parse_sum_verify_absent_many<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_sum_verify_command(args, "sum-verify-absent-many", |path, against| {
        Command::SumVerifyAbsentMany { path, against }
    })
}

fn parse_sum_absent_compact<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut path = None;
    let mut accounts = Vec::new();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let arg = arg.as_ref();
        if arg == "-h" || arg == "--help" {
            return Ok(Command::Help);
        }
        if arg == "--account" {
            let value = args.next().ok_or(CliError::MissingValue("--account"))?;
            accounts.push(crate::try_from_hex32(value.as_ref()).map_err(CliError::Hex)?);
            continue;
        }
        if let Some(value) = arg.strip_prefix("--account=") {
            accounts.push(crate::try_from_hex32(value).map_err(CliError::Hex)?);
            continue;
        }
        if arg == "--file" {
            let value = args.next().ok_or(CliError::MissingValue("--file"))?;
            path = Some(String::from(value.as_ref()));
            continue;
        }
        if arg.starts_with('-') {
            return Err(CliError::UnknownFlag(String::from(arg)));
        }
        if path.is_some() {
            return Err(CliError::Usage(format!(
                "unexpected argument {arg:?}; sum-absent-compact takes one file"
            )));
        }
        path = Some(String::from(arg));
    }
    let path = path.ok_or(CliError::MissingValue("<file>"))?;
    if accounts.is_empty() {
        return Err(CliError::MissingValue("--account"));
    }
    Ok(Command::SumAbsentCompact { path, accounts })
}

fn parse_sum_verify_absent_compact<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_sum_verify_command(args, "sum-verify-absent-compact", |path, against| {
        Command::SumVerifyAbsentCompact { path, against }
    })
}

fn parse_amount(raw: &str) -> Result<u128, CliError> {
    raw.parse::<u128>()
        .map_err(|_| CliError::InvalidSum(String::from(raw)))
}

fn parse_count(raw: &str) -> Result<usize, CliError> {
    raw.parse::<usize>()
        .map_err(|_| CliError::InvalidCount(String::from(raw)))
}

fn parse_solvency<I, S>(args: I) -> Result<Command, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let flags = ["--root", "--sum", "--reserves"];
    let (path, values) = match parse_file_and_flags(args, "solvency", &flags)? {
        None => return Ok(Command::Help),
        Some(parsed) => parsed,
    };
    let root = parse_root(
        values[0]
            .as_deref()
            .ok_or(CliError::MissingValue("--root"))?,
    )?;
    let sum = parse_amount(
        values[1]
            .as_deref()
            .ok_or(CliError::MissingValue("--sum"))?,
    )?;
    let reserves = values[2].as_deref().map(parse_amount).transpose()?;
    Ok(Command::Solvency {
        path,
        root,
        sum,
        reserves,
    })
}

fn parse_root(raw: &str) -> Result<[u8; 32], CliError> {
    crate::try_from_hex32(raw).map_err(CliError::Hex)
}

fn parse_commitment(raw: &str) -> Result<TreeCommitment, CliError> {
    raw.parse().map_err(CliError::Commitment)
}

fn parse_steps(raw: &str) -> Result<Vec<ProofStep>, CliError> {
    parse_proof_steps(raw).map_err(CliError::Steps)
}

/// Execute a parsed command and return stdout text (always newline-terminated,
/// except the empty string is never returned).
pub fn run(command: Command) -> Result<String, CliError> {
    match command {
        Command::Help => Ok(format!("{}\n", usage())),
        Command::Build { leaves } => run_build(&leaves),
        Command::Prove { index, leaves } => run_prove(index, &leaves),
        Command::Verify {
            leaf,
            steps,
            against,
        } => run_verify(&leaf, steps, &against),
        Command::SumBuild { path } => run_sum_build(&path),
        Command::SumDiff {
            before,
            after,
            max_removed,
            max_net_decrease,
            max_added,
            max_net_increase,
            max_account_change,
            max_inflow,
            max_outflow,
            max_added_amount,
            max_removed_amount,
            max_added_account,
            max_removed_account,
            max_increase,
            max_decrease,
            max_increased,
            max_decreased,
            max_changed,
            max_turnover,
            max_churn,
            max_volume,
            summary,
            directions,
            flows,
            churn,
            largest_churn,
            largest_flows,
        } => run_sum_diff(
            &before,
            &after,
            SumDiffCliLimits {
                max_removed,
                max_net_decrease,
                max_added,
                max_net_increase,
                max_account_change,
                max_inflow,
                max_outflow,
                max_added_amount,
                max_removed_amount,
                max_added_account,
                max_removed_account,
                max_increase,
                max_decrease,
                max_increased,
                max_decreased,
                max_changed,
                max_turnover,
                max_churn,
                max_volume,
            },
            SumDiffCliView {
                summary,
                directions,
                flows,
                churn,
                largest_churn,
                largest_flows,
            },
        ),
        Command::SumProve { path, account } => run_sum_prove(&path, &account),
        Command::SumVerify { path, against } => run_sum_verify(&path, &against),
        Command::SumAbsent { path, account } => run_sum_absent(&path, &account),
        Command::SumVerifyAbsent { path, against } => run_sum_verify_absent(&path, &against),
        Command::SumProveMany { path, accounts } => run_sum_prove_many(&path, &accounts),
        Command::SumVerifyMany { path, against } => run_sum_verify_many(&path, &against),
        Command::SumAbsentMany { path, accounts } => run_sum_absent_many(&path, &accounts),
        Command::SumVerifyAbsentMany { path, against } => {
            run_sum_verify_absent_many(&path, &against)
        }
        Command::SumProveCompact { path, accounts } => run_sum_prove_compact(&path, &accounts),
        Command::SumVerifyCompact { path, against } => run_sum_verify_compact(&path, &against),
        Command::SumAbsentCompact { path, accounts } => run_sum_absent_compact(&path, &accounts),
        Command::SumVerifyAbsentCompact { path, against } => {
            run_sum_verify_absent_compact(&path, &against)
        }
        Command::OrderedBuild { path } => run_ordered_build(&path),
        Command::OrderedProve { path, account } => run_ordered_prove(&path, &account),
        Command::OrderedVerify {
            path,
            account,
            commitment,
            absent,
        } => run_ordered_verify(&path, &account, commitment, absent),
        Command::Solvency {
            path,
            root,
            sum,
            reserves,
        } => run_solvency(&path, root, sum, reserves),
    }
}

/// Parse argv *without* `argv[0]` and execute it.
pub fn run_from_args<I, S>(args: I) -> Result<String, CliError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    run(parse_args(args)?)
}

fn run_build(leaves: &[Vec<u8>]) -> Result<String, CliError> {
    if leaves.is_empty() {
        return Err(CliError::EmptyLeaves);
    }
    let tree = MerkleTree::from_leaves(leaves);
    let hex = tree.root_hex().expect("non-empty tree has a root");
    Ok(format!("{hex}\n"))
}

fn run_prove(index: usize, leaves: &[Vec<u8>]) -> Result<String, CliError> {
    if leaves.is_empty() {
        return Err(CliError::EmptyLeaves);
    }
    let tree = MerkleTree::from_leaves(leaves);
    let proof = tree.prove(index).ok_or(CliError::IndexOutOfRange {
        index,
        leaf_count: tree.leaf_count(),
    })?;
    let root = tree.root_hex().expect("non-empty tree has a root");
    let commitment = tree.commitment().expect("non-empty tree has a root");
    Ok(format!(
        "root={root}\ncommitment={commitment}\nindex={index}\nleaf_hash={}\nsteps={}\n",
        proof.leaf_hex(),
        proof.steps_spec()
    ))
}

fn run_verify(
    leaf: &[u8],
    steps: Vec<ProofStep>,
    against: &VerifyAgainst,
) -> Result<String, CliError> {
    let (valid, message) = match against {
        VerifyAgainst::Commitment { commitment, index } => {
            (verify_inclusion(leaf, *index, &steps, commitment), "ok\n")
        }
        VerifyAgainst::Root(root) => (
            InclusionProof::from_leaf(leaf, steps).matches_root(*root),
            "ok (path only, index and leaf count not checked)\n",
        ),
    };
    if valid {
        Ok(String::from(message))
    } else {
        Err(CliError::VerificationFailed)
    }
}

fn run_sum_build(path: &str) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = path;
        Err(CliError::Usage(String::from(
            "sum-build requires the merkle_sum feature",
        )))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::hashing::to_hex32;
        use crate::sum::{parse_sum_csv, MerkleSumTree};

        let text = std::fs::read_to_string(path)
            .map_err(|err| CliError::Io(format!("failed to read {path}: {err}")))?;
        let leaves = parse_sum_csv(&text).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_leaves(leaves).map_err(CliError::SumOverflow)?;
        let (hash, total) = tree.root().expect("parse_sum_csv rejects empty input");
        let commitment = tree.commitment().expect("non-empty");
        Ok(format!(
            "root={}\nsum={total}\ncount={}\ncommitment={commitment}\n",
            to_hex32(&hash),
            tree.len()
        ))
    }
}

#[cfg(feature = "merkle_sum")]
fn read_file(path: &str) -> Result<String, CliError> {
    std::fs::read_to_string(path)
        .map_err(|err| CliError::Io(format!("failed to read {path}: {err}")))
}

#[cfg(not(feature = "merkle_sum"))]
fn needs_merkle_sum(command: &str) -> CliError {
    CliError::Usage(format!("{command} requires the merkle_sum feature"))
}

fn run_sum_prove(path: &str, account: &[u8; 32]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, account);
        Err(needs_merkle_sum("sum-prove"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{parse_sum_csv, sum_proof_to_text, MerkleSumTree};

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_leaves(leaves).map_err(CliError::SumOverflow)?;
        let index = tree
            .position(account)
            .ok_or_else(|| CliError::AccountNotFound(crate::to_hex32(account)))?;
        let proof = tree.prove(index).expect("position is in range");
        Ok(sum_proof_to_text(&tree.leaves()[index], &proof))
    }
}

#[cfg(feature = "merkle_sum")]
fn sum_ok_line(against: &SumAgainst) -> &'static str {
    match against {
        SumAgainst::Root { count: None, .. } => "ok (path only, leaf count not bound)",
        _ => "ok",
    }
}

#[cfg(feature = "merkle_sum")]
fn check_sum_against<E>(
    against: &SumAgainst,
    verify: impl FnOnce(&crate::sum::SumCommitment) -> Result<(), E>,
    matches: impl FnOnce(&crate::sum::SumNode) -> Result<(), E>,
) -> Result<(), E> {
    use crate::sum::{SumCommitment, SumNode};

    match against {
        SumAgainst::Commitment { digest, leaf_count } => verify(&SumCommitment {
            digest: *digest,
            leaf_count: *leaf_count,
        }),
        SumAgainst::Root {
            hash,
            sum,
            count: Some(n),
        } => verify(&SumCommitment::from_root(
            &SumNode::new(*hash, *sum),
            *n as u64,
        )),
        SumAgainst::Root {
            hash,
            sum,
            count: None,
        } => matches(&SumNode::new(*hash, *sum)),
    }
}

fn run_sum_verify(path: &str, against: &SumAgainst) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, against);
        Err(needs_merkle_sum("sum-verify"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::parse_sum_proof_text;

        let (leaf, proof) =
            parse_sum_proof_text(&read_file(path)?).map_err(CliError::SumProofText)?;
        check_sum_against(
            against,
            |commitment| proof.verify(&leaf, commitment),
            |published| proof.matches_root(&leaf, published),
        )
        .map_err(CliError::SumProof)?;
        Ok(format!(
            "{}\naccount={}\namount={}\n",
            sum_ok_line(against),
            crate::to_hex32(&leaf.account_id),
            leaf.amount
        ))
    }
}

fn run_sum_absent(path: &str, account: &[u8; 32]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, account);
        Err(needs_merkle_sum("sum-absent"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{parse_sum_csv, sum_absent_to_text, MerkleSumTree};

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_sorted_leaves(leaves).map_err(CliError::SumBuild)?;
        if tree.position(account).is_some() {
            return Err(CliError::AccountPresent(crate::to_hex32(account)));
        }
        let proof = tree
            .prove_absent(account)
            .expect("sorted non-empty CSV and a missing id");
        Ok(sum_absent_to_text(&proof))
    }
}

fn run_sum_verify_absent(path: &str, against: &SumAgainst) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, against);
        Err(needs_merkle_sum("sum-verify-absent"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::parse_sum_absent_text;

        let proof = parse_sum_absent_text(&read_file(path)?).map_err(CliError::SumProofText)?;
        check_sum_against(
            against,
            |commitment| proof.verify(commitment),
            |published| proof.matches_root(published),
        )
        .map_err(CliError::Absence)?;
        Ok(format!(
            "{}\naccount={}\nabsent\n",
            sum_ok_line(against),
            crate::to_hex32(&proof.query)
        ))
    }
}

#[cfg(feature = "merkle_sum")]
fn read_ordered_tree(path: &str) -> Result<crate::ordered::OrderedSumTree, CliError> {
    let leaves = crate::sum::parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
    crate::ordered::OrderedSumTree::from_sorted_leaves(leaves).map_err(CliError::SumBuild)
}

fn run_ordered_build(path: &str) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = path;
        Err(needs_merkle_sum("ordered-build"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        let tree = read_ordered_tree(path)?;
        let total = tree.root_node().expect("the CSV is not empty").sum;
        let commitment = tree.commitment().expect("the CSV is not empty");
        Ok(format!(
            "sum={total}\ncount={}\ncommitment={commitment}\n",
            tree.len()
        ))
    }
}

fn run_ordered_prove(path: &str, account: &[u8; 32]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, account);
        Err(needs_merkle_sum("ordered-prove"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        let tree = read_ordered_tree(path)?;
        let proof = tree.answer(account).expect("the CSV is not empty");
        Ok(proof.to_string())
    }
}

fn run_ordered_verify(
    path: &str,
    account: &[u8; 32],
    (leaf_count, digest): (u64, [u8; 32]),
    absent: bool,
) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, account, leaf_count, digest, absent);
        Err(needs_merkle_sum("ordered-verify"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::ordered::{OrderedCommitment, OrderedProof};

        let proof: OrderedProof = read_file(path)?.parse().map_err(CliError::SumProofText)?;
        let published = OrderedCommitment { digest, leaf_count };
        let root = proof
            .verify(account, &published)
            .map_err(CliError::Ordered)?;
        let id = crate::to_hex32(account);
        let answer = match (proof.amount(), absent) {
            (Some(amount), false) => format!("amount={amount}"),
            (None, true) => String::from("absent"),
            (amount, _) => {
                return Err(CliError::OppositeAnswer {
                    account: id,
                    listed: amount.is_some(),
                })
            }
        };
        Ok(format!(
            "ok\naccount={id}\n{answer}\nsum={}\ncount={leaf_count}\n",
            root.sum
        ))
    }
}

fn run_sum_prove_many(path: &str, accounts: &[[u8; 32]]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, accounts);
        Err(needs_merkle_sum("sum-prove-many"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{parse_sum_csv, sum_multi_to_text, MerkleSumTree};

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_leaves(leaves).map_err(CliError::SumOverflow)?;
        let mut indices = Vec::with_capacity(accounts.len());
        for account in accounts {
            let index = tree
                .position(account)
                .ok_or_else(|| CliError::AccountNotFound(crate::to_hex32(account)))?;
            indices.push(index);
        }
        let multi = tree.prove_many(indices).expect("positions are in range");
        Ok(sum_multi_to_text(&multi))
    }
}

fn run_sum_verify_many(path: &str, against: &SumAgainst) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, against);
        Err(needs_merkle_sum("sum-verify-many"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::parse_sum_multi_text;

        let proof = parse_sum_multi_text(&read_file(path)?).map_err(CliError::SumProofText)?;
        check_sum_against(
            against,
            |commitment| proof.verify(commitment),
            |published| proof.matches_root(published),
        )
        .map_err(CliError::SumProof)?;
        let mut out = format!("{}\ncount={}\n", sum_ok_line(against), proof.len());
        for item in &proof.items {
            out.push_str(&format!(
                "account={}\namount={}\n",
                crate::to_hex32(&item.leaf.account_id),
                item.leaf.amount
            ));
        }
        Ok(out)
    }
}

/// The optional limits that `sum-diff` reads from its flags.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(not(feature = "merkle_sum"), allow(dead_code))]
struct SumDiffCliLimits {
    max_removed: Option<usize>,
    max_net_decrease: Option<u128>,
    max_added: Option<usize>,
    max_net_increase: Option<u128>,
    max_account_change: Option<u128>,
    max_inflow: Option<u128>,
    max_outflow: Option<u128>,
    max_added_amount: Option<u128>,
    max_removed_amount: Option<u128>,
    max_added_account: Option<u128>,
    max_removed_account: Option<u128>,
    max_increase: Option<u128>,
    max_decrease: Option<u128>,
    max_increased: Option<usize>,
    max_decreased: Option<usize>,
    max_changed: Option<usize>,
    max_turnover: Option<u128>,
    max_churn: Option<u128>,
    max_volume: Option<u128>,
}

/// Optional one-line extras that `sum-diff` can print after the diff.
#[derive(Debug, Clone, Copy, Default)]
#[cfg_attr(not(feature = "merkle_sum"), allow(dead_code))]
struct SumDiffCliView {
    summary: bool,
    directions: bool,
    flows: bool,
    churn: bool,
    largest_churn: bool,
    largest_flows: bool,
}

fn run_sum_diff(
    before: &str,
    after: &str,
    cli_limits: SumDiffCliLimits,
    view: SumDiffCliView,
) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (before, after, cli_limits, view);
        Err(needs_merkle_sum("sum-diff"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{
            diff_sum_leaves, parse_sum_csv, sum_diff_churn, sum_diff_directions, sum_diff_flows,
            sum_diff_largest_churn, sum_diff_largest_flows, sum_diff_summary, sum_diff_to_text,
            SumDiffLimits,
        };

        let old = parse_sum_csv(&read_file(before)?).map_err(CliError::SumCsv)?;
        let new = parse_sum_csv(&read_file(after)?).map_err(CliError::SumCsv)?;
        let diff = diff_sum_leaves(&old, &new).map_err(CliError::SumDiff)?;
        let mut text = if view.summary {
            format!("{}\n", sum_diff_summary(&diff))
        } else {
            sum_diff_to_text(&diff)
        };
        if view.directions {
            text.push_str(&format!("{}\n", sum_diff_directions(&diff)));
        }
        if view.flows {
            text.push_str(&format!("{}\n", sum_diff_flows(&diff)));
        }
        if view.churn {
            text.push_str(&format!("{}\n", sum_diff_churn(&diff)));
        }
        if view.largest_churn {
            text.push_str(&format!("{}\n", sum_diff_largest_churn(&diff)));
        }
        if view.largest_flows {
            text.push_str(&format!("{}\n", sum_diff_largest_flows(&diff)));
        }
        let limits = SumDiffLimits {
            max_removed: cli_limits.max_removed,
            max_net_decrease: cli_limits.max_net_decrease,
            max_added: cli_limits.max_added,
            max_net_increase: cli_limits.max_net_increase,
            max_account_change: cli_limits.max_account_change,
            max_inflow: cli_limits.max_inflow,
            max_outflow: cli_limits.max_outflow,
            max_added_amount: cli_limits.max_added_amount,
            max_removed_amount: cli_limits.max_removed_amount,
            max_added_account: cli_limits.max_added_account,
            max_removed_account: cli_limits.max_removed_account,
            max_increase: cli_limits.max_increase,
            max_decrease: cli_limits.max_decrease,
            max_increased: cli_limits.max_increased,
            max_decreased: cli_limits.max_decreased,
            max_changed: cli_limits.max_changed,
            max_turnover: cli_limits.max_turnover,
            max_churn: cli_limits.max_churn,
            max_volume: cli_limits.max_volume,
        };
        let violations = diff.check_limits(&limits);
        if violations.is_empty() {
            return Ok(text);
        }
        for violation in &violations {
            text.push_str(&format!("limit_exceeded={violation}\n"));
        }
        Err(CliError::SumDiffLimits(text))
    }
}

fn run_sum_prove_compact(path: &str, accounts: &[[u8; 32]]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, accounts);
        Err(needs_merkle_sum("sum-prove-compact"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{parse_sum_csv, sum_compact_to_text, MerkleSumTree};

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_leaves(leaves).map_err(CliError::SumOverflow)?;
        let mut indices = Vec::with_capacity(accounts.len());
        for account in accounts {
            let index = tree
                .position(account)
                .ok_or_else(|| CliError::AccountNotFound(crate::to_hex32(account)))?;
            indices.push(index);
        }
        let compact = tree.prove_compact(indices).expect("positions are in range");
        Ok(sum_compact_to_text(&compact))
    }
}

fn run_sum_verify_compact(path: &str, against: &SumAgainst) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, against);
        Err(needs_merkle_sum("sum-verify-compact"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::parse_sum_compact_text;

        let proof = parse_sum_compact_text(&read_file(path)?).map_err(CliError::SumProofText)?;
        check_sum_against(
            against,
            |commitment| proof.verify(commitment),
            |published| proof.matches_root(published),
        )
        .map_err(CliError::SumProof)?;
        let mut out = format!(
            "{}\ncount={}\nsiblings={}\n",
            sum_ok_line(against),
            proof.len(),
            proof.sibling_count()
        );
        for (index, leaf) in proof.indices.iter().zip(proof.leaves.iter()) {
            out.push_str(&format!(
                "account={}\namount={}\nindex={}\n",
                crate::to_hex32(&leaf.account_id),
                leaf.amount,
                index
            ));
        }
        Ok(out)
    }
}

fn run_sum_absent_many(path: &str, accounts: &[[u8; 32]]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, accounts);
        Err(needs_merkle_sum("sum-absent-many"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{parse_sum_csv, sum_absent_multi_to_text, MerkleSumTree};

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_leaves(leaves).map_err(CliError::SumOverflow)?;
        for account in accounts {
            if tree.position(account).is_some() {
                return Err(CliError::AccountPresent(crate::to_hex32(account)));
            }
        }
        let multi = tree
            .prove_absent_many(accounts.iter().copied())
            .ok_or_else(|| {
                CliError::Usage(String::from(
                    "absence proofs need a non-empty, strictly sorted CSV",
                ))
            })?;
        Ok(sum_absent_multi_to_text(&multi))
    }
}

fn run_sum_verify_absent_many(path: &str, against: &SumAgainst) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, against);
        Err(needs_merkle_sum("sum-verify-absent-many"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::parse_sum_absent_multi_text;

        let proof =
            parse_sum_absent_multi_text(&read_file(path)?).map_err(CliError::SumProofText)?;
        check_sum_against(
            against,
            |commitment| proof.verify(commitment),
            |published| proof.matches_root(published),
        )
        .map_err(CliError::Absence)?;
        let mut out = format!("{}\ncount={}\n", sum_ok_line(against), proof.len());
        for item in &proof.items {
            out.push_str(&format!(
                "account={}\nabsent\n",
                crate::to_hex32(&item.query)
            ));
        }
        Ok(out)
    }
}

fn run_sum_absent_compact(path: &str, accounts: &[[u8; 32]]) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, accounts);
        Err(needs_merkle_sum("sum-absent-compact"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::{parse_sum_csv, sum_compact_absent_to_text, MerkleSumTree};

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let tree = MerkleSumTree::from_leaves(leaves).map_err(CliError::SumOverflow)?;
        for account in accounts {
            if tree.position(account).is_some() {
                return Err(CliError::AccountPresent(crate::to_hex32(account)));
            }
        }
        let proof = tree
            .prove_absent_compact(accounts.iter().copied())
            .ok_or_else(|| {
                CliError::Usage(String::from(
                    "absence proofs need a non-empty, strictly sorted CSV",
                ))
            })?;
        Ok(sum_compact_absent_to_text(&proof))
    }
}

fn run_sum_verify_absent_compact(path: &str, against: &SumAgainst) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, against);
        Err(needs_merkle_sum("sum-verify-absent-compact"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::sum::parse_sum_compact_absent_text;

        let proof =
            parse_sum_compact_absent_text(&read_file(path)?).map_err(CliError::SumProofText)?;
        check_sum_against(
            against,
            |commitment| proof.verify(commitment),
            |published| proof.matches_root(published),
        )
        .map_err(CliError::Absence)?;
        let mut out = format!(
            "{}\ncount={}\nneighbors={}\nsiblings={}\n",
            sum_ok_line(against),
            proof.len(),
            proof.neighbor_count(),
            proof.compact.sibling_count()
        );
        for query in &proof.queries {
            out.push_str(&format!("account={}\nabsent\n", crate::to_hex32(query)));
        }
        Ok(out)
    }
}

fn run_solvency(
    path: &str,
    root: [u8; 32],
    sum: u128,
    reserves: Option<u128>,
) -> Result<String, CliError> {
    #[cfg(not(feature = "merkle_sum"))]
    {
        let _ = (path, root, sum, reserves);
        Err(needs_merkle_sum("solvency"))
    }
    #[cfg(feature = "merkle_sum")]
    {
        use crate::solvency::{compare_liabilities, SolvencyError, TotalStatus};
        use crate::sum::{parse_sum_csv, SumNode};
        use std::fmt::Write;

        let leaves = parse_sum_csv(&read_file(path)?).map_err(CliError::SumCsv)?;
        let mut report =
            compare_liabilities(&SumNode::new(root, sum), &leaves).map_err(|err| match err {
                SolvencyError::Overflow(o) => CliError::SumOverflow(o),
                SolvencyError::EmptySnapshot => CliError::SumCsv(crate::sum::SumCsvError::Empty),
            })?;
        if let Some(r) = reserves {
            report = report.with_reserves(r);
        }

        let short = report.reserve_shortfall().unwrap_or(0);
        let ok = report.is_consistent() && short == 0;
        let total = match report.total_status() {
            TotalStatus::Match => String::from("match"),
            TotalStatus::Understated { by } => format!("understated by {by}"),
            TotalStatus::Overstated { by } => format!("overstated by {by}"),
        };
        let mut out = String::new();
        // Writing to a String cannot fail.
        let _ = writeln!(out, "status={}", if ok { "ok" } else { "mismatch" });
        let _ = writeln!(out, "accounts={}", report.accounts());
        let _ = writeln!(out, "published_sum={sum}");
        let _ = writeln!(out, "computed_sum={}", report.computed().sum);
        let _ = writeln!(out, "total={total}");
        let root_state = if report.root_matches() {
            "match"
        } else {
            "mismatch"
        };
        let _ = writeln!(out, "root={root_state}");
        let _ = writeln!(
            out,
            "computed_root={}",
            crate::to_hex32(&report.computed().hash)
        );
        let _ = writeln!(out, "duplicates={}", report.duplicates().len());
        for id in report.duplicates() {
            let _ = writeln!(out, "duplicate={}", crate::to_hex32(id));
        }
        let _ = writeln!(
            out,
            "sorted={}",
            if report.is_sorted_unique() {
                "yes"
            } else {
                "no"
            }
        );
        if let Some(r) = report.reserves() {
            let _ = writeln!(out, "reserves={r}");
            let _ = writeln!(out, "reserve_shortfall={short}");
        }
        if ok {
            Ok(out)
        } else {
            Err(CliError::SolvencyMismatch(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{hash_leaf, to_hex32};

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| String::from(*s)).collect()
    }

    #[test]
    fn parse_build_and_help() {
        assert_eq!(parse_args(args(&[])).unwrap_err(), CliError::Help);
        assert_eq!(parse_args(args(&["help"])).unwrap(), Command::Help);
        assert_eq!(parse_args(args(&["--help"])).unwrap(), Command::Help);
        assert_eq!(
            parse_args(args(&["build", "a", "b"])).unwrap(),
            Command::Build {
                leaves: vec![b"a".to_vec(), b"b".to_vec()],
            }
        );
        assert!(matches!(
            parse_args(args(&["build"])).unwrap_err(),
            CliError::EmptyLeaves
        ));
        assert!(matches!(
            parse_args(args(&["wat"])).unwrap_err(),
            CliError::UnknownCommand(_)
        ));
        assert!(matches!(
            parse_args(args(&["build", "--oops"])).unwrap_err(),
            CliError::UnknownFlag(_)
        ));
    }

    #[test]
    fn parse_prove_index_forms() {
        let expected = Command::Prove {
            index: 2,
            leaves: vec![b"a".to_vec(), b"b".to_vec(), b"c".to_vec(), b"d".to_vec()],
        };
        assert_eq!(
            parse_args(args(&["prove", "2", "a", "b", "c", "d"])).unwrap(),
            expected
        );
        assert_eq!(
            parse_args(args(&["prove", "--index", "2", "a", "b", "c", "d"])).unwrap(),
            expected
        );
        assert_eq!(
            parse_args(args(&["prove", "--index=2", "a", "b", "c", "d"])).unwrap(),
            expected
        );
        assert!(matches!(
            parse_args(args(&["prove", "a", "b"])).unwrap_err(),
            CliError::MissingValue("--index")
        ));
        assert!(matches!(
            parse_args(args(&["prove", "--index", "nope", "a"])).unwrap_err(),
            CliError::InvalidIndex(_)
        ));
        assert!(matches!(
            parse_args(args(&["prove", "0"])).unwrap_err(),
            CliError::EmptyLeaves
        ));
    }

    #[test]
    fn parse_verify_flags() {
        let root = [0xab; 32];
        let root_hex = to_hex32(&root);
        assert_eq!(
            parse_args(args(&["verify", "--leaf", "c", "--root", &root_hex])).unwrap(),
            Command::Verify {
                leaf: b"c".to_vec(),
                steps: Vec::new(),
                against: VerifyAgainst::Root(root),
            }
        );

        let commitment = TreeCommitment::from_root(&root, 3);
        let text = commitment.to_string();
        let strict = Command::Verify {
            leaf: b"c".to_vec(),
            steps: Vec::new(),
            against: VerifyAgainst::Commitment {
                commitment,
                index: 2,
            },
        };
        let long = [
            "verify",
            "--leaf",
            "c",
            "--commitment",
            &text,
            "--index",
            "2",
        ];
        assert_eq!(parse_args(args(&long)).unwrap(), strict);
        let joined = format!("--commitment={text}");
        let short = ["verify", "--leaf=c", &joined, "--index=2"];
        assert_eq!(parse_args(args(&short)).unwrap(), strict);

        let missing = |list: &[&str]| parse_args(args(list)).unwrap_err();
        assert_eq!(
            missing(&["verify", "--leaf", "c"]),
            CliError::MissingValue("--commitment")
        );
        assert_eq!(
            missing(&["verify", "--leaf", "c", "--commitment", &text]),
            CliError::MissingValue("--index")
        );
        assert!(matches!(
            missing(&["verify", "--leaf", "c", "--root", "zz"]),
            CliError::Hex(_)
        ));
        assert!(matches!(
            missing(&["verify", "--leaf", "c", "--commitment", &root_hex]),
            CliError::Commitment(ParseCommitmentError::MissingColon)
        ));
        for mixed in [
            ["--root", &root_hex, "--index", "2"],
            ["--root", &root_hex, "--commitment", &text],
        ] {
            let mut list = vec!["verify", "--leaf", "c"];
            list.extend(mixed);
            assert_eq!(missing(&list).exit_code(), 2);
        }
    }

    #[test]
    fn run_build_matches_library_root() {
        let leaves = ["a", "b", "c", "d"];
        let tree = MerkleTree::from_leaves(leaves.map(|s| s.as_bytes()));
        let expected = format!("{}\n", tree.root_hex().unwrap());
        let out = run_from_args(args(&["build", "a", "b", "c", "d"])).unwrap();
        assert_eq!(out, expected);
        assert_eq!(out.trim().len(), 64);
    }

    #[test]
    fn run_prove_then_verify_roundtrip() {
        let prove = run_from_args(args(&["prove", "2", "a", "b", "c"])).unwrap();
        let field = |name: &str| {
            prove
                .lines()
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('='))
                .unwrap_or_else(|| panic!("no {name} line"))
        };
        let (root, steps) = (field("root"), field("steps"));
        let commitment = field("commitment");
        assert_eq!(field("leaf_hash"), to_hex32(&hash_leaf(b"c")));
        assert!(commitment.starts_with("3:"));

        let verify = |leaf: &str, index: &str| {
            run_from_args(args(&[
                "verify",
                "--leaf",
                leaf,
                "--commitment",
                commitment,
                "--index",
                index,
                "--steps",
                steps,
            ]))
        };
        assert_eq!(verify("c", field("index")).unwrap(), "ok\n");
        // The repeated last leaf, another index, another leaf.
        for (leaf, index) in [("c", "3"), ("c", "0"), ("nope", "2")] {
            let err = verify(leaf, index).unwrap_err();
            assert_eq!(err, CliError::VerificationFailed);
            assert_eq!(err.exit_code(), 1);
            assert_eq!(err.to_string(), "verification failed");
        }

        let path_only = run_from_args(args(&[
            "verify", "--leaf", "c", "--root", root, "--steps", steps,
        ]))
        .unwrap();
        assert!(path_only.starts_with("ok (path only"));
    }

    #[test]
    fn run_prove_rejects_out_of_range_index() {
        let err = run_from_args(args(&["prove", "9", "a", "b"])).unwrap_err();
        assert_eq!(
            err,
            CliError::IndexOutOfRange {
                index: 9,
                leaf_count: 2
            }
        );
    }

    #[test]
    fn single_leaf_verify_with_empty_steps() {
        let root = run_from_args(args(&["build", "solo"])).unwrap();
        let out = run_from_args(args(&[
            "verify",
            "--leaf=solo",
            &format!("--root={}", root.trim()),
        ]))
        .unwrap();
        assert!(out.starts_with("ok"));
    }

    #[test]
    fn parse_sum_diff_takes_two_files() {
        assert_eq!(
            parse_args(args(&["sum-diff", "old.csv", "new.csv"])).unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "old.csv"])).unwrap_err(),
            CliError::MissingValue("<after-csv>")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff"])).unwrap_err(),
            CliError::MissingValue("<before-csv>")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "c"])).unwrap_err(),
            CliError::Usage(_)
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "--bad", "a"])).unwrap_err(),
            CliError::UnknownFlag(_)
        ));
    }

    #[test]
    fn parse_sum_diff_reads_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-removed",
                "3",
                "old.csv",
                "--max-net-decrease",
                "500",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: Some(3),
                max_net_decrease: Some(500),
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_summary_in_any_position() {
        assert_eq!(
            parse_args(args(&["sum-diff", "--summary", "old.csv", "new.csv"])).unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: true,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "old.csv", "--summary"])).unwrap_err(),
            CliError::MissingValue("<after-csv>")
        ));
    }

    #[test]
    fn parse_sum_diff_reads_directions_in_any_position() {
        for argv in [
            ["sum-diff", "--directions", "old.csv", "new.csv"],
            ["sum-diff", "old.csv", "--directions", "new.csv"],
            ["sum-diff", "old.csv", "new.csv", "--directions"],
        ] {
            assert_eq!(
                parse_args(args(&argv)).unwrap(),
                Command::SumDiff {
                    before: String::from("old.csv"),
                    after: String::from("new.csv"),
                    max_removed: None,
                    max_net_decrease: None,
                    max_added: None,
                    max_net_increase: None,
                    max_account_change: None,
                    max_inflow: None,
                    max_outflow: None,
                    max_added_amount: None,
                    max_removed_amount: None,
                    max_added_account: None,
                    max_removed_account: None,
                    max_increase: None,
                    max_decrease: None,
                    max_increased: None,
                    max_decreased: None,
                    max_changed: None,
                    max_turnover: None,
                    max_churn: None,
                    max_volume: None,
                    summary: false,
                    directions: true,
                    flows: false,
                    churn: false,
                    largest_churn: false,
                    largest_flows: false,
                }
            );
        }
    }

    #[test]
    fn parse_sum_diff_reads_flows_in_any_position() {
        for argv in [
            ["sum-diff", "--flows", "old.csv", "new.csv"],
            ["sum-diff", "old.csv", "--flows", "new.csv"],
            ["sum-diff", "old.csv", "new.csv", "--flows"],
        ] {
            assert_eq!(
                parse_args(args(&argv)).unwrap(),
                Command::SumDiff {
                    before: String::from("old.csv"),
                    after: String::from("new.csv"),
                    max_removed: None,
                    max_net_decrease: None,
                    max_added: None,
                    max_net_increase: None,
                    max_account_change: None,
                    max_inflow: None,
                    max_outflow: None,
                    max_added_amount: None,
                    max_removed_amount: None,
                    max_added_account: None,
                    max_removed_account: None,
                    max_increase: None,
                    max_decrease: None,
                    max_increased: None,
                    max_decreased: None,
                    max_changed: None,
                    max_turnover: None,
                    max_churn: None,
                    max_volume: None,
                    summary: false,
                    directions: false,
                    flows: true,
                    churn: false,
                    largest_churn: false,
                    largest_flows: false,
                }
            );
        }
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--directions",
                "--flows",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: true,
                flows: true,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_churn_in_any_position() {
        for argv in [
            ["sum-diff", "--churn", "old.csv", "new.csv"],
            ["sum-diff", "old.csv", "--churn", "new.csv"],
            ["sum-diff", "old.csv", "new.csv", "--churn"],
        ] {
            assert_eq!(
                parse_args(args(&argv)).unwrap(),
                Command::SumDiff {
                    before: String::from("old.csv"),
                    after: String::from("new.csv"),
                    max_removed: None,
                    max_net_decrease: None,
                    max_added: None,
                    max_net_increase: None,
                    max_account_change: None,
                    max_inflow: None,
                    max_outflow: None,
                    max_added_amount: None,
                    max_removed_amount: None,
                    max_added_account: None,
                    max_removed_account: None,
                    max_increase: None,
                    max_decrease: None,
                    max_increased: None,
                    max_decreased: None,
                    max_changed: None,
                    max_turnover: None,
                    max_churn: None,
                    max_volume: None,
                    summary: false,
                    directions: false,
                    flows: false,
                    churn: true,
                    largest_churn: false,
                    largest_flows: false,
                }
            );
        }
        assert_eq!(
            parse_args(args(&[
                "sum-diff", "--flows", "--churn", "old.csv", "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: true,
                churn: true,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_largest_churn_in_any_position() {
        for argv in [
            ["sum-diff", "--largest-churn", "old.csv", "new.csv"],
            ["sum-diff", "old.csv", "--largest-churn", "new.csv"],
            ["sum-diff", "old.csv", "new.csv", "--largest-churn"],
        ] {
            assert_eq!(
                parse_args(args(&argv)).unwrap(),
                Command::SumDiff {
                    before: String::from("old.csv"),
                    after: String::from("new.csv"),
                    max_removed: None,
                    max_net_decrease: None,
                    max_added: None,
                    max_net_increase: None,
                    max_account_change: None,
                    max_inflow: None,
                    max_outflow: None,
                    max_added_amount: None,
                    max_removed_amount: None,
                    max_added_account: None,
                    max_removed_account: None,
                    max_increase: None,
                    max_decrease: None,
                    max_increased: None,
                    max_decreased: None,
                    max_changed: None,
                    max_turnover: None,
                    max_churn: None,
                    max_volume: None,
                    summary: false,
                    directions: false,
                    flows: false,
                    churn: false,
                    largest_churn: true,
                    largest_flows: false,
                }
            );
        }
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--churn",
                "--largest-churn",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: true,
                largest_churn: true,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_largest_flows_in_any_position() {
        for argv in [
            ["sum-diff", "--largest-flows", "old.csv", "new.csv"],
            ["sum-diff", "old.csv", "--largest-flows", "new.csv"],
            ["sum-diff", "old.csv", "new.csv", "--largest-flows"],
        ] {
            assert_eq!(
                parse_args(args(&argv)).unwrap(),
                Command::SumDiff {
                    before: String::from("old.csv"),
                    after: String::from("new.csv"),
                    max_removed: None,
                    max_net_decrease: None,
                    max_added: None,
                    max_net_increase: None,
                    max_account_change: None,
                    max_inflow: None,
                    max_outflow: None,
                    max_added_amount: None,
                    max_removed_amount: None,
                    max_added_account: None,
                    max_removed_account: None,
                    max_increase: None,
                    max_decrease: None,
                    max_increased: None,
                    max_decreased: None,
                    max_changed: None,
                    max_turnover: None,
                    max_churn: None,
                    max_volume: None,
                    summary: false,
                    directions: false,
                    flows: false,
                    churn: false,
                    largest_churn: false,
                    largest_flows: true,
                }
            );
        }
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--largest-churn",
                "--largest-flows",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: true,
                largest_flows: true,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_the_account_change_limit() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "--max-account-change",
                "250",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: Some(250),
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-account-change"])).unwrap_err(),
            CliError::MissingValue("--max-account-change")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-account-change", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
    }

    #[test]
    fn parse_sum_diff_reads_flow_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-outflow",
                "80",
                "old.csv",
                "--max-inflow",
                "120",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: Some(120),
                max_outflow: Some(80),
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-inflow"])).unwrap_err(),
            CliError::MissingValue("--max-inflow")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-inflow", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-outflow"])).unwrap_err(),
            CliError::MissingValue("--max-outflow")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-outflow", "x"])).unwrap_err(),
            CliError::InvalidSum(String::from("x"))
        );
    }

    #[test]
    fn parse_sum_diff_reads_churn_amount_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-removed-amount",
                "80",
                "old.csv",
                "--max-added-amount",
                "120",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: Some(120),
                max_removed_amount: Some(80),
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-added-amount"])).unwrap_err(),
            CliError::MissingValue("--max-added-amount")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-added-amount", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-removed-amount"])).unwrap_err(),
            CliError::MissingValue("--max-removed-amount")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-removed-amount", "x"])).unwrap_err(),
            CliError::InvalidSum(String::from("x"))
        );
        // `--max-added` is a count; `--max-added-amount` is a u128 total.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-added",
                "4",
                "--max-added-amount",
                "900",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: Some(4),
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: Some(900),
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_per_account_churn_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-removed-account",
                "80",
                "old.csv",
                "--max-added-account",
                "120",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: Some(120),
                max_removed_account: Some(80),
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-added-account"])).unwrap_err(),
            CliError::MissingValue("--max-added-account")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-added-account", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-removed-account"])).unwrap_err(),
            CliError::MissingValue("--max-removed-account")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-removed-account", "x"])).unwrap_err(),
            CliError::InvalidSum(String::from("x"))
        );
        // `--max-added-amount` is a total; `--max-added-account` is one leaf.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-added-amount",
                "900",
                "--max-added-account",
                "40",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: Some(900),
                max_removed_amount: None,
                max_added_account: Some(40),
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_directional_account_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-decrease",
                "80",
                "old.csv",
                "--max-increase",
                "120",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: Some(120),
                max_decrease: Some(80),
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-increase"])).unwrap_err(),
            CliError::MissingValue("--max-increase")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-increase", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-decrease"])).unwrap_err(),
            CliError::MissingValue("--max-decrease")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-decrease", "x"])).unwrap_err(),
            CliError::InvalidSum(String::from("x"))
        );
        // `--max-inflow` is a total; `--max-increase` is one account.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-inflow",
                "900",
                "--max-increase",
                "40",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: Some(900),
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: Some(40),
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_direction_count_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-decreased",
                "2",
                "old.csv",
                "--max-increased",
                "4",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: Some(4),
                max_decreased: Some(2),
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-increased"])).unwrap_err(),
            CliError::MissingValue("--max-increased")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-increased", "-1"])).unwrap_err(),
            CliError::InvalidCount(_)
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-decreased"])).unwrap_err(),
            CliError::MissingValue("--max-decreased")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-decreased", "lots"])).unwrap_err(),
            CliError::InvalidCount(_)
        ));
        // `--max-increase` is one account's amount; `--max-increased` is a count.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-increase",
                "40",
                "--max-increased",
                "4",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: Some(40),
                max_decrease: None,
                max_increased: Some(4),
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_the_changed_count_limit_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-changed",
                "3",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: Some(3),
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-changed"])).unwrap_err(),
            CliError::MissingValue("--max-changed")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-changed", "-1"])).unwrap_err(),
            CliError::InvalidCount(_)
        ));
        // `--max-account-change` is one account's amount; `--max-changed` is a count.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-account-change",
                "40",
                "--max-changed",
                "3",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: Some(40),
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: Some(3),
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_the_turnover_limit_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-turnover",
                "80",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: Some(80),
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-turnover"])).unwrap_err(),
            CliError::MissingValue("--max-turnover")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-turnover", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        // `--max-inflow` / `--max-outflow` are one direction; `--max-turnover` is both.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-inflow",
                "50",
                "--max-outflow",
                "50",
                "--max-turnover",
                "80",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: Some(50),
                max_outflow: Some(50),
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: Some(80),
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_the_churn_limit_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-churn",
                "80",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: Some(80),
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-churn"])).unwrap_err(),
            CliError::MissingValue("--max-churn")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-churn", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        // `--max-added-amount` / `--max-removed-amount` are one side; `--max-churn` is both.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-added-amount",
                "50",
                "--max-removed-amount",
                "40",
                "--max-churn",
                "80",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: Some(50),
                max_removed_amount: Some(40),
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: Some(80),
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_reads_the_volume_limit_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-volume",
                "150",
                "old.csv",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: Some(150),
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-volume"])).unwrap_err(),
            CliError::MissingValue("--max-volume")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-volume", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
        // `--max-turnover` / `--max-churn` are one bucket; `--max-volume` is both.
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "old.csv",
                "new.csv",
                "--max-turnover",
                "100",
                "--max-churn",
                "100",
                "--max-volume",
                "150",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: None,
                max_net_increase: None,
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: Some(100),
                max_churn: Some(100),
                max_volume: Some(150),
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_rejects_bad_limit_values() {
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-removed"])).unwrap_err(),
            CliError::MissingValue("--max-removed")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-removed", "-1"])).unwrap_err(),
            CliError::InvalidCount(_)
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-net-decrease"])).unwrap_err(),
            CliError::MissingValue("--max-net-decrease")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-net-decrease", "x"])).unwrap_err(),
            CliError::InvalidSum(String::from("x"))
        );
    }

    #[test]
    fn parse_sum_diff_reads_growth_limits_in_any_position() {
        assert_eq!(
            parse_args(args(&[
                "sum-diff",
                "--max-net-increase",
                "900",
                "old.csv",
                "--max-added",
                "4",
                "new.csv",
            ]))
            .unwrap(),
            Command::SumDiff {
                before: String::from("old.csv"),
                after: String::from("new.csv"),
                max_removed: None,
                max_net_decrease: None,
                max_added: Some(4),
                max_net_increase: Some(900),
                max_account_change: None,
                max_inflow: None,
                max_outflow: None,
                max_added_amount: None,
                max_removed_amount: None,
                max_added_account: None,
                max_removed_account: None,
                max_increase: None,
                max_decrease: None,
                max_increased: None,
                max_decreased: None,
                max_changed: None,
                max_turnover: None,
                max_churn: None,
                max_volume: None,
                summary: false,
                directions: false,
                flows: false,
                churn: false,
                largest_churn: false,
                largest_flows: false,
            }
        );
    }

    #[test]
    fn parse_sum_diff_rejects_bad_growth_limit_values() {
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-added"])).unwrap_err(),
            CliError::MissingValue("--max-added")
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-added", "lots"])).unwrap_err(),
            CliError::InvalidCount(_)
        ));
        assert!(matches!(
            parse_args(args(&["sum-diff", "a", "b", "--max-net-increase"])).unwrap_err(),
            CliError::MissingValue("--max-net-increase")
        ));
        assert_eq!(
            parse_args(args(&["sum-diff", "a", "b", "--max-net-increase", "-5"])).unwrap_err(),
            CliError::InvalidSum(String::from("-5"))
        );
    }

    #[test]
    fn sum_diff_limit_errors_exit_one() {
        let err = CliError::SumDiffLimits(String::from("kind=sum-diff\nlimit_exceeded=x\n"));
        assert_eq!(err.exit_code(), 1);
        assert_eq!(err.to_string(), "kind=sum-diff\nlimit_exceeded=x");
    }

    #[test]
    fn parse_sum_build_path_forms() {
        let expected = Command::SumBuild {
            path: String::from("balances.csv"),
        };
        assert_eq!(
            parse_args(args(&["sum-build", "balances.csv"])).unwrap(),
            expected
        );
        assert_eq!(
            parse_args(args(&["sum-build", "--file", "balances.csv"])).unwrap(),
            expected
        );
        assert_eq!(
            parse_args(args(&["sum-build", "--file=balances.csv"])).unwrap(),
            expected
        );
        assert!(matches!(
            parse_args(args(&["sum-build"])).unwrap_err(),
            CliError::MissingValue("<csv-file>")
        ));
        assert!(matches!(
            parse_args(args(&["sum-build", "a.csv", "b.csv"])).unwrap_err(),
            CliError::Usage(_)
        ));
    }

    #[test]
    fn sum_build_reads_csv_or_explains_the_feature() {
        #[cfg(not(feature = "merkle_sum"))]
        {
            let err = run_from_args(args(&["sum-build", "missing.csv"])).unwrap_err();
            assert!(matches!(err, CliError::Usage(_)));
            assert!(err.to_string().contains("merkle_sum"));
            assert_eq!(err.exit_code(), 2);
        }
        #[cfg(feature = "merkle_sum")]
        {
            use crate::hashing::to_hex32;
            use crate::sum::{MerkleSumTree, SumLeaf};

            let dir = std::env::temp_dir();
            let path = dir.join("zk-merkle-sum-build.csv");
            let id_a = to_hex32(&[1u8; 32]);
            let id_b = to_hex32(&[2u8; 32]);
            std::fs::write(&path, format!("account_id,amount\n{id_a},40\n{id_b},2\n"))
                .expect("write csv");
            let out = run_from_args(args(&["sum-build", path.to_str().unwrap()])).unwrap();
            let tree = MerkleSumTree::from_leaves([
                SumLeaf::new([1u8; 32], 40),
                SumLeaf::new([2u8; 32], 2),
            ])
            .unwrap();
            let (hash, total) = tree.root().unwrap();
            let commitment = tree.commitment().unwrap();
            assert_eq!(
                out,
                format!(
                    "root={}\nsum={total}\ncount=2\ncommitment={commitment}\n",
                    to_hex32(&hash)
                )
            );
            assert_eq!(total, 42);
            let _ = std::fs::remove_file(&path);
        }
    }

    #[test]
    fn parse_sum_prove_and_verify_flags() {
        let id = to_hex32(&[7u8; 32]);
        let root = to_hex32(&[8u8; 32]);
        assert_eq!(
            parse_args(args(&["sum-prove", "b.csv", "--account", &id])).unwrap(),
            Command::SumProve {
                path: String::from("b.csv"),
                account: [7u8; 32],
            }
        );
        assert_eq!(
            parse_args(args(&["sum-prove", &format!("--account={id}"), "b.csv"])).unwrap(),
            Command::SumProve {
                path: String::from("b.csv"),
                account: [7u8; 32],
            }
        );
        assert_eq!(
            parse_args(args(&["sum-verify", "p.txt", "--root", &root, "--sum=50"])).unwrap(),
            Command::SumVerify {
                path: String::from("p.txt"),
                against: SumAgainst::Root {
                    hash: [8u8; 32],
                    sum: 50,
                    count: None,
                },
            }
        );
        assert_eq!(
            parse_args(args(&[
                "sum-verify",
                "p.txt",
                "--root",
                &root,
                "--sum=50",
                "--count",
                "3"
            ]))
            .unwrap(),
            Command::SumVerify {
                path: String::from("p.txt"),
                against: SumAgainst::Root {
                    hash: [8u8; 32],
                    sum: 50,
                    count: Some(3),
                },
            }
        );
        let wrap = format!("3:{root}");
        assert_eq!(
            parse_args(args(&["sum-verify", "p.txt", "--commitment", &wrap])).unwrap(),
            Command::SumVerify {
                path: String::from("p.txt"),
                against: SumAgainst::Commitment {
                    digest: [8u8; 32],
                    leaf_count: 3,
                },
            }
        );
        assert_eq!(
            parse_args(args(&[
                "sum-verify",
                "p.txt",
                &format!("--commitment={wrap}")
            ]))
            .unwrap(),
            Command::SumVerify {
                path: String::from("p.txt"),
                against: SumAgainst::Commitment {
                    digest: [8u8; 32],
                    leaf_count: 3,
                },
            }
        );
        let both = parse_args(args(&[
            "sum-verify",
            "p.txt",
            "--root",
            &root,
            "--sum",
            "50",
            "--commitment",
            &wrap,
        ]))
        .unwrap_err();
        assert!(matches!(both, CliError::Usage(_)));
        assert!(both.to_string().contains("--commitment"));
        assert_eq!(
            parse_args(args(&["sum-verify", "p.txt"])).unwrap_err(),
            CliError::MissingValue("--commitment")
        );
        let err = parse_args(args(&[
            "sum-verify",
            "p.txt",
            "--root",
            &root,
            "--sum=50",
            "--count",
            "nope",
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::InvalidCount(String::from("nope")));
        assert_eq!(err.exit_code(), 2);
        assert_eq!(
            parse_args(args(&["sum-prove", "b.csv"])).unwrap_err(),
            CliError::MissingValue("--account")
        );
        assert_eq!(
            parse_args(args(&["sum-verify", "p.txt", "--root", &root])).unwrap_err(),
            CliError::MissingValue("--sum")
        );
        let err = parse_args(args(&[
            "sum-verify",
            "p.txt",
            "--root",
            &root,
            "--sum",
            "-1",
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::InvalidSum(String::from("-1")));
        assert_eq!(err.exit_code(), 2);
        assert!(matches!(
            parse_args(args(&["sum-prove", "b.csv", "--account", "abcd"])).unwrap_err(),
            CliError::Hex(_)
        ));
        assert!(matches!(
            parse_args(args(&["sum-prove", "a.csv", "b.csv"])).unwrap_err(),
            CliError::Usage(_)
        ));
        assert!(matches!(
            parse_args(args(&["sum-verify", "p.txt", "--bogus"])).unwrap_err(),
            CliError::UnknownFlag(_)
        ));
        assert_eq!(
            parse_args(args(&["sum-verify", "--help"])).unwrap(),
            Command::Help
        );
        let id_b = to_hex32(&[8u8; 32]);
        assert_eq!(
            parse_args(args(&[
                "sum-prove-many",
                "b.csv",
                "--account",
                &id,
                "--account",
                &id_b
            ]))
            .unwrap(),
            Command::SumProveMany {
                path: String::from("b.csv"),
                accounts: vec![[7u8; 32], [8u8; 32]],
            }
        );
        assert_eq!(
            parse_args(args(&[
                "sum-prove-many",
                &format!("--account={id}"),
                "b.csv",
                &format!("--account={id_b}"),
            ]))
            .unwrap(),
            Command::SumProveMany {
                path: String::from("b.csv"),
                accounts: vec![[7u8; 32], [8u8; 32]],
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-prove-many", "b.csv"])).unwrap_err(),
            CliError::MissingValue("--account")
        ));
        assert_eq!(
            parse_args(args(&[
                "sum-verify-many",
                "p.txt",
                "--root",
                &root,
                "--sum",
                "50",
                "--count",
                "3"
            ]))
            .unwrap(),
            Command::SumVerifyMany {
                path: String::from("p.txt"),
                against: SumAgainst::Root {
                    hash: [8u8; 32],
                    sum: 50,
                    count: Some(3),
                },
            }
        );
        assert_eq!(
            parse_args(args(&["sum-absent", "b.csv", "--account", &id])).unwrap(),
            Command::SumAbsent {
                path: String::from("b.csv"),
                account: [7u8; 32],
            }
        );
        assert_eq!(
            parse_args(args(&[
                "sum-verify-absent",
                "p.txt",
                "--root",
                &root,
                "--sum",
                "50"
            ]))
            .unwrap(),
            Command::SumVerifyAbsent {
                path: String::from("p.txt"),
                against: SumAgainst::Root {
                    hash: [8u8; 32],
                    sum: 50,
                    count: None,
                },
            }
        );
        assert_eq!(
            parse_args(args(&[
                "sum-absent-many",
                "b.csv",
                "--account",
                &id,
                "--account",
                &id_b
            ]))
            .unwrap(),
            Command::SumAbsentMany {
                path: String::from("b.csv"),
                accounts: vec![[7u8; 32], [8u8; 32]],
            }
        );
        assert_eq!(
            parse_args(args(&[
                "sum-absent-many",
                &format!("--account={id}"),
                "b.csv",
                &format!("--account={id_b}"),
            ]))
            .unwrap(),
            Command::SumAbsentMany {
                path: String::from("b.csv"),
                accounts: vec![[7u8; 32], [8u8; 32]],
            }
        );
        assert!(matches!(
            parse_args(args(&["sum-absent-many", "b.csv"])).unwrap_err(),
            CliError::MissingValue("--account")
        ));
        assert_eq!(
            parse_args(args(&[
                "sum-verify-absent-many",
                "p.txt",
                "--root",
                &root,
                "--sum",
                "50",
                "--count",
                "3"
            ]))
            .unwrap(),
            Command::SumVerifyAbsentMany {
                path: String::from("p.txt"),
                against: SumAgainst::Root {
                    hash: [8u8; 32],
                    sum: 50,
                    count: Some(3),
                },
            }
        );
    }

    #[cfg(feature = "merkle_sum")]
    #[test]
    fn sum_prove_then_verify_round_trips_through_files() {
        let dir = std::env::temp_dir();
        let csv = dir.join("zk-merkle-unit-sum-prove.csv");
        let proof_path = dir.join("zk-merkle-unit-sum-prove.txt");
        let (a, b, c) = (
            to_hex32(&[1u8; 32]),
            to_hex32(&[2u8; 32]),
            to_hex32(&[3u8; 32]),
        );
        std::fs::write(&csv, format!("account_id,amount\n{a},40\n{b},2\n{c},8\n")).unwrap();

        let built = run_from_args(args(&["sum-build", csv.to_str().unwrap()])).unwrap();
        let root = built
            .lines()
            .next()
            .unwrap()
            .trim_start_matches("root=")
            .to_string();
        let proof =
            run_from_args(args(&["sum-prove", csv.to_str().unwrap(), "--account", &b])).unwrap();
        assert!(proof.starts_with(&format!("account={b}\namount=2\nindex=1\nleaf_count=3\n")));
        std::fs::write(&proof_path, &proof).unwrap();

        let p = proof_path.to_str().unwrap();
        let ok = run_from_args(args(&["sum-verify", p, "--root", &root, "--sum", "50"])).unwrap();
        assert_eq!(
            ok,
            format!("ok (path only, leaf count not bound)\naccount={b}\namount=2\n")
        );
        let wrap = built
            .lines()
            .find(|line| line.starts_with("commitment="))
            .unwrap()
            .trim_start_matches("commitment=");
        let via_wrap = run_from_args(args(&["sum-verify", p, "--commitment", wrap])).unwrap();
        assert_eq!(via_wrap, format!("ok\naccount={b}\namount=2\n"));

        // A lower published total is caught even though the hash matches.
        let err =
            run_from_args(args(&["sum-verify", p, "--root", &root, "--sum", "49"])).unwrap_err();
        assert!(matches!(
            err,
            CliError::SumProof(crate::sum::SumProofError::SumMismatch { .. })
        ));
        assert_eq!(err.exit_code(), 1);

        let missing = to_hex32(&[9u8; 32]);
        let err = run_from_args(args(&[
            "sum-prove",
            csv.to_str().unwrap(),
            "--account",
            &missing,
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::AccountNotFound(missing));

        let ok_count = run_from_args(args(&[
            "sum-verify",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "3",
        ]))
        .unwrap();
        assert_eq!(ok_count, format!("ok\naccount={b}\namount=2\n"));
        let err = run_from_args(args(&[
            "sum-verify",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "4",
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            CliError::SumProof(crate::sum::SumProofError::CountMismatch {
                claimed: 3,
                expected: 4
            })
        ));

        let _ = std::fs::remove_file(&csv);
        let _ = std::fs::remove_file(&proof_path);
    }

    #[cfg(feature = "merkle_sum")]
    #[test]
    fn sum_absent_then_verify_absent_round_trips_through_files() {
        let dir = std::env::temp_dir();
        let csv = dir.join("zk-merkle-unit-sum-absent.csv");
        let proof_path = dir.join("zk-merkle-unit-sum-absent.txt");
        let (a, b, c) = (
            to_hex32(&[1u8; 32]),
            to_hex32(&[2u8; 32]),
            to_hex32(&[3u8; 32]),
        );
        std::fs::write(&csv, format!("account_id,amount\n{a},40\n{b},2\n{c},8\n")).unwrap();
        let missing = to_hex32(&[4u8; 32]);

        let built = run_from_args(args(&["sum-build", csv.to_str().unwrap()])).unwrap();
        let root = built
            .lines()
            .next()
            .unwrap()
            .trim_start_matches("root=")
            .to_string();
        let proof = run_from_args(args(&[
            "sum-absent",
            csv.to_str().unwrap(),
            "--account",
            &missing,
        ]))
        .unwrap();
        assert!(proof.starts_with(&format!("kind=absent\naccount={missing}\n")));
        std::fs::write(&proof_path, &proof).unwrap();

        let p = proof_path.to_str().unwrap();
        let ok = run_from_args(args(&[
            "sum-verify-absent",
            p,
            "--root",
            &root,
            "--sum",
            "50",
        ]))
        .unwrap();
        assert_eq!(
            ok,
            format!("ok (path only, leaf count not bound)\naccount={missing}\nabsent\n")
        );

        let err = run_from_args(args(&[
            "sum-absent",
            csv.to_str().unwrap(),
            "--account",
            &b,
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::AccountPresent(b));

        let ok_count = run_from_args(args(&[
            "sum-verify-absent",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "3",
        ]))
        .unwrap();
        assert_eq!(ok_count, format!("ok\naccount={missing}\nabsent\n"));
        let err = run_from_args(args(&[
            "sum-verify-absent",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "4",
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            CliError::Absence(crate::sum::AbsenceError::Inclusion(
                crate::sum::SumProofError::CountMismatch {
                    claimed: 3,
                    expected: 4
                }
            ))
        ));

        let _ = std::fs::remove_file(&csv);
        let _ = std::fs::remove_file(&proof_path);
    }

    #[cfg(feature = "merkle_sum")]
    #[test]
    fn sum_prove_many_then_verify_many_round_trips_through_files() {
        let dir = std::env::temp_dir();
        let csv = dir.join("zk-merkle-unit-sum-prove-many.csv");
        let proof_path = dir.join("zk-merkle-unit-sum-prove-many.txt");
        let (a, b, c) = (
            to_hex32(&[1u8; 32]),
            to_hex32(&[2u8; 32]),
            to_hex32(&[3u8; 32]),
        );
        std::fs::write(&csv, format!("account_id,amount\n{a},40\n{b},2\n{c},8\n")).unwrap();

        let built = run_from_args(args(&["sum-build", csv.to_str().unwrap()])).unwrap();
        let root = built
            .lines()
            .next()
            .unwrap()
            .trim_start_matches("root=")
            .to_string();
        let proof = run_from_args(args(&[
            "sum-prove-many",
            csv.to_str().unwrap(),
            "--account",
            &c,
            "--account",
            &a,
        ]))
        .unwrap();
        assert!(proof.starts_with("kind=multi\ncount=2\n"));
        assert!(proof.contains(&format!("0.account={c}\n0.amount=8\n0.index=2\n")));
        assert!(proof.contains(&format!("1.account={a}\n1.amount=40\n1.index=0\n")));
        std::fs::write(&proof_path, &proof).unwrap();

        let p = proof_path.to_str().unwrap();
        let ok = run_from_args(args(&[
            "sum-verify-many",
            p,
            "--root",
            &root,
            "--sum",
            "50",
        ]))
        .unwrap();
        assert_eq!(
            ok,
            format!(
                "ok (path only, leaf count not bound)\ncount=2\naccount={c}\namount=8\naccount={a}\namount=40\n"
            )
        );

        let ok_count = run_from_args(args(&[
            "sum-verify-many",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "3",
        ]))
        .unwrap();
        assert_eq!(
            ok_count,
            format!("ok\ncount=2\naccount={c}\namount=8\naccount={a}\namount=40\n")
        );
        let err = run_from_args(args(&[
            "sum-verify-many",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "4",
        ]))
        .unwrap_err();
        assert!(matches!(
            err,
            CliError::SumProof(crate::sum::SumProofError::CountMismatch {
                claimed: 3,
                expected: 4
            })
        ));

        let missing = to_hex32(&[9u8; 32]);
        let err = run_from_args(args(&[
            "sum-prove-many",
            csv.to_str().unwrap(),
            "--account",
            &b,
            "--account",
            &missing,
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::AccountNotFound(missing));

        let _ = std::fs::remove_file(&csv);
        let _ = std::fs::remove_file(&proof_path);
    }

    #[test]
    fn sum_absent_compact_parsers_collect_accounts_and_flags() {
        let a = to_hex32(&[4u8; 32]);
        let b = to_hex32(&[9u8; 32]);
        assert_eq!(
            parse_args(args(&[
                "sum-absent-compact",
                "b.csv",
                "--account",
                &a,
                &format!("--account={b}"),
            ]))
            .unwrap(),
            Command::SumAbsentCompact {
                path: String::from("b.csv"),
                accounts: vec![[4u8; 32], [9u8; 32]],
            }
        );
        assert_eq!(
            parse_args(args(&["sum-absent-compact", "b.csv"])).unwrap_err(),
            CliError::MissingValue("--account")
        );
        assert_eq!(
            parse_args(args(&[
                "sum-verify-absent-compact",
                "p.txt",
                "--root",
                &a,
                "--sum",
                "50",
                "--count",
                "3",
            ]))
            .unwrap(),
            Command::SumVerifyAbsentCompact {
                path: String::from("p.txt"),
                against: SumAgainst::Root {
                    hash: [4u8; 32],
                    sum: 50,
                    count: Some(3),
                },
            }
        );
        assert_eq!(
            parse_args(args(&["sum-verify-absent-compact", "p.txt", "--sum", "5"])).unwrap_err(),
            CliError::MissingValue("--root")
        );
    }

    #[cfg(feature = "merkle_sum")]
    #[test]
    fn sum_absent_many_then_verify_absent_many_round_trips_through_files() {
        let dir = std::env::temp_dir();
        let csv = dir.join("zk-merkle-unit-sum-absent-many.csv");
        let proof_path = dir.join("zk-merkle-unit-sum-absent-many.txt");
        let (a, b, c) = (
            to_hex32(&[1u8; 32]),
            to_hex32(&[2u8; 32]),
            to_hex32(&[3u8; 32]),
        );
        std::fs::write(&csv, format!("account_id,amount\n{a},40\n{b},2\n{c},8\n")).unwrap();
        let below = to_hex32(&[0u8; 32]);
        let mid = to_hex32(&[4u8; 32]);

        let built = run_from_args(args(&["sum-build", csv.to_str().unwrap()])).unwrap();
        let root = built
            .lines()
            .next()
            .unwrap()
            .trim_start_matches("root=")
            .to_string();
        let proof = run_from_args(args(&[
            "sum-absent-many",
            csv.to_str().unwrap(),
            "--account",
            &mid,
            "--account",
            &below,
        ]))
        .unwrap();
        assert!(proof.starts_with("kind=absent-multi\ncount=2\n"));
        assert!(proof.contains(&format!("0.account={mid}\n")));
        assert!(proof.contains(&format!("1.account={below}\n")));
        std::fs::write(&proof_path, &proof).unwrap();

        let p = proof_path.to_str().unwrap();
        let ok = run_from_args(args(&[
            "sum-verify-absent-many",
            p,
            "--root",
            &root,
            "--sum",
            "50",
        ]))
        .unwrap();
        assert_eq!(
            ok,
            format!(
                "ok (path only, leaf count not bound)\ncount=2\naccount={mid}\nabsent\naccount={below}\nabsent\n"
            )
        );

        let ok_count = run_from_args(args(&[
            "sum-verify-absent-many",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "3",
        ]))
        .unwrap();
        assert_eq!(
            ok_count,
            format!("ok\ncount=2\naccount={mid}\nabsent\naccount={below}\nabsent\n")
        );
        let err = run_from_args(args(&[
            "sum-verify-absent-many",
            p,
            "--root",
            &root,
            "--sum",
            "50",
            "--count",
            "4",
        ]))
        .unwrap_err();
        assert!(matches!(err, CliError::Absence(_)));

        let err = run_from_args(args(&[
            "sum-absent-many",
            csv.to_str().unwrap(),
            "--account",
            &mid,
            "--account",
            &b,
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::AccountPresent(b));

        let _ = std::fs::remove_file(&csv);
        let _ = std::fs::remove_file(&proof_path);
    }

    #[cfg(not(feature = "merkle_sum"))]
    #[test]
    fn sum_prove_and_verify_explain_the_feature() {
        let id = to_hex32(&[1u8; 32]);
        let err = run_from_args(args(&["sum-prove", "x.csv", "--account", &id])).unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err =
            run_from_args(args(&["sum-verify", "p.txt", "--root", &id, "--sum", "1"])).unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err = run_from_args(args(&["sum-absent", "x.csv", "--account", &id])).unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err = run_from_args(args(&[
            "sum-verify-absent",
            "p.txt",
            "--root",
            &id,
            "--sum",
            "1",
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err = run_from_args(args(&["sum-prove-many", "x.csv", "--account", &id])).unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err = run_from_args(args(&[
            "sum-verify-many",
            "p.txt",
            "--root",
            &id,
            "--sum",
            "1",
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err = run_from_args(args(&["sum-absent-many", "x.csv", "--account", &id])).unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
        let err = run_from_args(args(&[
            "sum-verify-absent-many",
            "p.txt",
            "--root",
            &id,
            "--sum",
            "1",
        ]))
        .unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
    }

    #[test]
    fn parse_solvency_flags() {
        let root = to_hex32(&[7u8; 32]);
        assert_eq!(
            parse_args(args(&["solvency", "l.csv", "--root", &root, "--sum=50"])).unwrap(),
            Command::Solvency {
                path: String::from("l.csv"),
                root: [7u8; 32],
                sum: 50,
                reserves: None,
            }
        );
        assert_eq!(
            parse_args(args(&[
                "solvency",
                "--reserves",
                "60",
                "l.csv",
                &format!("--root={root}"),
                "--sum",
                "50",
            ]))
            .unwrap(),
            Command::Solvency {
                path: String::from("l.csv"),
                root: [7u8; 32],
                sum: 50,
                reserves: Some(60),
            }
        );
        assert!(matches!(
            parse_args(args(&["solvency", "l.csv", "--root", &root])).unwrap_err(),
            CliError::MissingValue("--sum")
        ));
        let err = parse_args(args(&[
            "solvency",
            "l.csv",
            "--root",
            &root,
            "--sum",
            "5",
            "--reserves",
            "-1",
        ]))
        .unwrap_err();
        assert_eq!(err, CliError::InvalidSum(String::from("-1")));
        assert_eq!(err.exit_code(), 2);
    }

    #[cfg(feature = "merkle_sum")]
    #[test]
    fn solvency_reports_ok_and_mismatch() {
        use crate::sum::{MerkleSumTree, SumLeaf};

        let csv = std::env::temp_dir().join("zk-merkle-cli-unit-solvency.csv");
        let a = to_hex32(&[1u8; 32]);
        let b = to_hex32(&[2u8; 32]);
        std::fs::write(&csv, format!("{a},70\n{b},30\n")).unwrap();
        let tree =
            MerkleSumTree::from_leaves([SumLeaf::new([1; 32], 70), SumLeaf::new([2; 32], 30)])
                .unwrap();
        let root = to_hex32(&tree.root().unwrap().0);
        let path = csv.to_str().unwrap();

        let out =
            run_from_args(args(&["solvency", path, "--root", &root, "--sum", "100"])).unwrap();
        assert!(out.starts_with("status=ok\naccounts=2\n"), "{out}");
        assert!(out.contains("total=match\nroot=match\n"));
        assert!(out.contains("sorted=yes\n"), "{out}");

        let err = run_from_args(args(&[
            "solvency",
            path,
            "--root",
            &root,
            "--sum",
            "100",
            "--reserves",
            "99",
        ]))
        .unwrap_err();
        assert_eq!(err.exit_code(), 1);
        let text = err.to_string();
        assert!(text.starts_with("status=mismatch"));
        assert!(text.ends_with("reserves=99\nreserve_shortfall=1"));

        let err =
            run_from_args(args(&["solvency", path, "--root", &root, "--sum", "90"])).unwrap_err();
        assert!(err.to_string().contains("total=understated by 10"));
        let _ = std::fs::remove_file(&csv);
    }

    #[cfg(not(feature = "merkle_sum"))]
    #[test]
    fn solvency_explains_the_feature() {
        let id = to_hex32(&[1u8; 32]);
        let err =
            run_from_args(args(&["solvency", "l.csv", "--root", &id, "--sum", "1"])).unwrap_err();
        assert!(err.to_string().contains("merkle_sum"));
    }
}
