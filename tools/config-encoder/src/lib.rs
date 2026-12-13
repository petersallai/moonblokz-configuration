//! Encoder for MoonBlokz chain-configuration content.
//!
//! Produces the configuration content handed to `initiateGenesis(...)`: it takes
//! a description of parameter overrides, resolves each name to its registry
//! identifier, frames the override set, and appends node #0's content signature.
//!
//! It then applies the framing checks and the acceptance checks of the runtime —
//! by calling the runtime's own `accept_content`, not by restating it — so that a
//! configuration this tool accepts is one the network accepts.
//!
//! Bytecode entries are assembled by calling `vm-asm` as a library. The
//! dependency direction matches the crate layering: configuration knows about
//! bytecode, the VM knows nothing about configuration.
//!
//! # Input format
//!
//! One `name = value` assignment per line. `#` begins a comment. A value is
//!
//! - an integer, decimal or `0x`-prefixed hexadecimal, encoded little-endian at
//!   the parameter's declared width;
//! - a byte list — `[255, 243, 65, 82, 143]` — for an array-typed parameter,
//!   carried verbatim;
//! - an assembly program in braces, where a parameter may be referenced as
//!   `@name`:
//!
//! ```text
//! # half the inter-block interval, read rather than restated
//! grace_period_window_ms = {
//!     GETCONFIG @inter_block_interval_ms, 0
//!     PUSH 2
//!     DIV
//!     RET
//! }
//! ```

use std::fmt;

use moonblokz_chain_types::ChainConfigPayloadBuilder;
use moonblokz_configuration::{
    BuildLimits, ChainConfigError, accept_content, chain_info_arity, limits_are_expressible,
    parameter, parameter_spec,
};
use moonblokz_crypto::{Crypto, CryptoTrait, PRIVATE_KEY_SIZE};
use moonblokz_vm_asm::assemble;

/// The build this tool encodes for.
///
/// Five of the acceptance checks measure declared values against a capacity of
/// the *node's* build rather than against anything universal (the per-block UTXO
/// spent-bit width, the active-chain window, the block buffer, the node capacity, and the block storage that the window
/// and the verification horizon must fit), so "whatever this tool accepts,
/// the network accepts" is a statement about a particular build. These are the
/// reference firmware's values, which is what a founder encoding for the standard
/// build wants; content encoded here is accepted by any node whose capacities are
/// at least these. A node built smaller will refuse it — correctly, and with the
/// identifier in the error — which is the same answer it would give to any chain
/// it cannot honour.
const REFERENCE_BUILD_LIMITS: BuildLimits = BuildLimits {
    utxo_unspent_bits: 32,
    snake_chain_length_max: 500,
    max_blocks: 600,
    block_size_max: 2015,
    node_count_max: 1000,
    // The scheme this encoder was built for: it founds chains of that scheme only.
    signature_scheme: moonblokz_crypto::SIGNATURE_SCHEME,
};

const _: () = assert!(limits_are_expressible(REFERENCE_BUILD_LIMITS));

/// Parameter names, as they appear in this tool's input and as `@name` inside a
/// program.
///
/// The names live here rather than in the registry: they are a host-side
/// convenience, and a name table in the library would be flash the firmware pays
/// for a facility only this tool uses. [`names_match_the_registry`] pins the two
/// together so they cannot drift.
///
/// [`names_match_the_registry`]: #
pub const NAMES: [(&str, u8); 33] = [
    (
        "inter_block_interval_ms",
        parameter::INTER_BLOCK_INTERVAL_MS,
    ),
    ("grace_period_window_ms", parameter::GRACE_PERIOD_WINDOW_MS),
    ("block_size_limit", parameter::BLOCK_SIZE_LIMIT),
    ("max_block_utxo_output", parameter::MAX_BLOCK_UTXO_OUTPUT),
    ("mining_reward", parameter::MINING_REWARD),
    ("vote_scale", parameter::VOTE_SCALE),
    ("vote_interest", parameter::VOTE_INTEREST),
    (
        "parent_recovery_per_head_retry_interval_ms",
        parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS,
    ),
    (
        "parent_recovery_min_emit_interval_ms",
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
    ),
    ("required_support", parameter::REQUIRED_SUPPORT),
    (
        "echo_request_minimal_interval",
        parameter::ECHO_REQUEST_MINIMAL_INTERVAL,
    ),
    (
        "echo_messages_target_interval",
        parameter::ECHO_MESSAGES_TARGET_INTERVAL,
    ),
    ("echo_gathering_timeout", parameter::ECHO_GATHERING_TIMEOUT),
    (
        "delay_between_tx_packets",
        parameter::DELAY_BETWEEN_TX_PACKETS,
    ),
    (
        "delay_between_tx_messages",
        parameter::DELAY_BETWEEN_TX_MESSAGES,
    ),
    ("relay_position_delay", parameter::RELAY_POSITION_DELAY),
    ("scoring_matrix", parameter::SCORING_MATRIX),
    (
        "retry_interval_for_missing_packets",
        parameter::RETRY_INTERVAL_FOR_MISSING_PACKETS,
    ),
    (
        "tx_maximum_random_delay",
        parameter::TX_MAXIMUM_RANDOM_DELAY,
    ),
    (
        "block_fill_threshold_percent",
        parameter::BLOCK_FILL_THRESHOLD_PERCENT,
    ),
    ("active_chain_length", parameter::ACTIVE_CHAIN_LENGTH),
    (
        "mempool_replenishment_interval_ms",
        parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
    ),
    ("custodian_fee", parameter::CUSTODIAN_FEE),
    ("registration_price", parameter::REGISTRATION_PRICE),
    ("tx_fee_per_byte_min", parameter::TX_FEE_PER_BYTE_MIN),
    ("tx_fee_per_byte_max", parameter::TX_FEE_PER_BYTE_MAX),
    (
        "deviation_replay_insertion_delay_ms",
        parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS,
    ),
    ("replay_block_reward", parameter::REPLAY_BLOCK_REWARD),
    ("vm_fuel_limit", parameter::VM_FUEL_LIMIT),
    ("verification_horizon", parameter::VERIFICATION_HORIZON),
    ("grace_period_step_ms", parameter::GRACE_PERIOD_STEP_MS),
    ("max_node_count", parameter::MAX_NODE_COUNT),
    ("signature_scheme", parameter::SIGNATURE_SCHEME),
];

/// The registry identifier a name refers to.
pub fn identifier_of(name: &str) -> Option<u8> {
    NAMES
        .iter()
        .find(|(candidate, _)| *candidate == name)
        .map(|(_, id)| *id)
}

/// A diagnostic naming the input line that could not be encoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodeError {
    /// One-based line number, or zero for a whole-content diagnostic.
    pub line: usize,
    /// What went wrong.
    pub message: String,
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.line == 0 {
            write!(f, "{}", self.message)
        } else {
            write!(f, "line {}: {}", self.line, self.message)
        }
    }
}

impl std::error::Error for EncodeError {}

fn err(line: usize, message: impl Into<String>) -> EncodeError {
    EncodeError {
        line,
        message: message.into(),
    }
}

/// One parsed override, in input order — which is byte order, and therefore part
/// of what the signature covers.
struct Override {
    line: usize,
    id: u8,
    value: Value,
}

enum Value {
    Literal(Vec<u8>),
    Program(Vec<u8>),
}

/// Encodes `source` into a signed chain-config payload.
///
/// The returned bytes are a complete `payload_type = 3` payload: the content
/// region followed by node #0's content signature, ready to hand to
/// `BlockBuilder::set_chain_config_payload`.
pub fn encode(source: &str, private_key: [u8; PRIVATE_KEY_SIZE]) -> Result<Vec<u8>, EncodeError> {
    let overrides = parse(source)?;

    let mut builder = ChainConfigPayloadBuilder::new();
    for entry in &overrides {
        let framed = match &entry.value {
            Value::Literal(bytes) => builder.add_literal(entry.id, bytes),
            Value::Program(bytes) => builder.add_bytecode(entry.id, bytes),
        };
        // `BlockError` carries no `Debug`, and the framing refuses for exactly two
        // reasons at this point: a repeated parameter, or an override set that no
        // longer fits one payload.
        framed.ok().ok_or_else(|| {
            err(
                entry.line,
                "cannot frame this entry — the parameter is already set, or the override set no longer fits one chain-config payload",
            )
        })?;
    }
    // A chain names its signature scheme (ID 33, DEC-252), and this build can found
    // chains of its own scheme only. A Schnorr build relies on the default 0, so its
    // output is unchanged; a BLS build writes its scheme when the input omits it.
    let declares_scheme = overrides
        .iter()
        .any(|o| o.id == parameter::SIGNATURE_SCHEME);
    if moonblokz_crypto::SIGNATURE_SCHEME != 0 && !declares_scheme {
        builder
            .add_literal(
                parameter::SIGNATURE_SCHEME,
                &[moonblokz_crypto::SIGNATURE_SCHEME],
            )
            .ok()
            .ok_or_else(|| {
                err(
                    0,
                    "the signature scheme no longer fits one chain-config payload",
                )
            })?;
    }

    let crypto = Crypto::new(private_key)
        .ok()
        .ok_or_else(|| err(0, "the signing key was refused by the crypto backend"))?;
    let payload = builder.build_signed(&crypto).to_vec();

    // The runtime's own acceptance pass, not a restatement of it: whatever this
    // tool accepts, the reference build accepts (`REFERENCE_BUILD_LIMITS`).
    accept_content(&payload, REFERENCE_BUILD_LIMITS).map_err(|error| err(0, describe(&error)))?;

    Ok(payload)
}

/// A warning from [`founder_report`]: advice to a chain's founder that never
/// changes the encoder's verdict or its output (DEC-179).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FounderWarning {
    /// `vote_interest / vote_scale` is below 5 %: the anti-capture interest
    /// protects only networks above `N*`.
    InterestBelowFivePercent {
        /// The declared or default `vote_interest`.
        vote_interest: u64,
        /// The declared or default `vote_scale`.
        vote_scale: u64,
    },
    /// `vote_scale > 5100`: even `vote_interest = 255` leaves `N* > 100`.
    VoteScaleAbove5100 {
        /// The declared `vote_scale`.
        vote_scale: u64,
    },
    /// `vote_interest = 0`: no anti-capture interest and no DEC-178 liveness
    /// credit.
    InterestZero,
    /// The expected network size given with `--network-size` is below `N*`.
    NetworkBelowNStar {
        /// The expected network size.
        network_size: u64,
        /// `⌈5 · vote_scale / vote_interest⌉`.
        n_star: u64,
    },
    /// A parameter the report reads is a program, so it was not evaluated.
    NotEvaluated {
        /// The parameter's registry name.
        name: &'static str,
    },
}

impl fmt::Display for FounderWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InterestBelowFivePercent {
                vote_interest,
                vote_scale,
            } => write!(
                f,
                "vote_interest / vote_scale = {vote_interest} / {vote_scale} is below 5 %: \
                 the anti-capture interest protects only large networks"
            ),
            Self::VoteScaleAbove5100 { vote_scale } => write!(
                f,
                "vote_scale = {vote_scale} is above 5100: even vote_interest = 255 leaves N* above 100"
            ),
            Self::InterestZero => write!(
                f,
                "vote_interest = 0: no anti-capture interest and no liveness credit"
            ),
            Self::NetworkBelowNStar {
                network_size,
                n_star,
            } => write!(
                f,
                "the expected network size {network_size} is below N* = {n_star}: \
                 a minority coalition's private branch is not stopped by the interest"
            ),
            Self::NotEvaluated { name } => {
                write!(f, "{name} is a program and was not evaluated")
            }
        }
    }
}

/// What [`founder_report`] finds in a configuration description.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FounderReport {
    /// `N* = ⌈5 · vote_scale / vote_interest⌉`, the network size above which
    /// the anti-capture interest stops a minority coalition's natural-fork
    /// private branch; `None` when either value is a program or
    /// `vote_interest = 0`.
    pub n_star: Option<u64>,
    /// The warnings, in a fixed order.
    pub warnings: Vec<FounderWarning>,
}

/// DEC-179: the founder diagnostics for `source`, from its declared literals
/// (code-baked defaults for absent parameters). It never changes the verdict
/// of [`encode`], which a caller runs separately; `network_size` is the
/// founder's expected network size, when given.
pub fn founder_report(
    source: &str,
    network_size: Option<u64>,
) -> Result<FounderReport, EncodeError> {
    let overrides = parse(source)?;
    // `Some(Some(v))` a literal, `Some(None)` a program, `None` absent.
    let declared = |id: u8| {
        overrides
            .iter()
            .find(|o| o.id == id)
            .map(|o| match &o.value {
                Value::Literal(bytes) => {
                    let mut le = [0u8; 8];
                    le[..bytes.len()].copy_from_slice(bytes);
                    Some(u64::from_le_bytes(le))
                }
                Value::Program(_) => None,
            })
    };
    let value_of = |id: u8| match declared(id) {
        Some(value) => value,
        None => parameter_spec(id).map(|spec| spec.fallback),
    };
    let mut warnings = Vec::new();
    let scale = value_of(parameter::VOTE_SCALE);
    let interest = value_of(parameter::VOTE_INTEREST);
    if scale.is_none() {
        warnings.push(FounderWarning::NotEvaluated { name: "vote_scale" });
    }
    if interest.is_none() {
        warnings.push(FounderWarning::NotEvaluated {
            name: "vote_interest",
        });
    }
    // Each literal is judged on its own; only the ratio and `N*` need both.
    if let Some(vs) = scale
        && vs > 5100
    {
        warnings.push(FounderWarning::VoteScaleAbove5100 { vote_scale: vs });
    }
    if interest == Some(0) {
        warnings.push(FounderWarning::InterestZero);
    }
    let (Some(vs), Some(vi)) = (scale, interest) else {
        return Ok(FounderReport {
            n_star: None,
            warnings,
        });
    };
    if vi == 0 {
        return Ok(FounderReport {
            n_star: None,
            warnings,
        });
    }
    if vi * 20 < vs {
        warnings.push(FounderWarning::InterestBelowFivePercent {
            vote_interest: vi,
            vote_scale: vs,
        });
    }
    let n_star = (5 * vs).div_ceil(vi);
    if let Some(size) = network_size
        && size < n_star
    {
        warnings.push(FounderWarning::NetworkBelowNStar {
            network_size: size,
            n_star,
        });
    }
    Ok(FounderReport {
        n_star: Some(n_star),
        warnings,
    })
}

/// Parses the input into overrides, in file order.
fn parse(source: &str) -> Result<Vec<Override>, EncodeError> {
    let lines: Vec<&str> = source.lines().collect();
    let mut overrides = Vec::new();
    let mut index = 0;

    while index < lines.len() {
        let line_no = index + 1;
        let line = strip_comment(lines[index]).trim();
        index += 1;
        if line.is_empty() {
            continue;
        }

        let (name, rest) = line
            .split_once('=')
            .ok_or_else(|| err(line_no, "expected `name = value`"))?;
        let name = name.trim();
        let id = identifier_of(name)
            .ok_or_else(|| err(line_no, format!("unknown parameter `{name}`")))?;
        let spec = parameter_spec(id).ok_or_else(|| {
            err(
                line_no,
                format!("`{name}` is not allocated in the registry"),
            )
        })?;

        let rest = rest.trim();
        let value = if rest == "{" {
            // An assembly block runs to a line whose *code* is `}` — a trailing
            // `#` comment on the terminator still closes the block, and a `}`
            // inside an assembler `;` comment does not. The body otherwise reaches
            // the assembler verbatim, so its `;` comments stay the assembler's.
            let start = index;
            while index < lines.len()
                && strip_asm_comment(strip_comment(lines[index])).trim() != "}"
            {
                index += 1;
            }
            if index == lines.len() {
                return Err(err(line_no, "unterminated program block"));
            }
            let body = &lines[start..index];
            index += 1;

            if !spec.bytecode_allowed {
                return Err(err(
                    line_no,
                    format!("`{name}` is literal-only and does not accept a program"),
                ));
            }
            let program = assemble(&resolve_references(body, start)?)
                .map_err(|error| err(start + error.line, error.message))?;
            Value::Program(program)
        } else if rest.starts_with('[') {
            Value::Literal(parse_byte_list(line_no, rest, spec.width, name)?)
        } else {
            Value::Literal(parse_integer(line_no, rest, spec.width, name)?)
        };

        overrides.push(Override {
            line: line_no,
            id,
            value,
        });
    }

    Ok(overrides)
}

/// Rewrites `@name` references to registry identifiers and checks every
/// `GETCONFIG`'s declared argument count against the registry.
///
/// The assembler cannot do either: it belongs to `moonblokz-vm`, which knows
/// nothing about the registry. The layering is visible in the syntax on purpose —
/// `GETCONFIG` takes a number, and the name is this tool's convenience.
fn resolve_references(body: &[&str], offset: usize) -> Result<String, EncodeError> {
    let mut resolved = String::new();

    for (index, raw) in body.iter().enumerate() {
        let line_no = offset + index + 1;
        let mut line = String::new();
        // Only the code half is scanned for `@`; the comment is appended
        // untouched, so prose containing an `@` is not read as a reference.
        let code = strip_asm_comment(raw);
        let comment = &raw[code.len()..];
        let mut rest = code;

        // `@name` names a *parameter*. On a `GETCHAININFO` line it would be
        // rewritten into a parameter identifier and then read as a chain-info
        // identifier of the same number — a different space, silently.
        let is_chain_info = strip_label(code.trim())
            .split_whitespace()
            .next()
            .is_some_and(|mnemonic| mnemonic.eq_ignore_ascii_case("GETCHAININFO"));
        if is_chain_info && code.contains('@') {
            return Err(err(
                line_no,
                "GETCHAININFO takes a chain-info identifier; `@name` names a configuration parameter",
            ));
        }

        while let Some(at) = rest.find('@') {
            line.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            let end = after
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(after.len());
            let name = &after[..end];
            let id = identifier_of(name)
                .ok_or_else(|| err(line_no, format!("unknown parameter `@{name}`")))?;
            line.push_str(&id.to_string());
            rest = &after[end..];
        }
        line.push_str(rest);
        line.push_str(comment);

        check_host_call_arity(line_no, &line)?;
        resolved.push_str(&line);
        resolved.push('\n');
    }

    Ok(resolved)
}

/// Refuses a `GETCONFIG` or `GETCHAININFO` whose identifier is unallocated or
/// whose declared argument count the host would decline — any count for a
/// parameter, which takes none, and anything but the chain-info arity — and an
/// `ARG`, which in a parameter program always traps.
///
/// The host seam would decline such a call at runtime and the parameter would
/// silently fall back to its default; catching it here is what turns that into a
/// diagnostic naming the line.
fn check_host_call_arity(line_no: usize, line: &str) -> Result<(), EncodeError> {
    // A label may precede an instruction on the same line (specification §7.2.4),
    // so the mnemonic is not always the first token. Missing that would silently
    // skip the check for a labelled `GETCONFIG` — and the program would then fall
    // back on-device with no diagnostic, which is exactly what this check exists
    // to prevent.
    let code = strip_label(line.split(';').next().unwrap_or("").trim());
    let mut tokens = code.split_whitespace();
    let Some(mnemonic) = tokens.next() else {
        return Ok(());
    };
    if mnemonic.eq_ignore_ascii_case("ARG") {
        return Err(err(
            line_no,
            "ARG: parameters take no arguments; read chain-info with GETCHAININFO instead",
        ));
    }
    let chain_info = mnemonic.eq_ignore_ascii_case("GETCHAININFO");
    if !chain_info && !mnemonic.eq_ignore_ascii_case("GETCONFIG") {
        return Ok(());
    }
    let (name, space) = if chain_info {
        ("GETCHAININFO", "chain-info registry")
    } else {
        ("GETCONFIG", "registry")
    };

    let operands: Vec<&str> = code[code.find(mnemonic).unwrap_or(0) + mnemonic.len()..]
        .split(',')
        .flat_map(|part| part.split_whitespace())
        .collect();
    if operands.len() != 2 {
        return Err(err(
            line_no,
            format!("{name} takes an identifier and an argument count"),
        ));
    }
    let (Ok(id), Ok(argc)) = (parse_number(operands[0]), parse_number(operands[1])) else {
        // A malformed operand is the assembler's diagnostic to give.
        return Ok(());
    };

    let arity = u8::try_from(id).ok().and_then(|id| {
        if chain_info {
            chain_info_arity(id)
        } else {
            // Parameters take no arguments (specification §4.5).
            parameter_spec(id).map(|_| 0)
        }
    });
    let Some(arity) = arity else {
        return Err(err(
            line_no,
            format!("{name} names identifier {id}, which the {space} does not allocate"),
        ));
    };
    if argc != arity as u64 {
        let message = if chain_info {
            format!(
                "{name} declares {argc} argument(s) for identifier {id}, but the {space} records arity {arity}"
            )
        } else {
            format!(
                "{name} declares {argc} argument(s) for identifier {id}, but parameters take no arguments"
            )
        };
        return Err(err(line_no, message));
    }
    Ok(())
}

fn parse_integer(
    line_no: usize,
    text: &str,
    width: u8,
    name: &str,
) -> Result<Vec<u8>, EncodeError> {
    let value = parse_number(text)
        .map_err(|_| err(line_no, format!("`{text}` is not an integer literal")))?;
    let width = width as usize;
    // The exact-width rule is the runtime's, so a value that does not fit is
    // caught here rather than framed into a rejection.
    if width < 8 && value >= 1u64 << (8 * width) {
        return Err(err(
            line_no,
            format!("{value} does not fit `{name}`'s {width}-byte width"),
        ));
    }
    Ok(value.to_le_bytes()[..width].to_vec())
}

fn parse_byte_list(
    line_no: usize,
    text: &str,
    width: u8,
    name: &str,
) -> Result<Vec<u8>, EncodeError> {
    let inner = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .ok_or_else(|| err(line_no, "a byte list must be enclosed in `[` and `]`"))?;
    let mut bytes = Vec::new();
    for item in inner.split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        let value = parse_number(item)
            .map_err(|_| err(line_no, format!("`{item}` is not a byte value")))?;
        bytes.push(
            u8::try_from(value)
                .map_err(|_| err(line_no, format!("`{item}` does not fit one byte")))?,
        );
    }
    if bytes.len() != width as usize {
        return Err(err(
            line_no,
            format!(
                "`{name}` is {width} bytes wide, but {} were given",
                bytes.len()
            ),
        ));
    }
    Ok(bytes)
}

fn parse_number(text: &str) -> Result<u64, core::num::ParseIntError> {
    let text = text.trim();
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    }
}

fn strip_comment(line: &str) -> &str {
    match line.find('#') {
        Some(at) => &line[..at],
        None => line,
    }
}

/// Drops a leading `label:` — the one place a mnemonic is not the first token.
fn strip_label(code: &str) -> &str {
    match code.find(':') {
        Some(at) => code[at + 1..].trim_start(),
        None => code,
    }
}

/// Assembly source with its `;` comment removed.
///
/// The `@name` scan and the block terminator both have to look at code only: a
/// `}` inside a comment must not close the block, and an `@` inside one must not
/// be read as a parameter reference and fail with a diagnostic pointing at prose.
fn strip_asm_comment(line: &str) -> &str {
    match line.find(';') {
        Some(at) => &line[..at],
        None => line,
    }
}

/// A message for each acceptance rejection. `ChainConfigError` carries no
/// `Debug` outside the library's own tests — every trait impl costs binary size
/// on embedded targets — so the diagnostic is written out here.
fn describe(error: &ChainConfigError) -> String {
    match error {
        ChainConfigError::MalformedContent => "the framed content is malformed".to_string(),
        ChainConfigError::UnknownParameter(key_byte) => {
            format!("key byte {key_byte:#04X} names a parameter the registry does not allocate")
        }
        ChainConfigError::ValueWidthMismatch(id) => {
            format!("the literal for identifier {id} does not match its declared width")
        }
        ChainConfigError::BytecodeNotPermitted(id) => {
            format!("identifier {id} is literal-only and does not accept a program")
        }
        ChainConfigError::BoundViolation(id) => format!(
            "the declared value for identifier {id} is outside the structural bound this build can honour"
        ),
        ChainConfigError::DurableLocked => "the configuration is durably locked".to_string(),
        ChainConfigError::NotLoaded => "no configuration is loaded".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use moonblokz_configuration::{
        ChainConfigTrait, ChainConfiguration, NoopConfigChangeSink, PARAMETER_COUNT,
    };
    use moonblokz_crypto::SignatureTrait;

    const KEY: [u8; PRIVATE_KEY_SIZE] = [7u8; PRIVATE_KEY_SIZE];

    fn loaded(source: &str) -> ChainConfiguration<NoopConfigChangeSink> {
        let payload = encode(source, KEY).expect("the fixture should encode");
        let mut module = ChainConfiguration::new(NoopConfigChangeSink, REFERENCE_BUILD_LIMITS);
        module
            .load_tentative(&payload)
            .ok()
            .expect("what the encoder accepts, the runtime accepts");
        module
    }

    #[test]
    fn names_match_the_registry() {
        // Every allocated identifier has exactly one name, and every name refers
        // to an allocated identifier. This is what lets the registry stay
        // name-free without the two drifting — so the loop is driven by
        // `PARAMETER_COUNT`, from the registry, not by the length of the table
        // under test. Bounding it by `NAMES.len()` would let a newly allocated
        // identifier ship unnamed with a green test, which is precisely the drift
        // this exists to catch.
        assert_eq!(
            NAMES.len(),
            PARAMETER_COUNT,
            "the name table and the registry have diverged in size"
        );

        let mut seen = [false; PARAMETER_COUNT + 1];
        for (name, id) in NAMES {
            assert!(
                parameter_spec(id).is_some(),
                "`{name}` refers to unallocated identifier {id}"
            );
            assert!(!seen[id as usize], "identifier {id} named twice (`{name}`)");
            seen[id as usize] = true;
        }
        for id in 1..=PARAMETER_COUNT as u8 {
            assert!(
                seen[id as usize],
                "identifier {id} is allocated in the registry but has no name"
            );
        }
    }

    #[test]
    fn integer_and_hexadecimal_literals_encode() {
        let module = loaded(
            "# a terser inter-block interval\n\
             inter_block_interval_ms = 45000\n\
             vote_interest = 0x09\n",
        );
        let config = module.active_configuration().expect("handle");
        assert_eq!(config.inter_block_interval_ms(), 45_000);
        assert_eq!(config.vote_interest(), 9);
    }

    #[test]
    fn a_byte_list_encodes_an_array_parameter() {
        let module = loaded("scoring_matrix = [1, 2, 3, 4, 0xFF]\n");
        assert_eq!(
            module
                .active_configuration()
                .expect("handle")
                .scoring_matrix(),
            [1, 2, 3, 4, 255]
        );
    }

    #[test]
    fn a_program_block_is_assembled_and_its_references_resolved() {
        let module = loaded(
            "inter_block_interval_ms = 90000\n\
             grace_period_window_ms = {\n\
             \x20   GETCONFIG @inter_block_interval_ms, 0   ; read, do not restate\n\
             \x20   PUSH 2\n\
             \x20   DIV\n\
             \x20   RET\n\
             }\n",
        );
        let config = module.active_configuration().expect("handle");
        assert_eq!(config.grace_period_window_ms(), 45_000);
    }

    #[test]
    fn an_empty_input_encodes_the_empty_override_set() {
        let module = loaded("# nothing overridden\n");
        let config = module.active_configuration().expect("handle");
        assert_eq!(config.inter_block_interval_ms(), 900_000);
    }

    #[test]
    fn an_unknown_name_is_refused() {
        let error = encode("no_such_parameter = 1\n", KEY).expect_err("unknown name");
        assert_eq!(error.line, 1);
        assert!(error.message.contains("unknown parameter"));
    }

    #[test]
    fn a_value_over_the_declared_width_is_refused() {
        let error = encode("vote_interest = 256\n", KEY).expect_err("one byte wide");
        assert_eq!(error.line, 1);
        assert!(error.message.contains("1-byte width"));
    }

    #[test]
    fn a_byte_list_of_the_wrong_length_is_refused() {
        let error = encode("scoring_matrix = [1, 2, 3]\n", KEY).expect_err("five bytes wide");
        assert!(error.message.contains("5 bytes wide"));
    }

    #[test]
    fn a_program_under_a_literal_only_parameter_is_refused() {
        // `active_chain_length` is literal-only because its bound is measured
        // against a compile-time capacity of the local build, so the decision has
        // to be a rejection at acceptance rather than a fallback at resolution.
        let error = encode("active_chain_length = {\n    PUSH 3\n    RET\n}\n", KEY)
            .expect_err("literal-only");
        assert_eq!(error.line, 1);
        assert!(error.message.contains("literal-only"));
    }

    // --- DEC-179: founder warnings -----------------------------------------

    #[test]
    fn the_defaults_report_n_star_50_and_no_warning() {
        let report = founder_report("", None).expect("parses");
        assert_eq!(report.n_star, Some(50), "5 · 1000 / 100 (DEC-343)");
        assert!(report.warnings.is_empty());
    }

    #[test]
    fn each_founder_warning_fires_on_its_condition() {
        let report = founder_report("vote_interest = 49\n", None).expect("parses");
        assert_eq!(report.n_star, Some(103));
        assert_eq!(
            report.warnings,
            [FounderWarning::InterestBelowFivePercent {
                vote_interest: 49,
                vote_scale: 1000
            }]
        );
        let report =
            founder_report("vote_scale = 5101\nvote_interest = 255\n", None).expect("parses");
        assert_eq!(report.n_star, Some(101));
        // 255 / 5101 is also just under 5 %, which is why 5100 is the limit.
        assert_eq!(
            report.warnings,
            [
                FounderWarning::VoteScaleAbove5100 { vote_scale: 5101 },
                FounderWarning::InterestBelowFivePercent {
                    vote_interest: 255,
                    vote_scale: 5101
                }
            ]
        );
        let report = founder_report("vote_interest = 0\n", None).expect("parses");
        assert_eq!(report.n_star, None);
        assert_eq!(report.warnings, [FounderWarning::InterestZero]);
    }

    #[test]
    fn the_expected_network_size_is_measured_against_n_star() {
        let below = founder_report("", Some(49)).expect("parses");
        assert_eq!(
            below.warnings,
            [FounderWarning::NetworkBelowNStar {
                network_size: 49,
                n_star: 50
            }]
        );
        let at = founder_report("", Some(50)).expect("parses");
        assert!(at.warnings.is_empty(), "at N* the interest protects");
    }

    #[test]
    fn a_program_valued_vote_parameter_is_not_evaluated() {
        let report = founder_report("vote_interest = {\n    PUSH_U8 9\n    RET\n}\n", Some(5))
            .expect("parses");
        assert_eq!(report.n_star, None);
        assert_eq!(
            report.warnings,
            [FounderWarning::NotEvaluated {
                name: "vote_interest"
            }]
        );
    }

    #[test]
    fn a_literal_is_judged_even_when_the_other_parameter_is_a_program() {
        let report = founder_report(
            "vote_scale = {\n    PUSH_U16 1000\n    RET\n}\nvote_interest = 0\n",
            None,
        )
        .expect("parses");
        assert_eq!(report.n_star, None);
        assert_eq!(
            report.warnings,
            [
                FounderWarning::NotEvaluated { name: "vote_scale" },
                FounderWarning::InterestZero
            ]
        );
    }

    #[test]
    fn warnings_change_neither_the_verdict_nor_the_bytes() {
        let source = "vote_interest = 1\n";
        assert!(
            !founder_report(source, Some(3))
                .expect("parses")
                .warnings
                .is_empty()
        );
        assert_eq!(
            encode(source, KEY).expect("still encodes"),
            encode(source, KEY).expect("deterministic")
        );
        assert!(
            founder_report("no_such_parameter = 1\n", None).is_err(),
            "parse errors surface"
        );
    }

    #[test]
    fn a_program_for_the_replay_block_reward_is_refused() {
        // DEC-341: an amount the per-block step credits is literal-only.
        let error = encode("replay_block_reward = {\n    PUSH 3\n    RET\n}\n", KEY)
            .expect_err("literal-only");
        assert_eq!(error.line, 1);
        assert!(error.message.contains("literal-only"));
    }

    #[test]
    fn a_program_may_read_chain_info() {
        let module = loaded(
            "parent_recovery_min_emit_interval_ms = {\n    GETCHAININFO 1, 0\n    PUSH 1000\n    MUL\n    RET\n}\n",
        );
        let config = module.active_configuration().expect("handle");
        assert_eq!(
            config.parent_recovery_min_emit_interval_ms(),
            10_000,
            "encoded and accepted; unbound here, so it falls back"
        );
    }

    /// Story 7.6: chain-info identifier 2 (the circulating currency) is
    /// allocated with arity 0, so the encoder accepts it.
    #[test]
    fn a_program_may_read_the_circulating_currency() {
        let module =
            loaded("parent_recovery_min_emit_interval_ms = {\n    GETCHAININFO 2, 0\n    RET\n}\n");
        let config = module.active_configuration().expect("handle");
        assert_eq!(
            config.parent_recovery_min_emit_interval_ms(),
            10_000,
            "encoded and accepted; unbound here, so it falls back"
        );
    }

    #[test]
    fn a_getchaininfo_naming_an_unallocated_identifier_or_wrong_arity_is_refused() {
        let error = encode(
            "vote_interest = {\n    GETCHAININFO 9, 0\n    RET\n}\n",
            KEY,
        )
        .expect_err("unallocated chain-info");
        assert_eq!(error.line, 2);
        assert!(
            error
                .message
                .contains("chain-info registry does not allocate")
        );

        let error = encode(
            "vote_interest = {\n    GETCHAININFO 1, 1\n    RET\n}\n",
            KEY,
        )
        .expect_err("wrong arity");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("records arity 0"));
    }

    #[test]
    fn an_arg_in_a_parameter_program_is_refused() {
        // Parameters take no arguments, so `ARG` would trap on every node.
        let error = encode("registration_price = {\n    top: arg 0\n    RET\n}\n", KEY)
            .expect_err("ARG always traps");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("parameters take no arguments"));
    }

    #[test]
    fn a_parameter_name_on_a_getchaininfo_line_is_refused() {
        // `@inter_block_interval_ms` is parameter 1; read as chain-info it would
        // silently be the registered-node count.
        let error = encode(
            "vote_interest = {\n    top: getchaininfo @inter_block_interval_ms, 0\n    RET\n}\n",
            KEY,
        )
        .expect_err("@ names a parameter");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("names a configuration parameter"));
    }

    #[test]
    fn a_getconfig_arity_that_contradicts_the_registry_is_refused() {
        let error = encode(
            "vote_interest = {\n    GETCONFIG @inter_block_interval_ms, 1\n    RET\n}\n",
            KEY,
        )
        .expect_err("identifier 1 is argument-less");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("parameters take no arguments"));
    }

    #[test]
    fn a_getconfig_naming_an_unallocated_identifier_is_refused() {
        let error = encode("vote_interest = {\n    GETCONFIG 120, 0\n    RET\n}\n", KEY)
            .expect_err("identifier 120 is unallocated");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("does not allocate"));
    }

    #[test]
    fn an_assembler_diagnostic_keeps_its_line_number() {
        let error = encode(
            "vote_interest = {\n    PUSH 1\n    NOSUCHOP\n    RET\n}\n",
            KEY,
        )
        .expect_err("unknown mnemonic");
        assert_eq!(error.line, 3);
    }

    #[test]
    fn a_repeated_parameter_is_refused() {
        let error = encode("vote_interest = 1\nvote_interest = 2\n", KEY)
            .expect_err("one entry per parameter");
        assert_eq!(error.line, 2);
    }

    #[test]
    fn the_acceptance_checks_of_the_runtime_are_applied() {
        // A structural bound: the tool must not emit content the network would
        // reject.
        let error = encode(
            &format!(
                "active_chain_length = {}\n",
                REFERENCE_BUILD_LIMITS.snake_chain_length_max + 1
            ),
            KEY,
        )
        .expect_err("over the compile-time capacity");
        assert_eq!(error.line, 0);
        assert!(error.message.contains("structural bound"));

        // Four bytes wide (DEC-227): a window above `u16` frames, and the
        // reference build refuses it on its capacity, not on the width.
        let error = encode("active_chain_length = 70000\n", KEY)
            .expect_err("over the reference build's window capacity");
        assert_eq!(error.line, 0);
        assert!(error.message.contains("structural bound"));

        // The block buffer and the node capacity of the reference build: at the
        // capacity the content encodes, one above it is refused (IDs 3 and 32).
        assert!(encode("block_size_limit = 2015\n", KEY).is_ok());
        let error = encode("block_size_limit = 2016\n", KEY).expect_err("above the block buffer");
        assert!(error.message.contains("structural bound"));
        assert!(encode("max_node_count = 1000\n", KEY).is_ok());
        let error = encode("max_node_count = 1001\n", KEY).expect_err("above the node capacity");
        assert!(error.message.contains("structural bound"));

        // §6 check 20's fact-block room (DEC-482): at `required_support = 1`
        // the round-opening fact block naming one member binds on every
        // scheme; the encoder gives acceptance's verdict at the boundary.
        let floor = moonblokz_chain_types::HEADER_SIZE + moonblokz_chain_types::twin_fact_size(1);
        assert!(
            encode(
                &format!("required_support = 1\nblock_size_limit = {floor}\n"),
                KEY
            )
            .is_ok()
        );
        let error = encode(
            &format!("required_support = 1\nblock_size_limit = {}\n", floor - 1),
            KEY,
        )
        .expect_err("no room for a round-opening fact block");
        assert_eq!(error.line, 0);

        // Reading another parameter is legitimate and must still encode.
        assert!(
            encode(
                "vote_interest = {\n    GETCONFIG @vote_scale, 0\n    RET\n}\n",
                KEY,
            )
            .is_ok(),
            "reading another parameter is legitimate"
        );

        // A program that traps is *not* rejected here: acceptance runs no
        // programs, so the tool cannot promise more than the network checks. It
        // falls back at resolution time instead, on every node alike.
        assert!(
            encode("vote_interest = {\n    DIV\n    RET\n}\n", KEY).is_ok(),
            "the tool applies the network's checks, and the network runs no program at acceptance"
        );
    }

    #[test]
    fn max_block_utxo_output_encodes_across_the_widened_range() {
        // Two bytes wide so the whole spent-bit capacity is declarable; the tool
        // has to agree with the network at both ends of it.
        let module = loaded(&format!(
            "max_block_utxo_output = {}\n",
            REFERENCE_BUILD_LIMITS.utxo_unspent_bits
        ));
        assert_eq!(
            module
                .active_configuration()
                .expect("handle")
                .max_utxo_outputs(),
            REFERENCE_BUILD_LIMITS.utxo_unspent_bits
        );

        // One above the capacity is a *structural bound*, not a width error — the
        // distinction the widening exists to make, and the diagnostic a founder
        // has to be able to tell apart from the one below.
        let error = encode(
            &format!(
                "max_block_utxo_output = {}\n",
                REFERENCE_BUILD_LIMITS.utxo_unspent_bits as u32 + 1
            ),
            KEY,
        )
        .expect_err("over the spent-bit capacity");
        assert!(error.message.contains("structural bound"), "{error}");

        // Above the declared width it is a width error again, caught before the
        // bound ever runs.
        let error = encode("max_block_utxo_output = 65536\n", KEY).expect_err("two bytes wide");
        assert_eq!(error.line, 1);
        assert!(error.message.contains("2-byte width"), "{error}");
    }

    #[test]
    fn a_labelled_getconfig_is_still_arity_checked() {
        // A label may precede an instruction on the same line, so the mnemonic is
        // not always the first token.
        let error = encode(
            "vote_interest = {\n    top: GETCONFIG @inter_block_interval_ms, 1\n    RET\n}\n",
            KEY,
        )
        .expect_err("identifier 1 is argument-less");
        assert_eq!(error.line, 2);
        assert!(error.message.contains("parameters take no arguments"));
    }

    #[test]
    fn a_comment_on_the_terminator_still_closes_the_block() {
        let module = loaded("vote_interest = {\n    PUSH 4\n    RET\n} # done\nvote_scale = 250\n");
        let config = module.active_configuration().expect("handle");
        assert_eq!(config.vote_interest(), 4);
        // The line after the terminator was parsed, not swallowed.
        assert_eq!(config.vote_scale().get(), 250);
    }

    #[test]
    fn an_at_sign_inside_an_assembler_comment_is_not_a_reference() {
        let module =
            loaded("vote_interest = {\n    PUSH 4   ; see @nothing, and a } too\n    RET\n}\n");
        assert_eq!(
            module
                .active_configuration()
                .expect("handle")
                .vote_interest(),
            4
        );
    }

    /// DEC-252: an encoder founds chains of its own scheme only. A Schnorr build writes
    /// no ID 33 (the default is 0); a BLS build writes its scheme; another scheme is
    /// refused by the acceptance pass (§6 check 19).
    #[test]
    fn the_encoder_founds_a_chain_of_its_own_scheme() {
        let payload = encode("vote_interest = 3\n", KEY).expect("encodes");
        let view = moonblokz_chain_types::ChainConfigBlockPayloadView::from_payload(&payload)
            .expect("framing is well formed");
        let declared = view
            .iter()
            .find(|entry| entry.parameter_id() == parameter::SIGNATURE_SCHEME)
            .map(|entry| entry.value()[0]);
        if moonblokz_crypto::SIGNATURE_SCHEME == 0 {
            assert_eq!(declared, None);
        } else {
            assert_eq!(declared, Some(moonblokz_crypto::SIGNATURE_SCHEME));
        }
        let own = format!(
            "signature_scheme = {}\n",
            moonblokz_crypto::SIGNATURE_SCHEME
        );
        assert!(encode(&own, KEY).is_ok());
        let other = format!(
            "signature_scheme = {}\n",
            (moonblokz_crypto::SIGNATURE_SCHEME + 1) % 3
        );
        let error = encode(&other, KEY).expect_err("another scheme");
        assert!(error.message.contains("structural bound"));
    }

    #[test]
    fn an_unterminated_program_block_is_refused() {
        let error = encode("vote_interest = {\n    PUSH 1\n", KEY).expect_err("unterminated");
        assert_eq!(error.line, 1);
        assert!(error.message.contains("unterminated"));
    }

    #[test]
    fn the_signature_covers_the_content_region() {
        let payload = encode("vote_interest = 3\n", KEY).expect("encodes");
        let view = moonblokz_chain_types::ChainConfigBlockPayloadView::from_payload(&payload)
            .expect("framing is well formed");
        let crypto = Crypto::new(KEY).ok().expect("key");
        let signature = moonblokz_crypto::Signature::new(view.content_signature())
            .ok()
            .expect("signature deserializes");
        assert!(crypto.verify_signature(view.content(), &signature, crypto.public_key()));
    }
}
