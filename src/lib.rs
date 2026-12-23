/*! MoonBlokz chain-configuration module.

A MoonBlokz chain must run with parameters that are identical on every node: a
divergence in these values is a divergence in validation outcome. This crate
owns that agreement. It decodes the configuration content carried by chain-config
blocks (`payload_type = 3`), holds the FR8 tentative/durable commitment state,
resolves every parameter through a fixed registry of code-baked defaults, and
evaluates the small programs a chain may override a parameter with. The
blockchain consumes the result through per-parameter accessors and never
interprets a configuration key itself (FR56).

Authority: `moonblokz-info/moonblokz-configuration-specification.md`. Where this
crate's documentation is terser, the specification wins.

# Shape

- [`ChainConfiguration`] is the module: one retained content buffer, one
  commitment flag, and a change sink.
- [`ChainConfigTrait`] is the seam the blockchain is generic over.
- [`ActiveConfig`] is the accessor surface, reached only through
  [`ChainConfigTrait::active_configuration`]. It **borrows** the module, which is
  what makes FR56's no-caching rule structural rather than a documented request:
  the handle cannot outlive the invocation that acquired it, and it cannot be
  held across a mutation of the configuration state.
- [`accept_content`] is the acceptance pass: framing, registry conformance and
  the structural bounds, on the raw declared values, before anything is loaded.

# What is deliberately not here

No storage handle: the blockchain owns storage and performs every storage call,
passing content bytes in both directions (specification §8.2). No transport: the
firmware-side `Watch` that carries a radio snapshot implements
[`ConfigChangeSink`] on the node side, which is what keeps `embassy-sync` out of
this crate and preserves the dependency gate for `moonblokz-blockchain`. And no
signature verification: the FR7 content-signature check is an FR9 Tier-1 check
that runs in the blockchain, over the envelope
`moonblokz-chain-types` frames.
*/

#![no_std]
#![forbid(unsafe_code)]

use core::num::NonZeroU16;

use moonblokz_chain_types::{
    APPROVAL_LATE_ENTRY_SIZE, ChainConfigBlockPayloadView, ConfigValueView, HEADER_SIZE,
    MAX_PAYLOAD_SIZE, TWIN_FACT_SIZE, approval_fixed_size,
};
use moonblokz_crypto::MAX_AGGREGATED_SIGNATURES;
use moonblokz_vm::{Fuel, HOST_READ_CHAIN_INFO, HOST_RESOLVE_CONFIG, Vm, VmHost, VmOutcome};

// ---------------------------------------------------------------------------
// Compile-time capacities
// ---------------------------------------------------------------------------

/// The per-build capacities a chain's declared values must fit inside, as the
/// **caller** states them.
///
/// Five of §6's bound checks measure chain-declared values against a capacity of
/// the *local build*: the per-block UTXO spent-bit width, the active-chain window,
/// the block-storage capacity, the block buffer and the node capacity. They are const generics or
/// build constants of `moonblokz-blockchain` (the block buffer is the
/// `moonblokz-chain-types` size tier, DEC-220), which depends on
/// this crate and not the reverse, so this crate cannot read them — and it does
/// not copy them either. The caller that owns them passes them in once, at
/// construction, which makes drift between the two sides **unrepresentable**
/// rather than asserted. One more per-build ceiling needs no such treatment:
/// `MAX_AGGREGATED_SIGNATURES`, the ceiling of `required_support`, comes from
/// `moonblokz-crypto`, which sits *below* this crate, so it is imported.
///
/// These checks are reachable only from acceptance, and structurally so: they live
/// in separate acceptance-only checks, which the resolution guard never calls. That is the
/// safety rule of §6 — a bound whose limit is a per-build constant must never be
/// enforced by fallback, because a node that cannot honour the declared value has
/// to reject the chain rather than keep participating with a different value than
/// a differently built node resolves.
///
/// The caller should also pin, at compile time, that these capacities leave a
/// violation *expressible* in each parameter's declared width — see
/// [`limits_are_expressible`].
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug))]
pub struct BuildLimits {
    /// Per-block UTXO-output capacity of the local build: its spent-bit width,
    /// capped at 255, the most outputs one complex transaction (FR51's
    /// carry-forward) holds (DEC-552).
    ///
    /// A chain declaring `max_block_utxo_output` above this cannot be represented
    /// by the local node's cache, or its carry-forwards could not be built, so
    /// the acceptance pass rejects it (FR8).
    pub utxo_unspent_bits: u16,

    /// Compile-time active-chain capacity of the local build.
    ///
    /// The window length `W` is chain configuration — every node on a chain must
    /// retain the same window or they do not agree on what has dropped out of it —
    /// but a node cannot resize compile-time arrays from chain content. The
    /// capacity is therefore what the chain's `W` must fit inside: a node whose
    /// capacity is below the chain's `W` cannot participate and rejects the
    /// configuration, and a node whose capacity exceeds it simply uses part of
    /// what it allocated.
    pub snake_chain_length_max: u32,

    /// Block-storage capacity of the local build (`MAX_BLOCKS`).
    ///
    /// The window `W`, the verification horizon `H` below it and one competing
    /// branch of depth `H` must fit (FR58), so acceptance refuses a chain with
    /// `W + 2·H` above this (§6 check 16).
    pub max_blocks: u32,

    /// Block buffer capacity of the local build: the largest encoded block it
    /// can frame, hold and store (`MAX_BLOCK_SIZE`, the build's size tier).
    ///
    /// The chain's maximum is its `block_size_limit` (ID 3), a consensus rule.
    /// A chain declaring more than this cannot be held by the local node, so the
    /// acceptance pass rejects it (§6 check 5); a block above it is then a local
    /// refusal, never evidence (DEC-225).
    pub block_size_max: u32,

    /// Node capacity of the local build (`MAX_NODES`): the slots of its
    /// node-indexed arrays.
    ///
    /// The network's node cap is the chain's `max_node_count` (ID 32), a
    /// consensus rule every node applies alike. A chain declaring more than this
    /// cannot be represented, so the acceptance pass rejects it (§6 check 18).
    pub node_count_max: u32,

    /// Signature scheme of the local build (`moonblokz_crypto::SIGNATURE_SCHEME`):
    /// 0 `schnorr`, 1 `bls-min-sig`, 2 `bls-min-pk`.
    ///
    /// The chain names its scheme in `signature_scheme` (ID 33); a node built for
    /// another scheme cannot even frame the chain's blocks, so the acceptance pass
    /// refuses the chain (§6 check 19, an equality, DEC-252).
    pub signature_scheme: u8,
}

/// Whether `limits` leaves a bound violation expressible in the declared width of
/// each parameter it bounds.
///
/// This is the relation a per-build bound rests on, and it is the caller's to pin
/// because the caller owns the capacities while this crate owns the widths. If a
/// capacity sits at the top of its parameter's width — or above it — then a value
/// that violates the bound cannot be framed at all: the exact-width rule of §3.4
/// refuses it before the bound is ever tested, the bound becomes
/// unfalsifiable, and the top of the range is unreachable. That is precisely the
/// state `max_block_utxo_output` was in while it was one byte wide against a
/// 256-bit capacity.
///
/// `max_blocks` needs no relation here: it bounds `W + 2·H`, and with `W` and
/// `H` four bytes wide the largest framable sum is `3·(2³²−1)`, above any `u32`
/// capacity, so a violation of check 16 is always expressible.
///
/// Assert it where the capacities are stated, so that widening a capacity or
/// narrowing a width fails the build:
///
/// ```rust
/// use moonblokz_configuration::{BuildLimits, limits_are_expressible};
///
/// const LIMITS: BuildLimits = BuildLimits {
///     utxo_unspent_bits: 32,
///     snake_chain_length_max: 504,
///     max_blocks: 654,
///     block_size_max: 2015,
///     node_count_max: 1000,
///     signature_scheme: 0,
/// };
/// const _: () = assert!(limits_are_expressible(LIMITS));
/// ```
pub const fn limits_are_expressible(limits: BuildLimits) -> bool {
    ceiling_fits(
        parameter::MAX_BLOCK_UTXO_OUTPUT,
        limits.utxo_unspent_bits as u64,
    ) && ceiling_fits(
        parameter::ACTIVE_CHAIN_LENGTH,
        limits.snake_chain_length_max as u64,
    ) && ceiling_fits(parameter::BLOCK_SIZE_LIMIT, limits.block_size_max as u64)
        && ceiling_fits(parameter::MAX_NODE_COUNT, limits.node_count_max as u64)
}

/// The spacing `K` of the FR48 clean slots under the verification horizon
/// `h`: a block at `s ≡ K − 1 (mod K)` must be clean (DEC-265, DEC-502,
/// DEC-551). A run's replays stop at the next slot, where its approval
/// evidence lands, and a due twin fact block waits behind due carry-forwards
/// (FR51), which can be dense: a fact block held back by `r` back-to-back
/// runs lands by `s + 1 + (r + 1)·K`, while its producer holds the other
/// twin only up to `s + h` (FR58). `K = ⌊h/4⌋` from `h = 12`, so two runs
/// always fit (`3K ≤ h − 1`; three at the default `h = 50`, `K = 12`);
/// `K = ⌊h/2⌋` for `6 ≤ h < 12`, where `⌊h/4⌋` would fall below 3; below
/// `h = 6` the halved spacing would put block #1 on a slot, so `K = h`, and
/// a delayed fact block can miss the horizon there (DEC-506's residual).
pub const fn clean_slot_spacing(h: u32) -> u32 {
    if h >= 12 {
        h / 4
    } else if h >= 6 {
        h / 2
    } else {
        h
    }
}

/// Whether a value one above `ceiling` is representable in `id`'s declared width.
const fn ceiling_fits(id: u8, ceiling: u64) -> bool {
    // Widths are asserted `1..=8` below, so the shift cannot overflow.
    let width_max = u64::MAX >> (64 - 8 * REGISTRY[id as usize - 1].width as u32);
    ceiling < width_max
}

/// Declared width of the radio scoring matrix, the one array-typed parameter.
///
/// Unlike the capacities in [`BuildLimits`] this is not a
/// per-build capacity the chain's value must fit inside — it is the registry's
/// own declared width, and so permanent wire format like every other width
/// (specification §4.5 rule 2). It carries a name only because the accessor
/// returns an array and a length has to be nameable.
///
/// The *layout* behind those bytes is not this crate's: it belongs to
/// `moonblokz_radio_lib::ScoringMatrix::new_from_encoded`, which names the same
/// length as `SCORING_MATRIX_ENCODED_LEN`. Nothing pins the two, and nothing
/// needs to: the node runtime's snapshot code hands this accessor's array to
/// that function, so a disagreement is a compile error there rather than a
/// silent misread. The layout is as permanent as the width — changing it needs a
/// new identifier, not a new width (specification §4.2).
pub const SCORING_MATRIX_LEN: usize = 5;

/// Ceiling on the chain-declared `vm_fuel_limit`, **equal to the code-baked
/// default**.
///
/// The limit bounds how long one program evaluation may hold the core, and
/// a content may carry one program per entry — up to the 126
/// entries the key space allows — so an unbounded limit would let one content
/// hold the core for as long as it asked, against a watchdog.
///
/// Setting the ceiling *at* the default makes the budget a **downward-only** knob:
/// a chain may buy itself shorter evaluations, never longer ones. That is the only
/// direction that needs no new number — the default is the one value §12 grounds,
/// at roughly 9 ms on a static 55–70 cycles-per-instruction estimate — so raising
/// the ceiling above it would be inventing a bound no measurement supports. A
/// chain wanting more expensive computed parameters needs the default itself
/// re-based on hardware measurement, which is a firmware change and a
/// consensus-breaking one.
pub const VM_FUEL_LIMIT_MAX: u32 = 20_000;

// ---------------------------------------------------------------------------
// The machine
// ---------------------------------------------------------------------------

/// Operand-stack depth of the configuration VM (specification §12).
const VM_STACK_DEPTH: usize = 16;
/// Local-slot count of the configuration VM (specification §12).
const VM_LOCAL_SLOTS: usize = 8;
/// Maximum `GETCONFIG` nesting depth (specification §12).
const VM_MAX_NESTING: usize = 3;

/// The machine every configuration program runs on. Its stack and slot array are
/// frame-resident, so the sizes above cost a stack frame rather than a static
/// footprint.
type ConfigVm = Vm<VM_STACK_DEPTH, VM_LOCAL_SLOTS, VM_MAX_NESTING>;

// ---------------------------------------------------------------------------
// The parameter registry
// ---------------------------------------------------------------------------

/// Wire identifiers of the parameter registry.
///
/// **This is permanent wire format.** Once a chain exists an identifier's
/// meaning cannot change: FR7 requires the content signature to be invariant for
/// the chain's lifetime and reproduced byte-identically in every FR49 replay
/// block. Identifiers are allocated densely from 1, are **never reused or
/// renumbered**, and a new parameter takes the next free one.
///
/// The key space is flat and shared by every consuming subsystem — blockchain,
/// radio and the VM alike — so that a single authority allocates identifiers and
/// two subsystems cannot pick the same one.
///
/// **Every duration is milliseconds in a `u32`.** That carries 49 days, against
/// defaults measured in seconds and minutes, so the width costs nothing and saves
/// four bytes on the wire per override. Callers that mix a duration into
/// timestamp arithmetic widen it at the use site, which is where the widening is
/// visible rather than assumed.
///
/// **The defaults are permanent too**, for a less obvious reason than the
/// identifiers: a chain that omits a parameter validates against this build's
/// default for it, so two firmware versions whose default tables differ by one
/// value validate the same chain differently — with no error on either side, which
/// is the same silent split the unknown-key rule exists to prevent. Changing a
/// value in the table below is a consensus-breaking change, not a tuning decision.
///
/// **Next free identifier: 33.** Allocating one is governed by specification §4.5,
/// which is a checklist rather than advice: the identifier, the width and the
/// default are all permanent, the *bound* decides the value form (and a bound
/// measured against a constant of this build forces literal-only), a bounded
/// parameter takes no arguments, and a relation between two parameters is the
/// consumer's to resolve rather than this module's. Four of those are asserted at
/// compile time below.
pub mod parameter {
    /// FR45 (b) inter-block creation wait, milliseconds.
    pub const INTER_BLOCK_INTERVAL_MS: u8 = 1;
    /// FR47 grace-period window length, milliseconds.
    pub const GRACE_PERIOD_WINDOW_MS: u8 = 2;
    /// Block-size limit, the chain's maximum block. Its floor is the block
    /// header; its ceiling is the caller's
    /// [`crate::BuildLimits::block_size_max`]. Literal-only.
    pub const BLOCK_SIZE_LIMIT: u8 = 3;
    /// Maximum UTXO outputs per block, bounded by the caller's
    /// [`crate::BuildLimits::utxo_unspent_bits`].
    pub const MAX_BLOCK_UTXO_OUTPUT: u8 = 4;
    /// FR36 (a) mining reward: FR6 requires a block's `mined_amount` header
    /// field to equal it. Reassigned from `max_aggregated_signatures` before any
    /// chain existed (DEC-109); registered by Story 6.4 so the registry stays
    /// dense (DEC-217). The blockchain checks the header against it and credits
    /// the header's value, so it may be computed (a check, DEC-340).
    pub const MINING_REWARD: u8 = 5;
    /// FR37 per-credit vote value; also the anti-capture interest denominator.
    pub const VOTE_SCALE: u8 = 6;
    /// FR37 anti-capture vote-interest rate.
    pub const VOTE_INTEREST: u8 = 7;
    /// FR19 / FR46 per-head parent-recovery retry window, milliseconds.
    pub const PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS: u8 = 8;
    /// FR46 module-scope parent-recovery emit cooldown, milliseconds.
    pub const PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS: u8 = 9;
    /// FR8 / ADR-015 required support count, the cap of the approval threshold
    /// `r_eff`. Literal-only (DEC-197): `1 ≤ this ≤` the backend's
    /// `MAX_AGGREGATED_SIGNATURES`, refused at acceptance otherwise (§6 check 3,
    /// DEC-075).
    pub const REQUIRED_SUPPORT: u8 = 10;

    // Radio runtime tuning, 11 through 19. Literal-only by rule (§4.5, §10.2) —
    // see `RADIO_IDS`, which asserts it.

    /// Radio: minimum interval between echo requests, minutes.
    pub const ECHO_REQUEST_MINIMAL_INTERVAL: u8 = 11;
    /// Radio: target interval between echo messages, seconds.
    pub const ECHO_MESSAGES_TARGET_INTERVAL: u8 = 12;
    /// Radio: echo-gathering timeout, minutes.
    pub const ECHO_GATHERING_TIMEOUT: u8 = 13;
    /// Radio: delay between transmitted packets, milliseconds.
    pub const DELAY_BETWEEN_TX_PACKETS: u8 = 14;
    /// Radio: delay between transmitted messages, seconds.
    pub const DELAY_BETWEEN_TX_MESSAGES: u8 = 15;
    /// Radio: relay-position delay, seconds.
    pub const RELAY_POSITION_DELAY: u8 = 16;
    /// Radio: encoded connection-quality scoring matrix.
    pub const SCORING_MATRIX: u8 = 17;
    /// Radio: retry interval for missing packets, seconds.
    pub const RETRY_INTERVAL_FOR_MISSING_PACKETS: u8 = 18;
    /// Radio: maximum randomised transmit delay, milliseconds.
    pub const TX_MAXIMUM_RANDOM_DELAY: u8 = 19;

    /// FR45 (a) block fill threshold, percent.
    pub const BLOCK_FILL_THRESHOLD_PERCENT: u8 = 20;
    /// Active-chain window length `W`, bounded by the caller's
    /// [`crate::BuildLimits::snake_chain_length_max`].
    pub const ACTIVE_CHAIN_LENGTH: u8 = 21;
    /// FR56 mempool replenishment interval, milliseconds.
    pub const MEMPOOL_REPLENISHMENT_INTERVAL_MS: u8 = 22;
    /// FR51 carry-forward custodian fee.
    pub const CUSTODIAN_FEE: u8 = 23;
    /// Registration price. A size-dependent price reads the registered-node count
    /// through chain-info (specification §4.6).
    pub const REGISTRATION_PRICE: u8 = 24;
    /// FR56 minimum transaction fee per byte.
    pub const TX_FEE_PER_BYTE_MIN: u8 = 25;
    /// FR56 maximum transaction fee per byte.
    pub const TX_FEE_PER_BYTE_MAX: u8 = 26;
    /// FR29 deviation-replay insertion delay, milliseconds.
    pub const DEVIATION_REPLAY_INSERTION_DELAY_MS: u8 = 27;
    /// FR36 (c) replay-block reward. Literal-only: the per-block step credits it
    /// as an amount (DEC-341, [`APPLIED_AMOUNT_IDS`]).
    pub const REPLAY_BLOCK_REWARD: u8 = 28;

    /// Fuel budget of one program evaluation. Literal-only by rule.
    pub const VM_FUEL_LIMIT: u8 = 29;

    /// FR58 verification horizon `H`: `1 ≤ H < W`, and `W + 2·H` within the
    /// caller's [`crate::BuildLimits::max_blocks`]. Literal-only.
    pub const VERIFICATION_HORIZON: u8 = 30;
    /// FR47 grace-period step, milliseconds: the interval between later grace
    /// expiries (DEC-203). Registered by Story 6.15 so the registry stays dense;
    /// read since Story 8.5. `0` is accepted (DEC-411).
    pub const GRACE_PERIOD_STEP_MS: u8 = 31;
    /// The network's node cap (DEC-228): registered node ids are below it, and a
    /// registration or balance block beyond it is exact evidence. Bounded by the
    /// caller's [`crate::BuildLimits::node_count_max`]. Literal-only.
    pub const MAX_NODE_COUNT: u8 = 32;
    /// The chain's signature scheme (DEC-252): 0 `schnorr`, 1 `bls-min-sig`,
    /// 2 `bls-min-pk`. Must equal the caller's
    /// [`crate::BuildLimits::signature_scheme`] (§6 check 19); a chain that omits it
    /// is a `schnorr` chain. Literal-only.
    pub const SIGNATURE_SCHEME: u8 = 33;
}

/// The chain-info space (specification §4.6): quantities a program may read from
/// the active chain through `GETCHAININFO`.
///
/// A second identifier space beside [`parameter`], not part of it. An identifier
/// here has no key byte and no width — no content region can declare one — but it
/// is just as permanent: it appears inside signed bytecode, whose interpretation
/// is pinned for the lifetime of the chain. Allocate densely from 1, never reuse,
/// never renumber.
pub mod chain_info {
    /// Number of nodes registered on the active chain. Node ids are contiguous,
    /// so this is the node-id watermark plus one. Arity 0.
    pub const REGISTERED_NODE_COUNT: u8 = 1;
    /// The circulating currency: every balance plus every available UTXO
    /// amount inside the active-chain window, as a `u64` clamped at
    /// `u64::MAX` (DEC-192, DEC-304, DEC-387). Arity 0.
    pub const CIRCULATING_CURRENCY: u8 = 2;
}

/// Arity of each chain-info identifier, indexed by `id - 1`.
const CHAIN_INFO_ARITY: [u8; 2] = [0, 0];

// One entry per allocated identifier: the table ends at the highest one.
const _: () = assert!(CHAIN_INFO_ARITY.len() == chain_info::CIRCULATING_CURRENCY as usize);

/// The arity of chain-info `id`, or `None` if it is not allocated.
pub fn chain_info_arity(id: u8) -> Option<u8> {
    CHAIN_INFO_ARITY.get((id as usize).checked_sub(1)?).copied()
}

/// A provider of chain-info values, bound to an [`ActiveConfig`] with
/// [`ActiveConfig::with_chain_info`].
///
/// Implemented by the owner of the chain-derived state (the blockchain module).
/// `read` answers `None` where the value is not available — no active chain, or
/// a projection that is not complete at the evaluation anchor — and the reading
/// program's tier then falls through, deterministically on every node.
pub trait ChainInfoSource {
    /// The value of chain-info `id` over `args`, or `None`.
    fn read(&self, id: u8, args: &[u64]) -> Option<u64>;
}

/// The source of a handle with nothing bound: every read is declined.
pub struct NoChainInfo;

impl ChainInfoSource for NoChainInfo {
    fn read(&self, _id: u8, _args: &[u64]) -> Option<u64> {
        None
    }
}

/// What the registry records about one parameter.
///
/// Names are deliberately absent: they are a `config-encoder` convenience (a
/// program written for the encoder may reference a parameter as `@name`), and a
/// name table would be flash the firmware pays for a facility only the host tool
/// uses. The encoder holds the table and a test there pins it against this
/// registry, so the two cannot drift.
pub struct ParameterSpec {
    /// Wire identifier. Pinned to the table position by the density check below.
    pub id: u8,
    /// Exact literal width in bytes. A literal of any other length is malformed:
    /// no variable-length integer parsing, no ambiguity about zero-padding, and
    /// a width mismatch is a clean rejection rather than a reinterpretation.
    pub width: u8,
    /// Whether a bytecode *override* is permitted.
    ///
    /// Literal-only where a program could not be held to the parameter's bound:
    /// the array-typed one (the VM has no array-valued result form), the
    /// execution-budget parameter itself (resolving it must not require running a
    /// program), and — the load-bearing case — every parameter whose bound is
    /// measured against a compile-time constant of *this build*, since such a
    /// bound may only be answered by refusal at acceptance and never by a
    /// resolution-time fallback (see [`PER_BUILD_LIMITED_IDS`] and [`bounded`]).
    /// A bound against a *universal* limit does not force literal-only: the
    /// resolution guard holds a computed value to it.
    pub bytecode_allowed: bool,
    /// Tier 2 — the code-baked default, itself either a literal or a program.
    pub default: DefaultValue,
    /// Tier 3 — the code-baked fallback literal, used when the tier above fails
    /// at evaluation time. For a literal default the two coincide, which is why
    /// the table's shorthand writes such a parameter's value once.
    pub fallback: u64,
}

/// What a parameter's code-baked default is.
///
/// A default may be a program, which is what makes tier 2 a real tier rather
/// than a synonym for tier 3
/// (specification §5.1, PRD FR56). No parameter in the registry uses the program
/// form today; the representation exists so that adding one is a table edit
/// rather than a change to the resolution model.
pub enum DefaultValue {
    /// A plain constant.
    Literal(u64),
    /// A program, evaluated with its own fresh fuel budget.
    Program(&'static [u8]),
}

/// A parameter whose default is a literal: tiers 2 and 3 are that one value.
const fn spec_of(id: u8, width: u8, bytecode_allowed: bool, default: u64) -> ParameterSpec {
    ParameterSpec {
        id,
        width,
        bytecode_allowed,
        default: DefaultValue::Literal(default),
        fallback: default,
    }
}

/// A parameter whose default is a program, with the fallback literal behind it.
///
/// Unused by the current table — see [`DefaultValue`].
#[allow(dead_code)]
const fn spec_of_program(
    id: u8,
    width: u8,
    bytecode_allowed: bool,
    default: &'static [u8],
    fallback: u64,
) -> ParameterSpec {
    ParameterSpec {
        id,
        width,
        bytecode_allowed,
        default: DefaultValue::Program(default),
        fallback,
    }
}

/// The registry, in identifier order. See [`parameter`] for the identifiers and
/// the wire-format rules that govern them.
const REGISTRY: [ParameterSpec; 33] = [
    spec_of(parameter::INTER_BLOCK_INTERVAL_MS, 4, true, 900_000),
    spec_of(parameter::GRACE_PERIOD_WINDOW_MS, 4, true, 240_000),
    spec_of(parameter::BLOCK_SIZE_LIMIT, 4, false, 2015),
    spec_of(parameter::MAX_BLOCK_UTXO_OUTPUT, 2, false, 32),
    spec_of(parameter::MINING_REWARD, 4, true, 0),
    spec_of(parameter::VOTE_SCALE, 2, true, 1000),
    spec_of(parameter::VOTE_INTEREST, 1, true, 100),
    spec_of(
        parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS,
        4,
        true,
        120_000,
    ),
    spec_of(
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        4,
        true,
        10_000,
    ),
    spec_of(parameter::REQUIRED_SUPPORT, 1, false, 40),
    spec_of(parameter::ECHO_REQUEST_MINIMAL_INTERVAL, 2, false, 1440),
    spec_of(parameter::ECHO_MESSAGES_TARGET_INTERVAL, 1, false, 100),
    spec_of(parameter::ECHO_GATHERING_TIMEOUT, 1, false, 10),
    spec_of(parameter::DELAY_BETWEEN_TX_PACKETS, 2, false, 200),
    spec_of(parameter::DELAY_BETWEEN_TX_MESSAGES, 1, false, 20),
    spec_of(parameter::RELAY_POSITION_DELAY, 1, false, 10),
    spec_of(
        parameter::SCORING_MATRIX,
        SCORING_MATRIX_LEN as u8,
        false,
        // Array-typed values are carried verbatim; a value of at most eight
        // bytes round-trips through this crate's `u64` representation exactly,
        // so the default is the same little-endian byte sequence a literal
        // override would supply.
        u64::from_le_bytes([255, 243, 65, 82, 143, 0, 0, 0]),
    ),
    spec_of(parameter::RETRY_INTERVAL_FOR_MISSING_PACKETS, 1, false, 60),
    spec_of(parameter::TX_MAXIMUM_RANDOM_DELAY, 2, false, 200),
    spec_of(parameter::BLOCK_FILL_THRESHOLD_PERCENT, 1, true, 80),
    spec_of(parameter::ACTIVE_CHAIN_LENGTH, 4, false, 504),
    spec_of(
        parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
        4,
        true,
        500_000,
    ),
    spec_of(parameter::CUSTODIAN_FEE, 8, true, 1),
    spec_of(parameter::REGISTRATION_PRICE, 8, true, 100),
    spec_of(parameter::TX_FEE_PER_BYTE_MIN, 8, true, 1),
    spec_of(parameter::TX_FEE_PER_BYTE_MAX, 8, true, 1000),
    spec_of(
        parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS,
        4,
        true,
        300_000,
    ),
    spec_of(parameter::REPLAY_BLOCK_REWARD, 8, false, 100),
    spec_of(parameter::VM_FUEL_LIMIT, 4, false, 20_000),
    spec_of(parameter::VERIFICATION_HORIZON, 4, false, 50),
    spec_of(parameter::GRACE_PERIOD_STEP_MS, 4, true, 900_000),
    spec_of(parameter::MAX_NODE_COUNT, 4, false, 1000),
    spec_of(parameter::SIGNATURE_SCHEME, 1, false, 0),
];

// Identifiers are allocated densely from 1, so the record for an identifier sits
// at `id - 1` and the lookup needs no scan. Should a future allocation ever
// leave a gap, this fires and forces the lookup to be reconsidered
// deliberately rather than silently returning the wrong parameter's record.
const _: () = {
    let mut index = 0;
    while index < REGISTRY.len() {
        assert!(REGISTRY[index].id as usize == index + 1);
        // Every value is carried through a `u64`, which bounds the widths the
        // registry may declare. A width of zero would admit no value at all, and
        // would make the shift in `ceiling_fits` overflow.
        assert!(REGISTRY[index].width >= 1 && REGISTRY[index].width as usize <= 8);
        index += 1;
    }
};

/// Number of identifiers the registry allocates. The next free identifier is
/// `PARAMETER_COUNT + 1` while allocation stays dense.
pub const PARAMETER_COUNT: usize = REGISTRY.len();

/// The identifiers whose bound is measured against a compile-time constant of the
/// **local build** rather than against a universal one.
///
/// These must stay literal-only, and the assertion below is what enforces it. The
/// reason is not taste: a bound like this is safe at acceptance, where a node that
/// cannot honour the declared value rejects the chain and stops participating — but
/// unsafe as a resolution-time fallback, which would keep the node participating
/// with a *different value* than a differently-built node resolves, with no error
/// on either side. Admitting a program here would put the bound on the resolution
/// path, so the form is the enforcement.
const PER_BUILD_LIMITED_IDS: [u8; 7] = [
    parameter::BLOCK_SIZE_LIMIT,
    parameter::MAX_BLOCK_UTXO_OUTPUT,
    parameter::REQUIRED_SUPPORT,
    parameter::ACTIVE_CHAIN_LENGTH,
    parameter::VERIFICATION_HORIZON,
    parameter::MAX_NODE_COUNT,
    parameter::SIGNATURE_SCHEME,
];

const _: () = {
    let mut index = 0;
    while index < PER_BUILD_LIMITED_IDS.len() {
        let spec = &REGISTRY[PER_BUILD_LIMITED_IDS[index] as usize - 1];
        assert!(!spec.bytecode_allowed);
        // A literal default equal to the fallback, so the fallback acceptance
        // measures for an absent entry is exactly the value resolution returns.
        match &spec.default {
            DefaultValue::Literal(value) => assert!(*value == spec.fallback),
            DefaultValue::Program(_) => {
                panic!("a per-build-limited parameter needs a literal default")
            }
        }
        index += 1;
    }
};

/// The identifiers the blockchain's per-block step applies to state as an
/// **amount** (a credit, a debit, a mint) rather than checking against a value
/// the block carries.
///
/// These must stay literal-only, and the assertion below enforces it
/// (DEC-340, DEC-341). A consensus parameter consumed inside the step is
/// resolved under a chain-info source that declines at every position of a
/// window-anchored FR3 pass; a check whose resolution read a declined value is
/// skipped, but an amount cannot be skipped, and crediting the fall-through
/// would leave a joining node with a different balance than the network. A
/// program that reads no chain-info is a function of content-fixed parameters
/// only — a constant a literal states equally — so the form loses nothing.
const APPLIED_AMOUNT_IDS: [u8; 1] = [parameter::REPLAY_BLOCK_REWARD];

const _: () = {
    let mut index = 0;
    while index < APPLIED_AMOUNT_IDS.len() {
        assert!(!REGISTRY[APPLIED_AMOUNT_IDS[index] as usize - 1].bytecode_allowed);
        index += 1;
    }
};

/// The identifiers whose ceiling is a capacity the **caller** supplies, and which
/// [`check_build_limit`] therefore constrains.
///
/// A subset of [`PER_BUILD_LIMITED_IDS`]. Two of that list's members are not here:
/// `required_support` is measured against a constant this crate imports
/// rather than against a [`BuildLimits`] field, so its arm stays in [`check_bound`];
/// `verification_horizon` is bounded only together with `active_chain_length`, so
/// its checks live in the two-parameter [`check_window_horizon`].
///
/// The point of naming the subset is that one list then drives both the checks and
/// the assertions. The assertion below requires each entry to be literal-only — a
/// caller-supplied ceiling must never be enforced by fallback (§6) — and the test
/// `every_caller_limited_identifier_is_constrained` drives a case per entry through
/// [`check_build_limit`] in both directions, so the list and the function cannot
/// drift apart: an entry with no arm fails, and an arm with no entry fails.
const CALLER_LIMITED_IDS: [u8; 5] = [
    parameter::BLOCK_SIZE_LIMIT,
    parameter::MAX_BLOCK_UTXO_OUTPUT,
    parameter::ACTIVE_CHAIN_LENGTH,
    parameter::MAX_NODE_COUNT,
    parameter::SIGNATURE_SCHEME,
];

const _: () = {
    // `accept_content` records which of these a content declares in one bit
    // each of a `u8`.
    assert!(CALLER_LIMITED_IDS.len() <= u8::BITS as usize);

    let mut index = 0;
    while index < CALLER_LIMITED_IDS.len() {
        let id = CALLER_LIMITED_IDS[index];
        // Literal-only, for the reason `PER_BUILD_LIMITED_IDS` gives.
        assert!(!REGISTRY[id as usize - 1].bytecode_allowed);
        // And listed there too, so the category this crate documents stays whole
        // when a caller-limited parameter is added. That list's loop also pins the
        // literal default the absent-entry measurement relies on.
        assert!(is_per_build_limited(id));
        index += 1;
    }
};

/// Whether `id` appears in [`PER_BUILD_LIMITED_IDS`].
const fn is_per_build_limited(id: u8) -> bool {
    let mut index = 0;
    while index < PER_BUILD_LIMITED_IDS.len() {
        if PER_BUILD_LIMITED_IDS[index] == id {
            return true;
        }
        index += 1;
    }
    false
}

// `MAX_AGGREGATED_SIGNATURES` is the one per-build ceiling this crate can see, so
// it is the one whose expressibility this crate can pin. The caller's capacities
// travel in `BuildLimits` and are the caller's to pin, with `limits_are_expressible`.
const _: () = assert!(ceiling_fits(
    parameter::REQUIRED_SUPPORT,
    MAX_AGGREGATED_SIGNATURES as u64
));

// A default travels the same path a chain-declared literal does, so it has to fit
// the width the registry declares for it. Nothing pinned the two together, and the
// widening of `max_block_utxo_output` is exactly the edit where a width and a
// literal beside it could have drifted apart.
const _: () = {
    let mut index = 0;
    while index < REGISTRY.len() {
        let width_max = u64::MAX >> (64 - 8 * REGISTRY[index].width as u32);
        assert!(REGISTRY[index].fallback <= width_max);
        match &REGISTRY[index].default {
            DefaultValue::Literal(value) => assert!(*value <= width_max),
            DefaultValue::Program(_) => (),
        }
        index += 1;
    }
};

/// The radio runtime-tuning identifiers, 11 through 19.
///
/// These are **literal-only by rule** (§10.2). The radio
/// does not call an accessor: it consumes a snapshot the node runtime builds at a
/// configuration change and publishes to the other core, where several real-time
/// tasks hold their own copies. A program could therefore only ever compute from
/// other configuration parameters — the radio's own quantities are node-specific and
/// deliberately unreachable — so it would buy no expressiveness while adding an
/// evaluation whose outcome decides whether a pacing constant is the chain's value
/// or a fallback. For pure tuning constants on a timing-critical path that variance
/// is the whole cost and none of the benefit.
const RADIO_IDS: [u8; 9] = [
    parameter::ECHO_REQUEST_MINIMAL_INTERVAL,
    parameter::ECHO_MESSAGES_TARGET_INTERVAL,
    parameter::ECHO_GATHERING_TIMEOUT,
    parameter::DELAY_BETWEEN_TX_PACKETS,
    parameter::DELAY_BETWEEN_TX_MESSAGES,
    parameter::RELAY_POSITION_DELAY,
    parameter::SCORING_MATRIX,
    parameter::RETRY_INTERVAL_FOR_MISSING_PACKETS,
    parameter::TX_MAXIMUM_RANDOM_DELAY,
];

const _: () = {
    let mut index = 0;
    while index < RADIO_IDS.len() {
        let spec = &REGISTRY[RADIO_IDS[index] as usize - 1];
        assert!(!spec.bytecode_allowed);
        index += 1;
    }
};

// The ceiling equals the default, so the two cannot be edited apart: a default
// above its own ceiling would make the code-baked value itself unacceptable, and
// nothing else in the crate would notice. The match also pins §4.3's rule that the
// execution budget is a literal — resolving it must not require running a program.
const _: () = match &REGISTRY[parameter::VM_FUEL_LIMIT as usize - 1].default {
    DefaultValue::Literal(value) => assert!(*value == VM_FUEL_LIMIT_MAX as u64),
    DefaultValue::Program(_) => panic!("the execution budget must be a literal"),
};

// The retained payload's length fields are `u16`. Truncating them would leave the
// retained slices short — a signature over the wrong bytes, and an FR8 comparison
// against the wrong bytes, with no panic to notice.
const _: () = assert!(MAX_PAYLOAD_SIZE <= u16::MAX as usize);

/// Whether the registry allocates `id`. An unallocated identifier is **rejected,
/// never skipped**: a node substituting its own default for a parameter it does
/// not know would validate against different values than the rest of the
/// network — a consensus split that produces no error anywhere.
fn is_allocated(id: u8) -> bool {
    id >= 1 && id as usize <= REGISTRY.len()
}

/// The registry record of an allocated identifier.
fn spec(id: u8) -> &'static ParameterSpec {
    &REGISTRY[id as usize - 1]
}

/// The registry record for `id`, or `None` if the registry does not allocate it.
///
/// The host-side `config-encoder` reads the registry through this: it needs the
/// literal width to encode a value and the permitted value form to refuse a program where one is not allowed. Runtime
/// paths use the infallible lookup above.
pub fn parameter_spec(id: u8) -> Option<&'static ParameterSpec> {
    if is_allocated(id) {
        Some(spec(id))
    } else {
        None
    }
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why configuration content was refused, or a state operation declined.
///
/// Every content variant is exact evidence of invalidity per FR16 and leaves no
/// configuration loaded. Derives are omitted outside tests — every trait impl
/// costs binary size on embedded targets.
#[cfg_attr(test, derive(Debug))]
pub enum ChainConfigError {
    /// The envelope framing is malformed: too short, a `value_length` past the
    /// end, a content end that does not account for the whole payload, a
    /// duplicate identifier, or a key byte outside the usable range.
    MalformedContent,
    /// The content names an identifier this firmware does not allocate,
    /// carrying the offending key byte.
    ///
    /// This is the operator-facing case: the content of a chain's configuration
    /// defines the minimum firmware capability required to participate, so a
    /// node older than a key the chain uses will never converge. Logged
    /// distinguishably (`chain-config-unknown-key`) so the diagnosis reads *the
    /// node is out of date* rather than *a bad block arrived*.
    UnknownParameter(u8),
    /// A literal's `value_length` does not equal the parameter's declared width.
    ValueWidthMismatch(u8),
    /// A bytecode value appears under a literal-only parameter.
    BytecodeNotPermitted(u8),
    /// A declared value violates one of the structural bounds.
    BoundViolation(u8),
    /// A load or promotion was attempted while the configuration is durably
    /// locked. The durable configuration is set-once for the lifetime of the
    /// chain.
    DurableLocked,
    /// Promotion was attempted with no configuration loaded.
    NotLoaded,
}

// ---------------------------------------------------------------------------
// Commitment state and change notification
// ---------------------------------------------------------------------------

/// Which FR8 commitment the loaded content carries.
///
/// It lives on the handle so that a value and the commitment state that produced
/// it cannot be read from two different points in time.
#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Commitment {
    /// Loaded during collecting state, not yet committed (FR8).
    Tentative,
    /// Committed once and locked for the lifetime of the chain (FR8, FR54).
    Durable,
}

/// Notified on every configuration state transition, at the moment it happens.
///
/// The module drives notification itself rather than exposing a counter for a
/// runtime to poll, and rather than routing it through the blockchain's
/// single-outcome channel — which would consume an emission slot, need a
/// scheduler priority rule, and force the module to remember whether the
/// notification had been delivered.
///
/// The sink is a **mandatory generic parameter** of [`ChainConfiguration`], so
/// [`NoopConfigChangeSink`] — used by tests and by any consumer that does not
/// care — optimises away entirely and no runtime branch is paid per change.
pub trait ConfigChangeSink {
    /// Called after the transition, with a handle over the now-current content.
    fn on_configuration_changed(&self, config: &ActiveConfig<'_>);
}

/// The zero-sized sink for consumers that do not observe configuration changes.
pub struct NoopConfigChangeSink;

impl ConfigChangeSink for NoopConfigChangeSink {
    fn on_configuration_changed(&self, _config: &ActiveConfig<'_>) {}
}

// The no-op sink optimising away is a property consumers are promised, not an
// accident of today's definition: a field added here would silently cost every
// blockchain-only configuration a byte and a branch.
const _: () = assert!(core::mem::size_of::<NoopConfigChangeSink>() == 0);

// ---------------------------------------------------------------------------
// The seam
// ---------------------------------------------------------------------------

/// The configuration seam the blockchain is generic over.
///
/// Availability is decided once, at handle acquisition, rather than per
/// accessor: a caller that gets `None` from
/// [`active_configuration`](Self::active_configuration) cannot proceed with any
/// configuration-derived work, and the blockchain treats that as the signal that
/// the corresponding FR9 staged-validation step cannot yet be performed.
///
/// The FR8 state operations are here, and the lifecycle that decides *when* to
/// call them stays with the blockchain (architecture §11). Content bytes are the
/// whole chain-config block payload — the content region plus its FR7 content
/// signature — exactly as `BlockView::payload()` returns it.
pub trait ChainConfigTrait {
    /// The accessor surface over the loaded content, or `None` while none is
    /// loaded.
    fn active_configuration(&self) -> Option<ActiveConfig<'_>>;

    /// Accepts `payload` and loads it tentatively (FR8), replacing any content
    /// already held tentatively. Refused once the configuration is durably
    /// locked.
    fn load_tentative(&mut self, payload: &[u8]) -> Result<(), ChainConfigError>;

    /// Accepts `payload` and loads it durably — the FR54 genesis lock and the
    /// startup path that finds a durable configuration in the control plane.
    fn load_durable(&mut self, payload: &[u8]) -> Result<(), ChainConfigError>;

    /// Commits the tentative content and locks it for the lifetime of the chain
    /// (FR8). A second promotion is **refused**, not silently re-applied.
    fn promote_durable(&mut self) -> Result<(), ChainConfigError>;

    /// Drops the tentative content — the FR8 mismatch path — returning the
    /// module to absent before it adopts a new tentative. A durable
    /// configuration is never destroyed.
    fn discard_tentative(&mut self);

    /// The tentative content region, or `None` unless content is held
    /// tentatively. This is what the FR8 ready transition compares
    /// byte-identically against the candidate segment's chain-config content.
    fn tentative_content(&self) -> Option<&[u8]>;

    /// The durable content region, or `None` until the configuration is locked.
    fn durable_content(&self) -> Option<&[u8]>;

    /// FR8 durable-lock status.
    fn is_durable_locked(&self) -> bool;
}

// ---------------------------------------------------------------------------
// The module
// ---------------------------------------------------------------------------

/// The chain-configuration module: one retained payload, one commitment flag.
///
/// **Single buffer (NFR1).** Tentative and durable content are never two
/// different values at once — promotion flips the flag over the same retained
/// bytes. The footprint is one [`MAX_PAYLOAD_SIZE`] buffer plus the flag, equal
/// to the retention the blockchain performed before this module existed.
pub struct ChainConfiguration<Sink: ConfigChangeSink> {
    payload: [u8; MAX_PAYLOAD_SIZE],
    payload_len: u16,
    /// Derived by the acceptance walk at load time, so the content region is not
    /// re-derived on every read.
    content_len: u16,
    /// `None` is the absent state; the buffer above is then simply unread.
    commitment: Option<Commitment>,
    sink: Sink,
    /// The local build's capacities, as its owner stated them (§6). A few bytes,
    /// held for the module's life because they are build facts rather than
    /// per-load data — which is also why they sit on the constructor.
    limits: BuildLimits,
}

impl<Sink: ConfigChangeSink> ChainConfiguration<Sink> {
    /// A module holding no configuration.
    ///
    /// `limits` states the local build's capacities for the two §6 checks this
    /// crate cannot derive — see [`BuildLimits`]. They are taken here rather than
    /// per load because they are properties of the build, not of the content, and
    /// pinning them at construction leaves the load surface unchanged.
    pub const fn new(sink: Sink, limits: BuildLimits) -> Self {
        Self {
            payload: [0u8; MAX_PAYLOAD_SIZE],
            payload_len: 0,
            content_len: 0,
            commitment: None,
            sink,
            limits,
        }
    }

    /// Accepts and retains `payload`, then notifies the sink.
    fn load(&mut self, payload: &[u8], commitment: Commitment) -> Result<(), ChainConfigError> {
        if self.is_durable_locked() {
            return Err(ChainConfigError::DurableLocked);
        }
        // Acceptance runs before anything is retained, so a refusal leaves the
        // previous state exactly as it was. The retention bound is part of that
        // pass, not a separate check here, so `config-encoder`'s guarantee — what
        // the tool accepts, the network accepts — covers it too.
        let content_len = accept_content(payload, self.limits)?;

        self.payload[..payload.len()].copy_from_slice(payload);
        self.payload_len = payload.len() as u16;
        self.content_len = content_len as u16;
        self.commitment = Some(commitment);
        self.notify();
        Ok(())
    }

    fn notify(&self) {
        if let Some(config) = self.active_configuration() {
            self.sink.on_configuration_changed(&config);
        }
    }

    /// The retained payload — content region plus content signature.
    fn retained_payload(&self) -> &[u8] {
        &self.payload[..self.payload_len as usize]
    }

    /// The retained content region: the canonical bytes node #0 signed.
    fn retained_content(&self) -> &[u8] {
        &self.payload[..self.content_len as usize]
    }
}

impl<Sink: ConfigChangeSink> ChainConfigTrait for ChainConfiguration<Sink> {
    fn active_configuration(&self) -> Option<ActiveConfig<'_>> {
        Some(ActiveConfig {
            // The payload was accepted before it was retained, so the walk
            // succeeds; answering `None` if it ever did not is the safe total
            // behaviour — a handle over content this build cannot read would be
            // worse than no handle.
            view: ChainConfigBlockPayloadView::from_payload(self.retained_payload())?,
            commitment: self.commitment?,
            chain_info: &NoChainInfo,
        })
    }

    fn load_tentative(&mut self, payload: &[u8]) -> Result<(), ChainConfigError> {
        self.load(payload, Commitment::Tentative)
    }

    fn load_durable(&mut self, payload: &[u8]) -> Result<(), ChainConfigError> {
        self.load(payload, Commitment::Durable)
    }

    fn promote_durable(&mut self) -> Result<(), ChainConfigError> {
        match self.commitment {
            None => Err(ChainConfigError::NotLoaded),
            Some(Commitment::Durable) => Err(ChainConfigError::DurableLocked),
            Some(Commitment::Tentative) => {
                self.commitment = Some(Commitment::Durable);
                self.notify();
                Ok(())
            }
        }
    }

    fn discard_tentative(&mut self) {
        if self.commitment == Some(Commitment::Tentative) {
            self.commitment = None;
            self.payload_len = 0;
            self.content_len = 0;
        }
    }

    fn tentative_content(&self) -> Option<&[u8]> {
        match self.commitment {
            Some(Commitment::Tentative) => Some(self.retained_content()),
            _ => None,
        }
    }

    fn durable_content(&self) -> Option<&[u8]> {
        match self.commitment {
            Some(Commitment::Durable) => Some(self.retained_content()),
            _ => None,
        }
    }

    fn is_durable_locked(&self) -> bool {
        self.commitment == Some(Commitment::Durable)
    }
}

// ---------------------------------------------------------------------------
// The accessor surface
// ---------------------------------------------------------------------------

/// Borrowed accessor surface over the loaded configuration.
///
/// Every accessor re-resolves: the value is read at the moment it is needed and
/// is not retained (FR56). Because the last resolution tier is a constant,
/// **every accessor on an obtained handle returns a value** — there is no
/// not-available case to handle per parameter.
///
/// The chain-info source programs read through `GETCHAININFO` is held by
/// reference: a handle is obtained with [`NoChainInfo`] and bound with
/// [`Self::with_chain_info`] by the caller that knows the evaluation anchor, so no
/// accessor signature carries it. A trait object rather than a type parameter,
/// because the handle is the VM's host: a generic handle would compile the whole
/// interpreter and every accessor once per source type.
pub struct ActiveConfig<'a> {
    /// The envelope, walked and validated **once** when the handle was acquired.
    /// Every accessor re-resolves against it, but none re-validates the framing:
    /// re-deriving the content boundary per accessor — twice per accessor, in
    /// fact, and again per nested `GETCONFIG` — was measurable work for no
    /// information.
    view: ChainConfigBlockPayloadView<'a>,
    commitment: Commitment,
    chain_info: &'a dyn ChainInfoSource,
}

impl<'a> ActiveConfig<'a> {
    /// Which FR8 commitment produced these values.
    pub fn commitment(&self) -> Commitment {
        self.commitment
    }

    /// This handle with `source` answering its programs' chain-info reads.
    ///
    /// Bind it where the evaluation anchor is known (specification §4.6 rule 4);
    /// a handle left unbound declines every read.
    pub fn with_chain_info(self, source: &'a dyn ChainInfoSource) -> Self {
        Self {
            chain_info: source,
            ..self
        }
    }

    // -- Blockchain parameters --

    /// FR45 (b) inter-block creation wait, milliseconds.
    pub fn inter_block_interval_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::INTER_BLOCK_INTERVAL_MS))
    }

    /// FR47 grace-period window length, milliseconds.
    pub fn grace_period_window_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::GRACE_PERIOD_WINDOW_MS))
    }

    /// FR47 grace-period step, milliseconds: the interval between later grace
    /// expiries (DEC-203). `0` admits every
    /// remaining rank at once (DEC-411).
    pub fn grace_period_step_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::GRACE_PERIOD_STEP_MS))
    }

    /// The chain's block-size limit (a consensus rule), at most the caller's
    /// [`crate::BuildLimits::block_size_max`]: acceptance refuses a chain that
    /// declares more than the build can hold.
    pub fn block_size_limit(&self) -> u32 {
        narrow_u32(self.resolve(parameter::BLOCK_SIZE_LIMIT))
    }

    /// Maximum UTXO outputs per block — the **chain's declared value**.
    ///
    /// Three same-cased names meet at this parameter and mean different things.
    /// This accessor returns the chain's value; [`BuildLimits::utxo_unspent_bits`]
    /// is the *local build's capacity*, which the chain's value must fit inside
    /// (the blockchain states it as its per-block spent-bit width); and
    /// [`parameter::MAX_BLOCK_UTXO_OUTPUT`] is the *parameter identifier* that
    /// names the value on the wire. A doc that lets the first two blur is how
    /// the one-byte accessor survived as long as it did.
    ///
    /// Two bytes wide, and `u16` on the way out, so that the whole capacity is
    /// reachable: the ceiling is the caller's spent-bit width, which a one-byte literal
    /// could never reach and never exceed — the bound was unfailable, and the
    /// top of the range unusable. The width also makes the FR8 check real work,
    /// because acceptance sees the raw declared value, where an out-of-range
    /// number is now representable and is rejected; only legal values reach
    /// this accessor.
    pub fn max_utxo_outputs(&self) -> u16 {
        narrow_u16(self.resolve(parameter::MAX_BLOCK_UTXO_OUTPUT))
    }

    /// FR36 (a) / FR6 mining reward: a non-genesis block's `mined_amount`
    /// header field must equal it at the block's pre-state.
    pub fn mining_reward(&self) -> u32 {
        narrow_u32(self.resolve(parameter::MINING_REWARD))
    }

    /// FR37 `vote_scale` — the per-credit vote value, and the anti-capture
    /// interest denominator, which is why zero is refused at acceptance.
    pub fn vote_scale(&self) -> NonZeroU16 {
        // Acceptance refuses a declared zero, the resolution guard refuses a
        // computed one, and narrowing saturates rather than wrapping, so no
        // resolved value reaches the `unwrap_or`: it is tier 3, the code-baked
        // fallback literal, and this is the one accessor whose return type makes
        // that tier visible in the signature.
        NonZeroU16::new(narrow_u16(self.resolve(parameter::VOTE_SCALE)))
            .unwrap_or(FALLBACK_VOTE_SCALE)
    }

    /// FR37 anti-capture vote-interest rate.
    pub fn vote_interest(&self) -> u8 {
        narrow_u8(self.resolve(parameter::VOTE_INTEREST))
    }

    /// FR19 / FR46 per-head parent-recovery retry window, milliseconds.
    pub fn parent_recovery_per_head_retry_interval_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS))
    }

    /// FR46 module-scope parent-recovery emit cooldown, milliseconds.
    pub fn parent_recovery_min_emit_interval_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS))
    }

    /// ADR-015 `required_support`, the cap of the approval threshold:
    /// `r_eff = min(required_support, ⌊|A'|/2⌋ + 1)` and
    /// `m = min(2·r_eff − 1, |A'|)` (DEC-172).
    ///
    /// Literal-only, so it binds no chain state (DEC-197). Acceptance refuses a
    /// value outside `1 ..= MAX_AGGREGATED_SIGNATURES` (§6 check 3, DEC-075), and
    /// an absent entry is measured there by its default, so a build that cannot
    /// aggregate 40 signatures refuses a chain that keeps it (DEC-173). There is
    /// no clamp: every value that reaches this accessor is one the build honours.
    pub fn required_support(&self) -> u8 {
        narrow_u8(self.resolve(parameter::REQUIRED_SUPPORT))
    }

    /// FR45 (a) block fill threshold, percent.
    pub fn block_fill_threshold_percent(&self) -> u8 {
        narrow_u8(self.resolve(parameter::BLOCK_FILL_THRESHOLD_PERCENT))
    }

    /// Active-chain window length `W`, at most the caller's
    /// [`crate::BuildLimits::snake_chain_length_max`].
    pub fn active_chain_length(&self) -> u32 {
        narrow_u32(self.resolve(parameter::ACTIVE_CHAIN_LENGTH))
    }

    /// FR58 verification horizon `H`.
    ///
    /// Its relation to [`active_chain_length`](Self::active_chain_length),
    /// `H < W`, and the storage bound `W + 2·H ≤`
    /// [`crate::BuildLimits::max_blocks`] are upheld at acceptance: both
    /// parameters are literal-only, so the accepted values are the resolved ones.
    pub fn verification_horizon(&self) -> u32 {
        narrow_u32(self.resolve(parameter::VERIFICATION_HORIZON))
    }

    /// The network's node cap (DEC-228): every registered node id is below it.
    /// At most the caller's [`crate::BuildLimits::node_count_max`], upheld at
    /// acceptance; literal-only, so the accepted value is the resolved one.
    pub fn max_node_count(&self) -> u32 {
        narrow_u32(self.resolve(parameter::MAX_NODE_COUNT))
    }

    /// FR56 mempool replenishment interval, milliseconds.
    ///
    /// `u32` is ample: it carries 49 days of milliseconds against a default of
    /// eight and a half minutes.
    pub fn mempool_replenishment_interval_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS))
    }

    /// FR51 carry-forward custodian fee.
    pub fn custodian_fee(&self) -> u64 {
        self.resolve(parameter::CUSTODIAN_FEE)
    }

    /// Registration price.
    ///
    /// Like every parameter it takes no argument: a chain wanting a
    /// size-dependent price overrides the key with a program that reads the
    /// registered-node count through `GETCHAININFO` (specification §4.6).
    pub fn registration_price(&self) -> u64 {
        self.resolve(parameter::REGISTRATION_PRICE)
    }

    /// FR56 minimum transaction fee per byte.
    ///
    /// **The pair is not guaranteed ordered.** Acceptance checks
    /// `min <= max` on declared literals, which catches a founder's typo in
    /// `config-encoder` before a chain exists, but the relation spans two
    /// parameters and no per-parameter predicate can see both — so when either fee
    /// is computed by a program the relation is unchecked. Ratified 2026-08-18: the
    /// consumer resolves an inconsistent range **at the point of use**, and must
    /// not assume `min <= max`. Note that whatever it does must be deterministic,
    /// since both nodes read the same content and must reach the same fee. The
    /// blockchain's resolution (DEC-311): an inverted range admits no fee, so every
    /// non-exempt transaction fails the FR56 predicate. Default 1 (DEC-181): a
    /// transaction pays at least its own size.
    pub fn tx_fee_per_byte_min(&self) -> u64 {
        self.resolve(parameter::TX_FEE_PER_BYTE_MIN)
    }

    /// FR56 maximum transaction fee per byte. See
    /// [`tx_fee_per_byte_min`](Self::tx_fee_per_byte_min): the pair is not
    /// guaranteed ordered, and the consumer resolves an inconsistent range.
    pub fn tx_fee_per_byte_max(&self) -> u64 {
        self.resolve(parameter::TX_FEE_PER_BYTE_MAX)
    }

    /// FR29 deviation-replay insertion delay, milliseconds.
    pub fn deviation_replay_insertion_delay_ms(&self) -> u32 {
        narrow_u32(self.resolve(parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS))
    }

    /// FR36 (c) replay-block reward; literal-only (DEC-341).
    pub fn replay_block_reward(&self) -> u64 {
        self.resolve(parameter::REPLAY_BLOCK_REWARD)
    }

    // -- Radio parameters (literal-only by rule) --

    /// Minimum interval between echo requests, minutes.
    pub fn echo_request_minimal_interval(&self) -> u16 {
        narrow_u16(self.resolve(parameter::ECHO_REQUEST_MINIMAL_INTERVAL))
    }

    /// Target interval between echo messages, seconds.
    pub fn echo_messages_target_interval(&self) -> u8 {
        narrow_u8(self.resolve(parameter::ECHO_MESSAGES_TARGET_INTERVAL))
    }

    /// Echo-gathering timeout, minutes.
    pub fn echo_gathering_timeout(&self) -> u8 {
        narrow_u8(self.resolve(parameter::ECHO_GATHERING_TIMEOUT))
    }

    /// Delay between transmitted packets, milliseconds.
    pub fn delay_between_tx_packets(&self) -> u16 {
        narrow_u16(self.resolve(parameter::DELAY_BETWEEN_TX_PACKETS))
    }

    /// Delay between transmitted messages, seconds.
    pub fn delay_between_tx_messages(&self) -> u8 {
        narrow_u8(self.resolve(parameter::DELAY_BETWEEN_TX_MESSAGES))
    }

    /// Relay-position delay, seconds.
    pub fn relay_position_delay(&self) -> u8 {
        narrow_u8(self.resolve(parameter::RELAY_POSITION_DELAY))
    }

    /// Encoded connection-quality scoring matrix.
    ///
    /// Literal-only because it is not a scalar: the VM returns a `u64` and has
    /// no array-valued result form. The bytes are carried verbatim, and a value
    /// of at most eight bytes round-trips through the `u64` resolution path
    /// unchanged.
    pub fn scoring_matrix(&self) -> [u8; SCORING_MATRIX_LEN] {
        let value = self.resolve(parameter::SCORING_MATRIX).to_le_bytes();
        let mut matrix = [0u8; SCORING_MATRIX_LEN];
        matrix.copy_from_slice(&value[..SCORING_MATRIX_LEN]);
        matrix
    }

    /// Retry interval for missing packets, seconds.
    pub fn retry_interval_for_missing_packets(&self) -> u8 {
        narrow_u8(self.resolve(parameter::RETRY_INTERVAL_FOR_MISSING_PACKETS))
    }

    /// Maximum randomised transmit delay, milliseconds.
    pub fn tx_maximum_random_delay(&self) -> u16 {
        narrow_u16(self.resolve(parameter::TX_MAXIMUM_RANDOM_DELAY))
    }

    // -- VM parameters --

    /// Fuel budget of one program evaluation.
    pub fn vm_fuel_limit(&self) -> u32 {
        narrow_u32(self.resolve(parameter::VM_FUEL_LIMIT))
    }

    // -- Resolution --

    /// Resolves `id` through the three tiers.
    ///
    /// Tier 1 is the chain-config override, tier 2 the code-baked default, tier 3
    /// the code-baked fallback literal. A tier fails — and resolution moves to the
    /// next — when its program traps, exhausts its budget, or **returns a value
    /// outside the parameter's bound**; the last of those is what lets a bounded
    /// parameter admit a program, since acceptance cannot check a computed value.
    /// **Each tier that needs a budget starts a fresh one**: if a lower tier inherited an exhausted budget, then whenever
    /// exhaustion was the failure cause the tier below could never run, and it
    /// would be dead code. Sharing happens along the other axis — a nested
    /// `GETCONFIG` draws from the budget of the invocation that started it, so a
    /// program cannot evade the bound by composing sub-evaluations.
    fn resolve(&self, id: u8) -> u64 {
        let mut fuel = Fuel::new(self.fuel_limit());
        self.resolve_with(spec(id), &mut fuel)
    }

    /// Resolution against a caller-supplied budget — the nesting path.
    fn resolve_with(&self, spec: &ParameterSpec, fuel: &mut Fuel) -> u64 {
        // Tier 1 — the chain-config override, on the caller's budget.
        if let Some(entry) = self.entry(spec.id)
            && let Some(value) = self.evaluate(&entry, spec, fuel)
        {
            return value;
        }
        // Tier 2 — the code-baked default. A program default gets its own fresh
        // budget, which is the whole reason the tiers are separate.
        match spec.default {
            DefaultValue::Literal(value) => return value,
            DefaultValue::Program(program) => {
                let mut tier_fuel = Fuel::new(self.fuel_limit());
                if let VmOutcome::Completed(value) =
                    ConfigVm::execute(program, &[], &mut tier_fuel, self)
                    && let Some(value) = bounded(spec.id, value)
                {
                    return value;
                }
            }
        }
        // Tier 3 — the code-baked fallback literal. A constant, which is what
        // makes the accessor surface total.
        spec.fallback
    }

    /// The entry for `id` in the loaded content, if the content overrides it.
    fn entry(&self, id: u8) -> Option<ConfigValueView<'a>> {
        self.view.iter().find(|entry| entry.parameter_id() == id)
    }

    /// Evaluates one override entry, or `None` when the tier fails.
    fn evaluate(
        &self,
        entry: &ConfigValueView<'_>,
        spec: &ParameterSpec,
        fuel: &mut Fuel,
    ) -> Option<u64> {
        if entry.is_bytecode() {
            if !spec.bytecode_allowed {
                return None;
            }
            match ConfigVm::execute(entry.value(), &[], fuel, self) {
                // A computed value has to clear the same bound a declared literal
                // does. Acceptance cannot check it — it evaluates nothing — so the
                // check happens here, and a violation is treated exactly like a
                // trap: this tier failed, resolution moves on. That is what lets a
                // bounded parameter admit a program at all.
                VmOutcome::Completed(value) => bounded(spec.id, value),
                // Both non-`Completed` outcomes map onto the next tier: nothing
                // is observable to the accessor's caller, whose surface stays
                // total.
                VmOutcome::Trapped(_) | VmOutcome::OutOfFuel => None,
            }
        } else if entry.value().len() == spec.width as usize {
            Some(read_le(entry.value()))
        } else {
            None
        }
    }

    /// The budget one program evaluation may spend.
    ///
    /// `vm_fuel_limit` is literal-only precisely so that this cannot recurse:
    /// bounding every evaluation must not itself require running a program.
    fn fuel_limit(&self) -> u32 {
        narrow_u32(declared_fuel_limit(&self.view))
    }
}

impl VmHost for ActiveConfig<'_> {
    fn call(&self, func_id: u16, selector: u8, args: &[u64], fuel: &mut Fuel) -> Option<u64> {
        if func_id == HOST_READ_CHAIN_INFO {
            // The declared count must match the chain-info registry's arity —
            // the VM passes what the program claims and checks nothing.
            if args.len() != chain_info_arity(selector)? as usize {
                return None;
            }
            return self.chain_info.read(selector, args);
        }
        if func_id != HOST_RESOLVE_CONFIG || !is_allocated(selector) {
            return None;
        }
        let spec = spec(selector);
        // Parameters take no arguments (specification §4.5): a chain-derived
        // input is read through `GETCHAININFO`. `args.len()` is the count the
        // *program* declared, which the VM does not check, so a `GETCONFIG`
        // declaring any is declined here.
        if !args.is_empty() {
            return None;
        }
        // The nested evaluation draws from the caller's budget, so exhaustion
        // aborts the whole invocation rather than just this sub-evaluation.
        Some(self.resolve_with(spec, fuel))
    }
}

/// The declared `vm_fuel_limit` of a content region, or its code-baked default.
///
/// One reader for a consensus-visible number that both resolution and acceptance
/// need: two paths to it would be one edit away from disagreeing. The parameter is
/// literal-only precisely so that reading it cannot recurse — bounding every
/// evaluation must not itself require running a program (specification §4.3).
fn declared_fuel_limit(view: &ChainConfigBlockPayloadView<'_>) -> u64 {
    let spec = spec(parameter::VM_FUEL_LIMIT);
    let declared = view
        .iter()
        .find(|entry| entry.parameter_id() == spec.id)
        .filter(|entry| !entry.is_bytecode() && entry.value().len() == spec.width as usize)
        .map(|entry| read_le(entry.value()));
    match declared {
        Some(value) => value,
        None => spec.fallback,
    }
}

/// The fallback literal behind [`ActiveConfig::vote_scale`].
const FALLBACK_VOTE_SCALE: NonZeroU16 = match NonZeroU16::new(1000) {
    Some(value) => value,
    None => panic!("the vote-scale fallback literal is non-zero"),
};

/// Reads a little-endian value of up to eight bytes.
fn read_le(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    let mut index = 0;
    while index < bytes.len() && index < 8 {
        value |= (bytes[index] as u64) << (8 * index);
        index += 1;
    }
    value
}

// Narrowing is by **saturation**, consistent with the saturating arithmetic of
// the VM itself. Parameters carrying a structural invariant are not left to
// saturation — they are constrained at acceptance instead.
fn narrow_u8(value: u64) -> u8 {
    if value > u8::MAX as u64 {
        u8::MAX
    } else {
        value as u8
    }
}

fn narrow_u16(value: u64) -> u16 {
    if value > u16::MAX as u64 {
        u16::MAX
    } else {
        value as u16
    }
}

fn narrow_u32(value: u64) -> u32 {
    if value > u32::MAX as u64 {
        u32::MAX
    } else {
        value as u32
    }
}

// ---------------------------------------------------------------------------
// Acceptance
// ---------------------------------------------------------------------------

/// Accepts chain-config content, returning the length of its content region.
///
/// Runs on the **raw declared values**, before anything is loaded: this is the
/// only place where an out-of-range declared value is still visible, since once
/// a value has passed through a narrowing accessor it can no longer be
/// distinguished from a legal one. Rejection is exact evidence of invalidity per
/// FR16.
///
/// `payload` is the whole chain-config block payload — the content region plus
/// its FR7 content signature. Verifying that signature is the blockchain's FR9
/// Tier-1 responsibility and is deliberately not repeated here.
///
/// Three passes, in order:
///
/// 1. **Framing**, by `moonblokz-chain-types`: length, entry walk, derived
///    content end, duplicate identifiers, key-byte range.
/// 2. **Registry conformance**: identifier allocated, literal width exact,
///    bytecode only where the registry permits it.
/// 3. **Declared literals**: the structural bounds, on the values the content
///    states outright, plus the invariants that span two parameters.
///
/// **No program is run here.** A program may read chain-info, which no
/// acceptance-time context can supply, so checking results ahead of time would be
/// partial by construction.
/// A misbehaving program is already covered completely by the resolution model: a
/// trap or an exhausted budget fails that tier and the value falls through to the
/// code-baked default and then to the fallback literal, identically on every node
/// (§7.3). The bounds that must hold for a node to *represent* the chain all sit on
/// literal-only parameters and are therefore still checked below.
pub fn accept_content(payload: &[u8], limits: BuildLimits) -> Result<usize, ChainConfigError> {
    // The retention buffer is fixed, so content this node could not hold is not
    // content it can accept. Checked here rather than at the load site so that the
    // public pass is the whole acceptance rule.
    if payload.len() > MAX_PAYLOAD_SIZE {
        return Err(ChainConfigError::MalformedContent);
    }

    let view = ChainConfigBlockPayloadView::from_payload(payload)
        .ok_or(ChainConfigError::MalformedContent)?;

    // Pass 1 — registry conformance, every entry.
    for entry in view.iter() {
        let id = entry.parameter_id();
        let Some(spec) = parameter_spec(id) else {
            // `chain-config-unknown-key`: the key byte travels with the error so
            // the log record can name it (FR64 wires the emission).
            return Err(ChainConfigError::UnknownParameter(entry.key_byte()));
        };
        if entry.is_bytecode() {
            if !spec.bytecode_allowed {
                return Err(ChainConfigError::BytecodeNotPermitted(id));
            }
        } else if entry.value().len() != spec.width as usize {
            return Err(ChainConfigError::ValueWidthMismatch(id));
        }
    }

    // Pass 2 — the structural bounds, on the declared literals.
    //
    // **Bytecode overrides are not evaluated here.** A program may read chain-info,
    // which no acceptance-time context can supply, so any such pass is partial by
    // construction. The runtime already has the complete mechanism for a program
    // that misbehaves: a trap or an exhausted budget fails that tier and resolution
    // falls through to the code-baked default and then to the fallback literal,
    // deterministically and identically on every node (§7.3). Trusting one total mechanism is worth more than
    // adding a second, incomplete one in front of it.
    //
    // What that leaves uncovered is bounded by the registry's own value forms.
    // Every parameter whose bound must hold for the local node to *represent* the
    // chain at all — the spent-bit width, the active-chain capacity, the
    // verification horizon, the support threshold, the vote denominator, the
    // execution budget — is
    // literal-only, so its declared value is checked below. The one bounded
    // parameter that does admit a program (`block_fill_threshold_percent`) can
    // only be driven out of range into a *weaker rule* the whole chain applies
    // alike — a fill threshold that never triggers — never into a value this
    // node cannot hold. That is founder self-harm on a node-#0-signed content, not a
    // consensus split and not a representation failure.
    let mut tx_fee_min = None;
    let mut tx_fee_max = None;
    let mut window = None;
    let mut horizon = None;
    // Bit `i` is set when the content declares `CALLER_LIMITED_IDS[i]`.
    let mut caller_limited_declared = 0u8;
    let mut required_support = None;
    let mut block_size_limit = None;

    for entry in view.iter() {
        if entry.is_bytecode() {
            continue;
        }
        let spec = spec(entry.parameter_id());
        let declared = read_le(entry.value());

        check_bound(spec.id, declared)?;
        // The single-parameter checks measured against a capacity of the local
        // build. They are applied here and nowhere else: `bounded`, the resolution-time guard,
        // cannot reach them, which is the §6 safety rule made structural rather
        // than asserted.
        check_build_limit(spec.id, declared, limits)?;
        if let Some(index) = CALLER_LIMITED_IDS.iter().position(|&id| id == spec.id) {
            caller_limited_declared |= 1 << index;
        }

        match spec.id {
            parameter::TX_FEE_PER_BYTE_MIN => tx_fee_min = Some(declared),
            parameter::TX_FEE_PER_BYTE_MAX => tx_fee_max = Some(declared),
            parameter::ACTIVE_CHAIN_LENGTH => window = Some(declared),
            parameter::VERIFICATION_HORIZON => horizon = Some(declared),
            parameter::REQUIRED_SUPPORT => required_support = Some(declared),
            parameter::BLOCK_SIZE_LIMIT => block_size_limit = Some(declared),
            _ => {}
        }
    }

    // A capacity bound holds for the value the chain will *resolve*, not only for
    // the one it writes down. A content that omits a caller-limited parameter
    // resolves it to its code-baked default, so that default is measured against
    // this build exactly as a declared literal would be: a build whose capacity is
    // below the default cannot represent the chain any more than if the founder
    // had written the default out. The parameters are literal-only, so "not
    // declared as a literal" is "absent".
    for (index, &id) in CALLER_LIMITED_IDS.iter().enumerate() {
        if caller_limited_declared & (1 << index) == 0 {
            check_build_limit(id, spec(id).fallback, limits)?;
        }
    }
    // The same holds for the one per-build ceiling this crate imports: an absent
    // `required_support` resolves to its default of 40, so a backend that cannot
    // aggregate 40 signatures refuses the chain (DEC-173). It is a runtime check,
    // not a compile-time assertion, because such a build must still accept a
    // chain that declares a value it can honour.
    if required_support.is_none() {
        check_bound(
            parameter::REQUIRED_SUPPORT,
            spec(parameter::REQUIRED_SUPPORT).fallback,
        )?;
    }

    // Pass 3 — the invariants that span two parameters, and therefore cannot live
    // in a per-parameter check. A parameter absent from the content — or
    // overridden by a program, whose result is not knowable here — contributes its
    // code-baked default, which is the value resolution falls back to.
    let declared_or_default = |declared: Option<u64>, id: u8| match declared {
        Some(value) => value,
        None => spec(id).fallback,
    };

    // §6 checks 15, 16 and 21. Both parameters are literal-only, so these values
    // are exactly the ones the chain resolves and the checks are total.
    check_window_horizon(
        declared_or_default(window, parameter::ACTIVE_CHAIN_LENGTH),
        declared_or_default(horizon, parameter::VERIFICATION_HORIZON),
        limits,
    )?;

    // §6 check 20 (DEC-257, DEC-345, DEC-507). Both parameters are literal-only. `required_support`
    // passed check 2 (`≥ 1`) and check 3 (`≤ MAX_AGGREGATED_SIGNATURES`) in pass
    // 2 above, declared or by its default, so `2·r − 1` cannot underflow here:
    // keep this check after pass 2.
    check_evidence_room(
        declared_or_default(block_size_limit, parameter::BLOCK_SIZE_LIMIT),
        declared_or_default(required_support, parameter::REQUIRED_SUPPORT),
    )?;

    // The fee range is a founder-facing diagnostic, not a guarantee: `config-encoder` runs
    // this pass, so a typo in two declared literals is caught before a chain
    // exists. It cannot be a guarantee, because a computed fee is unknowable here
    // and the relation cannot be enforced at resolution either — a per-parameter
    // guard sees one value. Ratified 2026-08-18: the consumer resolves an
    // inconsistent range at the point of use, and the accessors say so.
    if declared_or_default(tx_fee_min, parameter::TX_FEE_PER_BYTE_MIN)
        > declared_or_default(tx_fee_max, parameter::TX_FEE_PER_BYTE_MAX)
    {
        return Err(ChainConfigError::BoundViolation(
            parameter::TX_FEE_PER_BYTE_MIN,
        ));
    }

    Ok(view.content().len())
}

/// A computed value, if it clears its parameter's bound.
///
/// The resolution counterpart of [`check_bound`], and deliberately the same
/// predicate: "valid" is defined once, and a program is held to exactly the
/// standard a declared literal is. Returning `None` makes an out-of-range result
/// a *tier failure* rather than a value, so resolution falls through to the
/// code-baked default and then to the fallback literal — which is what allows a
/// parameter to carry a bound and still admit a program.
///
/// # A bound that is not universal must not reach this
///
/// At acceptance, a bound measured against a compile-time constant of *this build*
/// is safe: a node that cannot honour the value rejects the chain and stops
/// participating, so there is no divergence. Here it is different — a fallback
/// keeps the node participating with a *different value*, so if two builds
/// disagreed about the bound they would disagree about the value, with no error on
/// either side. Every bound reachable from here must therefore hold identically on
/// every build. That is why the parameters bounded by a [`BuildLimits`]
/// capacity — IDs 3, 4, 21, 30 and 32 — are literal-only: their limits are the caller's
/// build's, so the decision has to stay at acceptance, where the answer is
/// rejection rather than substitution. Their checks live in separate
/// acceptance-only functions, so this one cannot reach them even by mistake. Every
/// bound a *computed* value can meet here is universal — 0, 1, 100, and the block
/// format's own `HEADER_SIZE`. The one per-build ceiling in [`check_bound`], ID
/// 10's `MAX_AGGREGATED_SIGNATURES`, belongs to a literal-only parameter, so no
/// program ever reaches it.
fn bounded(id: u8, value: u64) -> Option<u64> {
    match check_bound(id, value) {
        Ok(()) => Some(value),
        Err(_) => None,
    }
}

/// The bounds this crate can check on its own, applied to a declared value.
///
/// Each is a place where the chain states a requirement and a constant *this
/// crate can see* states what may be honoured — a universal limit, or a ceiling
/// imported from a crate below this one. Runs at acceptance on a declared literal
/// and again at resolution on a computed value, with the same predicate, so a
/// parameter bounded here may admit a program. A parameter with no bound passes.
///
/// The ceilings that belong to the *caller's* build live in [`check_build_limit`]
/// and [`check_window_horizon`] instead, which is what keeps them off the
/// resolution path.
fn check_bound(id: u8, declared: u64) -> Result<(), ChainConfigError> {
    let within = match id {
        // FR8: at zero no transaction output could ever be included in a block.
        // Universal, so it lives here; the *ceiling* is the caller's build's and
        // lives in `check_build_limit`.
        parameter::MAX_BLOCK_UTXO_OUTPUT => declared >= 1,
        // FR8 / ADR-015, §6 checks 2 and 3: below 1 there is no approval
        // threshold; above the backend's ceiling an approval-evidence block would
        // carry more signatures than this node can aggregate and verify.
        //
        // The only per-build limit in this function, reachable only from
        // acceptance because the parameter is literal-only (`PER_BUILD_LIMITED_IDS`
        // asserts that). The ceiling is imported, not caller-supplied, so the arm
        // lives here rather than in `check_build_limit` (spec §4.5 rule 4).
        parameter::REQUIRED_SUPPORT => {
            declared >= 1 && declared <= MAX_AGGREGATED_SIGNATURES as u64
        }
        // FR37: the denominator of the anti-capture rule.
        parameter::VOTE_SCALE => declared != 0,
        // The fixed header below, since a limit that cannot admit a header
        // admits no block at all and every remaining-capacity computation
        // against it underflows (check 10). Universal; the ceiling is the
        // caller's block buffer and lives in `check_build_limit` (check 5).
        parameter::BLOCK_SIZE_LIMIT => declared > HEADER_SIZE as u64,
        // A percentage.
        parameter::BLOCK_FILL_THRESHOLD_PERCENT => declared <= 100,
        // A window has to hold at least one block. The capacity above it is the
        // caller's, so it lives in `check_build_limit`. The effective floor is
        // 2: no horizon fits below a one-block window (`1 ≤ H < W`, check 15 in
        // `check_window_horizon`).
        parameter::ACTIVE_CHAIN_LENGTH => declared >= 1,
        // FR58: at zero no chain switch is admitted at all, not even to a sibling
        // of the head (§6 check 14). The relations to `W` and to the caller's
        // storage live in `check_window_horizon`.
        parameter::VERIFICATION_HORIZON => declared >= 1,
        // §6 check 17: node 0 always exists, so a cap of zero admits no chain.
        // Universal; the ceiling is the caller's node capacity (check 18).
        parameter::MAX_NODE_COUNT => declared >= 1,
        // The budget every evaluation is bounded by. At zero every program silently
        // resolves to its default with no diagnostic anywhere; unbounded above, a
        // single content could hold the core for as long as it asked.
        parameter::VM_FUEL_LIMIT => declared >= 1 && declared <= VM_FUEL_LIMIT_MAX as u64,
        // §6 check 22 (DEC-462): the minimum interval between two same-kind
        // emissions by one node. At zero ID 9 or ID 22 makes the scheduling pull
        // call back at once after every emission (FR46, NFR3); ID 8 or ID 27
        // would be safe only through another mechanism. IDs 1, 2 and 31 are waits
        // before a one-time event and keep accepting zero (DEC-411).
        parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS
        | parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS
        | parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS
        | parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS => declared >= 1,
        _ => true,
    };

    if within {
        Ok(())
    } else {
        Err(ChainConfigError::BoundViolation(id))
    }
}

/// The single-parameter bounds measured against a capacity of the **caller's**
/// build.
///
/// Separate from [`check_bound`] for a reason that is not tidiness: these are the
/// checks §6 forbids enforcing by fallback, because a node that cannot honour a
/// declared value must reject the chain rather than keep participating with a
/// different value than a differently built node resolves. Living here — where
/// only [`accept_content`] calls them — makes that structural. The resolution
/// guard has no `BuildLimits` to hand and no way to reach these arms.
///
/// Every parameter here is literal-only besides (`PER_BUILD_LIMITED_IDS`), so a
/// computed value could never arrive at one in the first place.
fn check_build_limit(id: u8, declared: u64, limits: BuildLimits) -> Result<(), ChainConfigError> {
    let within = match id {
        // FR8: above the local per-block spent-bit width the cache cannot
        // represent the outputs. Both ends do work now that the parameter is two
        // bytes wide — a declared value above the capacity is representable, so
        // this is the check that refuses it, including on a build whose cache is
        // narrower than the chain demands. `limits_are_expressible` is what keeps
        // that true, and the caller asserts it.
        parameter::MAX_BLOCK_UTXO_OUTPUT => declared <= limits.utxo_unspent_bits as u64,
        // FR8: the chain's window must fit the capacity this build allocated.
        parameter::ACTIVE_CHAIN_LENGTH => declared <= limits.snake_chain_length_max as u64,
        // §6 check 5: the chain's block-size limit must fit the block buffer this
        // build allocated (DEC-225). A chain above it cannot be held, so the node
        // refuses it here; it never judges a block it could not frame.
        parameter::BLOCK_SIZE_LIMIT => declared <= limits.block_size_max as u64,
        // §6 check 18: the chain's node cap must fit the node-indexed arrays this
        // build allocated (DEC-228). Above it a registration would have no slot.
        parameter::MAX_NODE_COUNT => declared <= limits.node_count_max as u64,
        // §6 check 19: the chain's signature scheme must be this build's (DEC-252).
        // An equality, not a ceiling: a different scheme has different wire sizes.
        parameter::SIGNATURE_SCHEME => declared == limits.signature_scheme as u64,
        _ => true,
    };

    if within {
        Ok(())
    } else {
        Err(ChainConfigError::BoundViolation(id))
    }
}

/// §6 checks 15, 16 and 21, on the resolved window `w` and horizon `h`.
///
/// - **15, `h < w`:** at `h = w`, FR58's switch bound would admit a common
///   ancestor one block below the window, which the in-place walk cannot take.
/// - **16, `w + 2·h ≤ max_blocks`:** the window, the horizon and one competing
///   branch of depth `h` must fit the caller's block storage.
/// - **21, `h ≥ 3` and `w mod K == 0`, `K` = [`clean_slot_spacing`]`(h)`
///   (D8, DEC-265, DEC-502, DEC-551):** the clean-slot rule (every block at
///   `s ≡ K − 1 (mod K)` is clean) needs the block a slot drops, `s − w`, to
///   be a slot itself, and genesis off the slots: block #1 is the chain-config
///   block (FR54), never clean, and at `K = 2` it would be a slot (at `K = 1`
///   every position would); `K ≥ 3` whenever `h ≥ 3`. Check 14 (`h ≥ 1`) has
///   already run, and check 16 bounds `h` by the build's block storage, so
///   `K` is computed in `u32` and the modulus is never by zero.
///
/// Acceptance-only, like [`check_build_limit`]: check 16 measures the caller's
/// build, and the resolution guard has no `BuildLimits` to reach it with. Both
/// parameters are literal-only, so the values here are the ones the chain
/// resolves. A violation names the horizon, the parameter all three constrain.
fn check_window_horizon(w: u64, h: u64, limits: BuildLimits) -> Result<(), ChainConfigError> {
    if h < w
        && h >= 3
        && w + 2 * h <= limits.max_blocks as u64
        && w.is_multiple_of(u64::from(clean_slot_spacing(h as u32)))
    {
        Ok(())
    } else {
        Err(ChainConfigError::BoundViolation(
            parameter::VERIFICATION_HORIZON,
        ))
    }
}

/// §6 check 20 (DEC-257, DEC-345, DEC-507) on the resolved `block_size_limit`
/// and `required_support` `r`: the approval evidence's fixed part for a full
/// subgroup (`m = 2·r − 1`, `r` signers) and one late-node entry must fit a
/// block, and so must a twin fact block (`TWIN_FACT_SIZE`, fixed). Without the
/// fixed part a deviation on this chain could never be approved; without the
/// entry the originally-top node, the late list's first entry (DEC-344),
/// would go unpenalised; without the fact block's room no twin conflict could
/// be recorded or penalised (FR71, FR72). An evidence carries exactly
/// `r_eff ≤ r` signers over `m ≤ 2·r − 1` members (DEC-347) and its fixed
/// part grows with both, so every evidence has that room. The fact term binds
/// under Schnorr at `r ≤ 3` and on every BLS chain at every `r`.
/// `HEADER_SIZE` and the aggregate size are the build's scheme's, the same on
/// every node by check 19.
///
/// Acceptance-only: it spans two literal-only parameters, like check 16. The
/// caller guarantees `1 ≤ r ≤ MAX_AGGREGATED_SIGNATURES` (checks 2 and 3). A
/// violation names the block size limit, the parameter too small for the
/// evidence or the fact block.
fn check_evidence_room(block_size_limit: u64, r: u64) -> Result<(), ChainConfigError> {
    let r = r as usize;
    let evidence = HEADER_SIZE + approval_fixed_size(2 * r - 1, r) + APPROVAL_LATE_ENTRY_SIZE;
    let fact = HEADER_SIZE + TWIN_FACT_SIZE;
    if block_size_limit >= evidence.max(fact) as u64 {
        Ok(())
    } else {
        Err(ChainConfigError::BoundViolation(
            parameter::BLOCK_SIZE_LIMIT,
        ))
    }
}

#[cfg(test)]
mod tests;
