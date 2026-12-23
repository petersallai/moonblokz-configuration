//! Tests for the chain-configuration module.
//!
//! Deterministic inputs only: no wall-clock, no randomness. Payloads are framed
//! through the real `moonblokz-chain-types` builder wherever the framing is
//! meant to be well formed, and by hand where a malformed envelope is the point.

use core::cell::{Cell, RefCell};

use moonblokz_chain_types::{
    APPROVAL_LATE_ENTRY_SIZE, CONFIG_KEY_BYTECODE_FLAG, ChainConfigPayloadBuilder, MAX_BLOCK_SIZE,
};
use moonblokz_crypto::{Crypto, CryptoTrait, PRIVATE_KEY_SIZE, SIGNATURE_SIZE};
use moonblokz_vm::opcode as op;

use super::*;

// ---------------------------------------------------------------------------
// Fixtures
// ---------------------------------------------------------------------------

/// An owned payload, so a test can keep one past the builder that framed it.
struct Payload {
    bytes: [u8; MAX_PAYLOAD_SIZE],
    len: usize,
}

impl Payload {
    fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// One override entry to frame.
enum Entry<'a> {
    Literal(u8, &'a [u8]),
    Bytecode(u8, &'a [u8]),
}

/// The build every fixture in this file is written against.
///
/// A test that needs a differently sized node states its own `BuildLimits`; the
/// wrapper below is what lets the rest say nothing about capacities at all.
const TEST_LIMITS: BuildLimits = BuildLimits {
    utxo_unspent_bits: 256,
    snake_chain_length_max: 504,
    max_blocks: 654,
    block_size_max: MAX_BLOCK_SIZE as u32,
    node_count_max: 1000,
    signature_scheme: 0,
};

const _: () = assert!(limits_are_expressible(TEST_LIMITS));

/// [`super::accept_content`] against [`TEST_LIMITS`]. Shadows the glob import on
/// purpose, so a fixture reads as the acceptance rule rather than as a build.
fn accept_content(payload: &[u8]) -> Result<usize, ChainConfigError> {
    super::accept_content(payload, TEST_LIMITS)
}

fn test_crypto() -> Crypto {
    Crypto::new([1u8; PRIVATE_KEY_SIZE])
        .ok()
        .expect("test private key should be accepted")
}

/// Frames `entries` and appends a content signature — the shape a chain-config
/// block carries.
fn frame(entries: &[Entry<'_>]) -> Payload {
    let mut builder = ChainConfigPayloadBuilder::new();
    for entry in entries {
        let result = match entry {
            Entry::Literal(id, value) => builder.add_literal(*id, value),
            Entry::Bytecode(id, program) => builder.add_bytecode(*id, program),
        };
        result.ok().expect("fixture entry should frame");
    }
    let signed = builder.build_signed(&test_crypto());
    let mut bytes = [0u8; MAX_PAYLOAD_SIZE];
    bytes[..signed.len()].copy_from_slice(signed);
    Payload {
        bytes,
        len: signed.len(),
    }
}

/// Frames a declared count and a raw entry body, bypassing the builder so that
/// malformed envelopes can be exercised. The signature trailer is opaque to this
/// crate — FR7 verification is the blockchain's Tier-1 responsibility.
fn frame_raw(count: u16, body: &[u8]) -> Payload {
    let mut bytes = [0u8; MAX_PAYLOAD_SIZE];
    bytes[0..2].copy_from_slice(&count.to_le_bytes());
    bytes[2..2 + body.len()].copy_from_slice(body);
    Payload {
        bytes,
        len: 2 + body.len() + SIGNATURE_SIZE,
    }
}

/// A content declaring the window `w` and the horizon `h`, each only when given.
fn window_and_horizon(w: Option<u32>, h: Option<u32>) -> Payload {
    let w_bytes = w.unwrap_or(0).to_le_bytes();
    let h_bytes = h.unwrap_or(0).to_le_bytes();
    let both = [
        Entry::Literal(parameter::ACTIVE_CHAIN_LENGTH, &w_bytes),
        Entry::Literal(parameter::VERIFICATION_HORIZON, &h_bytes),
    ];
    let declared: &[Entry<'_>] = match (w.is_some(), h.is_some()) {
        (true, true) => &both,
        (true, false) => &both[..1],
        (false, true) => &both[1..],
        (false, false) => &[],
    };
    frame(declared)
}

fn loaded(entries: &[Entry<'_>]) -> ChainConfiguration<NoopConfigChangeSink> {
    let payload = frame(entries);
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module
        .load_tentative(payload.as_slice())
        .expect("fixture content should be accepted");
    module
}

// -- Programs --

/// `PUSH_U8 value; RET`
const fn push_u8_program(value: u8) -> [u8; 3] {
    [op::PUSH_U8, value, op::RET]
}

/// `PUSH_U16 value; RET`
fn push_u16_program(value: u16) -> [u8; 4] {
    let bytes = value.to_le_bytes();
    [op::PUSH_U16, bytes[0], bytes[1], op::RET]
}

/// `GETCONFIG id, argc; RET`
const fn getconfig_program(id: u8, argc: u8) -> [u8; 4] {
    [op::GETCONFIG, id, argc, op::RET]
}

/// `JMP -3` — a program that never terminates, so it can only end on fuel.
const RUNAWAY_PROGRAM: [u8; 3] = [op::JMP, 0xFD, 0xFF];

/// A single unassigned opcode byte.
const UNDEFINED_OPCODE_PROGRAM: [u8; 1] = [0xC0];

/// `PUSH_U8 41; RET` — a `'static` program, so it can stand in as a code-baked
/// tier-2 default.
const PUSH_41_PROGRAM: [u8; 3] = push_u8_program(41);

/// `ARG 0; RET` — parameters take no arguments, so the operand index is out of
/// range: it traps at runtime, which acceptance does not reach.
const ARG_OUT_OF_RANGE_PROGRAM: [u8; 3] = [op::ARG, 0, op::RET];

// ---------------------------------------------------------------------------
// Defaults — the neutrality bar
// ---------------------------------------------------------------------------

#[test]
fn empty_override_set_resolves_every_default() {
    let module = loaded(&[]);
    let config = module
        .active_configuration()
        .expect("content is loaded, so a handle is available");

    // Blockchain parameters. IDs 1 / 2 follow the specification (DEC-183,
    // DEC-186), moved from 60 000 / 30 000 by Story 8.3, their first reader
    // (DEC-411).
    assert_eq!(config.inter_block_interval_ms(), 900_000);
    assert_eq!(config.grace_period_window_ms(), 240_000);
    // ID 31 (DEC-203), read since Story 8.5.
    assert_eq!(config.grace_period_step_ms(), 900_000);
    assert_eq!(config.block_size_limit(), 2015);
    assert_eq!(config.max_utxo_outputs(), 32);
    assert_eq!(config.vote_scale().get(), 1000);
    // 5 → 50 by DEC-176, → 100 by DEC-343 (the protection threshold at about
    // 50 nodes), the specification's value.
    assert_eq!(config.vote_interest(), 100);
    assert_eq!(config.parent_recovery_per_head_retry_interval_ms(), 120_000);
    assert_eq!(config.parent_recovery_min_emit_interval_ms(), 10_000);
    assert_eq!(config.required_support(), 40);
    assert_eq!(config.block_fill_threshold_percent(), 80);
    assert_eq!(config.active_chain_length(), 504);
    assert_eq!(config.mempool_replenishment_interval_ms(), 500_000);
    assert_eq!(config.custodian_fee(), 1);
    assert_eq!(config.registration_price(), 100);
    assert_eq!(config.tx_fee_per_byte_min(), 1);
    assert_eq!(config.tx_fee_per_byte_max(), 1000);
    assert_eq!(config.deviation_replay_insertion_delay_ms(), 300_000);
    assert_eq!(config.replay_block_reward(), 100);

    // Radio parameters, in their native units.
    assert_eq!(config.echo_request_minimal_interval(), 1440);
    assert_eq!(config.echo_messages_target_interval(), 100);
    assert_eq!(config.echo_gathering_timeout(), 10);
    assert_eq!(config.delay_between_tx_packets(), 200);
    assert_eq!(config.delay_between_tx_messages(), 20);
    assert_eq!(config.relay_position_delay(), 10);
    assert_eq!(config.scoring_matrix(), [255, 243, 65, 82, 143]);
    assert_eq!(config.retry_interval_for_missing_packets(), 60);
    assert_eq!(config.tx_maximum_random_delay(), 200);

    // VM parameters.
    assert_eq!(config.vm_fuel_limit(), 20_000);

    // DEC-228 network node cap.
    assert_eq!(config.max_node_count(), 1000);

    // FR58 verification horizon.
    assert_eq!(config.verification_horizon(), 50);
}

#[test]
fn every_default_satisfies_its_own_bound() {
    // Most absent parameters are not bound-checked at acceptance, so both
    // code-baked tiers have to be in range by construction. A literal default and its
    // fallback are the same value; a program default is checked through its
    // fallback, which is the value a failing program lands on.
    for spec in REGISTRY.iter() {
        check_bound(spec.id, spec.fallback)
            .expect("every code-baked fallback literal must satisfy its structural bound");
        if let DefaultValue::Literal(default) = spec.default {
            check_bound(spec.id, default)
                .expect("every code-baked default must satisfy its structural bound");
        }
    }
}

#[test]
fn no_configuration_yields_no_handle() {
    let module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    assert!(module.active_configuration().is_none());
    assert!(module.tentative_content().is_none());
    assert!(module.durable_content().is_none());
    assert!(!module.is_durable_locked());
}

// ---------------------------------------------------------------------------
// Resolution
// ---------------------------------------------------------------------------

#[test]
fn literal_override_wins_over_the_default() {
    let module = loaded(&[Entry::Literal(
        parameter::INTER_BLOCK_INTERVAL_MS,
        &45_000u32.to_le_bytes(),
    )]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.inter_block_interval_ms(), 45_000);
    // An untouched parameter still resolves to its default.
    assert_eq!(config.grace_period_window_ms(), 240_000);
}

#[test]
fn bytecode_override_is_evaluated() {
    let program = push_u8_program(7);
    let module = loaded(&[Entry::Bytecode(parameter::VOTE_INTEREST, &program)]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.vote_interest(), 7);
}

#[test]
fn bytecode_reads_another_parameter_of_the_same_content() {
    // `grace_period_window_ms = inter_block_interval_ms / 2`, reading identifier 1
    // rather than restating its value.
    let program = [
        op::GETCONFIG,
        parameter::INTER_BLOCK_INTERVAL_MS,
        0,
        op::PUSH_U8,
        2,
        op::DIV,
        op::RET,
    ];
    let module = loaded(&[
        Entry::Literal(parameter::INTER_BLOCK_INTERVAL_MS, &90_000u32.to_le_bytes()),
        Entry::Bytecode(parameter::GRACE_PERIOD_WINDOW_MS, &program),
    ]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.grace_period_window_ms(), 45_000);
}

#[test]
fn nested_resolution_sees_the_referenced_parameter_default() {
    // Identifier 1 is not overridden, so the nested resolution falls to its
    // code-baked default and the caller still gets a value.
    let program = [
        op::GETCONFIG,
        parameter::INTER_BLOCK_INTERVAL_MS,
        0,
        op::RET,
    ];
    let module = loaded(&[Entry::Bytecode(parameter::GRACE_PERIOD_WINDOW_MS, &program)]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.grace_period_window_ms(), 900_000);
}

#[test]
fn a_getconfig_declaring_an_argument_is_declined() {
    // `GETCONFIG 1, 1` declares one argument, and parameters take none. The host
    // is where that is caught; it reaches the program as a failed call and the
    // tier falls through.
    let program = [
        op::PUSH_U8,
        0,
        op::GETCONFIG,
        parameter::INTER_BLOCK_INTERVAL_MS,
        1,
        op::RET,
    ];
    let module = loaded(&[Entry::Bytecode(parameter::REGISTRATION_PRICE, &program)]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.registration_price(), 100);
}

#[test]
fn an_unallocated_identifier_is_declined_at_the_host_seam() {
    let program = getconfig_program(120, 0);
    let module = loaded(&[Entry::Bytecode(parameter::REGISTRATION_PRICE, &program)]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.registration_price(), 100);
}

#[test]
fn a_program_reading_an_argument_traps_and_falls_back_to_the_default() {
    // Parameters take no arguments, so `ARG 0` is an operand index out of range:
    // a runtime condition, and the tier falls through.
    let module = loaded(&[Entry::Bytecode(
        parameter::REGISTRATION_PRICE,
        &ARG_OUT_OF_RANGE_PROGRAM,
    )]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.registration_price(), 100);
}

#[test]
fn registration_price_follows_the_node_count_through_chain_info() {
    // `registration_price = 5 · registered_node_count` — what was an accessor
    // argument is now read by the program itself.
    let program = [
        op::GETCHAININFO,
        chain_info::REGISTERED_NODE_COUNT,
        0,
        op::PUSH_U8,
        5,
        op::MUL,
        op::RET,
    ];
    let module = loaded(&[Entry::Bytecode(parameter::REGISTRATION_PRICE, &program)]);
    let config = module.active_configuration().expect("handle");
    assert_eq!(config.registration_price(), 100, "unbound: the default");
    let config = module.active_configuration().expect("handle");
    assert_eq!(
        config
            .with_chain_info(&FixedNodeCount(200))
            .registration_price(),
        1000
    );
}

#[test]
fn a_narrower_accessor_saturates() {
    let program = push_u16_program(300);
    let module = loaded(&[Entry::Bytecode(parameter::VOTE_INTEREST, &program)]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.vote_interest(), u8::MAX);
}

#[test]
fn the_fuel_limit_override_bounds_evaluation() {
    // One unit buys nothing: the program cannot complete, so the tier fails and
    // the default stands. The limit is chain configuration precisely because it
    // decides which programs complete, and therefore which values a node reads.
    let program = [op::PUSH_U8, 9, op::RET];
    let module = loaded(&[
        Entry::Literal(parameter::VM_FUEL_LIMIT, &1u32.to_le_bytes()),
        Entry::Bytecode(parameter::REGISTRATION_PRICE, &program),
    ]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.vm_fuel_limit(), 1);
    assert_eq!(config.registration_price(), 100);
}

#[test]
fn each_accessor_invocation_starts_from_a_fresh_budget() {
    // A program that costs most of a small budget still resolves on every call:
    // budgets are per invocation, not drawn from a running total.
    let program = [op::PUSH_U8, 1, op::PUSH_U8, 2, op::ADD, op::RET];
    let module = loaded(&[
        Entry::Literal(parameter::VM_FUEL_LIMIT, &4u32.to_le_bytes()),
        Entry::Bytecode(parameter::REGISTRATION_PRICE, &program),
    ]);
    let config = module.active_configuration().expect("handle");

    for _ in 0..8 {
        assert_eq!(config.registration_price(), 3);
    }
}

// ---------------------------------------------------------------------------
// Tier 2 — the code-baked default as a program
// ---------------------------------------------------------------------------
//
// No parameter in the registry carries a program default, so these exercise the
// resolution mechanism through a synthetic spec rather than through content. That
// is the point: the tier has to work before a registry entry relies on it.

#[test]
fn a_program_default_resolves_as_tier_two() {
    let module = loaded(&[]);
    let config = module.active_configuration().expect("handle");
    let spec = spec_of_program(parameter::CUSTODIAN_FEE, 8, true, &PUSH_41_PROGRAM, 7);

    let mut fuel = Fuel::new(config.fuel_limit());
    assert_eq!(config.resolve_with(&spec, &mut fuel), 41);
}

#[test]
fn a_program_default_that_fails_falls_through_to_the_fallback_literal() {
    let module = loaded(&[]);
    let config = module.active_configuration().expect("handle");
    let spec = spec_of_program(
        parameter::CUSTODIAN_FEE,
        8,
        true,
        &UNDEFINED_OPCODE_PROGRAM,
        7,
    );

    let mut fuel = Fuel::new(config.fuel_limit());
    assert_eq!(config.resolve_with(&spec, &mut fuel), 7);
}

#[test]
fn tier_two_starts_from_a_fresh_budget_after_tier_one_exhausts_one() {
    // The override traps at runtime — an operand index out of range, which
    // acceptance does not reach — and the incoming budget is empty, which is
    // what an exhausted tier-1 evaluation
    // leaves behind. Tier 2 must still run, or every fuel-caused failure would
    // skip it and the tier would be dead code in exactly the case it exists for.
    let module = loaded(&[Entry::Bytecode(
        parameter::REGISTRATION_PRICE,
        &ARG_OUT_OF_RANGE_PROGRAM,
    )]);
    let config = module.active_configuration().expect("handle");
    let spec = spec_of_program(parameter::REGISTRATION_PRICE, 8, true, &PUSH_41_PROGRAM, 7);

    let mut exhausted = Fuel::new(0);
    assert_eq!(config.resolve_with(&spec, &mut exhausted), 41);
}

// ---------------------------------------------------------------------------
// Nesting and cycles
// ---------------------------------------------------------------------------

#[test]
fn a_self_referential_program_resolves_to_the_default_it_cannot_reach() {
    // `grace_period_window_ms = GETCONFIG grace_period_window_ms`. The host
    // re-enters the VM, and the depth counter travels in `Fuel`, so the recursion
    // stops at the fixed nesting limit rather than on the native stack. The
    // innermost `GETCONFIG` traps, that tier fails, and the sub-evaluation returns
    // the code-baked default — so the outer program *completes*, carrying the
    // default outward. Acceptance therefore accepts the content: a cycle is a
    // runtime condition with the ordinary fallback outcome, not invalidity.
    let program = getconfig_program(parameter::GRACE_PERIOD_WINDOW_MS, 0);
    let module = loaded(&[Entry::Bytecode(parameter::GRACE_PERIOD_WINDOW_MS, &program)]);
    let config = module.active_configuration().expect("handle");

    assert_eq!(config.grace_period_window_ms(), 240_000);
    // Deterministic, which is what makes it safe: the depth limit and the fuel
    // budget are both chain-fixed, so every node reaches the same value.
    assert_eq!(config.grace_period_window_ms(), 240_000);
}

#[test]
fn a_two_parameter_cycle_terminates_the_same_way() {
    let first = getconfig_program(parameter::GRACE_PERIOD_WINDOW_MS, 0);
    let second = getconfig_program(parameter::INTER_BLOCK_INTERVAL_MS, 0);
    let module = loaded(&[
        Entry::Bytecode(parameter::INTER_BLOCK_INTERVAL_MS, &first),
        Entry::Bytecode(parameter::GRACE_PERIOD_WINDOW_MS, &second),
    ]);
    let config = module.active_configuration().expect("handle");

    // Each side bottoms out on the other's default once the nesting limit bites.
    assert_eq!(config.inter_block_interval_ms(), 240_000);
    assert_eq!(config.grace_period_window_ms(), 900_000);
}

// ---------------------------------------------------------------------------
// Registry conformance
// ---------------------------------------------------------------------------

#[test]
fn an_unallocated_identifier_is_rejected_with_its_key_byte() {
    let payload = frame(&[Entry::Literal(120, &[1])]);
    let error = accept_content(payload.as_slice()).expect_err("identifier 120 is unallocated");
    assert!(matches!(error, ChainConfigError::UnknownParameter(120)));

    // The bytecode form carries the flag bit into the log record, so an operator
    // sees the byte as written.
    let program = push_u8_program(1);
    let payload = frame(&[Entry::Bytecode(120, &program)]);
    let error = accept_content(payload.as_slice()).expect_err("identifier 120 is unallocated");
    assert!(matches!(
        error,
        ChainConfigError::UnknownParameter(byte) if byte == 120 | CONFIG_KEY_BYTECODE_FLAG
    ));
}

#[test]
fn every_duration_is_four_bytes_wide() {
    // The declared widths are permanent wire format, so the rule is pinned by a
    // test rather than only by the table: every millisecond duration takes a
    // `u32`, and the eight-byte form they used to take is now malformed.
    for id in [
        parameter::INTER_BLOCK_INTERVAL_MS,
        parameter::GRACE_PERIOD_WINDOW_MS,
        parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS,
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
        parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS,
    ] {
        let four = frame(&[Entry::Literal(id, &900_000u32.to_le_bytes())]);
        assert!(
            accept_content(four.as_slice()).is_ok(),
            "identifier {id} should accept a four-byte literal"
        );

        let eight = frame(&[Entry::Literal(id, &900_000u64.to_le_bytes())]);
        assert!(
            matches!(
                accept_content(eight.as_slice()),
                Err(ChainConfigError::ValueWidthMismatch(rejected)) if rejected == id
            ),
            "identifier {id} should refuse an eight-byte literal"
        );
    }

    // The value-typed parameters are untouched: only durations narrowed.
    let module = loaded(&[Entry::Literal(
        parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
        &900_000u32.to_le_bytes(),
    )]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .mempool_replenishment_interval_ms(),
        900_000
    );
}

#[test]
fn a_width_mismatched_literal_is_rejected() {
    // Four bytes under an eight-byte parameter: `custodian_fee` is a value, not a
    // duration, so it stays `u64`.
    let payload = frame(&[Entry::Literal(
        parameter::CUSTODIAN_FEE,
        &1u32.to_le_bytes(),
    )]);
    let error = accept_content(payload.as_slice()).expect_err("width must match exactly");
    assert!(matches!(
        error,
        ChainConfigError::ValueWidthMismatch(parameter::CUSTODIAN_FEE)
    ));

    // And eight bytes under a four-byte one: every duration is `u32`
    // milliseconds, so the wide form its accessor used to take is malformed.
    let payload = frame(&[Entry::Literal(
        parameter::INTER_BLOCK_INTERVAL_MS,
        &1u64.to_le_bytes(),
    )]);
    let error = accept_content(payload.as_slice()).expect_err("width must match exactly");
    assert!(matches!(
        error,
        ChainConfigError::ValueWidthMismatch(parameter::INTER_BLOCK_INTERVAL_MS)
    ));
}

#[test]
fn bytecode_under_a_literal_only_parameter_is_rejected() {
    // The set is derived from the registry rather than written out here, so a
    // parameter whose form changes cannot silently escape this test -- which is how
    // the hand-written list drifted more than once while the value-form rules were
    // being settled.
    let program = push_u8_program(4);
    let mut checked = 0;
    for id in 1..=PARAMETER_COUNT as u8 {
        let spec = parameter_spec(id).expect("identifiers are allocated densely");
        if spec.bytecode_allowed {
            continue;
        }
        let payload = frame(&[Entry::Bytecode(id, &program)]);
        assert!(
            matches!(accept_content(payload.as_slice()),
                     Err(ChainConfigError::BytecodeNotPermitted(rejected)) if rejected == id),
            "identifier {id} is literal-only and must refuse a program"
        );
        checked += 1;
    }
    // Every radio identifier is in that set by rule, so the count cannot fall below
    // the nine of them plus the four non-radio literal-only parameters.
    assert!(
        checked >= 13,
        "only {checked} literal-only parameters found; the rules require at least 13"
    );
}

#[test]
fn a_duplicate_identifier_is_malformed_framing() {
    let payload = frame_raw(
        2,
        &[
            parameter::VOTE_INTEREST,
            1,
            5,
            parameter::VOTE_INTEREST | CONFIG_KEY_BYTECODE_FLAG,
            1,
            5,
        ],
    );
    let error = accept_content(payload.as_slice()).expect_err("a duplicate key is malformed");
    assert!(matches!(error, ChainConfigError::MalformedContent));
}

#[test]
fn the_unusable_key_bytes_are_malformed_framing() {
    for key_byte in [0x00u8, 0x7F, 0x80, 0xFF] {
        let payload = frame_raw(1, &[key_byte, 1, 5]);
        let error = accept_content(payload.as_slice()).expect_err("key byte must be usable");
        assert!(matches!(error, ChainConfigError::MalformedContent));
    }
}

#[test]
fn a_payload_over_the_retention_buffer_is_refused() {
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    let oversized = [0u8; MAX_PAYLOAD_SIZE + 1];
    let error = module
        .load_tentative(&oversized)
        .expect_err("the retention buffer is fixed");
    assert!(matches!(error, ChainConfigError::MalformedContent));
    assert!(module.active_configuration().is_none());
}

// ---------------------------------------------------------------------------
// Structural bounds
// ---------------------------------------------------------------------------

#[test]
fn required_support_is_bounded_by_the_backend_ceiling() {
    // §6 checks 2 and 3 (DEC-075): the chain states the approval threshold's cap,
    // and this build states how many signatures it can aggregate and verify.
    for ok in [1, MAX_AGGREGATED_SIGNATURES as u8] {
        let payload = frame(&[Entry::Literal(parameter::REQUIRED_SUPPORT, &[ok])]);
        assert!(
            accept_content(payload.as_slice()).is_ok(),
            "{ok} is in range"
        );
    }
    for bad in [0, MAX_AGGREGATED_SIGNATURES as u8 + 1] {
        let payload = frame(&[Entry::Literal(parameter::REQUIRED_SUPPORT, &[bad])]);
        assert!(
            matches!(
                accept_content(payload.as_slice()),
                Err(ChainConfigError::BoundViolation(
                    parameter::REQUIRED_SUPPORT
                ))
            ),
            "{bad} is out of range"
        );
    }

    // No clamp: an accepted value resolves as declared.
    let module = loaded(&[Entry::Literal(
        parameter::REQUIRED_SUPPORT,
        &[MAX_AGGREGATED_SIGNATURES as u8],
    )]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .required_support(),
        MAX_AGGREGATED_SIGNATURES as u8
    );
}

#[test]
fn required_support_is_literal_only() {
    // DEC-197: the threshold binds no chain state, and its ceiling is a per-build
    // constant, which must never be enforced by fallback (§6).
    let program = push_u8_program(4);
    let payload = frame(&[Entry::Bytecode(parameter::REQUIRED_SUPPORT, &program)]);
    assert!(matches!(
        accept_content(payload.as_slice()),
        Err(ChainConfigError::BytecodeNotPermitted(
            parameter::REQUIRED_SUPPORT
        ))
    ));
}

#[test]
fn an_absent_required_support_is_measured_by_its_default() {
    // DEC-173: an absent ID 10 resolves to 40, and acceptance measures that value
    // against the backend ceiling. The reference backends aggregate 50, so the
    // chain is accepted; a backend below 40 would refuse it at this check.
    const _: () = assert!(MAX_AGGREGATED_SIGNATURES >= 40);
    let payload = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[9])]);
    assert!(accept_content(payload.as_slice()).is_ok());
    let module = loaded(&[Entry::Literal(parameter::VOTE_INTEREST, &[9])]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .required_support(),
        40
    );
}

#[test]
fn vote_scale_may_not_be_zero() {
    let accepted = frame(&[Entry::Literal(parameter::VOTE_SCALE, &1u16.to_le_bytes())]);
    assert!(accept_content(accepted.as_slice()).is_ok());

    let zero = frame(&[Entry::Literal(parameter::VOTE_SCALE, &0u16.to_le_bytes())]);
    assert!(matches!(
        accept_content(zero.as_slice()),
        Err(ChainConfigError::BoundViolation(parameter::VOTE_SCALE))
    ));
}

#[test]
fn block_size_limit_is_bounded_by_the_build_block_buffer() {
    // §6 check 5 (DEC-225): the ceiling is the caller's `block_size_max`, a
    // build capacity, so it lives in `check_build_limit`, off the resolution path.
    let at_bound = frame(&[Entry::Literal(
        parameter::BLOCK_SIZE_LIMIT,
        &TEST_LIMITS.block_size_max.to_le_bytes(),
    )]);
    assert!(accept_content(at_bound.as_slice()).is_ok());

    let over = frame(&[Entry::Literal(
        parameter::BLOCK_SIZE_LIMIT,
        &(TEST_LIMITS.block_size_max + 1).to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(over.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::BLOCK_SIZE_LIMIT
        ))
    ));
    assert!(check_bound(parameter::BLOCK_SIZE_LIMIT, u64::from(u32::MAX)).is_ok());

    // A build whose buffer is below the default refuses a content that leaves
    // the limit undeclared: the chain resolves 2015, which it cannot hold.
    let small_buffer = BuildLimits {
        block_size_max: 2014,
        ..TEST_LIMITS
    };
    assert!(matches!(
        super::accept_content(frame(&[]).as_slice(), small_buffer),
        Err(ChainConfigError::BoundViolation(
            parameter::BLOCK_SIZE_LIMIT
        ))
    ));

    // A larger build holds a limit above `u16` (DEC-227: four bytes wide).
    let large_buffer = BuildLimits {
        block_size_max: 4 * 1024 * 1024,
        ..TEST_LIMITS
    };
    let large = frame(&[Entry::Literal(
        parameter::BLOCK_SIZE_LIMIT,
        &(4u32 * 1024 * 1024).to_le_bytes(),
    )]);
    assert!(super::accept_content(large.as_slice(), large_buffer).is_ok());
    assert!(matches!(
        accept_content(large.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::BLOCK_SIZE_LIMIT
        ))
    ));

    // The `u32` extremes: a build stating the largest expressible capacities
    // accepts a content declaring them.
    let extreme_build = BuildLimits {
        block_size_max: u32::MAX - 1,
        snake_chain_length_max: u32::MAX - 1,
        max_blocks: u32::MAX - 1,
        node_count_max: u32::MAX - 1,
        ..TEST_LIMITS
    };
    assert!(limits_are_expressible(extreme_build));
    let extreme = frame(&[
        Entry::Literal(parameter::BLOCK_SIZE_LIMIT, &(u32::MAX - 1).to_le_bytes()),
        // `W` a multiple of `H` (check 21), with `W + 2·H` below the capacity.
        Entry::Literal(
            parameter::ACTIVE_CHAIN_LENGTH,
            &(u32::MAX - 295).to_le_bytes(),
        ),
        Entry::Literal(parameter::VERIFICATION_HORIZON, &100u32.to_le_bytes()),
        Entry::Literal(parameter::MAX_NODE_COUNT, &(u32::MAX - 1).to_le_bytes()),
    ]);
    assert!(super::accept_content(extreme.as_slice(), extreme_build).is_ok());

    // The floor is universal (check 10): a limit that cannot admit a header
    // admits no block at all, and every remaining-capacity computation against
    // it underflows. Acceptance now asks for more than the floor (check 20: an
    // evidence's fixed part must fit), so the floor is pinned on the guard.
    assert!(check_bound(parameter::BLOCK_SIZE_LIMIT, HEADER_SIZE as u64 + 1).is_ok());
    assert!(check_bound(parameter::BLOCK_SIZE_LIMIT, HEADER_SIZE as u64).is_err());

    let at_header = frame(&[Entry::Literal(
        parameter::BLOCK_SIZE_LIMIT,
        &(HEADER_SIZE as u32).to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(at_header.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::BLOCK_SIZE_LIMIT
        ))
    ));
}

#[test]
fn active_chain_length_is_bounded_by_the_compile_time_capacity() {
    let at_bound = frame(&[Entry::Literal(
        parameter::ACTIVE_CHAIN_LENGTH,
        &TEST_LIMITS.snake_chain_length_max.to_le_bytes(),
    )]);
    assert!(accept_content(at_bound.as_slice()).is_ok());

    let over = frame(&[Entry::Literal(
        parameter::ACTIVE_CHAIN_LENGTH,
        &(TEST_LIMITS.snake_chain_length_max + 1).to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(over.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::ACTIVE_CHAIN_LENGTH
        ))
    ));

    // A window of one block admits no horizon: `1 ≤ H < W` is empty (§6 check
    // 15), so the content is refused whatever `H` it declares.
    for h in [None, Some(1u32)] {
        let at_one = window_and_horizon(Some(1), h);
        assert!(matches!(
            accept_content(at_one.as_slice()),
            Err(ChainConfigError::BoundViolation(
                parameter::VERIFICATION_HORIZON
            ))
        ));
    }
    // The smallest acceptable window is 6 with a horizon of 3: check 21 asks for
    // `H ≥ 3` dividing `W`, and check 15 for `H < W`, so 2 to 5 admit none.
    for w in 2u32..6 {
        for h in 1..w {
            assert!(
                matches!(
                    accept_content(window_and_horizon(Some(w), Some(h)).as_slice()),
                    Err(ChainConfigError::BoundViolation(
                        parameter::VERIFICATION_HORIZON
                    ))
                ),
                "W = {w}, H = {h}"
            );
        }
    }
    let at_six = frame(&[
        Entry::Literal(parameter::ACTIVE_CHAIN_LENGTH, &6u32.to_le_bytes()),
        Entry::Literal(parameter::VERIFICATION_HORIZON, &3u32.to_le_bytes()),
    ]);
    assert!(accept_content(at_six.as_slice()).is_ok());

    let zero = frame(&[Entry::Literal(
        parameter::ACTIVE_CHAIN_LENGTH,
        &0u32.to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(zero.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::ACTIVE_CHAIN_LENGTH
        ))
    ));
}

#[test]
fn max_utxo_outputs_reads_the_whole_capacity() {
    // The point of the two-byte width, exercised through the accessor: a chain may
    // declare the top of the spent-bit capacity and read it back unchanged. Every
    // other test on this parameter goes through `accept_content` or `check_bound`,
    // where a `u8` left on the resolution path would saturate at 255 unnoticed.
    let module = loaded(&[Entry::Literal(
        parameter::MAX_BLOCK_UTXO_OUTPUT,
        &TEST_LIMITS.utxo_unspent_bits.to_le_bytes(),
    )]);
    let config = module
        .active_configuration()
        .expect("content is loaded, so a handle is available");
    assert_eq!(config.max_utxo_outputs(), TEST_LIMITS.utxo_unspent_bits);
}

#[test]
fn every_caller_limited_identifier_is_constrained() {
    // The list that names the caller-supplied ceilings and the function that
    // applies them must not drift apart, in either direction. An entry with no arm
    // would leave a capacity silently unenforced at acceptance; an arm with no
    // entry would leave the literal-only assertion — the one thing keeping a
    // caller-supplied ceiling off the resolution path — not covering it.
    //
    // A capacity of zero makes any declared value a violation, so one case per
    // entry is enough to prove an arm exists.
    let none = BuildLimits {
        utxo_unspent_bits: 0,
        snake_chain_length_max: 0,
        max_blocks: 0,
        block_size_max: 0,
        node_count_max: 0,
        signature_scheme: 0,
    };
    for id in CALLER_LIMITED_IDS {
        assert!(
            matches!(
                check_build_limit(id, 1, none),
                Err(ChainConfigError::BoundViolation(refused)) if refused == id
            ),
            "identifier {id} is in CALLER_LIMITED_IDS but check_build_limit does not constrain it"
        );
    }

    // And the converse: nothing outside the list is constrained here, so an arm
    // added without a list entry fails this too.
    for id in 1..=PARAMETER_COUNT as u8 {
        if CALLER_LIMITED_IDS.contains(&id) {
            continue;
        }
        assert!(
            check_build_limit(id, u64::MAX, none).is_ok(),
            "identifier {id} is constrained by check_build_limit but is not in CALLER_LIMITED_IDS"
        );
    }
}

#[test]
fn a_smaller_build_refuses_what_the_reference_build_accepts() {
    // The two capacities are the caller's, so the same content can be acceptable
    // to one node and not to another — which is the point of the check rather
    // than a flaw in it: a node that cannot represent the declared value has to
    // reject the chain, not quietly resolve a different value than its neighbour.
    // This is also the only test that exercises `BuildLimits` as a parameter
    // rather than as the fixture's fixed reference.
    let wide = frame(&[Entry::Literal(
        parameter::MAX_BLOCK_UTXO_OUTPUT,
        &200u16.to_le_bytes(),
    )]);
    assert!(super::accept_content(wide.as_slice(), TEST_LIMITS).is_ok());
    let narrow_cache = BuildLimits {
        utxo_unspent_bits: 128,
        ..TEST_LIMITS
    };
    assert!(matches!(
        super::accept_content(wide.as_slice(), narrow_cache),
        Err(ChainConfigError::BoundViolation(
            parameter::MAX_BLOCK_UTXO_OUTPUT
        ))
    ));

    let long_window = frame(&[Entry::Literal(
        parameter::ACTIVE_CHAIN_LENGTH,
        &204u32.to_le_bytes(),
    )]);
    assert!(super::accept_content(long_window.as_slice(), TEST_LIMITS).is_ok());
    let short_window = BuildLimits {
        snake_chain_length_max: 100,
        ..TEST_LIMITS
    };
    assert!(matches!(
        super::accept_content(long_window.as_slice(), short_window),
        Err(ChainConfigError::BoundViolation(
            parameter::ACTIVE_CHAIN_LENGTH
        ))
    ));
}

#[test]
fn an_absent_capacity_parameter_is_measured_by_its_default() {
    // Omitting a caller-limited parameter does not exempt it: the chain resolves
    // the code-baked default, so a build that cannot hold the default cannot hold
    // the chain. Checked on both capacities, each one below its default in turn.
    let empty = frame(&[]);
    assert!(super::accept_content(empty.as_slice(), TEST_LIMITS).is_ok());

    let short_window = BuildLimits {
        snake_chain_length_max: 499,
        ..TEST_LIMITS
    };
    assert!(matches!(
        super::accept_content(empty.as_slice(), short_window),
        Err(ChainConfigError::BoundViolation(
            parameter::ACTIVE_CHAIN_LENGTH
        ))
    ));
    // A capacity exactly at a default holds it (`W + 2·H` = 604, below the
    // reference build's 654).
    let at_defaults = BuildLimits {
        utxo_unspent_bits: 32,
        snake_chain_length_max: 504,
        max_blocks: 604,
        block_size_max: 2015,
        node_count_max: 1000,
        signature_scheme: 0,
    };
    assert!(super::accept_content(empty.as_slice(), at_defaults).is_ok());

    let narrow_cache = BuildLimits {
        utxo_unspent_bits: 31,
        ..TEST_LIMITS
    };
    assert!(matches!(
        super::accept_content(empty.as_slice(), narrow_cache),
        Err(ChainConfigError::BoundViolation(
            parameter::MAX_BLOCK_UTXO_OUTPUT
        ))
    ));

    // Declaring a value the build can hold is what such a build needs, and the
    // default it replaces is then not measured at all.
    let fits_both = frame(&[
        Entry::Literal(parameter::ACTIVE_CHAIN_LENGTH, &456u32.to_le_bytes()),
        Entry::Literal(parameter::MAX_BLOCK_UTXO_OUTPUT, &31u16.to_le_bytes()),
    ]);
    // `W = 456` (a multiple of the default `H = 50`'s `K = 12`, check 21)
    // needs `456 + 2·50` blocks of storage.
    let small_build = BuildLimits {
        utxo_unspent_bits: 31,
        snake_chain_length_max: 499,
        max_blocks: 599,
        block_size_max: 2015,
        node_count_max: 1000,
        signature_scheme: 0,
    };
    assert!(super::accept_content(fits_both.as_slice(), small_build).is_ok());
}

/// DEC-252: the chain names its signature scheme in ID 33 and the build must match it
/// (§6 check 19, an equality). An absent entry is a `schnorr` chain (default 0).
#[test]
fn signature_scheme_must_equal_the_build_scheme() {
    let scheme = |n: u8| frame(&[Entry::Literal(parameter::SIGNATURE_SCHEME, &[n])]);
    let refused = |payload: &[u8], limits: BuildLimits| {
        matches!(
            super::accept_content(payload, limits),
            Err(ChainConfigError::BoundViolation(
                parameter::SIGNATURE_SCHEME
            ))
        )
    };
    for build in 0..=2u8 {
        let limits = BuildLimits {
            signature_scheme: build,
            ..TEST_LIMITS
        };
        for declared in 0..=3u8 {
            if declared == build {
                assert!(super::accept_content(scheme(declared).as_slice(), limits).is_ok());
            } else {
                assert!(refused(scheme(declared).as_slice(), limits));
            }
        }
        // Absent: measured by its default, 0 (`schnorr`).
        if build == 0 {
            assert!(super::accept_content(frame(&[]).as_slice(), limits).is_ok());
        } else {
            assert!(refused(frame(&[]).as_slice(), limits));
        }
    }
    // A bytecode entry is refused: the parameter is literal-only.
    let program = frame(&[Entry::Bytecode(
        parameter::SIGNATURE_SCHEME,
        &PUSH_41_PROGRAM,
    )]);
    assert!(matches!(
        super::accept_content(program.as_slice(), TEST_LIMITS),
        Err(ChainConfigError::BytecodeNotPermitted(
            parameter::SIGNATURE_SCHEME
        ))
    ));
}

/// A capacity at the top of its parameter's four-byte width would make a
/// violation unframable, so `limits_are_expressible` must refuse it — for the
/// block buffer and the node capacity alike (Story 6.15).
#[test]
fn a_capacity_at_the_top_of_its_width_is_not_expressible() {
    assert!(limits_are_expressible(TEST_LIMITS));
    assert!(!limits_are_expressible(BuildLimits {
        block_size_max: u32::MAX,
        ..TEST_LIMITS
    }));
    assert!(!limits_are_expressible(BuildLimits {
        node_count_max: u32::MAX,
        ..TEST_LIMITS
    }));
    assert!(limits_are_expressible(BuildLimits {
        block_size_max: u32::MAX - 1,
        node_count_max: u32::MAX - 1,
        ..TEST_LIMITS
    }));
}

/// DEC-228: the network's node cap is chain parameter ID 32, floored at 1 (§6
/// check 17, universal) and capped by the build's node capacity (check 18).
#[test]
fn max_node_count_is_bounded_by_the_build_node_capacity() {
    let cap = |n: u32| frame(&[Entry::Literal(parameter::MAX_NODE_COUNT, &n.to_le_bytes())]);
    let refused = |payload: &[u8], limits: BuildLimits| {
        matches!(
            super::accept_content(payload, limits),
            Err(ChainConfigError::BoundViolation(parameter::MAX_NODE_COUNT))
        )
    };
    // Check 17, and the resolution guard holds the same floor.
    assert!(refused(cap(0).as_slice(), TEST_LIMITS));
    assert!(check_bound(parameter::MAX_NODE_COUNT, 0).is_err());
    // Check 18: equal holds, one above is refused.
    assert!(super::accept_content(cap(1000).as_slice(), TEST_LIMITS).is_ok());
    assert!(refused(cap(1001).as_slice(), TEST_LIMITS));
    // An absent cap is measured by its default, 1000.
    let small_build = BuildLimits {
        node_count_max: 999,
        ..TEST_LIMITS
    };
    assert!(refused(frame(&[]).as_slice(), small_build));
    assert!(super::accept_content(cap(999).as_slice(), small_build).is_ok());
    // A bytecode entry is refused: the parameter is literal-only.
    let program = frame(&[Entry::Bytecode(parameter::MAX_NODE_COUNT, &PUSH_41_PROGRAM)]);
    assert!(matches!(
        super::accept_content(program.as_slice(), TEST_LIMITS),
        Err(ChainConfigError::BytecodeNotPermitted(
            parameter::MAX_NODE_COUNT
        ))
    ));
    // The accessor reads a declared value back.
    let module = loaded(&[Entry::Literal(
        parameter::MAX_NODE_COUNT,
        &16u32.to_le_bytes(),
    )]);
    let config = module
        .active_configuration()
        .expect("content is loaded, so a handle is available");
    assert_eq!(config.max_node_count(), 16);
}

/// ID 31 `grace_period_step_ms` is registered as a data row (Story 6.15) so
/// the registry stays dense; it takes a literal and a program like ID 2, and
/// its accessor (Story 8.5) resolves both; `0` is accepted (DEC-411).
#[test]
fn grace_period_step_is_registered_and_accepts_both_forms() {
    let literal = frame(&[Entry::Literal(
        parameter::GRACE_PERIOD_STEP_MS,
        &600_000u32.to_le_bytes(),
    )]);
    assert!(accept_content(literal.as_slice()).is_ok());
    let program = frame(&[Entry::Bytecode(
        parameter::GRACE_PERIOD_STEP_MS,
        &PUSH_41_PROGRAM,
    )]);
    assert!(accept_content(program.as_slice()).is_ok());
    let zero = frame(&[Entry::Literal(
        parameter::GRACE_PERIOD_STEP_MS,
        &0u32.to_le_bytes(),
    )]);
    assert!(accept_content(zero.as_slice()).is_ok());

    let resolved = |entries: &[Entry]| {
        let module = loaded(entries);
        module
            .active_configuration()
            .expect("content is loaded, so a handle is available")
            .grace_period_step_ms()
    };
    assert_eq!(
        resolved(&[Entry::Literal(
            parameter::GRACE_PERIOD_STEP_MS,
            &600_000u32.to_le_bytes(),
        )]),
        600_000
    );
    assert_eq!(
        resolved(&[Entry::Bytecode(
            parameter::GRACE_PERIOD_STEP_MS,
            &PUSH_41_PROGRAM,
        )]),
        41
    );
    assert_eq!(
        resolved(&[Entry::Literal(
            parameter::GRACE_PERIOD_STEP_MS,
            &0u32.to_le_bytes(),
        )]),
        0
    );
}

#[test]
fn verification_horizon_is_bounded_by_the_window_and_the_block_storage() {
    let declared = window_and_horizon;
    let refused = |payload: &[u8], limits: BuildLimits| {
        matches!(
            super::accept_content(payload, limits),
            Err(ChainConfigError::BoundViolation(
                parameter::VERIFICATION_HORIZON
            ))
        )
    };

    // Check 14: `H ≥ 1`, and the resolution guard holds the same floor.
    assert!(refused(declared(None, Some(0)).as_slice(), TEST_LIMITS));
    assert!(check_bound(parameter::VERIFICATION_HORIZON, 0).is_err());
    assert!(check_bound(parameter::VERIFICATION_HORIZON, 1).is_ok());

    // Check 15: `H < W` (DEC-207). The largest divisor below `W` holds; `H = W`
    // does not (`K` divides `W` in each pair, check 21).
    assert!(super::accept_content(declared(Some(96), Some(48)).as_slice(), TEST_LIMITS).is_ok());
    assert!(refused(
        declared(Some(96), Some(96)).as_slice(),
        TEST_LIMITS
    ));
    // An absent `H` is measured by its default: 50 is not below a window of 48.
    assert!(refused(declared(Some(48), None).as_slice(), TEST_LIMITS));
    assert!(super::accept_content(declared(Some(120), None).as_slice(), TEST_LIMITS).is_ok());

    // Check 16: `W + 2·H ≤ max_blocks`, declared and absent alike. The defaults
    // (504 + 2·50) fill a build of 604 blocks exactly; the reference build has
    // more (`W + 3·H`, DEC-560).
    let exact = BuildLimits {
        max_blocks: 604,
        ..TEST_LIMITS
    };
    let one_short = BuildLimits {
        max_blocks: 603,
        ..TEST_LIMITS
    };
    let empty = frame(&[]);
    assert!(super::accept_content(empty.as_slice(), exact).is_ok());
    assert!(refused(empty.as_slice(), one_short));
    // Every pair below satisfies checks 15 and 21, so only check 16 decides.
    let at_capacity = declared(Some(504), Some(50));
    assert!(super::accept_content(at_capacity.as_slice(), exact).is_ok());
    let over_capacity = declared(Some(504), Some(56));
    assert!(refused(over_capacity.as_slice(), exact));
    assert!(refused(at_capacity.as_slice(), one_short));
    assert!(super::accept_content(declared(Some(480), Some(60)).as_slice(), one_short).is_ok());

    // Four bytes wide (DEC-227): a window above `u16` is accepted when the
    // build holds it, and read back unchanged.
    let wide_build = BuildLimits {
        snake_chain_length_max: 70_008,
        max_blocks: 70_108,
        ..TEST_LIMITS
    };
    assert!(super::accept_content(declared(Some(70_008), Some(50)).as_slice(), wide_build).is_ok());
    assert!(refused(
        declared(Some(70_008), Some(96)).as_slice(),
        wide_build
    ));

    // The accessor reads a declared value back.
    let module = loaded(&[
        Entry::Literal(parameter::ACTIVE_CHAIN_LENGTH, &8u32.to_le_bytes()),
        Entry::Literal(parameter::VERIFICATION_HORIZON, &4u32.to_le_bytes()),
    ]);
    let config = module
        .active_configuration()
        .expect("content is loaded, so a handle is available");
    assert_eq!(config.verification_horizon(), 4);
}

#[test]
fn the_slot_spacing_divides_the_window_and_the_horizon_is_at_least_three() {
    // §6 check 21 (D8, DEC-265, DEC-502): the clean-slot rule needs `H ≥ 3`
    // and `K | W`, `K = clean_slot_spacing(H)`.
    let refused = |payload: &[u8]| {
        matches!(
            accept_content(payload),
            Err(ChainConfigError::BoundViolation(
                parameter::VERIFICATION_HORIZON
            ))
        )
    };
    let declared = window_and_horizon;
    // The defaults divide (`K = 12`, 504 mod 12 = 0, DEC-551), declared or
    // absent.
    assert!(accept_content(frame(&[]).as_slice()).is_ok());
    assert!(accept_content(declared(Some(504), Some(50)).as_slice()).is_ok());
    assert!(accept_content(declared(Some(504), None).as_slice()).is_ok());
    assert!(accept_content(declared(None, Some(50)).as_slice()).is_ok());
    // A non-divisor is refused, declared or by the default on either side:
    // the old default window 500 under `H = 50` (500 mod 12 = 8), `W = 512`
    // under `H = 52` (`K = 13`, 512 mod 13 = 5), and `H = 20` (`K = 5`).
    assert!(refused(declared(Some(500), Some(50)).as_slice()));
    // `W = 512` needs a build above the reference one, so that check 21
    // decides rather than the window's capacity.
    let roomy = BuildLimits {
        snake_chain_length_max: 1_000,
        max_blocks: 1_200,
        ..TEST_LIMITS
    };
    assert!(matches!(
        super::accept_content(declared(Some(512), Some(52)).as_slice(), roomy),
        Err(ChainConfigError::BoundViolation(
            parameter::VERIFICATION_HORIZON
        ))
    ));
    assert!(super::accept_content(declared(Some(520), Some(52)).as_slice(), roomy).is_ok());
    assert!(refused(declared(Some(504), Some(20)).as_slice()));
    assert!(refused(declared(None, Some(20)).as_slice()));
    assert!(refused(declared(Some(490), None).as_slice()));
    // `H = 1` makes every position a slot and `H = 2` makes block #1 (the
    // chain-config block, never clean) a slot; `H = 3` is the smallest horizon
    // accepted.
    assert!(refused(declared(Some(12), Some(1)).as_slice()));
    assert!(refused(declared(Some(12), Some(2)).as_slice()));
    assert!(accept_content(declared(Some(12), Some(3)).as_slice()).is_ok());
    // `K` must divide `W`, `H` need not: `H = 40` (`K = 10`) and `H = 7`
    // (`K = 3`) divide neither window yet are accepted; `H = 6` on `W = 14`
    // (`K = 3`) is refused.
    assert!(accept_content(declared(Some(500), Some(40)).as_slice()).is_ok());
    assert!(accept_content(declared(Some(12), Some(7)).as_slice()).is_ok());
    assert!(refused(declared(Some(14), Some(6)).as_slice()));
}

#[test]
fn the_slot_spacing_quarters_the_horizon_from_twelve() {
    // DEC-502, DEC-506, DEC-551: `K = H` below 6, where `⌊H/2⌋ ≤ 2` would put
    // block #1 on a slot; `⌊H/2⌋` for `6 ≤ H < 12`; `⌊H/4⌋` from 12, where a
    // fact block two back-to-back runs delay still lands within `s + H`
    // (`s + 1 + 3K ≤ s + H`). The band edges: 5 / 6, 11 / 12.
    for (h, k) in [
        (3, 3),
        (4, 4),
        (5, 5),
        (6, 3),
        (7, 3),
        (8, 4),
        (11, 5),
        (12, 3),
        (15, 3),
        (16, 4),
        (50, 12),
        (51, 12),
        (52, 13),
    ] {
        assert_eq!(clean_slot_spacing(h), k, "H = {h}");
    }
    for h in 6..=400 {
        let k = clean_slot_spacing(h);
        assert!(k >= 3 && k <= h - 3, "H = {h}");
        if h >= 12 {
            assert!(3 * k < h, "H = {h}: two runs fit (s + 1 + 3K ≤ s + H)");
        }
    }
}

#[test]
fn the_block_size_limit_holds_an_evidence_fixed_part_one_late_entry_and_a_fact_block() {
    // §6 check 20 (DEC-257, DEC-345, DEC-507): `block_size_limit ≥ HEADER_SIZE +
    // approval_fixed_size(2·r − 1, r) + APPROVAL_LATE_ENTRY_SIZE` — the fixed
    // part and room for the late list's first entry, the originally-top node
    // (DEC-344) — and `≥ HEADER_SIZE + TWIN_FACT_SIZE`, a twin fact block;
    // measured on declared-or-default values.
    let refused = |payload: &[u8]| {
        matches!(
            accept_content(payload),
            Err(ChainConfigError::BoundViolation(
                parameter::BLOCK_SIZE_LIMIT
            ))
        )
    };
    let evidence = |r: usize| {
        (HEADER_SIZE + approval_fixed_size(2 * r - 1, r) + APPROVAL_LATE_ENTRY_SIZE) as u32
    };
    let fact = (HEADER_SIZE + TWIN_FACT_SIZE) as u32;
    let need = |r: usize| evidence(r).max(fact);
    // Which term binds, per scheme (DEC-507): the fact block (280 / 248 /
    // 344 B) on every BLS chain; under Schnorr only at `r ≤ 3`, where the
    // evidence's 32 B per signer have not yet outgrown its proof header
    // (evidence 276 B at `r = 3`, 308 B at `r = 4`).
    #[cfg(feature = "schnorr")]
    assert_eq!((fact, evidence(3), evidence(4)), (280, 276, 308));
    #[cfg(feature = "bls-min-sig")]
    assert_eq!(fact, 248);
    #[cfg(feature = "bls-min-pk")]
    assert_eq!(fact, 344);
    for r in [1usize, 3, 4, 40, MAX_AGGREGATED_SIGNATURES] {
        let fact_binds = fact > evidence(r);
        #[cfg(feature = "schnorr")]
        assert_eq!(fact_binds, r <= 3, "r = {r}");
        #[cfg(not(feature = "schnorr"))]
        assert!(fact_binds, "r = {r}");
    }
    let content = |limit: Option<u32>, r: Option<u8>| {
        let limit = limit.map(u32::to_le_bytes);
        let r = r.map(|r| [r]);
        let mut entries = [
            Entry::Literal(parameter::BLOCK_SIZE_LIMIT, &[]),
            Entry::Literal(parameter::REQUIRED_SUPPORT, &[]),
        ];
        let mut n = 0;
        if let Some(limit) = limit.as_ref() {
            entries[n] = Entry::Literal(parameter::BLOCK_SIZE_LIMIT, limit);
            n += 1;
        }
        if let Some(r) = r.as_ref() {
            entries[n] = Entry::Literal(parameter::REQUIRED_SUPPORT, r);
            n += 1;
        }
        frame(&entries[..n])
    };
    let default_r = spec(parameter::REQUIRED_SUPPORT).fallback as usize;
    for r in [1usize, default_r, MAX_AGGREGATED_SIGNATURES] {
        let r8 = Some(r as u8);
        // At the boundary and one byte under it.
        assert!(
            accept_content(content(Some(need(r)), r8).as_slice()).is_ok(),
            "r = {r}"
        );
        assert!(
            refused(content(Some(need(r) - 1), r8).as_slice()),
            "r = {r}"
        );
    }
    // An absent `required_support` is measured by its default of 40.
    assert!(accept_content(content(Some(need(default_r)), None).as_slice()).is_ok());
    assert!(refused(content(Some(need(default_r) - 1), None).as_slice()));
    // An absent limit is measured by its default of 2015, which holds the
    // default threshold under every scheme.
    let default_limit = spec(parameter::BLOCK_SIZE_LIMIT).fallback as u32;
    assert!(need(default_r) <= default_limit);
    assert!(accept_content(content(None, Some(default_r as u8)).as_slice()).is_ok());
    assert!(accept_content(frame(&[]).as_slice()).is_ok());
    // The largest threshold against the default limit: accepted exactly when
    // its fixed part fits (scheme-dependent).
    let max_r = MAX_AGGREGATED_SIGNATURES;
    let at_max = content(None, Some(max_r as u8));
    if need(max_r) <= default_limit {
        assert!(accept_content(at_max.as_slice()).is_ok());
    } else {
        assert!(refused(at_max.as_slice()));
    }
}

#[test]
fn max_block_utxo_output_is_bounded_by_the_spent_bit_width() {
    // Two bytes wide, so the whole capacity is declarable — and exceeding it is
    // now representable, which is what makes the bound do work at all.
    let at_capacity = frame(&[Entry::Literal(
        parameter::MAX_BLOCK_UTXO_OUTPUT,
        &TEST_LIMITS.utxo_unspent_bits.to_le_bytes(),
    )]);
    assert!(accept_content(at_capacity.as_slice()).is_ok());
    assert!(
        check_build_limit(
            parameter::MAX_BLOCK_UTXO_OUTPUT,
            TEST_LIMITS.utxo_unspent_bits as u64,
            TEST_LIMITS
        )
        .is_ok()
    );

    // One above the capacity is rejected by the bound itself, not by the width
    // rule: this is the case a one-byte parameter could never express.
    let above = frame(&[Entry::Literal(
        parameter::MAX_BLOCK_UTXO_OUTPUT,
        &(TEST_LIMITS.utxo_unspent_bits + 1).to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(above.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::MAX_BLOCK_UTXO_OUTPUT
        ))
    ));
    assert!(matches!(
        check_build_limit(
            parameter::MAX_BLOCK_UTXO_OUTPUT,
            TEST_LIMITS.utxo_unspent_bits as u64 + 1,
            TEST_LIMITS
        ),
        Err(ChainConfigError::BoundViolation(
            parameter::MAX_BLOCK_UTXO_OUTPUT
        ))
    ));

    // At zero no transaction output could ever be included in a block.
    let zero = frame(&[Entry::Literal(
        parameter::MAX_BLOCK_UTXO_OUTPUT,
        &0u16.to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(zero.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::MAX_BLOCK_UTXO_OUTPUT
        ))
    ));

    // The exact-width rule still stands in front of all of it: the declared
    // width is permanent, so a one-byte literal is malformed rather than lenient.
    let narrow = frame(&[Entry::Literal(parameter::MAX_BLOCK_UTXO_OUTPUT, &[255])]);
    assert!(matches!(
        accept_content(narrow.as_slice()),
        Err(ChainConfigError::ValueWidthMismatch(
            parameter::MAX_BLOCK_UTXO_OUTPUT
        ))
    ));
}

#[test]
fn block_fill_threshold_is_a_percentage() {
    let at_bound = frame(&[Entry::Literal(
        parameter::BLOCK_FILL_THRESHOLD_PERCENT,
        &[100],
    )]);
    assert!(accept_content(at_bound.as_slice()).is_ok());

    let over = frame(&[Entry::Literal(
        parameter::BLOCK_FILL_THRESHOLD_PERCENT,
        &[101],
    )]);
    assert!(matches!(
        accept_content(over.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::BLOCK_FILL_THRESHOLD_PERCENT
        ))
    ));
}

#[test]
fn the_fuel_limit_is_bounded_at_both_ends() {
    // The ceiling *is* the default, which makes the budget a downward-only knob: a
    // chain can buy itself shorter evaluations, never longer ones.
    assert_eq!(
        u64::from(VM_FUEL_LIMIT_MAX),
        spec(parameter::VM_FUEL_LIMIT).fallback
    );

    let at_bound = frame(&[Entry::Literal(
        parameter::VM_FUEL_LIMIT,
        &VM_FUEL_LIMIT_MAX.to_le_bytes(),
    )]);
    assert!(accept_content(at_bound.as_slice()).is_ok());

    // Unbounded above, one evaluation could hold the core for as long as the
    // content asked.
    let over = frame(&[Entry::Literal(
        parameter::VM_FUEL_LIMIT,
        &(VM_FUEL_LIMIT_MAX + 1).to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(over.as_slice()),
        Err(ChainConfigError::BoundViolation(parameter::VM_FUEL_LIMIT))
    ));

    // At zero every program silently resolves to its default, with no diagnostic
    // anywhere.
    let zero = frame(&[Entry::Literal(
        parameter::VM_FUEL_LIMIT,
        &0u32.to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(zero.as_slice()),
        Err(ChainConfigError::BoundViolation(parameter::VM_FUEL_LIMIT))
    ));
}

#[test]
fn an_over_budget_fuel_limit_is_refused_whatever_else_the_content_holds() {
    // Acceptance no longer spends the budget, so there is no ordering hazard left
    // to guard -- but the bound still matters, because *resolution* spends it on
    // every accessor call that reaches a program. Framed alongside a runaway
    // program, which is now accepted on its own.
    let payload = frame(&[
        Entry::Bytecode(parameter::VOTE_INTEREST, &RUNAWAY_PROGRAM),
        Entry::Literal(parameter::VM_FUEL_LIMIT, &u32::MAX.to_le_bytes()),
    ]);
    assert!(matches!(
        accept_content(payload.as_slice()),
        Err(ChainConfigError::BoundViolation(parameter::VM_FUEL_LIMIT))
    ));
}

#[test]
fn the_transaction_fee_range_may_not_be_inverted() {
    // The one invariant that spans two parameters, so it cannot live in a
    // per-parameter check.
    let equal = frame(&[
        Entry::Literal(parameter::TX_FEE_PER_BYTE_MIN, &7u64.to_le_bytes()),
        Entry::Literal(parameter::TX_FEE_PER_BYTE_MAX, &7u64.to_le_bytes()),
    ]);
    assert!(accept_content(equal.as_slice()).is_ok());

    let inverted = frame(&[
        Entry::Literal(parameter::TX_FEE_PER_BYTE_MIN, &8u64.to_le_bytes()),
        Entry::Literal(parameter::TX_FEE_PER_BYTE_MAX, &7u64.to_le_bytes()),
    ]);
    assert!(matches!(
        accept_content(inverted.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::TX_FEE_PER_BYTE_MIN
        ))
    ));

    // An omitted parameter contributes its default, which is the value the chain
    // will resolve for it: a minimum above the default maximum is still inverted.
    let over_default_max = frame(&[Entry::Literal(
        parameter::TX_FEE_PER_BYTE_MIN,
        &2000u64.to_le_bytes(),
    )]);
    assert!(matches!(
        accept_content(over_default_max.as_slice()),
        Err(ChainConfigError::BoundViolation(
            parameter::TX_FEE_PER_BYTE_MIN
        ))
    ));
}

#[test]
fn a_program_returning_an_out_of_bound_value_falls_through_to_the_next_tier() {
    // The bound is enforced at *resolution* for a computed value, because
    // acceptance evaluates nothing. An out-of-range result is treated exactly like
    // a trap: the tier failed, so the code-baked default stands.
    let over = push_u8_program(101);
    let payload = frame(&[Entry::Bytecode(
        parameter::BLOCK_FILL_THRESHOLD_PERCENT,
        &over,
    )]);
    assert!(accept_content(payload.as_slice()).is_ok());

    let module = loaded(&[Entry::Bytecode(
        parameter::BLOCK_FILL_THRESHOLD_PERCENT,
        &over,
    )]);
    let config = module.active_configuration().expect("handle");
    assert_eq!(config.block_fill_threshold_percent(), 80);
    // Deterministic: the same content resolves the same way on every call.
    assert_eq!(config.block_fill_threshold_percent(), 80);

    // An in-range program is used, so the guard rejects values and not programs.
    let within = push_u8_program(60);
    let module = loaded(&[Entry::Bytecode(
        parameter::BLOCK_FILL_THRESHOLD_PERCENT,
        &within,
    )]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .block_fill_threshold_percent(),
        60
    );
}

#[test]
fn a_computed_vote_scale_may_not_be_zero() {
    // Identifier 6 admits a program now, and the accessor's `NonZeroU16` return
    // type is upheld by the guard rather than by the type's fallback arm: a
    // program returning 0 fails its tier and the code-baked 1000 stands.
    let zero = push_u8_program(0);
    let payload = frame(&[Entry::Bytecode(parameter::VOTE_SCALE, &zero)]);
    assert!(accept_content(payload.as_slice()).is_ok());

    let module = loaded(&[Entry::Bytecode(parameter::VOTE_SCALE, &zero)]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_scale()
            .get(),
        1000
    );

    // A legal computed value is used.
    let valid = push_u16_program(250);
    let module = loaded(&[Entry::Bytecode(parameter::VOTE_SCALE, &valid)]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_scale()
            .get(),
        250
    );
}

#[test]
fn mining_reward_accepts_a_literal_and_a_program() {
    // ID 5 is `mining_reward` (DEC-109): a `u32` that may be computed, because
    // the blockchain only checks the header's `mined_amount` against it (DEC-340).
    let literal = frame(&[Entry::Literal(parameter::MINING_REWARD, &[100, 0, 0, 0])]);
    assert!(accept_content(literal.as_slice()).is_ok());
    let program = push_u8_program(7);
    let computed = frame(&[Entry::Bytecode(parameter::MINING_REWARD, &program)]);
    assert!(accept_content(computed.as_slice()).is_ok());
}

#[test]
fn mining_reward_resolves_its_default_a_literal_and_a_program() {
    // Story 7.2: the accessor the FR6 `mined_amount` check reads.
    let module = loaded(&[]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .mining_reward(),
        0
    );
    let module = loaded(&[Entry::Literal(parameter::MINING_REWARD, &[100, 0, 0, 0])]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .mining_reward(),
        100
    );
    let program = push_u8_program(7);
    let module = loaded(&[Entry::Bytecode(parameter::MINING_REWARD, &program)]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .mining_reward(),
        7
    );
}

#[test]
fn replay_block_reward_is_literal_only() {
    // DEC-341: the per-block step credits it as an amount, which a declined
    // chain-info read could not skip, so a program is refused at acceptance.
    let program = push_u8_program(7);
    let computed = frame(&[Entry::Bytecode(parameter::REPLAY_BLOCK_REWARD, &program)]);
    assert!(matches!(
        accept_content(computed.as_slice()),
        Err(ChainConfigError::BytecodeNotPermitted(id)) if id == parameter::REPLAY_BLOCK_REWARD
    ));
    let literal = frame(&[Entry::Literal(
        parameter::REPLAY_BLOCK_REWARD,
        &250u64.to_le_bytes(),
    )]);
    assert!(accept_content(literal.as_slice()).is_ok());
    let module = loaded(&[Entry::Literal(
        parameter::REPLAY_BLOCK_REWARD,
        &250u64.to_le_bytes(),
    )]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .replay_block_reward(),
        250
    );
}

#[test]
fn a_program_that_traps_is_accepted_and_falls_back_at_resolution() {
    // Acceptance does not run programs: a partial check in front of a total
    // mechanism buys nothing. An undefined opcode is a trap, the tier fails, and
    // resolution falls through to the code-baked default -- deterministically, so
    // every node reaches the same value.
    let payload = frame(&[Entry::Bytecode(
        parameter::VOTE_INTEREST,
        &UNDEFINED_OPCODE_PROGRAM,
    )]);
    assert!(accept_content(payload.as_slice()).is_ok());

    let module = loaded(&[Entry::Bytecode(
        parameter::VOTE_INTEREST,
        &UNDEFINED_OPCODE_PROGRAM,
    )]);
    let config = module.active_configuration().expect("handle");
    assert_eq!(config.vote_interest(), 100);
    // Stable across calls: the failure is a property of the program, not of state.
    assert_eq!(config.vote_interest(), 100);
}

#[test]
fn a_program_that_runs_out_of_fuel_is_accepted_and_falls_back() {
    let payload = frame(&[Entry::Bytecode(parameter::VOTE_INTEREST, &RUNAWAY_PROGRAM)]);
    assert!(accept_content(payload.as_slice()).is_ok());

    let module = loaded(&[Entry::Bytecode(parameter::VOTE_INTEREST, &RUNAWAY_PROGRAM)]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_interest(),
        100
    );
}

#[test]
fn no_program_is_evaluated_at_acceptance() {
    // No program is run: a program may read chain-info, which acceptance cannot
    // supply, so every program is left to the same total runtime mechanism rather
    // than to a second, partial check.
    for id in [parameter::REGISTRATION_PRICE, parameter::VOTE_INTEREST] {
        let payload = frame(&[Entry::Bytecode(id, &UNDEFINED_OPCODE_PROGRAM)]);
        assert!(
            accept_content(payload.as_slice()).is_ok(),
            "identifier {id} should be accepted with an unevaluated program"
        );
    }
}

#[test]
fn a_rejected_content_leaves_the_previous_state_untouched() {
    let good = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[9])]);
    let bad = frame(&[Entry::Literal(parameter::REQUIRED_SUPPORT, &[0])]);

    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_tentative(good.as_slice()).expect("accepted");
    assert!(module.load_tentative(bad.as_slice()).is_err());

    let config = module.active_configuration().expect("handle");
    assert_eq!(config.vote_interest(), 9);
}

// ---------------------------------------------------------------------------
// FR8 commitment state
// ---------------------------------------------------------------------------

#[test]
fn tentative_load_exposes_tentative_content_only() {
    let payload = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[6])]);
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_tentative(payload.as_slice()).expect("accepted");

    let content_len = payload.len - SIGNATURE_SIZE;
    assert_eq!(
        module.tentative_content(),
        Some(&payload.as_slice()[..content_len])
    );
    assert!(module.durable_content().is_none());
    assert!(!module.is_durable_locked());
    assert_eq!(
        module.active_configuration().expect("handle").commitment(),
        Commitment::Tentative
    );
}

#[test]
fn promotion_flips_the_flag_over_the_same_bytes() {
    let payload = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[6])]);
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_tentative(payload.as_slice()).expect("accepted");
    let before = module.tentative_content().expect("tentative").len();

    module.promote_durable().expect("first promotion");

    assert!(module.is_durable_locked());
    assert!(module.tentative_content().is_none());
    let after = module.durable_content().expect("durable");
    assert_eq!(after.len(), before);
    assert_eq!(
        module.active_configuration().expect("handle").commitment(),
        Commitment::Durable
    );
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_interest(),
        6
    );
}

#[test]
fn a_second_promotion_is_refused() {
    let payload = frame(&[]);
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_tentative(payload.as_slice()).expect("accepted");
    module.promote_durable().expect("first promotion");

    assert!(matches!(
        module.promote_durable(),
        Err(ChainConfigError::DurableLocked)
    ));
    assert!(module.is_durable_locked());
}

#[test]
fn promotion_without_content_is_refused() {
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    assert!(matches!(
        module.promote_durable(),
        Err(ChainConfigError::NotLoaded)
    ));
}

#[test]
fn a_load_after_the_durable_lock_is_refused() {
    let first = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[6])]);
    let second = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[7])]);

    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_durable(first.as_slice()).expect("accepted");

    assert!(matches!(
        module.load_tentative(second.as_slice()),
        Err(ChainConfigError::DurableLocked)
    ));
    assert!(matches!(
        module.load_durable(second.as_slice()),
        Err(ChainConfigError::DurableLocked)
    ));
    // The durable configuration is never destroyed or rewritten.
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_interest(),
        6
    );
}

#[test]
fn discard_returns_the_module_to_absent() {
    let payload = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[6])]);
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_tentative(payload.as_slice()).expect("accepted");

    module.discard_tentative();

    assert!(module.active_configuration().is_none());
    assert!(module.tentative_content().is_none());

    // ... and a new tentative can then be adopted.
    let replacement = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[8])]);
    module
        .load_tentative(replacement.as_slice())
        .expect("accepted");
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_interest(),
        8
    );
}

#[test]
fn discard_never_drops_a_durable_configuration() {
    let payload = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[6])]);
    let mut module = ChainConfiguration::new(NoopConfigChangeSink, TEST_LIMITS);
    module.load_durable(payload.as_slice()).expect("accepted");

    module.discard_tentative();

    assert!(module.is_durable_locked());
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .vote_interest(),
        6
    );
}

// ---------------------------------------------------------------------------
// Change notification
// ---------------------------------------------------------------------------

/// Records what the module reported, so a test can assert the transitions rather
/// than the absence of a panic.
struct RecordingSink {
    calls: Cell<usize>,
    observed: RefCell<[Option<(Commitment, u8)>; 4]>,
}

impl RecordingSink {
    const fn new() -> Self {
        Self {
            calls: Cell::new(0),
            observed: RefCell::new([None; 4]),
        }
    }
}

impl ConfigChangeSink for RecordingSink {
    fn on_configuration_changed(&self, config: &ActiveConfig<'_>) {
        let index = self.calls.get();
        self.calls.set(index + 1);
        if index < 4 {
            // Reading through the handle is the point: the sink is handed the
            // accessor surface, not a copy of the bytes.
            self.observed.borrow_mut()[index] = Some((config.commitment(), config.vote_interest()));
        }
    }
}

#[test]
fn the_sink_observes_exactly_the_state_transitions() {
    let first = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[1])]);
    let replacement = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[2])]);
    let rejected = frame(&[Entry::Literal(parameter::REQUIRED_SUPPORT, &[0])]);

    let mut module = ChainConfiguration::new(RecordingSink::new(), TEST_LIMITS);

    module.load_tentative(first.as_slice()).expect("accepted");
    // The FR8 mismatch path: a replacement tentative is a transition too.
    module
        .load_tentative(replacement.as_slice())
        .expect("accepted");
    // A refused content is not a transition.
    assert!(module.load_tentative(rejected.as_slice()).is_err());
    module.promote_durable().expect("promotion");
    // Neither is a refused promotion.
    assert!(module.promote_durable().is_err());

    let sink = &module.sink;
    assert_eq!(sink.calls.get(), 3);
    assert_eq!(
        *sink.observed.borrow(),
        [
            Some((Commitment::Tentative, 1)),
            Some((Commitment::Tentative, 2)),
            Some((Commitment::Durable, 2)),
            None,
        ]
    );
}

#[test]
fn discard_is_not_reported() {
    // There is no configuration to hand the sink after a discard, and the
    // adoption of the next tentative is the transition consumers act on.
    let payload = frame(&[Entry::Literal(parameter::VOTE_INTEREST, &[1])]);
    let mut module = ChainConfiguration::new(RecordingSink::new(), TEST_LIMITS);
    module.load_tentative(payload.as_slice()).expect("accepted");
    module.discard_tentative();

    assert_eq!(module.sink.calls.get(), 1);
}

// -- Chain-info (Story 5.12) --

/// A chain-info source answering the registered-node count with a fixed value.
struct FixedNodeCount(u64);

impl ChainInfoSource for FixedNodeCount {
    fn read(&self, id: u8, args: &[u64]) -> Option<u64> {
        match (id, args) {
            (chain_info::REGISTERED_NODE_COUNT, []) => Some(self.0),
            // Story 7.6: a distinct value, so a program reading the wrong
            // identifier shows.
            (chain_info::CIRCULATING_CURRENCY, []) => Some(self.0 * 1_000),
            _ => None,
        }
    }
}

/// `GETCHAININFO 1, 0; PUSH_U16 1000; MUL; RET` — one second per registered node.
const PER_NODE_SECOND: [u8; 8] = [
    op::GETCHAININFO,
    chain_info::REGISTERED_NODE_COUNT,
    0,
    op::PUSH_U16,
    0xE8,
    0x03,
    op::MUL,
    op::RET,
];

#[test]
fn a_program_reads_the_bound_chain_info_source() {
    let module = loaded(&[Entry::Bytecode(
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        &PER_NODE_SECOND,
    )]);
    let config = module.active_configuration().expect("content is loaded");
    let bound = config.with_chain_info(&FixedNodeCount(12));
    assert_eq!(bound.parent_recovery_min_emit_interval_ms(), 12_000);
}

#[test]
fn an_unbound_handle_declines_chain_info_and_falls_back() {
    let module = loaded(&[Entry::Bytecode(
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        &PER_NODE_SECOND,
    )]);
    let config = module.active_configuration().expect("content is loaded");
    assert_eq!(
        config.parent_recovery_min_emit_interval_ms(),
        10_000,
        "no source bound: the program traps and the default applies"
    );
}

#[test]
fn a_chain_info_read_with_the_wrong_argument_count_is_declined() {
    // Identifier 1 has arity 0; the program declares 1.
    let program = [
        op::PUSH_U8,
        7,
        op::GETCHAININFO,
        chain_info::REGISTERED_NODE_COUNT,
        1,
        op::RET,
    ];
    let module = loaded(&[Entry::Bytecode(
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        &program,
    )]);
    let config = module.active_configuration().expect("content is loaded");
    let bound = config.with_chain_info(&FixedNodeCount(12));
    assert_eq!(bound.parent_recovery_min_emit_interval_ms(), 10_000);
}

/// Story 7.6: identifier 2 is allocated with arity 0 and reaches the bound
/// source: `GETCHAININFO 2, 0; RET` resolves to the source's currency.
#[test]
fn the_circulating_currency_identifier_is_allocated_and_read() {
    assert_eq!(chain_info::CIRCULATING_CURRENCY, 2);
    assert_eq!(chain_info_arity(chain_info::CIRCULATING_CURRENCY), Some(0));
    assert_eq!(chain_info_arity(3), None);
    let program = [
        op::GETCHAININFO,
        chain_info::CIRCULATING_CURRENCY,
        0,
        op::RET,
    ];
    let module = loaded(&[Entry::Bytecode(
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        &program,
    )]);
    let config = module.active_configuration().expect("content is loaded");
    let bound = config.with_chain_info(&FixedNodeCount(12));
    assert_eq!(bound.parent_recovery_min_emit_interval_ms(), 12_000);
}

#[test]
fn an_unallocated_chain_info_identifier_is_declined() {
    for id in [0u8, 3, 255] {
        let program = [op::GETCHAININFO, id, 0, op::RET];
        let module = loaded(&[Entry::Bytecode(
            parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
            &program,
        )]);
        let config = module.active_configuration().expect("content is loaded");
        let bound = config.with_chain_info(&FixedNodeCount(12));
        assert_eq!(
            bound.parent_recovery_min_emit_interval_ms(),
            10_000,
            "chain-info identifier {id} is not allocated"
        );
    }
}

#[test]
fn getconfig_and_getchaininfo_mix_and_the_source_reaches_nested_evaluations() {
    // ID 9 reads chain-info; ID 8 reads ID 9 through GETCONFIG and adds the node
    // count again. The nested evaluation of ID 9 sees the same bound source.
    let retry = [
        op::GETCONFIG,
        parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
        0,
        op::GETCHAININFO,
        chain_info::REGISTERED_NODE_COUNT,
        0,
        op::ADD,
        op::RET,
    ];
    let module = loaded(&[
        Entry::Bytecode(
            parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
            &PER_NODE_SECOND,
        ),
        Entry::Bytecode(
            parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS,
            &retry,
        ),
    ]);
    let config = module.active_configuration().expect("content is loaded");
    let bound = config.with_chain_info(&FixedNodeCount(3));
    assert_eq!(
        bound.parent_recovery_per_head_retry_interval_ms(),
        3_000 + 3
    );
}

#[test]
fn a_chain_info_value_violating_its_bound_falls_to_the_next_tier() {
    // vote_scale must be non-zero; one node minus one is zero.
    let program = [
        op::GETCHAININFO,
        chain_info::REGISTERED_NODE_COUNT,
        0,
        op::PUSH_U8,
        1,
        op::SUB,
        op::RET,
    ];
    let module = loaded(&[Entry::Bytecode(parameter::VOTE_SCALE, &program)]);
    let config = module.active_configuration().expect("content is loaded");
    assert_eq!(
        config
            .with_chain_info(&FixedNodeCount(1))
            .vote_scale()
            .get(),
        1000
    );
    let module = loaded(&[Entry::Bytecode(parameter::VOTE_SCALE, &program)]);
    let config = module.active_configuration().expect("content is loaded");
    assert_eq!(
        config
            .with_chain_info(&FixedNodeCount(5))
            .vote_scale()
            .get(),
        4,
        "in bounds, the computed value is used"
    );
}

/// §6 check 22 (DEC-462): the minimum interval between two same-kind emissions
/// by one node may not be zero — a zero ID 9 or ID 22 makes the scheduling pull
/// call back at once after every emission, and a zero ID 8 or ID 27 would be
/// safe only through another mechanism. IDs 1, 2 and 31 keep accepting zero
/// (DEC-411).
const REPEAT_INTERVAL_IDS: [u8; 4] = [
    parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS,
    parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS,
    parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
    parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS,
];

#[test]
fn a_repeat_interval_may_not_be_zero() {
    for id in REPEAT_INTERVAL_IDS {
        let one = frame(&[Entry::Literal(id, &1u32.to_le_bytes())]);
        assert!(accept_content(one.as_slice()).is_ok(), "ID {id} accepts 1");

        let zero = frame(&[Entry::Literal(id, &0u32.to_le_bytes())]);
        assert!(
            matches!(
                accept_content(zero.as_slice()),
                Err(ChainConfigError::BoundViolation(refused)) if refused == id
            ),
            "ID {id} refuses 0"
        );
    }
}

#[test]
fn a_computed_zero_repeat_interval_falls_back_to_its_default() {
    let zero = push_u8_program(0);
    for id in REPEAT_INTERVAL_IDS {
        let payload = frame(&[Entry::Bytecode(id, &zero)]);
        assert!(accept_content(payload.as_slice()).is_ok(), "ID {id}");
    }
    let resolved = |id| {
        let module = loaded(&[Entry::Bytecode(id, &zero)]);
        let configuration = module.active_configuration().expect("handle");
        match id {
            parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS => {
                configuration.parent_recovery_per_head_retry_interval_ms()
            }
            parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS => {
                configuration.parent_recovery_min_emit_interval_ms()
            }
            parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS => {
                configuration.mempool_replenishment_interval_ms()
            }
            _ => configuration.deviation_replay_insertion_delay_ms(),
        }
    };
    assert_eq!(
        resolved(parameter::PARENT_RECOVERY_PER_HEAD_RETRY_INTERVAL_MS),
        120_000
    );
    assert_eq!(
        resolved(parameter::PARENT_RECOVERY_MIN_EMIT_INTERVAL_MS),
        10_000
    );
    assert_eq!(
        resolved(parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS),
        500_000
    );
    assert_eq!(
        resolved(parameter::DEVIATION_REPLAY_INSERTION_DELAY_MS),
        300_000
    );

    // A computed non-zero value is used.
    let module = loaded(&[Entry::Bytecode(
        parameter::MEMPOOL_REPLENISHMENT_INTERVAL_MS,
        &push_u8_program(7),
    )]);
    assert_eq!(
        module
            .active_configuration()
            .expect("handle")
            .mempool_replenishment_interval_ms(),
        7
    );
}

#[test]
fn the_one_time_waits_still_accept_zero() {
    for id in [
        parameter::INTER_BLOCK_INTERVAL_MS,
        parameter::GRACE_PERIOD_WINDOW_MS,
        parameter::GRACE_PERIOD_STEP_MS,
    ] {
        let zero = frame(&[Entry::Literal(id, &0u32.to_le_bytes())]);
        assert!(accept_content(zero.as_slice()).is_ok(), "ID {id} accepts 0");
    }
}
