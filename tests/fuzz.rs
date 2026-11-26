//! Differential fuzzing of the hook round-trip over synthetic prologues.
//!
//! For each target function and thousands of random inputs we check that:
//!
//! * a **transparent** detour (one that just calls the trampoline) leaves the
//!   result unchanged — proving the trampoline faithfully reproduces the
//!   original, including the stolen prologue and the jump back; and
//! * a **transforming** detour (trampoline result `+ K`) composes correctly.
//!
//! The functions span several prologue shapes (leaf, early `call`, large stack
//! frame, branches, SSE/float, many locals). Targets whose optimized prologue is
//! shorter than the selected entry jump are refused with [`Error::PrologueTooShort`] and
//! skipped — exercising the safety net rather than corrupting adjacent code.

use smilehook::{Error, Registry};
use std::sync::atomic::{AtomicPtr, Ordering};

/// Trampoline of the function currently under test (one at a time).
static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// Result added by the transforming detour.
const TRANSFORM: i64 = 1000;

extern "C" fn transparent_detour(x: i64) -> i64 {
    let original: extern "C" fn(i64) -> i64 =
        unsafe { std::mem::transmute(ORIGINAL.load(Ordering::SeqCst)) };
    original(x)
}

extern "C" fn transforming_detour(x: i64) -> i64 {
    let original: extern "C" fn(i64) -> i64 =
        unsafe { std::mem::transmute(ORIGINAL.load(Ordering::SeqCst)) };
    original(x).wrapping_add(TRANSFORM)
}

// --- Synthetic targets with deliberately different prologue shapes ---------

#[inline(never)]
extern "C" fn syn_leaf(x: i64) -> i64 {
    x.wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407)
}

#[inline(never)]
extern "C" fn syn_early_call(x: i64) -> i64 {
    // `call`s early in the prologue (like a debug-build function).
    let a = std::hint::black_box(x);
    let b = std::hint::black_box(a.wrapping_mul(3));
    std::hint::black_box(b.wrapping_sub(std::hint::black_box(a).wrapping_mul(2)))
}

#[inline(never)]
extern "C" fn syn_big_frame(x: i64) -> i64 {
    // Large stack frame → a big `sub rsp` and a loop.
    let mut buf = [0i64; 48];
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = std::hint::black_box(x.wrapping_add(i as i64).wrapping_mul(i as i64 + 1));
    }
    let idx = (x as usize) & 47;
    std::hint::black_box(buf[idx]).wrapping_add(std::hint::black_box(buf[(idx + 7) & 47]))
}

#[inline(never)]
extern "C" fn syn_branchy(x: i64) -> i64 {
    let a = std::hint::black_box(x);
    if a & 1 == 0 {
        a.wrapping_mul(std::hint::black_box(2))
    } else if a % 3 == 0 {
        a.wrapping_add(std::hint::black_box(100))
    } else {
        a.wrapping_neg()
    }
}

#[inline(never)]
extern "C" fn syn_float_mix(x: i64) -> i64 {
    // SSE registers in the prologue.
    let f = std::hint::black_box(x as f64) * 1.5 + std::hint::black_box(2.0);
    std::hint::black_box(f as i64).wrapping_add(x)
}

#[inline(never)]
extern "C" fn syn_many_locals(x: i64) -> i64 {
    let a = std::hint::black_box(x.wrapping_add(1));
    let b = std::hint::black_box(a.wrapping_mul(2));
    let c = std::hint::black_box(b.wrapping_sub(3));
    let d = std::hint::black_box(c ^ a);
    std::hint::black_box(a ^ b ^ c ^ d)
}

// --- Tiny deterministic PRNG (xorshift64*) --------------------------------

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Rng(seed | 1)
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
}

const ITERATIONS: usize = 4000;

/// Differentially fuzzes one target. Returns `true` if it was hookable (and
/// thus actually fuzzed), `false` if it was refused as too short.
fn fuzz_one(name: &str, f: extern "C" fn(i64) -> i64) -> bool {
    let f = std::hint::black_box(f);
    let target = f as *const () as *mut u8;

    // Ground truth captured while unhooked.
    let mut rng = Rng::new(0x9E37_79B9_7F4A_7C15 ^ name.len() as u64);
    let inputs: Vec<i64> = (0..ITERATIONS).map(|_| rng.next() as i64).collect();
    let expected: Vec<i64> = inputs.iter().map(|&x| f(x)).collect();

    // Pass 1: transparent detour must reproduce the original exactly.
    let reg = Registry::new();
    let trampoline =
        match unsafe { reg.create(target, transparent_detour as *const () as *const u8) } {
            Ok(t) => t,
            Err(Error::PrologueTooShort) => return false,
            Err(e) => panic!("unexpected create error for {name}: {e}"),
        };
    ORIGINAL.store(trampoline as *mut u8, Ordering::SeqCst);

    unsafe { reg.enable(target).unwrap() };
    for (i, &x) in inputs.iter().enumerate() {
        assert_eq!(f(x), expected[i], "transparent hook altered {name}({x})");
    }
    unsafe { reg.disable(target).unwrap() };
    for (i, &x) in inputs.iter().enumerate() {
        assert_eq!(f(x), expected[i], "disable did not restore {name}({x})");
    }
    unsafe { reg.remove(target).unwrap() };

    // Pass 2: transforming detour must compose with the trampoline.
    let reg = Registry::new();
    let trampoline = unsafe {
        reg.create(target, transforming_detour as *const () as *const u8)
            .unwrap()
    };
    ORIGINAL.store(trampoline as *mut u8, Ordering::SeqCst);

    unsafe { reg.enable(target).unwrap() };
    for (i, &x) in inputs.iter().enumerate() {
        assert_eq!(
            f(x),
            expected[i].wrapping_add(TRANSFORM),
            "transforming hook wrong for {name}({x})",
        );
    }
    unsafe { reg.disable(target).unwrap() };
    unsafe { reg.remove(target).unwrap() };

    true
}

#[test]
fn differential_fuzz_synthetic_prologues() {
    let targets: &[(&str, extern "C" fn(i64) -> i64)] = &[
        ("leaf", syn_leaf),
        ("early_call", syn_early_call),
        ("big_frame", syn_big_frame),
        ("branchy", syn_branchy),
        ("float_mix", syn_float_mix),
        ("many_locals", syn_many_locals),
    ];

    let mut fuzzed = 0usize;
    let mut skipped = 0usize;
    for &(name, f) in targets {
        if fuzz_one(name, f) {
            fuzzed += 1;
        } else {
            skipped += 1;
        }
    }

    eprintln!("[fuzz] fuzzed={fuzzed} skipped_too_short={skipped} (x{ITERATIONS} inputs each)");
    assert!(
        fuzzed >= 3,
        "expected several hookable synthetic prologues, fuzzed {fuzzed}"
    );
}
