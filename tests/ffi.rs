//! Exercises the C ABI bridge (`smilehook::ffi`) directly from Rust.
//!
//! The `sh_*` functions are normally called from C, but they are `pub`, so we
//! can drive the whole lifecycle here — giving `cargo test` real coverage of the
//! boundary (status mapping, NULL handling, the queued batch path, symbol
//! resolution) without needing a C toolchain in CI.
//!
//! The C smoke test in `include/smilehook.h`'s header comment links the static
//! library instead; this mirrors it through the same entry points.

use smilehook::ffi::*;
use std::ffi::{CStr, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};

/// Trampoline for the function under test in `c_api_round_trip`.
static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// A target with a prologue comfortably longer than the 14-byte jump, written
/// so the optimizer cannot fold the call away.
#[inline(never)]
extern "C" fn ffi_target(a: i32, b: i32) -> i32 {
    let mut acc = 0i32;
    for i in 0..4 {
        acc = acc.wrapping_add(std::hint::black_box(a.wrapping_add(b).wrapping_add(i)));
    }
    std::hint::black_box(acc)
}

extern "C" fn ffi_detour(a: i32, b: i32) -> i32 {
    let original: extern "C" fn(i32, i32) -> i32 =
        unsafe { std::mem::transmute(ORIGINAL.load(Ordering::SeqCst)) };
    original(a, b).wrapping_add(100)
}

#[test]
fn c_api_round_trip() {
    let target = ffi_target as *const () as *mut c_void;
    let detour = ffi_detour as *const () as *const c_void;
    let baseline = ffi_target(2, 3);

    // Create (patches nothing yet) and publish the trampoline.
    let mut original: *mut c_void = std::ptr::null_mut();
    assert_eq!(unsafe { sh_create_hook(target, detour, &mut original) }, SH_OK);
    assert!(!original.is_null());
    ORIGINAL.store(original as *mut u8, Ordering::SeqCst);

    // Enable → detour adds 100; disable → original restored.
    assert_eq!(unsafe { sh_enable_hook(target) }, SH_OK);
    assert_eq!(ffi_target(2, 3), baseline + 100);
    assert_eq!(unsafe { sh_disable_hook(target) }, SH_OK);
    assert_eq!(ffi_target(2, 3), baseline);

    // Error paths: NULL args and a duplicate create on the same target.
    assert_eq!(unsafe { sh_enable_hook(std::ptr::null_mut()) }, SH_ERR_NULL_ARG);
    let mut sink: *mut c_void = std::ptr::null_mut();
    assert_eq!(
        unsafe { sh_create_hook(std::ptr::null_mut(), detour, &mut sink) },
        SH_ERR_NULL_ARG,
    );
    assert_eq!(unsafe { sh_create_hook(target, detour, &mut sink) }, SH_ERR_ALREADY_HOOKED);

    // Queued batch path: queue, then apply under one freeze.
    assert_eq!(sh_queue_enable(target), SH_OK);
    assert_eq!(unsafe { sh_apply_queued() }, SH_OK);
    assert_eq!(ffi_target(2, 3), baseline + 100);
    assert_eq!(sh_queue_disable(target), SH_OK);
    assert_eq!(unsafe { sh_apply_queued() }, SH_OK);
    assert_eq!(ffi_target(2, 3), baseline);

    // Remove restores the code and frees the trampoline.
    assert_eq!(unsafe { sh_remove_hook(target) }, SH_OK);
    assert_eq!(ffi_target(2, 3), baseline);
    assert_eq!(unsafe { sh_remove_hook(target) }, SH_ERR_NOT_FOUND);
}

#[test]
fn symbol_resolution() {
    let name = c"strlen";
    let addr = sh_symbol(name.as_ptr());
    assert!(!addr.is_null(), "strlen should resolve via dlsym");

    assert!(sh_symbol(std::ptr::null()).is_null(), "NULL name -> NULL");
    assert!(
        sh_symbol(c"definitely_not_a_real_symbol_xyz".as_ptr()).is_null(),
        "unknown symbol -> NULL",
    );
}

#[test]
fn strerror_is_never_null_and_distinct() {
    let codes = [
        SH_OK,
        SH_ERR_ALREADY_HOOKED,
        SH_ERR_NOT_FOUND,
        SH_ERR_SYMBOL_NOT_FOUND,
        SH_ERR_PROLOGUE_TOO_SHORT,
        SH_ERR_FREEZE_TIMEOUT,
        SH_ERR_NULL_ARG,
        12345, // unknown -> the catch-all message, still non-NULL
    ];
    let mut seen = Vec::new();
    for code in codes {
        let ptr = sh_strerror(code);
        assert!(!ptr.is_null(), "sh_strerror({code}) returned NULL");
        let msg = unsafe { CStr::from_ptr(ptr) }.to_str().unwrap();
        assert!(!msg.is_empty(), "sh_strerror({code}) returned an empty message");
        seen.push(msg.to_owned());
    }
    // The first seven are meant to be distinct messages.
    let distinct: std::collections::HashSet<_> = seen[..7].iter().collect();
    assert_eq!(distinct.len(), 7, "status messages should be distinct: {seen:?}");
}
