//! In-process test of the RAII [`Hook`]. The test binary hooks one of its own
//! functions; no injector is required, since hooking happens in this process.

use smilehook::Hook;
use std::sync::atomic::{AtomicPtr, Ordering};

/// Holds the trampoline so the detour can call the original.
static ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());

/// Target function computing `3 * x + 1`. `#[inline(never)]` and `black_box`
/// prevent the optimizer from inlining it or folding the result to a constant,
/// either of which would bypass the hook.
#[inline(never)]
extern "C" fn target(x: i32) -> i32 {
    let a = std::hint::black_box(x);
    let b = std::hint::black_box(a.wrapping_mul(2));
    std::hint::black_box(a + b + 1)
}

/// Detour: calls the original through the trampoline, then multiplies by 100.
extern "C" fn detour(x: i32) -> i32 {
    let trampoline = ORIGINAL.load(Ordering::SeqCst);
    let original: extern "C" fn(i32) -> i32 = unsafe { std::mem::transmute(trampoline) };
    original(x) * 100
}

#[test]
fn hook_redirects_and_trampoline_calls_original() {
    // Take the address through black_box so the optimizer cannot fold target().
    let f: extern "C" fn(i32) -> i32 = std::hint::black_box(target);

    assert_eq!(std::hint::black_box(f(5)), 16); // 3 * 5 + 1

    let mut hook = unsafe {
        Hook::new(
            target as *const () as *mut u8,
            detour as *const () as *const u8,
        )
        .unwrap()
    };
    ORIGINAL.store(hook.trampoline() as *mut u8, Ordering::SeqCst);
    assert!(!hook.is_enabled());

    unsafe { hook.enable().unwrap() };
    assert!(hook.is_enabled());
    assert_eq!(std::hint::black_box(f(5)), 1600); // detour: original(5) * 100

    // The trampoline still yields the original behavior.
    let trampoline: extern "C" fn(i32) -> i32 = unsafe { std::mem::transmute(hook.trampoline()) };
    assert_eq!(std::hint::black_box(trampoline(5)), 16);

    unsafe { hook.disable().unwrap() };
    assert!(!hook.is_enabled());
    assert_eq!(std::hint::black_box(f(5)), 16); // back to normal
}
