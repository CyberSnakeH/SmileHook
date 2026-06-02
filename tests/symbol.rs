//! Tests for symbol resolution and hooking a libc function by name via dlsym.

use smilehook::{Error, Registry, symbol_address};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};

#[test]
fn resolves_and_rejects_symbols() {
    assert!(symbol_address("getpid").is_ok());
    assert_eq!(
        symbol_address("smilehook_no_such_symbol_xyzzy").unwrap_err(),
        Error::SymbolNotFound,
    );
}

// --- Refusing to hook a function too short for the jump --------------------

extern "C" fn noop_detour() -> libc::pid_t {
    0
}

#[test]
fn rejects_too_short_function() {
    // glibc `getpid` is a bare syscall wrapper (`endbr64; mov; syscall; ret`),
    // only ~12 bytes — shorter than the 14-byte jump. Hooking it would overwrite
    // the adjacent function, so it must be refused rather than silently corrupt
    // memory.
    let registry = Registry::new();
    let result =
        unsafe { registry.create_by_symbol("getpid", noop_detour as *const () as *const u8) };
    assert_eq!(result.unwrap_err(), Error::PrologueTooShort);
    assert!(registry.is_empty());
}

// --- Hooking a substantial libc function transparently ---------------------

static STRLEN_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static DETOUR_RAN: AtomicBool = AtomicBool::new(false);

/// Transparent detour: records that it ran, then returns the real result through
/// the trampoline so behavior is unchanged.
extern "C" fn strlen_detour(s: *const libc::c_char) -> usize {
    DETOUR_RAN.store(true, Ordering::SeqCst);
    let original: extern "C" fn(*const libc::c_char) -> usize =
        unsafe { std::mem::transmute(STRLEN_ORIGINAL.load(Ordering::SeqCst)) };
    original(s)
}

#[test]
fn hook_libc_function_by_symbol() {
    // `strlen` resolves (via its IFUNC) to a real vectorized implementation with
    // a substantial prologue, unlike the short syscall wrappers, so it is safely
    // hookable. The detour is transparent, so behavior is unchanged.
    let registry = Registry::new();
    let target = symbol_address("strlen").unwrap();
    let text = std::ffi::CString::new("smilehook").unwrap();
    let ptr = text.as_ptr();

    // SAFETY: `strlen` is a real `extern "C" fn(*const c_char) -> usize`.
    let real: extern "C" fn(*const libc::c_char) -> usize = unsafe { std::mem::transmute(target) };
    let expected = real(ptr);
    assert_eq!(expected, 9);

    let trampoline = unsafe {
        registry
            .create_by_symbol("strlen", strlen_detour as *const () as *const u8)
            .unwrap()
    };
    STRLEN_ORIGINAL.store(trampoline as *mut u8, Ordering::SeqCst);
    DETOUR_RAN.store(false, Ordering::SeqCst);

    unsafe { registry.enable(target).unwrap() };
    let hooked = real(ptr);
    unsafe { registry.disable(target).unwrap() };

    assert!(DETOUR_RAN.load(Ordering::SeqCst), "detour did not run");
    assert_eq!(hooked, expected, "transparent detour must preserve the result");
    assert_eq!(real(ptr), expected, "behavior unchanged after disabling");

    unsafe { registry.remove(target).unwrap() };
}
