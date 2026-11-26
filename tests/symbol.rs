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

// Exercise the short glibc syscall wrapper without changing the PID observed
// by the test harness or other threads in this process.
static GETPID_ORIGINAL: AtomicPtr<u8> = AtomicPtr::new(std::ptr::null_mut());
static GETPID_CALLED: AtomicBool = AtomicBool::new(false);

extern "C" fn getpid_detour() -> libc::pid_t {
    GETPID_CALLED.store(true, Ordering::Relaxed);
    let original: extern "C" fn() -> libc::pid_t =
        unsafe { std::mem::transmute(GETPID_ORIGINAL.load(Ordering::Acquire)) };
    original()
}

#[test]
fn hooks_getpid_by_symbol() {
    let registry = Registry::new();
    let target = symbol_address("getpid").unwrap();
    let getpid: extern "C" fn() -> libc::pid_t = unsafe { std::mem::transmute(target) };
    let expected = getpid();
    let trampoline = unsafe {
        registry
            .create_by_symbol("getpid", getpid_detour as *const () as *const u8)
            .unwrap()
    };
    GETPID_ORIGINAL.store(trampoline.cast_mut(), Ordering::Release);
    unsafe { registry.enable(target).unwrap() };
    assert_eq!(getpid(), expected);
    unsafe { registry.disable(target).unwrap() };
    assert!(GETPID_CALLED.load(Ordering::Relaxed));
    assert_eq!(getpid(), expected);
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
    assert_eq!(
        hooked, expected,
        "transparent detour must preserve the result"
    );
    assert_eq!(real(ptr), expected, "behavior unchanged after disabling");

    unsafe { registry.remove(target).unwrap() };
}
