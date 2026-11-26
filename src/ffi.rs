//! C ABI bridge — link SmileHook into a C or C++ payload.
//!
//! These `extern "C"` entry points mirror MinHook's C API, so a native payload
//! (e.g. a C++ ImGui overlay) can install hooks without writing any Rust. Build
//! the crate as a static library and link the archive into your `.so`:
//!
//! ```text
//! cargo build --release           # -> target/release/libsmilehook.a
//! g++ -shared -fPIC payload.o ... target/release/libsmilehook.a \
//!     -lpthread -ldl -lm -o payload.so
//! ```
//!
//! See `include/smilehook.h` for the matching C declarations. Every hook must
//! still honour the safety contract documented at the [crate root](crate): the
//! detour must be ABI-compatible with the target, and a hook must not be removed
//! while its detour may still be running.

use std::ffi::{CStr, c_char, c_void};
use std::panic::{self, AssertUnwindSafe};

use crate::error::Error;
use crate::{global, symbol_address};

/// Success.
pub const SH_OK: i32 = 0;
/// A hook is already installed on the target address.
pub const SH_ERR_ALREADY_HOOKED: i32 = -1;
/// No hook is installed on the target address.
pub const SH_ERR_NOT_FOUND: i32 = -2;
/// A dynamic symbol could not be resolved.
pub const SH_ERR_SYMBOL_NOT_FOUND: i32 = -3;
/// The target prologue is too short to hook with an inline jump.
pub const SH_ERR_PROLOGUE_TOO_SHORT: i32 = -4;
/// The target prologue contained an undecodable instruction.
pub const SH_ERR_INVALID_INSTRUCTION: i32 = -5;
/// The stolen prologue could not be relocated into the trampoline.
pub const SH_ERR_RELOCATION: i32 = -6;
/// Allocating executable memory for the trampoline failed.
pub const SH_ERR_ALLOCATION_FAILED: i32 = -7;
/// Changing the target page protection failed.
pub const SH_ERR_PROTECTION_FAILED: i32 = -8;
/// Threads could not be frozen in time (one may block the freeze signal).
pub const SH_ERR_FREEZE_TIMEOUT: i32 = -9;
/// A required pointer argument was NULL.
pub const SH_ERR_NULL_ARG: i32 = -10;
/// An unspecified error.
pub const SH_ERR_OTHER: i32 = -100;

/// Map a SmileHook [`Error`] onto a stable C status code.
fn to_code(e: Error) -> i32 {
    match e {
        Error::AlreadyHooked => SH_ERR_ALREADY_HOOKED,
        Error::NotFound => SH_ERR_NOT_FOUND,
        Error::SymbolNotFound => SH_ERR_SYMBOL_NOT_FOUND,
        Error::PrologueTooShort => SH_ERR_PROLOGUE_TOO_SHORT,
        Error::InvalidInstruction => SH_ERR_INVALID_INSTRUCTION,
        Error::Relocation(_) => SH_ERR_RELOCATION,
        Error::AllocationFailed => SH_ERR_ALLOCATION_FAILED,
        Error::ProtectionFailed => SH_ERR_PROTECTION_FAILED,
        Error::FreezeTimeout => SH_ERR_FREEZE_TIMEOUT,
        // `Error` is `#[non_exhaustive]`; should a new variant ever be added,
        // this match (same-crate, so exhaustive) will fail to compile and force
        // an explicit mapping rather than silently falling through.
    }
}

/// Read a C string argument into `&str`, or `None` if NULL / not valid UTF-8.
///
/// # Safety
/// `s`, if non-null, must point to a NUL-terminated string.
unsafe fn as_str<'a>(s: *const c_char) -> Option<&'a str> {
    if s.is_null() {
        return None;
    }
    // SAFETY: caller guarantees a valid NUL-terminated string.
    unsafe { CStr::from_ptr(s) }.to_str().ok()
}

/// Run an FFI body, converting any panic into [`SH_ERR_OTHER`] instead of
/// letting it unwind across the C boundary.
///
/// A Rust panic crossing an `extern "C"` frame aborts the whole host process;
/// for an injected payload that would take the host (e.g. a game) down with it.
/// Catching here turns an internal fault — for example a poisoned lock left by
/// an earlier panic — into a recoverable status code.
///
/// `AssertUnwindSafe` is sound because on a caught panic we only return an error
/// code and do no further work that could observe a half-updated invariant.
/// This relies on the default `panic = "unwind"` strategy; under
/// `panic = "abort"` the process aborts before the body returns, as it would
/// without the guard.
fn guard(body: impl FnOnce() -> i32) -> i32 {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(code) => code,
        Err(_) => SH_ERR_OTHER,
    }
}

/// Pointer-returning counterpart of [`guard`]; yields NULL on a caught panic.
fn guard_ptr(body: impl FnOnce() -> *mut c_void) -> *mut c_void {
    match panic::catch_unwind(AssertUnwindSafe(body)) {
        Ok(ptr) => ptr,
        Err(_) => std::ptr::null_mut(),
    }
}

/// Create a disabled hook over `target`, redirecting it to `detour`.
///
/// On success, writes the trampoline (call-the-original) pointer to
/// `*out_original` and returns [`SH_OK`]. Creating a hook does not patch any
/// code or freeze any thread; that happens at [`sh_enable_hook`].
///
/// # Safety
/// `target` must point to a real function and `detour` must be ABI-compatible
/// with it. `out_original` must point to writable storage for one pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_create_hook(
    target: *mut c_void,
    detour: *const c_void,
    out_original: *mut *mut c_void,
) -> i32 {
    guard(|| {
        if target.is_null() || detour.is_null() || out_original.is_null() {
            return SH_ERR_NULL_ARG;
        }
        // SAFETY: ABI-compatibility is the caller's contract.
        match unsafe { global().create(target.cast(), detour.cast()) } {
            Ok(trampoline) => {
                // SAFETY: `out_original` is non-null (checked above).
                unsafe { *out_original = trampoline as *mut c_void };
                SH_OK
            }
            Err(e) => to_code(e),
        }
    })
}

/// Resolve `name` via `dlsym(RTLD_DEFAULT, ...)` and create a hook over it.
///
/// Behaves like [`sh_create_hook`] but takes a symbol name instead of an
/// address — convenient for hooking exported library functions such as
/// `glXSwapBuffers` or `vkQueuePresentKHR`.
///
/// # Safety
/// `detour` must be ABI-compatible with the resolved function. `name` must be a
/// valid NUL-terminated string and `out_original` writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_create_hook_by_symbol(
    name: *const c_char,
    detour: *const c_void,
    out_original: *mut *mut c_void,
) -> i32 {
    guard(|| {
        if name.is_null() || detour.is_null() || out_original.is_null() {
            return SH_ERR_NULL_ARG;
        }
        // SAFETY: `name` validity is the caller's contract (NULL ruled out above).
        let Some(name) = (unsafe { as_str(name) }) else {
            return SH_ERR_SYMBOL_NOT_FOUND;
        };
        // SAFETY: ABI-compatibility is the caller's contract.
        match unsafe { global().create_by_symbol(name, detour.cast()) } {
            Ok(trampoline) => {
                // SAFETY: `out_original` is non-null (checked above).
                unsafe { *out_original = trampoline as *mut c_void };
                SH_OK
            }
            Err(e) => to_code(e),
        }
    })
}

/// Install the hook on `target` (patches code; freezes other threads briefly).
///
/// # Safety
/// The detour must remain ABI-compatible with the target.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_enable_hook(target: *mut c_void) -> i32 {
    guard(|| {
        if target.is_null() {
            return SH_ERR_NULL_ARG;
        }
        // SAFETY: contract forwarded; the freeze handles concurrent execution.
        match unsafe { global().enable(target.cast()) } {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Restore the original prologue on `target`, disabling the hook.
///
/// # Safety
/// See the crate-level contract; this call adds no new obligations.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_disable_hook(target: *mut c_void) -> i32 {
    guard(|| {
        if target.is_null() {
            return SH_ERR_NULL_ARG;
        }
        // SAFETY: contract forwarded; the freeze handles concurrent execution.
        match unsafe { global().disable(target.cast()) } {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Enable every registered hook.
///
/// # Safety
/// Every detour must remain ABI-compatible with its target.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_enable_all() -> i32 {
    guard(|| {
        // SAFETY: contract forwarded; the freeze handles concurrent execution.
        match unsafe { global().enable_all() } {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Disable every registered hook.
///
/// # Safety
/// See the crate-level contract.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_disable_all() -> i32 {
    guard(|| {
        // SAFETY: contract forwarded; the freeze handles concurrent execution.
        match unsafe { global().disable_all() } {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Remove the hook on `target`, restoring the code and freeing its trampoline.
///
/// # Safety
/// The trampoline returned by [`sh_create_hook`] must no longer be used, and no
/// thread may still be executing the detour.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_remove_hook(target: *mut c_void) -> i32 {
    guard(|| {
        if target.is_null() {
            return SH_ERR_NULL_ARG;
        }
        // SAFETY: contract forwarded.
        match unsafe { global().remove(target.cast()) } {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Queue the hook on `target` to be enabled by the next [`sh_apply_queued`].
/// Queueing changes no code, so it is safe.
#[unsafe(no_mangle)]
pub extern "C" fn sh_queue_enable(target: *mut c_void) -> i32 {
    guard(|| {
        if target.is_null() {
            return SH_ERR_NULL_ARG;
        }
        match global().queue_enable(target.cast()) {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Queue the hook on `target` to be disabled by the next [`sh_apply_queued`].
#[unsafe(no_mangle)]
pub extern "C" fn sh_queue_disable(target: *mut c_void) -> i32 {
    guard(|| {
        if target.is_null() {
            return SH_ERR_NULL_ARG;
        }
        match global().queue_disable(target.cast()) {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Apply all queued enable/disable changes under a single stop-the-world freeze,
/// so the whole batch takes effect atomically (the analogue of `MH_ApplyQueued`).
///
/// # Safety
/// Every queued detour must be ABI-compatible with its target.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_apply_queued() -> i32 {
    guard(|| {
        // SAFETY: contract forwarded; the freeze handles concurrent execution.
        match unsafe { global().apply_queued() } {
            Ok(()) => SH_OK,
            Err(e) => to_code(e),
        }
    })
}

/// Resolve a dynamic symbol via `dlsym(RTLD_DEFAULT, name)`.
///
/// Returns the address, or NULL if the symbol is not found or `name` is invalid.
///
/// # Safety
/// A non-null `name` must point to a readable, NUL-terminated string
/// for the duration of this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sh_symbol(name: *const c_char) -> *mut c_void {
    guard_ptr(|| {
        // SAFETY: `name` validity is the caller's contract; `as_str` handles NULL.
        match unsafe { as_str(name) }.map(symbol_address) {
            Some(Ok(p)) => p as *mut c_void,
            _ => std::ptr::null_mut(),
        }
    })
}

/// A static, human-readable message for a status code (never NULL).
#[unsafe(no_mangle)]
pub extern "C" fn sh_strerror(code: i32) -> *const c_char {
    let msg: &CStr = match code {
        SH_OK => c"ok",
        SH_ERR_ALREADY_HOOKED => c"target is already hooked",
        SH_ERR_NOT_FOUND => c"no hook installed on target",
        SH_ERR_SYMBOL_NOT_FOUND => c"dynamic symbol not found",
        SH_ERR_PROLOGUE_TOO_SHORT => c"function prologue is too short to hook",
        SH_ERR_INVALID_INSTRUCTION => c"invalid instruction in target prologue",
        SH_ERR_RELOCATION => c"failed to relocate prologue",
        SH_ERR_ALLOCATION_FAILED => c"failed to allocate executable memory",
        SH_ERR_PROTECTION_FAILED => c"failed to change page protection",
        SH_ERR_FREEZE_TIMEOUT => c"timed out freezing threads for patching",
        SH_ERR_NULL_ARG => c"a required pointer argument was NULL",
        _ => c"unknown error",
    };
    msg.as_ptr()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guard_converts_panic_to_error_code() {
        assert_eq!(guard(|| SH_OK), SH_OK);
        assert_eq!(guard(|| SH_ERR_NOT_FOUND), SH_ERR_NOT_FOUND);
        // A panic in the body must not unwind across the C boundary.
        assert_eq!(guard(|| panic!("boom")), SH_ERR_OTHER);
    }

    #[test]
    fn guard_ptr_converts_panic_to_null() {
        let p = 0x1234 as *mut c_void;
        assert_eq!(guard_ptr(|| p), p);
        assert!(guard_ptr(|| panic!("boom")).is_null());
    }
}
